use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ExecContext, HttpRequest, HttpResponse, HttpResult, RuntimeError, RuntimeErrorKind,
    StepEffect,
};
use ureq::config::Config;
use ureq::http::Request;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::transport::{Connector, RustlsConnector, TcpConnector};
use ureq::{Agent, Error as UreqError};

use crate::policy;
use crate::resolver::ValidatingResolver;
use crate::session;

const MAX_CA_BUNDLE_BYTES: u64 = 1024 * 1024;
const BODY_CHUNK: usize = 16 * 1024;
const MAX_REDIRECTS_HARD_CAP: u8 = 20;

pub(crate) struct HttpClient {
    root_certs: RootCerts,
}

impl HttpClient {
    pub(crate) fn new(extra_ca_bundle: Option<&Path>) -> Result<Self, RuntimeError> {
        let root_certs = match extra_ca_bundle {
            Some(path) => RootCerts::Specific(Arc::new(load_ca_bundle(path)?)),
            None => RootCerts::WebPki,
        };
        Ok(Self { root_certs })
    }

    pub(crate) fn send(
        &self,
        request: HttpRequest,
        session_input: prsocial_contracts::SessionInput,
        ctx: &ExecContext,
    ) -> Result<HttpResult, RuntimeError> {
        check_control(ctx)?;
        let method = request.method.trim().to_ascii_uppercase();
        if method.is_empty() {
            return Err(invalid("HTTP method is empty"));
        }
        let mut current_url = policy::validate_http_url(&request.url, &ctx.policy)?.url;
        let mut method = method;
        let mut headers = request.headers;
        let mut body = request.body;
        let mut redirects: u8 = 0;
        let max_redirects = ctx.limits.max_redirects.min(MAX_REDIRECTS_HARD_CAP);
        let (agent, denied) = self.build_agent(ctx, &request.timeout)?;
        let mut cookie_session = session::CookieSession::load(&session_input)?;

        loop {
            check_control(ctx)?;
            let target = policy::validate_http_url(current_url.as_str(), &ctx.policy)?;
            current_url = target.url;

            let mut builder = Request::builder()
                .method(method.as_str())
                .uri(current_url.as_str());
            for (name, value) in &headers {
                if !name.eq_ignore_ascii_case("cookie") {
                    builder = builder.header(name.as_str(), value.as_str());
                }
            }
            let mut cookie_values: Vec<String> = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
                .map(|(_, value)| value.clone())
                .collect();
            if let Some(jar_cookie) = cookie_session.cookie_header(&current_url) {
                cookie_values.push(jar_cookie);
            }
            if !cookie_values.is_empty() {
                builder = builder.header("cookie", cookie_values.join("; "));
            }
            let req = builder
                .body(body.clone())
                .map_err(|_| invalid("invalid HTTP request"))?;

            let watcher = RequestWatcher::start(agent.clone(), ctx);
            let response_result = agent.run(req);
            let response = match response_result {
                Ok(response) => response,
                Err(error) => {
                    drop(watcher);
                    return Err(map_ureq_error(error, &denied, ctx));
                }
            };

            let status = response.status().as_u16();
            for value in response.headers().get_all("set-cookie").iter() {
                if let Ok(value) = value.to_str() {
                    cookie_session.store_response_cookies(&current_url, value);
                }
            }
            let response_headers = collect_headers(response.headers());
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            if let Some(location) = location.filter(|_| is_redirect(status)) {
                drop(watcher);
                if redirects >= max_redirects {
                    return Err(RuntimeError::new(
                        RuntimeErrorKind::Network,
                        "too many redirects",
                        false,
                    ));
                }
                redirects += 1;
                let next_url = current_url
                    .join(&location)
                    .map_err(|_| invalid("invalid redirect location"))?;
                let next_target = policy::validate_http_url(next_url.as_str(), &ctx.policy)?;
                let host_changed = !same_host(&current_url, &next_target.url);
                if host_changed {
                    headers.retain(|(name, _)| !is_sensitive_header(name));
                }
                if status == 303 || ((status == 301 || status == 302) && method != "GET" && method != "HEAD") {
                    method = "GET".to_owned();
                    body.clear();
                    headers.retain(|(name, _)| {
                        let name = name.to_ascii_lowercase();
                        name != "content-length" && name != "transfer-encoding"
                    });
                }
                headers.retain(|(name, _)| !name.eq_ignore_ascii_case("host"));
                current_url = next_target.url;
                continue;
            }

            let max_body = usize::try_from(ctx.limits.max_response_bytes).unwrap_or(usize::MAX);
            let (_, response_body) = response.into_parts();
            let mut reader = response_body.into_reader();
            let mut bytes = Vec::new();
            let mut buf = [0u8; BODY_CHUNK];
            loop {
                check_control(ctx)?;
                let read = reader
                    .read(&mut buf)
                    .map_err(|error| map_io_error(error, &denied, ctx))?;
                if read == 0 {
                    break;
                }
                if bytes.len().saturating_add(read) > max_body {
                    drop(watcher);
                    return Err(RuntimeError::new(
                        RuntimeErrorKind::BodyTooLarge,
                        "response body exceeds configured limit",
                        false,
                    ));
                }
                bytes.extend_from_slice(&buf[..read]);
            }
            drop(watcher);

            let session_out = cookie_session.snapshot()?;
            return Ok(HttpResult {
                response: HttpResponse {
                    status,
                    final_url: current_url.to_string(),
                    headers: response_headers,
                    body: bytes,
                },
                session: session_out,
            });
        }
    }

    fn build_agent(
        &self,
        ctx: &ExecContext,
        request_timeout: &Option<Duration>,
    ) -> Result<(Agent, Arc<AtomicBool>), RuntimeError> {
        let remaining = remaining_deadline(ctx)?;
        let request_timeout = request_timeout
            .unwrap_or(ctx.limits.request_timeout)
            .min(ctx.limits.request_timeout)
            .min(remaining);
        if request_timeout.is_zero() {
            return Err(deadline_error());
        }
        let connect_timeout = ctx.limits.connect_timeout.min(remaining).min(request_timeout);

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(self.root_certs.clone())
            .use_sni(true)
            .disable_verification(false)
            .unversioned_rustls_crypto_provider(provider)
            .build();

        let config = Config::builder()
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(request_timeout))
            .timeout_per_call(Some(request_timeout))
            .timeout_resolve(Some(connect_timeout))
            .timeout_connect(Some(connect_timeout))
            .timeout_send_request(Some(request_timeout))
            .timeout_send_body(Some(request_timeout))
            .timeout_recv_response(Some(request_timeout))
            .timeout_recv_body(Some(request_timeout))
            .timeout_per_read(Some(request_timeout))
            .timeout_per_write(Some(request_timeout))
            .tls_config(tls)
            .build();

        let (resolver, denied) = ValidatingResolver::new(ctx.policy.clone());
        let connector = ()
            .chain(TcpConnector::default())
            .chain(RustlsConnector::default());
        let agent = Agent::with_parts(config, connector, resolver);
        Ok((agent, denied))
    }
}

fn load_ca_bundle(path: &Path) -> Result<Vec<Certificate<'static>>, RuntimeError> {
    let metadata = std::fs::metadata(path)
        .map_err(|_| invalid("could not read CA bundle"))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_CA_BUNDLE_BYTES {
        return Err(invalid("CA bundle is not a valid file"));
    }
    let file = File::open(path).map_err(|_| invalid("could not open CA bundle"))?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let der = item.map_err(|_| invalid("CA bundle contains invalid PEM"))?;
        certs.push(Certificate::from_der(der.as_ref()).to_owned());
    }
    if certs.is_empty() {
        return Err(invalid("CA bundle contains no certificates"));
    }
    Ok(certs)
}

fn collect_headers(headers: &ureq::http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| !is_filtered_response_header(name.as_str()))
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn is_filtered_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("set-cookie") || name.eq_ignore_ascii_case("set-cookie2")
}

fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("proxy-authorization")
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn same_host(a: &url::Url, b: &url::Url) -> bool {
    a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
}

struct RequestWatcher {
    done: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RequestWatcher {
    fn start(agent: Agent, ctx: &ExecContext) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let thread_done = Arc::clone(&done);
        let cancel = ctx.cancel.clone();
        let deadline = ctx.deadline;
        let handle = thread::spawn(move || {
            loop {
                if thread_done.load(Ordering::Acquire) {
                    return;
                }
                let now = Instant::now();
                if now >= deadline || cancel.is_cancelled() {
                    agent.shutdown();
                    return;
                }
                let remaining = deadline.saturating_duration_since(now);
                let wait = remaining.min(Duration::from_millis(20));
                if cancel.wait_timeout(wait) {
                    agent.shutdown();
                    return;
                }
            }
        });
        Self {
            done,
            handle: Some(handle),
        }
    }
}

impl Drop for RequestWatcher {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn remaining_deadline(ctx: &ExecContext) -> Result<Duration, RuntimeError> {
    let now = Instant::now();
    if now >= ctx.deadline {
        return Err(deadline_error());
    }
    Ok(ctx.deadline.saturating_duration_since(now))
}

fn check_control(ctx: &ExecContext) -> Result<(), RuntimeError> {
    if ctx.cancel.is_cancelled() {
        return Err(RuntimeError::new(
            RuntimeErrorKind::Cancelled,
            "operation cancelled",
            false,
        ));
    }
    if Instant::now() >= ctx.deadline {
        return Err(deadline_error());
    }
    Ok(())
}

fn deadline_error() -> RuntimeError {
    RuntimeError::new(
        RuntimeErrorKind::DeadlineExceeded,
        "step deadline exceeded",
        false,
    )
}

fn retryable(ctx: &ExecContext) -> bool {
    ctx.effect == StepEffect::ReadOnly
}

fn map_ureq_error(error: UreqError, denied: &AtomicBool, ctx: &ExecContext) -> RuntimeError {
    if ctx.cancel.is_cancelled() {
        return RuntimeError::new(RuntimeErrorKind::Cancelled, "operation cancelled", false);
    }
    if Instant::now() >= ctx.deadline {
        return deadline_error();
    }
    if denied.load(Ordering::Acquire) {
        return RuntimeError::new(
            RuntimeErrorKind::PolicyDenied,
            "destination not permitted by network policy",
            false,
        );
    }
    match error {
        UreqError::Timeout(_) => RuntimeError::new(
            RuntimeErrorKind::Timeout,
            "HTTP request timed out",
            retryable(ctx),
        ),
        UreqError::Tls(_)
        | UreqError::Rustls(_)
        | UreqError::Pem(_)
        | UreqError::TlsRequired => RuntimeError::new(
            RuntimeErrorKind::Tls,
            "TLS verification or handshake failed",
            false,
        ),
        UreqError::BodyExceedsLimit(_) => RuntimeError::new(
            RuntimeErrorKind::BodyTooLarge,
            "response body exceeds configured limit",
            false,
        ),
        UreqError::BadUri(_) | UreqError::Http(_) => {
            RuntimeError::new(RuntimeErrorKind::InvalidInput, "invalid HTTP request", false)
        }
        UreqError::HostNotFound => RuntimeError::new(
            RuntimeErrorKind::Network,
            "host could not be resolved",
            retryable(ctx),
        ),
        UreqError::Io(error) if is_tls_io_error(&error) => RuntimeError::new(
            RuntimeErrorKind::Tls,
            "TLS verification or handshake failed",
            false,
        ),
        UreqError::Io(_)
        | UreqError::ConnectionFailed
        | UreqError::Protocol(_)
        | UreqError::Decompress(_, _)
        | UreqError::UnknownCharset(_)
        | UreqError::LargeResponseHeader(_, _)
        | UreqError::RedirectFailed
        | UreqError::TooManyRedirects
        | UreqError::InvalidProxyUrl
        | UreqError::ConnectProxyFailed(_) => RuntimeError::new(
            RuntimeErrorKind::Network,
            "HTTP request failed",
            retryable(ctx),
        ),
        _ => RuntimeError::new(
            RuntimeErrorKind::Internal,
            "HTTP request failed",
            false,
        ),
    }
}

fn is_tls_io_error(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
}

fn map_io_error(error: std::io::Error, denied: &AtomicBool, ctx: &ExecContext) -> RuntimeError {
    if ctx.cancel.is_cancelled() {
        return RuntimeError::new(RuntimeErrorKind::Cancelled, "operation cancelled", false);
    }
    if Instant::now() >= ctx.deadline {
        return deadline_error();
    }
    if denied.load(Ordering::Acquire) || error.kind() == std::io::ErrorKind::PermissionDenied {
        return RuntimeError::new(
            RuntimeErrorKind::PolicyDenied,
            "destination not permitted by network policy",
            false,
        );
    }
    if error.kind() == std::io::ErrorKind::TimedOut {
        return RuntimeError::new(
            RuntimeErrorKind::Timeout,
            "HTTP request timed out",
            retryable(ctx),
        );
    }
    RuntimeError::new(
        RuntimeErrorKind::Network,
        "HTTP response read failed",
        retryable(ctx),
    )
}

fn invalid(message: &'static str) -> RuntimeError {
    RuntimeError::new(RuntimeErrorKind::InvalidInput, message, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prsocial_contracts::{
        AllowedScheme, ArtifactPolicy, ExecutionId, HostRule, NetworkPolicy, RuntimeLimits,
        SessionInput, StepEffect,
    };
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::time::Duration;

    fn test_context(policy: NetworkPolicy, _port: u16) -> ExecContext {
        ExecContext {
            execution_id: ExecutionId("exec-1".into()),
            effect: StepEffect::ReadOnly,
            policy,
            limits: RuntimeLimits::default(),
            artifacts: ArtifactPolicy::execution_scoped(std::env::temp_dir()),
            deadline: Instant::now() + Duration::from_secs(5),
            cancel: prsocial_contracts::CancelSignal::new(),
        }
    }

    fn loopback_policy(ports: &[u16]) -> NetworkPolicy {
        NetworkPolicy::new(
            vec![AllowedScheme::Http],
            ports.to_vec(),
            vec![HostRule {
                host: "127.0.0.1".into(),
                allow_private_network: true,
            }],
            false,
        )
    }

    fn serve_sequence(responses: Vec<Vec<u8>>) -> (u16, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let request = read_request(&mut stream);
                requests.push(request);
                stream.write_all(&response).expect("write");
                let _ = stream.flush();
            }
            requests
        });
        (port, handle)
    }

    fn read_request(stream: &mut std::net::TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn response(status: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n");
        for (name, value) in headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        out.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        out.into_bytes()
    }

    fn get(url: String) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url,
            headers: Vec::new(),
            body: Vec::new(),
            timeout: None,
        }
    }

    fn expect_err(result: Result<HttpResult, RuntimeError>) -> RuntimeError {
        match result {
            Ok(_) => panic!("expected runtime error"),
            Err(error) => error,
        }
    }

    #[test]
    fn http_get_and_cookie_snapshot_roundtrip() {
        let (port, server) = serve_sequence(vec![
            response(
                "200 OK",
                &[("Set-Cookie", "sid=abc; Path=/; HttpOnly")],
                "one",
            ),
            response("200 OK", &[], "two"),
        ]);
        let client = HttpClient::new(None).unwrap();
        let ctx = test_context(loopback_policy(&[port]), port);
        let url = format!("http://127.0.0.1:{port}/");
        let first = client
            .send(
                get(url.clone()),
                SessionInput {
                    account: Some("acct".into()),
                    snapshot: None,
                },
                &ctx,
            )
            .unwrap();
        assert_eq!(first.response.status, 200);
        assert_eq!(first.response.body, b"one");
        assert!(first.response.headers.iter().all(|(n, _)| !n.eq_ignore_ascii_case("set-cookie")));
        let snapshot = first.session.expect("snapshot");
        assert!(!snapshot.as_bytes().is_empty());
        let second = client
            .send(
                get(url),
                SessionInput {
                    account: Some("acct".into()),
                    snapshot: Some(snapshot),
                },
                &ctx,
            )
            .unwrap();
        assert_eq!(second.response.body, b"two");
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET / HTTP/1.1"));
        assert!(requests[1].to_ascii_lowercase().contains("cookie: sid=abc"));
    }

    #[test]
    fn follows_allowed_redirect_and_rejects_disallowed_redirect_before_connect() {
        let (target_port, target) = serve_sequence(vec![response("200 OK", &[], "done")]);
        let (first_port, first) = serve_sequence(vec![response(
            "302 Found",
            &[("Location", &format!("http://127.0.0.1:{target_port}/final"))],
            "",
        )]);
        let client = HttpClient::new(None).unwrap();
        let ctx = test_context(loopback_policy(&[first_port, target_port]), first_port);
        let result = client
            .send(get(format!("http://127.0.0.1:{first_port}/")), SessionInput::none(), &ctx)
            .unwrap();
        assert_eq!(result.response.status, 200);
        assert_eq!(result.response.final_url, format!("http://127.0.0.1:{target_port}/final"));
        assert_eq!(result.response.body, b"done");
        drop(first.join().unwrap());
        drop(target.join().unwrap());

        let blocked_target = TcpListener::bind("127.0.0.1:0").unwrap();
        blocked_target.set_nonblocking(true).unwrap();
        let blocked_port = blocked_target.local_addr().unwrap().port();
        let (redirector_port, redirector) = serve_sequence(vec![response(
            "302 Found",
            &[("Location", &format!("http://127.0.0.1:{blocked_port}/blocked"))],
            "",
        )]);
        let ctx = test_context(loopback_policy(&[redirector_port]), redirector_port);
        let error = expect_err(client.send(
            get(format!("http://127.0.0.1:{redirector_port}/")),
            SessionInput::none(),
            &ctx,
        ));
        assert_eq!(error.kind, RuntimeErrorKind::PolicyDenied);
        assert!(blocked_target.accept().is_err());
        drop(redirector.join().unwrap());
    }

    #[test]
    fn enforces_response_size_limit() {
        let (port, server) = serve_sequence(vec![response("200 OK", &[], "0123456789")]);
        let client = HttpClient::new(None).unwrap();
        let mut ctx = test_context(loopback_policy(&[port]), port);
        ctx.limits.max_response_bytes = 4;
        let error = expect_err(client.send(
            get(format!("http://127.0.0.1:{port}/")),
            SessionInput::none(),
            &ctx,
        ));
        assert_eq!(error.kind, RuntimeErrorKind::BodyTooLarge);
        drop(server.join().unwrap());
    }

    #[test]
    fn deadline_and_cancel_interrupt_blocked_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            thread::sleep(Duration::from_millis(500));
            let _ = stream.write_all(&response("200 OK", &[], "late"));
        });
        let client = HttpClient::new(None).unwrap();
        let mut ctx = test_context(loopback_policy(&[port]), port);
        ctx.deadline = Instant::now() + Duration::from_millis(80);
        let started = Instant::now();
        let error = expect_err(client.send(
            get(format!("http://127.0.0.1:{port}/")),
            SessionInput::none(),
            &ctx,
        ));
        assert_eq!(error.kind, RuntimeErrorKind::DeadlineExceeded);
        assert!(started.elapsed() < Duration::from_millis(450));
        drop(server);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            thread::sleep(Duration::from_millis(300));
            let _ = stream.write_all(&response("200 OK", &[], "late"));
        });
        let ctx = test_context(loopback_policy(&[port]), port);
        let cancel = ctx.cancel.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            cancel.cancel();
        });
        let started = Instant::now();
        let error = expect_err(client.send(
            get(format!("http://127.0.0.1:{port}/")),
            SessionInput::none(),
            &ctx,
        ));
        assert_eq!(error.kind, RuntimeErrorKind::Cancelled);
        assert!(started.elapsed() < Duration::from_millis(400));
        canceller.join().unwrap();
        drop(server);
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use prsocial_contracts::{
        AllowedScheme, ArtifactPolicy, CancelSignal, ExecutionId, HostRule, NetworkPolicy,
        RuntimeLimits, SessionInput, StepEffect,
    };
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::Arc;

    fn context(policy: NetworkPolicy, _port: u16) -> ExecContext {
        ExecContext {
            execution_id: ExecutionId("exec-tls".into()),
            effect: StepEffect::ReadOnly,
            policy,
            limits: RuntimeLimits::default(),
            artifacts: ArtifactPolicy::execution_scoped(std::env::temp_dir()),
            deadline: Instant::now() + Duration::from_secs(5),
            cancel: CancelSignal::new(),
        }
    }

    #[test]
    fn custom_ca_verifies_localhost_and_default_roots_reject_self_signed() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = certified.cert.pem();
        let cert_der = certified.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
        );
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let server_config = Arc::new(server_config);

        let ca_dir = tempfile::tempdir().unwrap();
        let ca_path = ca_dir.path().join("ca.pem");
        std::fs::write(&ca_path, cert_pem).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config_for_server = Arc::clone(&server_config);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let connection = rustls::ServerConnection::new(config_for_server).unwrap();
            let mut tls = rustls::StreamOwned::new(connection, stream);
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf);
            let body = "secure";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(response.as_bytes()).unwrap();
            tls.flush().unwrap();
        });

        let client = HttpClient::new(Some(&ca_path)).unwrap();
        let policy = NetworkPolicy::new(
            vec![AllowedScheme::Https],
            vec![port],
            vec![HostRule {
                host: "localhost".into(),
                allow_private_network: true,
            }],
            false,
        );
        let ctx = context(policy.clone(), port);
        let result = client
            .send(
                HttpRequest {
                    method: "GET".into(),
                    url: format!("https://localhost:{port}/"),
                    headers: Vec::new(),
                    body: Vec::new(),
                    timeout: None,
                },
                SessionInput::none(),
                &ctx,
            )
            .unwrap();
        assert_eq!(result.response.status, 200);
        assert_eq!(result.response.body, b"secure");
        server.join().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config_for_server = Arc::clone(&server_config);
        let _server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let connection = rustls::ServerConnection::new(config_for_server).unwrap();
                let mut tls = rustls::StreamOwned::new(connection, stream);
                let mut buf = [0u8; 64];
                let _ = tls.read(&mut buf);
            }
        });
        let policy = NetworkPolicy::new(
            vec![AllowedScheme::Https],
            vec![port],
            vec![HostRule {
                host: "localhost".into(),
                allow_private_network: true,
            }],
            false,
        );
        let ctx = context(policy, port);
        let client = HttpClient::new(None).unwrap();
        let error = match client.send(
            HttpRequest {
                method: "GET".into(),
                url: format!("https://localhost:{port}/"),
                headers: Vec::new(),
                body: Vec::new(),
                timeout: None,
            },
            SessionInput::none(),
            &ctx,
        ) {
            Ok(_) => panic!("self-signed certificate must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.kind, RuntimeErrorKind::Tls);
    }
}
