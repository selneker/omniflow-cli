use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ExecContext, Header, HttpRequest, HttpResponse, RuntimeError, SecretBytes, SecretString,
};
use ureq::config::Config;
use ureq::http::Request;
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::transport::{Connector, RustlsConnector, TcpConnector};
use ureq::{Agent, Error as UreqError};

use crate::policy;
use crate::resolver::ValidatingResolver;
use crate::resources::{RuntimeResources, WorkerCategory};
use crate::session::CookieSession;

const MAX_CA_BUNDLE_BYTES: u64 = 1024 * 1024;
const BODY_CHUNK: usize = 16 * 1024;
const MAX_REDIRECTS_HARD_CAP: u8 = 20;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct HttpClient {
    root_certs: RootCerts,
    resources: Arc<RuntimeResources>,
}

impl HttpClient {
    #[cfg(test)]
    pub(crate) fn new(extra_ca_bundle: Option<&Path>) -> Result<Self, RuntimeError> {
        Self::with_resources(extra_ca_bundle, RuntimeResources::isolated())
    }

    pub(crate) fn with_resources(
        extra_ca_bundle: Option<&Path>,
        resources: Arc<RuntimeResources>,
    ) -> Result<Self, RuntimeError> {
        let root_certs = match extra_ca_bundle {
            Some(path) => RootCerts::Specific(Arc::new(load_ca_bundle(path)?)),
            None => RootCerts::WebPki,
        };
        Ok(Self {
            root_certs,
            resources,
        })
    }

    pub(crate) fn send(
        &self,
        ctx: &ExecContext,
        request: HttpRequest,
    ) -> Result<HttpResponse, RuntimeError> {
        ctx.check()?;
        ctx.network.validate()?;
        let mut method = request.method.as_str().to_owned();
        let mut current_url = policy::validate_http_url(&request.url, &ctx.network)?.url;
        let mut headers: Vec<(String, String)> = request
            .headers
            .iter()
            .map(|header| (header.name.clone(), header.value.expose_secret().to_owned()))
            .collect();
        let mut body = request
            .body
            .as_ref()
            .map(|body: &SecretBytes| body.expose_secret().to_vec())
            .unwrap_or_default();
        let mut redirects: u8 = 0;
        let max_redirects = ctx.network.max_redirects.min(MAX_REDIRECTS_HARD_CAP);
        let (agent, denied) = self.build_agent(ctx)?;
        let mut cookies = CookieSession::new();

        loop {
            ctx.check()?;
            let target = policy::validate_http_url(current_url.as_str(), &ctx.network)?;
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
            if let Some(jar_cookie) = cookies.cookie_header(&current_url) {
                cookie_values.push(jar_cookie);
            }
            if !cookie_values.is_empty() {
                builder = builder.header("cookie", cookie_values.join("; "));
            }
            let req = builder
                .body(body.clone())
                .map_err(|_| RuntimeError::invalid("http-request", "invalid HTTP request"))?;

            let hop = execute_hop(&self.resources, &agent, req, ctx, &denied)?;
            let status = hop.status;
            for value in hop.headers.get_all("set-cookie").iter() {
                if let Ok(value) = value.to_str() {
                    cookies.store_response_cookies(&current_url, value);
                }
            }
            let response_headers = collect_headers(&hop.headers);
            let location = hop.location;

            if let Some(location) = location.filter(|_| is_redirect(status)) {
                if redirects >= max_redirects {
                    return Err(RuntimeError::transport(
                        "too-many-redirects",
                        "too many redirects",
                    ));
                }
                redirects += 1;
                let next_url = current_url
                    .join(&location)
                    .map_err(|_| RuntimeError::invalid("redirect", "invalid redirect location"))?;
                let next_target = policy::validate_http_url(next_url.as_str(), &ctx.network)?;
                let host_changed = !same_host(&current_url, &next_target.url);
                if host_changed {
                    headers.retain(|(name, _)| !is_sensitive_header(name));
                }
                if status == 303
                    || ((status == 301 || status == 302) && method != "GET" && method != "HEAD")
                {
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

            return Ok(HttpResponse {
                status,
                final_url: current_url.to_string(),
                headers: response_headers,
                body: hop.body,
            });
        }
    }

    fn build_agent(&self, ctx: &ExecContext) -> Result<(Agent, Arc<AtomicBool>), RuntimeError> {
        let remaining = ctx.remaining();
        if remaining.is_zero() {
            return Err(RuntimeError::DeadlineExceeded);
        }
        let connect_timeout = DEFAULT_CONNECT_TIMEOUT.min(remaining);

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
            .timeout_global(Some(remaining))
            .timeout_per_call(Some(remaining))
            .timeout_resolve(Some(connect_timeout))
            .timeout_connect(Some(connect_timeout))
            .timeout_send_request(Some(remaining))
            .timeout_send_body(Some(remaining))
            .timeout_recv_response(Some(remaining))
            .timeout_recv_body(Some(remaining))
            .timeout_per_read(Some(remaining))
            .timeout_per_write(Some(remaining))
            .tls_config(tls)
            .build();

        let (resolver, denied) =
            ValidatingResolver::new(ctx.network.clone(), Arc::clone(&self.resources));
        let connector = ().chain(TcpConnector::default()).chain(RustlsConnector::default());
        let agent = Agent::with_parts(config, connector, resolver);
        Ok((agent, denied))
    }
}

fn load_ca_bundle(path: &Path) -> Result<Vec<Certificate<'static>>, RuntimeError> {
    let metadata = std::fs::metadata(path)
        .map_err(|_| RuntimeError::invalid("ca-bundle", "could not read CA bundle"))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_CA_BUNDLE_BYTES {
        return Err(RuntimeError::invalid(
            "ca-bundle",
            "CA bundle is not a valid file",
        ));
    }
    let file = File::open(path)
        .map_err(|_| RuntimeError::invalid("ca-bundle", "could not open CA bundle"))?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let der =
            item.map_err(|_| RuntimeError::invalid("ca-bundle", "CA bundle contains invalid PEM"))?;
        certs.push(Certificate::from_der(der.as_ref()).to_owned());
    }
    if certs.is_empty() {
        return Err(RuntimeError::invalid(
            "ca-bundle",
            "CA bundle contains no certificates",
        ));
    }
    Ok(certs)
}

fn collect_headers(headers: &ureq::http::HeaderMap) -> Vec<Header> {
    headers
        .iter()
        .map(|(name, value)| {
            Header::new(
                name.as_str(),
                SecretString::new(String::from_utf8_lossy(value.as_bytes()).into_owned()),
            )
        })
        .collect()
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

struct HopOutcome {
    status: u16,
    headers: ureq::http::HeaderMap,
    location: Option<String>,
    body: Vec<u8>,
}

fn execute_hop(
    resources: &Arc<RuntimeResources>,
    agent: &Agent,
    req: Request<Vec<u8>>,
    ctx: &ExecContext,
    denied: &AtomicBool,
) -> Result<HopOutcome, RuntimeError> {
    let watch_agent = agent.clone();
    let deadline = ctx.deadline;
    let worker_ctx = ctx.clone();
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let watchdog = resources.spawn_worker(
        WorkerCategory::HttpWatchdog,
        None,
        Some(deadline),
        move |token| loop {
            match done_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if token.is_cancelled() || Instant::now() >= deadline || worker_ctx.is_cancelled() {
                watch_agent.shutdown();
                return;
            }
        },
    )?;
    let outcome = (|| -> Result<HopOutcome, RuntimeError> {
        let response = agent
            .run(req)
            .map_err(|error| map_ureq_error(error, denied, ctx))?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let location = headers
            .get("location")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let redirect = location.is_some() && is_redirect(status);
        let body = if redirect {
            Vec::new()
        } else {
            let max_body = usize::try_from(ctx.network.max_response_bytes).unwrap_or(usize::MAX);
            let (_, response_body) = response.into_parts();
            let mut reader = response_body.into_reader();
            let mut bytes = Vec::new();
            let mut buf = [0u8; BODY_CHUNK];
            loop {
                ctx.check()?;
                let read = reader
                    .read(&mut buf)
                    .map_err(|error| map_io_error(error, denied, ctx))?;
                if read == 0 {
                    break;
                }
                if bytes.len().saturating_add(read) > max_body {
                    return Err(RuntimeError::TooLarge);
                }
                bytes.extend_from_slice(&buf[..read]);
            }
            bytes
        };
        Ok(HopOutcome {
            status,
            headers,
            location,
            body,
        })
    })();
    drop(done_tx);
    if watchdog.join_until(Instant::now() + Duration::from_secs(1))
        != crate::resources::JoinStatus::Joined
    {
        watchdog.mark_blocked();
    }
    outcome
}

fn map_ureq_error(error: UreqError, denied: &AtomicBool, ctx: &ExecContext) -> RuntimeError {
    if let Err(stop) = ctx.check() {
        return stop;
    }
    if denied.load(Ordering::Acquire) {
        return RuntimeError::policy(
            "network-policy",
            "destination not permitted by network policy",
        );
    }
    match error {
        UreqError::Timeout(_) => RuntimeError::transport("timeout", "HTTP request timed out"),
        UreqError::Tls(_) | UreqError::Rustls(_) | UreqError::Pem(_) | UreqError::TlsRequired => {
            RuntimeError::transport("tls", "TLS verification or handshake failed")
        }
        UreqError::BodyExceedsLimit(_) => RuntimeError::TooLarge,
        UreqError::BadUri(_) | UreqError::Http(_) => {
            RuntimeError::invalid("http-request", "invalid HTTP request")
        }
        UreqError::HostNotFound => RuntimeError::transport("dns", "host could not be resolved"),
        UreqError::Io(error) if is_tls_io_error(&error) => {
            RuntimeError::transport("tls", "TLS verification or handshake failed")
        }
        UreqError::Io(_)
        | UreqError::ConnectionFailed
        | UreqError::Protocol(_)
        | UreqError::Decompress(_, _)
        | UreqError::UnknownCharset(_)
        | UreqError::LargeResponseHeader(_, _)
        | UreqError::RedirectFailed
        | UreqError::TooManyRedirects
        | UreqError::InvalidProxyUrl
        | UreqError::ConnectProxyFailed(_) => {
            RuntimeError::transport("http", "HTTP request failed")
        }
        _ => RuntimeError::internal("http", "HTTP request failed"),
    }
}

fn is_tls_io_error(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
}

fn map_io_error(error: std::io::Error, denied: &AtomicBool, ctx: &ExecContext) -> RuntimeError {
    if let Err(stop) = ctx.check() {
        return stop;
    }
    if denied.load(Ordering::Acquire) || error.kind() == std::io::ErrorKind::PermissionDenied {
        return RuntimeError::policy(
            "network-policy",
            "destination not permitted by network policy",
        );
    }
    if error.kind() == std::io::ErrorKind::TimedOut {
        return RuntimeError::transport("timeout", "HTTP request timed out");
    }
    RuntimeError::transport("http", "HTTP response read failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use prsocial_contracts::{
        ArtifactPolicy, CancelSignal, ExecContext, HttpMethod, HttpRequest, NetworkPolicy,
        NetworkScheme, RuntimeLimits, SecretString,
    };
    use std::collections::BTreeSet;
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::thread::JoinHandle;

    fn test_context(policy: NetworkPolicy) -> (ExecContext, Arc<AtomicBool>) {
        let flag = Arc::new(AtomicBool::new(false));
        let check_flag = Arc::clone(&flag);
        let ctx = ExecContext::new(
            Instant::now() + Duration::from_secs(5),
            policy,
            ArtifactPolicy::new(std::env::temp_dir()).unwrap(),
            RuntimeLimits::default(),
            CancelSignal::new(move || check_flag.load(Ordering::Acquire)),
        );
        (ctx, flag)
    }

    fn loopback_policy(ports: &[u16]) -> NetworkPolicy {
        NetworkPolicy {
            schemes: BTreeSet::from([NetworkScheme::Http]),
            allowed_ports: ports.iter().copied().collect(),
            allowed_hosts: vec![prsocial_contracts::HostRule::new("127.0.0.1", false).unwrap()],
            max_redirects: 5,
            max_response_bytes: 1024 * 1024,
            default_allow_public: false,
            allow_private_addresses: true,
        }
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
            method: HttpMethod::Get,
            url,
            headers: Vec::new(),
            body: None,
        }
    }

    #[test]
    fn http_get_and_redirect_cookie_flow() {
        let (target_port, target) = serve_sequence(vec![response("200 OK", &[], "done")]);
        let (first_port, first) = serve_sequence(vec![response(
            "302 Found",
            &[
                ("Set-Cookie", "sid=abc; Path=/"),
                ("Location", &format!("http://127.0.0.1:{target_port}/final")),
            ],
            "",
        )]);
        let (ctx, _) = test_context(loopback_policy(&[first_port, target_port]));
        let client = HttpClient::new(None).unwrap();
        let result = client
            .send(&ctx, get(format!("http://127.0.0.1:{first_port}/")))
            .unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(
            result.final_url,
            format!("http://127.0.0.1:{target_port}/final")
        );
        assert_eq!(result.body, b"done");
        let requests = first.join().unwrap();
        drop(requests);
        let target_requests = target.join().unwrap();
        assert!(
            target_requests[0]
                .to_ascii_lowercase()
                .contains("cookie: sid=abc")
        );
    }

    #[test]
    fn rejects_disallowed_redirect_before_connect() {
        let blocked_target = TcpListener::bind("127.0.0.1:0").unwrap();
        blocked_target.set_nonblocking(true).unwrap();
        let blocked_port = blocked_target.local_addr().unwrap().port();
        let (redirector_port, redirector) = serve_sequence(vec![response(
            "302 Found",
            &[(
                "Location",
                &format!("http://127.0.0.1:{blocked_port}/blocked"),
            )],
            "",
        )]);
        let (ctx, _) = test_context(loopback_policy(&[redirector_port]));
        let client = HttpClient::new(None).unwrap();
        let error = client
            .send(&ctx, get(format!("http://127.0.0.1:{redirector_port}/")))
            .unwrap_err();
        assert!(error.is_policy_denied());
        assert!(blocked_target.accept().is_err());
        drop(redirector.join().unwrap());
    }

    #[test]
    fn enforces_response_size_limit() {
        let (port, server) = serve_sequence(vec![response("200 OK", &[], "0123456789")]);
        let mut policy = loopback_policy(&[port]);
        policy.max_response_bytes = 4;
        let (ctx, _) = test_context(policy);
        let client = HttpClient::new(None).unwrap();
        let error = client
            .send(&ctx, get(format!("http://127.0.0.1:{port}/")))
            .unwrap_err();
        assert_eq!(error, RuntimeError::TooLarge);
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
        let (mut ctx, _) = test_context(loopback_policy(&[port]));
        ctx.deadline = Instant::now() + Duration::from_millis(80);
        let client = HttpClient::new(None).unwrap();
        let started = Instant::now();
        let error = client
            .send(&ctx, get(format!("http://127.0.0.1:{port}/")))
            .unwrap_err();
        assert_eq!(error, RuntimeError::DeadlineExceeded);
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
        let (ctx, flag) = test_context(loopback_policy(&[port]));
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            flag.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let error = client
            .send(&ctx, get(format!("http://127.0.0.1:{port}/")))
            .unwrap_err();
        assert_eq!(error, RuntimeError::Cancelled);
        assert!(started.elapsed() < Duration::from_millis(400));
        canceller.join().unwrap();
        drop(server);
    }

    #[test]
    fn request_headers_are_redacted_and_forwarded() {
        let (port, server) = serve_sequence(vec![response("200 OK", &[], "ok")]);
        let (ctx, _) = test_context(loopback_policy(&[port]));
        let client = HttpClient::new(None).unwrap();
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: format!("http://127.0.0.1:{port}/"),
            headers: vec![Header::new("x-token", SecretString::new("super-secret"))],
            body: None,
        };
        assert!(!format!("{request:?}").contains("super-secret"));
        client.send(&ctx, request).unwrap();
        let requests = server.join().unwrap();
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("x-token: super-secret")
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use prsocial_contracts::{
        ArtifactPolicy, CancelSignal, ExecContext, HostRule, HttpMethod, HttpRequest,
        NetworkPolicy, NetworkScheme, RuntimeLimits,
    };
    use std::collections::BTreeSet;
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    fn context(policy: NetworkPolicy) -> ExecContext {
        ExecContext::new(
            Instant::now() + Duration::from_secs(5),
            policy,
            ArtifactPolicy::new(std::env::temp_dir()).unwrap(),
            RuntimeLimits::default(),
            CancelSignal::never(),
        )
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
        let policy = NetworkPolicy {
            schemes: BTreeSet::from([NetworkScheme::Https]),
            allowed_ports: BTreeSet::from([port]),
            allowed_hosts: vec![HostRule::new("localhost", false).unwrap()],
            max_redirects: 5,
            max_response_bytes: 1024 * 1024,
            default_allow_public: false,
            allow_private_addresses: true,
        };
        let ctx = context(policy.clone());
        let result = client
            .send(
                &ctx,
                HttpRequest {
                    method: HttpMethod::Get,
                    url: format!("https://localhost:{port}/"),
                    headers: Vec::new(),
                    body: None,
                },
            )
            .unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.body, b"secure");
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
        let policy = NetworkPolicy {
            schemes: BTreeSet::from([NetworkScheme::Https]),
            allowed_ports: BTreeSet::from([port]),
            allowed_hosts: vec![HostRule::new("localhost", false).unwrap()],
            max_redirects: 5,
            max_response_bytes: 1024 * 1024,
            default_allow_public: false,
            allow_private_addresses: true,
        };
        let ctx = context(policy);
        let client = HttpClient::new(None).unwrap();
        let error = client
            .send(
                &ctx,
                HttpRequest {
                    method: HttpMethod::Get,
                    url: format!("https://localhost:{port}/"),
                    headers: Vec::new(),
                    body: None,
                },
            )
            .unwrap_err();
        assert!(matches!(error, RuntimeError::Transport { ref code, .. } if code == "tls"));
    }
}
