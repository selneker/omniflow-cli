use std::io::{self, BufRead, BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use prsocial_contracts::{NetworkPolicy, RuntimeError};

use crate::policy;

const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Loopback-only forward proxy enforcing NetworkPolicy on every request and
/// CONNECT tunnel opened by the owned Chromium process.
pub(crate) struct PolicyProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl PolicyProxy {
    pub(crate) fn start(policy: NetworkPolicy) -> Result<Self, RuntimeError> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|_| RuntimeError::internal("browser-proxy", "could not bind local proxy"))?;
        let addr = listener
            .local_addr()
            .map_err(|_| RuntimeError::internal("browser-proxy", "could not read proxy address"))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| RuntimeError::internal("browser-proxy", "could not configure proxy"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let policy = policy.clone();
                        thread::spawn(move || {
                            let _ = handle_client(stream, policy);
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            addr,
            stop,
            join: Some(join),
        })
    }

    pub(crate) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for PolicyProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn handle_client(client: TcpStream, policy: NetworkPolicy) -> io::Result<()> {
    let mut reader = BufReader::new(client);
    let mut header_bytes = 0usize;
    let Some(request_line) = read_line_limited(&mut reader, &mut header_bytes)? else {
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return send_error(&mut reader, 400, "Bad Request");
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1].to_owned();
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let Some(line) = read_line_limited(&mut reader, &mut header_bytes)? else {
            return Ok(());
        };
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }

    if method == "CONNECT" {
        return handle_connect(reader, &target, policy);
    }

    let Ok(target_url) = url::Url::parse(&target) else {
        return send_error(&mut reader, 400, "Bad Request");
    };
    let target = match policy::validate_browser_url(target_url.as_str(), &policy) {
        Ok(target) => target,
        Err(_) => return send_error(&mut reader, 403, "Forbidden"),
    };
    let scheme = target_url.scheme();
    if scheme != "http" && scheme != "ws" {
        return send_error(&mut reader, 403, "Forbidden");
    }
    let addrs =
        match policy::resolve_validated(&target.host, target.port, target.allow_private_network) {
            Ok(addrs) => addrs,
            Err(_) => return send_error(&mut reader, 403, "Forbidden"),
        };
    let upstream = match connect_any(&addrs) {
        Ok(stream) => stream,
        Err(_) => return send_error(&mut reader, 502, "Bad Gateway"),
    };

    let upgrade = headers.iter().any(|(name, value)| {
        name == "upgrade"
            || (name == "connection" && value.to_ascii_lowercase().contains("upgrade"))
    });
    let path = match target_url.query() {
        Some(query) => format!("{}?{}", target_url.path(), query),
        None => target_url.path().to_owned(),
    };
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    let host_header = host_header(&target_url);
    let mut out = format!("{method} {path} {}\r\n", parts[2]);
    for (name, value) in &headers {
        if name == "host" || name == "proxy-connection" || name == "proxy-authorization" {
            continue;
        }
        if name == "connection" && !upgrade {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("host: {host_header}\r\n"));
    if !upgrade {
        out.push_str("connection: close\r\n");
    }
    out.push_str("\r\n");

    let mut upstream_writer = upstream;
    upstream_writer.write_all(out.as_bytes())?;
    relay(reader, upstream_writer)
}

fn handle_connect(
    mut reader: BufReader<TcpStream>,
    target: &str,
    policy: NetworkPolicy,
) -> io::Result<()> {
    let Some((host, port)) = parse_authority(target) else {
        return send_error(&mut reader, 400, "Bad Request");
    };
    let allow_private = match policy::validate_connect_target(&host, port, &policy) {
        Ok(allow_private) => allow_private,
        Err(_) => return send_error(&mut reader, 403, "Forbidden"),
    };
    let addrs = match policy::resolve_validated(&host, port, allow_private) {
        Ok(addrs) => addrs,
        Err(_) => return send_error(&mut reader, 403, "Forbidden"),
    };
    let upstream = match connect_any(&addrs) {
        Ok(stream) => stream,
        Err(_) => return send_error(&mut reader, 502, "Bad Gateway"),
    };
    {
        let writer = reader.get_mut();
        writer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        writer.flush()?;
    }
    relay(reader, upstream)
}

fn relay(reader: BufReader<TcpStream>, upstream: TcpStream) -> io::Result<()> {
    let client_writer = reader.get_ref().try_clone()?;
    let mut upstream_reader = upstream.try_clone()?;
    let mut upstream_writer = upstream;
    let forward = thread::spawn(move || {
        let mut client_reader = reader;
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Both);
    });
    let mut client_writer = client_writer;
    let _ = io::copy(&mut upstream_reader, &mut client_writer);
    let _ = client_writer.shutdown(Shutdown::Both);
    let _ = forward.join();
    Ok(())
}

fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::other("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(5)) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn read_line_limited<R: BufRead>(reader: &mut R, total: &mut usize) -> io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    *total = total.saturating_add(n);
    if *total > MAX_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "headers too large",
        ));
    }
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(Some(line))
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_owned(), port.parse().ok()?));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((host.to_owned(), port.parse().ok()?))
}

fn host_header(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match url.port() {
        Some(port) if Some(port) != url.port_or_known_default() => format!("{host}:{port}"),
        _ => host,
    }
}

fn send_error(reader: &mut BufReader<TcpStream>, code: u16, reason: &str) -> io::Result<()> {
    let writer = reader.get_mut();
    write!(
        writer,
        "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use prsocial_contracts::{HostRule, NetworkPolicy, NetworkScheme};
    use std::io::Read;

    fn policy(
        host: &str,
        ports: &[u16],
        schemes: &[NetworkScheme],
        private: bool,
    ) -> NetworkPolicy {
        NetworkPolicy {
            schemes: schemes.iter().copied().collect(),
            allowed_hosts: vec![HostRule::new(host, false).unwrap()],
            allowed_ports: ports.iter().copied().collect(),
            max_redirects: 5,
            max_response_bytes: 1024 * 1024,
            default_allow_public: false,
            allow_private_addresses: private,
        }
    }

    fn send_raw(proxy: &PolicyProxy, request: &str) -> String {
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response
    }

    #[test]
    fn allows_configured_plain_http_destination() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let proxy =
            PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Http], true)).unwrap();
        let response = send_raw(
            &proxy,
            &format!(
                "GET http://127.0.0.1:{port}/path?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("ok"));
        server.join().unwrap();
    }

    #[test]
    fn strips_proxy_authorization_from_upstream_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&buf[..n]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        });
        let proxy =
            PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Http], true)).unwrap();
        let response = send_raw(
            &proxy,
            &format!(
                "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: Basic secret-token\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let received = server.join().unwrap().to_ascii_lowercase();
        assert!(!received.contains("proxy-authorization"));
        assert!(!received.contains("secret-token"));
    }

    #[test]
    fn blocks_disallowed_host_without_connecting() {
        let blocked = TcpListener::bind("127.0.0.1:0").unwrap();
        blocked.set_nonblocking(true).unwrap();
        let blocked_port = blocked.local_addr().unwrap().port();
        let proxy = PolicyProxy::start(policy(
            "allowed.test",
            &[blocked_port],
            &[NetworkScheme::Http],
            true,
        ))
        .unwrap();
        let response = send_raw(
            &proxy,
            &format!(
                "GET http://blocked.test:{blocked_port}/ HTTP/1.1\r\nHost: blocked.test\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 403"));
        assert!(blocked.accept().is_err());
    }

    #[test]
    fn blocks_private_destination_when_policy_forbids_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Http], false))
            .unwrap();
        let response = send_raw(
            &proxy,
            &format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"));
        drop(listener);
    }

    #[test]
    fn connect_tunnel_requires_allowed_host_port_and_private_permission() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });
        let proxy = PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Https], true))
            .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        write!(
            stream,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = [0u8; 39];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(&head[..12], b"HTTP/1.1 200");
        stream.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"ping");
        echo.join().unwrap();

        let denied =
            PolicyProxy::start(policy("other.test", &[port], &[NetworkScheme::Https], true))
                .unwrap();
        let response = send_raw(
            &denied,
            &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"));
    }
}
