use super::BrowserHandle;
use super::proxy::{ProxyDecision, ProxyObserver};
use prsocial_contracts::{
    ArtifactPolicy, BrowserClickRequest, BrowserNavigateRequest, CancelSignal, ExecContext,
    HostRule, NetworkPolicy, NetworkScheme, RuntimeLimits,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn chrome_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/ms-playwright/chromium-1255/chrome-linux64/chrome")
}

struct Fixture {
    origin_port: u16,
    blocked_port: u16,
    ws_blocked_port: u16,
    allowed_tls_port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    blocked_connections: Arc<AtomicUsize>,
    blocked_ws_connections: Arc<AtomicUsize>,
    allowed_tls_connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let blocked = TcpListener::bind("127.0.0.1:0").unwrap();
        blocked.set_nonblocking(true).unwrap();
        let blocked_port = blocked.local_addr().unwrap().port();
        let blocked_ws = TcpListener::bind("127.0.0.1:0").unwrap();
        blocked_ws.set_nonblocking(true).unwrap();
        let ws_blocked_port = blocked_ws.local_addr().unwrap().port();
        let allowed_tls = TcpListener::bind("127.0.0.1:0").unwrap();
        allowed_tls.set_nonblocking(true).unwrap();
        let allowed_tls_port = allowed_tls.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let blocked_connections = Arc::new(AtomicUsize::new(0));
        let blocked_ws_connections = Arc::new(AtomicUsize::new(0));
        let allowed_tls_connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let stop_origin = Arc::clone(&stop);
        let origin_requests = Arc::clone(&requests);
        let origin_thread = thread::spawn(move || {
            while !stop_origin.load(Ordering::Acquire) {
                match origin.accept() {
                    Ok((stream, _)) => {
                        let requests = Arc::clone(&origin_requests);
                        thread::spawn(move || {
                            handle_origin(
                                stream,
                                blocked_port,
                                ws_blocked_port,
                                allowed_tls_port,
                                &requests,
                            );
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let stop_blocked = Arc::clone(&stop);
        let blocked_counter = Arc::clone(&blocked_connections);
        let blocked_thread = thread::spawn(move || {
            while !stop_blocked.load(Ordering::Acquire) {
                match blocked.accept() {
                    Ok((_stream, _)) => {
                        blocked_counter.fetch_add(1, Ordering::AcqRel);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let stop_ws = Arc::clone(&stop);
        let ws_counter = Arc::clone(&blocked_ws_connections);
        let ws_thread = thread::spawn(move || {
            while !stop_ws.load(Ordering::Acquire) {
                match blocked_ws.accept() {
                    Ok((_stream, _)) => {
                        ws_counter.fetch_add(1, Ordering::AcqRel);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let stop_tls = Arc::clone(&stop);
        let tls_counter = Arc::clone(&allowed_tls_connections);
        let tls_thread = thread::spawn(move || {
            while !stop_tls.load(Ordering::Acquire) {
                match allowed_tls.accept() {
                    Ok((mut stream, _)) => {
                        tls_counter.fetch_add(1, Ordering::AcqRel);
                        thread::spawn(move || {
                            let mut buf = [0u8; 64];
                            let _ = stream.read(&mut buf);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            origin_port,
            blocked_port,
            ws_blocked_port,
            allowed_tls_port,
            requests,
            blocked_connections,
            blocked_ws_connections,
            allowed_tls_connections,
            stop,
            threads: vec![origin_thread, blocked_thread, ws_thread, tls_thread],
        }
    }

    fn policy(&self) -> NetworkPolicy {
        NetworkPolicy {
            schemes: [NetworkScheme::Http, NetworkScheme::Https]
                .into_iter()
                .collect(),
            allowed_hosts: vec![HostRule::new("localhost", false).unwrap()],
            allowed_ports: [
                self.origin_port,
                self.blocked_port,
                self.ws_blocked_port,
                self.allowed_tls_port,
            ]
            .into_iter()
            .collect(),
            max_redirects: 5,
            max_response_bytes: 128 * 1024,
            default_allow_public: false,
            allow_private_addresses: true,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

fn handle_origin(
    mut stream: TcpStream,
    blocked_port: u16,
    ws_blocked_port: u16,
    allowed_tls_port: u16,
    requests: &Mutex<Vec<String>>,
) {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 2048];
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
    let request = String::from_utf8_lossy(&bytes);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let path_only = path.split('?').next().unwrap_or(path);
    requests.lock().unwrap().push(path_only.to_owned());
    let (status, content_type, location, body) = match path_only {
        "/" => (
            "200 OK",
            "text/html",
            String::new(),
            format!(
                r#"<!doctype html><html><body>
<h1 id="page">home</h1>
<a id="blocked-link" href="http://127.0.0.1:{blocked_port}/click-blocked">blocked</a>
<script>
fetch('/allowed-subresource').then(() => fetch('/report?sub=1')).catch(() => {{}});
fetch('http://127.0.0.1:{blocked_port}/blocked-fetch').catch(() => {{}});
const img = new Image(); img.src = 'http://127.0.0.1:{blocked_port}/blocked-img';
try {{ new WebSocket('ws://127.0.0.1:{ws_blocked_port}/blocked-ws'); }} catch (e) {{}}
fetch('https://127.0.0.1:{blocked_port}/blocked-https').catch(() => {{}});
fetch('https://localhost:{allowed_tls_port}/allowed-https').catch(() => {{}});
if ('serviceWorker' in navigator) {{
  navigator.serviceWorker.register('/sw.js')
    .then(() => navigator.serviceWorker.ready)
    .then(reg => {{ if (reg.active) reg.active.postMessage('go'); }})
    .catch(() => {{}});
}}
</script></body></html>"#
            ),
        ),
        "/sw.js" => (
            "200 OK",
            "application/javascript",
            String::new(),
            format!(
                r#"self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => {{
  e.waitUntil((async () => {{
    await Promise.allSettled([
      fetch('http://127.0.0.1:{blocked_port}/sw-blocked'),
      fetch('/allowed-sw')
    ]);
    await fetch('/sw-report');
  }})());
}});"#
            ),
        ),
        "/redirect-blocked" => (
            "302 Found",
            "text/plain",
            format!("Location: http://127.0.0.1:{blocked_port}/redirect-target\r\n"),
            String::new(),
        ),
        "/redirect-ok" => (
            "302 Found",
            "text/plain",
            "Location: /final\r\n".to_owned(),
            String::new(),
        ),
        "/final" => (
            "200 OK",
            "text/html",
            String::new(),
            "<!doctype html><html><body><h1 id=\"page\">final</h1></body></html>".to_owned(),
        ),
        _ => ("200 OK", "text/plain", String::new(), "ok".to_owned()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn has_decision(
    observer: &ProxyObserver,
    method: Option<&str>,
    target_needle: &str,
    allowed: bool,
) -> bool {
    observer.decisions().iter().any(|decision| {
        decision.allowed == allowed
            && method.is_none_or(|method| decision.method == method)
            && decision.target.contains(target_needle)
    })
}

fn wait_decision(
    observer: &ProxyObserver,
    method: Option<&str>,
    target_needle: &str,
    allowed: bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if has_decision(observer, method, target_needle, allowed) {
            return true;
        }
        if Instant::now() >= deadline {
            let decisions: Vec<ProxyDecision> = observer.decisions();
            panic!(
                "decision method={method:?} target={target_needle:?} allowed={allowed} not found; got {decisions:?}"
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_request(fixture: &Fixture, path: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if fixture
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == path)
        {
            return true;
        }
        assert!(
            Instant::now() < deadline,
            "request {path} not observed; got {:?}",
            fixture.requests.lock().unwrap()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn enforcement_evidence_observes_each_traffic_class_and_allowed_controls() {
    let chrome = chrome_path();
    assert!(
        chrome.is_file(),
        "cached Chromium not found at {}",
        chrome.display()
    );
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let policy = fixture.policy();
    let ctx = ExecContext::new(
        Instant::now() + Duration::from_secs(60),
        policy,
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let observer = ProxyObserver::new();
    let mut handle =
        BrowserHandle::open_with_observer(&chrome, &ctx, None, false, true, Arc::clone(&observer))
            .unwrap();
    let origin = format!("http://localhost:{}", fixture.origin_port);
    handle
        .navigate(
            &ctx,
            BrowserNavigateRequest {
                url: format!("{origin}/"),
            },
        )
        .unwrap();

    wait_decision(&observer, Some("GET"), "/blocked-fetch", false);
    wait_decision(&observer, Some("GET"), "/blocked-img", false);
    wait_decision(
        &observer,
        Some("CONNECT"),
        &format!("127.0.0.1:{}", fixture.ws_blocked_port),
        false,
    );
    wait_decision(
        &observer,
        Some("CONNECT"),
        &format!("127.0.0.1:{}", fixture.blocked_port),
        false,
    );
    wait_decision(
        &observer,
        Some("CONNECT"),
        &format!("localhost:{}", fixture.allowed_tls_port),
        true,
    );
    wait_decision(&observer, Some("GET"), "/sw-blocked", false);
    wait_request(&fixture, "/allowed-subresource");
    wait_request(&fixture, "/allowed-sw");
    wait_request(&fixture, "/sw-report");
    wait_decision(&observer, Some("GET"), "/allowed-subresource", true);
    wait_decision(&observer, Some("GET"), "/allowed-sw", true);

    let _ = handle.navigate(
        &ctx,
        BrowserNavigateRequest {
            url: format!("{origin}/redirect-blocked"),
        },
    );
    wait_decision(&observer, Some("GET"), "/redirect-target", false);

    handle
        .navigate(
            &ctx,
            BrowserNavigateRequest {
                url: format!("{origin}/redirect-ok"),
            },
        )
        .unwrap();
    wait_request(&fixture, "/final");
    wait_decision(&observer, Some("GET"), "/final", true);

    handle
        .navigate(
            &ctx,
            BrowserNavigateRequest {
                url: format!("{origin}/"),
            },
        )
        .unwrap();
    handle
        .click(
            &ctx,
            BrowserClickRequest {
                selector: "#blocked-link".to_owned(),
            },
        )
        .unwrap();
    wait_decision(&observer, Some("GET"), "/click-blocked", false);

    assert_eq!(fixture.blocked_connections.load(Ordering::Acquire), 0);
    assert_eq!(fixture.blocked_ws_connections.load(Ordering::Acquire), 0);
    assert!(fixture.allowed_tls_connections.load(Ordering::Acquire) >= 1);
    handle.close(&ctx).unwrap();
}
