use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactKind, ArtifactPolicy, BrowserNavigateRequest, CancelSignal, ExecContext, HostRule,
    NetworkPolicy, NetworkScheme, Runtime, RuntimeLimits,
};
use prsocial_runtime::{RuntimeConfig, RuntimeHost};

fn chrome_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/ms-playwright/chromium-1255/chrome-linux64/chrome")
}

struct Fixture {
    origin_port: u16,
    blocked_port: u16,
    blocked_connections: Arc<AtomicUsize>,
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
        let blocked_connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let stop_origin = Arc::clone(&stop);
        let origin_thread = thread::spawn(move || {
            while !stop_origin.load(Ordering::Acquire) {
                match origin.accept() {
                    Ok((stream, _)) => {
                        thread::spawn(move || handle_origin(stream, origin_port, blocked_port));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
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
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            origin_port,
            blocked_port,
            blocked_connections,
            stop,
            threads: vec![origin_thread, blocked_thread],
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

fn handle_origin(mut stream: TcpStream, _origin_port: u16, blocked_port: u16) {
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
    let request = String::from_utf8_lossy(&bytes);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let (status, content_type, body) = match path {
        "/" => (
            "200 OK",
            "text/html",
            format!(
                "<!doctype html><html><head><title>fixture</title></head><body>\
                 <script>\
                 fetch('http://127.0.0.1:{blocked_port}/subresource-fetch').catch(()=>{{}});\
                 const img = new Image(); img.src = 'http://127.0.0.1:{blocked_port}/subresource-img';\
                 try {{ new WebSocket('ws://127.0.0.1:{blocked_port}/websocket'); }} catch (e) {{}}\
                 if ('serviceWorker' in navigator) {{\
                   navigator.serviceWorker.register('/sw.js')\
                     .then(() => navigator.serviceWorker.ready)\
                     .then(reg => {{ if (reg.active) reg.active.postMessage('go'); }})\
                     .catch(()=>{{}});\
                 }}\
                 </script></body></html>"
            ),
        ),
        "/sw.js" => (
            "200 OK",
            "application/javascript",
            format!(
                "self.addEventListener('install', e => self.skipWaiting());\
                 self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));\
                 self.addEventListener('message', e => {{\
                   e.waitUntil(fetch('http://127.0.0.1:{blocked_port}/service-worker-fetch').catch(()=>{{}}));\
                 }});"
            ),
        ),
        "/redirect" => ("302 Found", "text/plain", String::new()),
        _ => ("404 Not Found", "text/plain", String::new()),
    };
    let location = if path == "/redirect" {
        format!("Location: http://127.0.0.1:{blocked_port}/redirect-target\r\n")
    } else {
        String::new()
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[test]
fn browser_network_policy_blocks_redirect_subresource_websocket_and_service_worker() {
    let chrome = chrome_path();
    assert!(
        chrome.is_file(),
        "cached Chromium not found at {}",
        chrome.display()
    );
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let policy = NetworkPolicy {
        schemes: [NetworkScheme::Http].into_iter().collect(),
        allowed_hosts: vec![HostRule::new("localhost", false).unwrap()],
        allowed_ports: [fixture.origin_port, fixture.blocked_port]
            .into_iter()
            .collect(),
        max_redirects: 5,
        max_response_bytes: 1024 * 1024,
        default_allow_public: false,
        allow_private_addresses: true,
    };
    let ctx = ExecContext::new(
        Instant::now() + Duration::from_secs(30),
        policy,
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let host = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(chrome),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let session = host
        .browser_open(&ctx, None)
        .unwrap_or_else(|error| panic!("browser open failed: {error:?}"));
    let navigation = host
        .browser_navigate(
            &ctx,
            &session,
            BrowserNavigateRequest {
                url: format!("http://localhost:{}/", fixture.origin_port),
            },
        )
        .unwrap_or_else(|error| panic!("navigation failed: {error:?}"));
    assert_eq!(
        navigation.final_url,
        format!("http://localhost:{}/", fixture.origin_port)
    );
    thread::sleep(Duration::from_millis(1200));

    let screenshot = host
        .browser_screenshot(&ctx, &session)
        .unwrap_or_else(|error| panic!("screenshot failed: {error:?}"));
    assert_eq!(screenshot.kind, ArtifactKind::Screenshot);
    assert!(screenshot.bytes > 0);
    assert!(artifact_dir.path().join(&screenshot.file_name).is_file());

    let snapshot = host
        .browser_snapshot(&ctx, &session)
        .unwrap_or_else(|error| panic!("snapshot failed: {error:?}"));
    assert!(!snapshot.as_bytes().is_empty());

    // A redirect to a disallowed host must not reach the blocked listener.
    let _ = host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("http://localhost:{}/redirect", fixture.origin_port),
        },
    );
    thread::sleep(Duration::from_millis(300));

    host.browser_close(&ctx, &session).unwrap();
    assert_eq!(
        fixture.blocked_connections.load(Ordering::Acquire),
        0,
        "browser bypassed the policy proxy"
    );
    let entries = fs::read_dir(artifact_dir.path()).unwrap().count();
    assert_eq!(entries, 1);
}
