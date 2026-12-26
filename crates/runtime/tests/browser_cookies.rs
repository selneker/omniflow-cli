use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactPolicy, BrowserExtractMode, BrowserExtractRequest, BrowserExtractRule,
    BrowserNavigateRequest, CancelSignal, ExecContext, HostRule, NetworkPolicy, NetworkScheme,
    Runtime, RuntimeError, RuntimeLimits, SessionSnapshot,
};
use prsocial_runtime::{RuntimeConfig, RuntimeHost};

fn chrome_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/ms-playwright/chromium-1255/chrome-linux64/chrome")
}

struct Fixture {
    port: u16,
    cookie_headers: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookie_headers = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let headers = Arc::clone(&cookie_headers);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let headers = Arc::clone(&headers);
                        thread::spawn(move || handle_request(stream, &headers));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            cookie_headers,
            stop,
            handle: Some(handle),
        }
    }

    fn policy(&self) -> NetworkPolicy {
        NetworkPolicy {
            schemes: [NetworkScheme::Http].into_iter().collect(),
            allowed_hosts: vec![HostRule::new("localhost", false).unwrap()],
            allowed_ports: [self.port].into_iter().collect(),
            max_redirects: 5,
            max_response_bytes: 1024 * 1024,
            default_allow_public: false,
            allow_private_addresses: true,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_request(mut stream: TcpStream, cookie_headers: &Mutex<Vec<String>>) {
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
    let cookie = request
        .lines()
        .find_map(|line| {
            line.strip_prefix("Cookie: ")
                .or_else(|| line.strip_prefix("cookie: "))
        })
        .unwrap_or_default()
        .to_owned();
    if path == "/cookies" {
        cookie_headers.lock().unwrap().push(cookie);
    }
    let (set_cookie, body) = match path {
        "/set" => (
            "Set-Cookie: sid=export-value; Path=/; HttpOnly; SameSite=Lax\r\nSet-Cookie: pref=persist; Max-Age=3600; Path=/\r\n",
            "<!doctype html><html><body><h1 id=\"page\">set</h1></body></html>",
        ),
        "/delete" => (
            "Set-Cookie: sid=; Max-Age=0; Path=/\r\n",
            "<!doctype html><html><body><h1 id=\"page\">deleted</h1></body></html>",
        ),
        "/cookies" => (
            "",
            "<!doctype html><html><body><div id=\"js-cookie\"></div><script>document.getElementById('js-cookie').textContent=document.cookie;</script></body></html>",
        ),
        _ => ("", "<!doctype html><html><body>ok</body></html>"),
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{set_cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn context(policy: NetworkPolicy, artifact_dir: &std::path::Path) -> ExecContext {
    ExecContext::new(
        Instant::now() + Duration::from_secs(30),
        policy,
        ArtifactPolicy::new(artifact_dir).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    )
}

#[test]
fn browser_cookie_snapshot_round_trip_and_deletion() {
    let chrome = chrome_path();
    assert!(chrome.is_file());
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let policy = fixture.policy();
    let host = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(chrome),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let ctx = context(policy.clone(), artifact_dir.path());
    let origin = format!("http://localhost:{}", fixture.port);

    let session_a = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session_a,
        BrowserNavigateRequest {
            url: format!("{origin}/set"),
        },
    )
    .unwrap();
    let snapshot = host.browser_snapshot(&ctx, &session_a).unwrap();
    assert!(!snapshot.as_bytes().is_empty());
    assert!(!format!("{snapshot:?}").contains("export-value"));
    host.browser_close(&ctx, &session_a).unwrap();

    let session_b = host.browser_open(&ctx, Some(snapshot.clone())).unwrap();
    host.browser_navigate(
        &ctx,
        &session_b,
        BrowserNavigateRequest {
            url: format!("{origin}/cookies"),
        },
    )
    .unwrap();
    let header = fixture
        .cookie_headers
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert!(header.contains("sid=export-value"), "{header}");
    assert!(header.contains("pref=persist"), "{header}");
    let extracted = host
        .browser_extract(
            &ctx,
            &session_b,
            BrowserExtractRequest {
                rules: vec![BrowserExtractRule {
                    name: "cookie".to_owned(),
                    selector: "#js-cookie".to_owned(),
                    mode: BrowserExtractMode::Text,
                    attribute: None,
                }],
            },
        )
        .unwrap();
    assert!(extracted.values["cookie"][0].contains("pref=persist"));
    assert!(!extracted.values["cookie"][0].contains("sid="));
    host.browser_navigate(
        &ctx,
        &session_b,
        BrowserNavigateRequest {
            url: format!("{origin}/delete"),
        },
    )
    .unwrap();
    let snapshot_after_delete = host.browser_snapshot(&ctx, &session_b).unwrap();
    host.browser_close(&ctx, &session_b).unwrap();

    let session_c = host
        .browser_open(&ctx, Some(snapshot_after_delete))
        .unwrap();
    host.browser_navigate(
        &ctx,
        &session_c,
        BrowserNavigateRequest {
            url: format!("{origin}/cookies"),
        },
    )
    .unwrap();
    let header = fixture
        .cookie_headers
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert!(!header.contains("sid="), "{header}");
    assert!(header.contains("pref=persist"), "{header}");
    host.browser_close(&ctx, &session_c).unwrap();

    let invalid = SessionSnapshot::from_bytes(b"not-json".to_vec()).unwrap();
    assert!(matches!(
        host.browser_open(&ctx, Some(invalid)).unwrap_err(),
        RuntimeError::Protocol { .. }
    ));
}
