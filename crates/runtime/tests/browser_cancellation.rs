use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactPolicy, BrowserClickRequest, BrowserNavigateRequest, BrowserWaitCondition,
    BrowserWaitRequest, BrowserWaitTarget, CancelSignal, ExecContext, HostRule, NetworkPolicy,
    NetworkScheme, Runtime, RuntimeError, RuntimeLimits,
};
use prsocial_runtime::{RuntimeConfig, RuntimeHost};

fn chrome_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/ms-playwright/chromium-1255/chrome-linux64/chrome")
}

fn profile_count() -> usize {
    std::fs::read_dir(std::env::temp_dir())
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("prsocial-chrome-")
                })
                .count()
        })
        .unwrap_or(0)
}

struct Fixture {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        thread::spawn(move || handle_request(stream));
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

fn handle_request(mut stream: TcpStream) {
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
    let body = r#"<!doctype html><html><head><title>cancel</title></head><body>
<button id="hang" onclick="while (true) {}">Hang</button>
<button id="ok" onclick="document.body.dataset.ok='1'">OK</button>
</body></html>"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn context(
    policy: NetworkPolicy,
    artifact_dir: &std::path::Path,
    deadline: Duration,
    cancel: CancelSignal,
) -> ExecContext {
    ExecContext::new(
        Instant::now() + deadline,
        policy,
        ArtifactPolicy::new(artifact_dir).unwrap(),
        RuntimeLimits::default(),
        cancel,
    )
}

fn host(chrome: PathBuf) -> RuntimeHost {
    RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(chrome),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap()
}

#[test]
fn blocked_browser_operations_are_bounded_and_cleanup_survives_expired_context() {
    let chrome = chrome_path();
    assert!(chrome.is_file());
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let policy = fixture.policy();
    let baseline_profiles = profile_count();
    let host = Arc::new(host(chrome));
    let ctx = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(30),
        CancelSignal::never(),
    );
    let origin = format!("http://localhost:{}", fixture.port);
    let session = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();

    // A blocking renderer JavaScript loop must not hold the caller indefinitely.
    let short = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_millis(150),
        CancelSignal::never(),
    );
    let started = Instant::now();
    assert_eq!(
        host.browser_click(
            &short,
            &session,
            BrowserClickRequest {
                selector: "#hang".to_owned(),
            },
        )
        .unwrap_err(),
        RuntimeError::DeadlineExceeded
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    host.browser_close(&ctx, &session).unwrap();
    assert_eq!(profile_count(), baseline_profiles);

    // Session lock contention honors the incoming context deadline.
    let session = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    let long_ctx = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(5),
        CancelSignal::never(),
    );
    let waiter_host = Arc::clone(&host);
    let waiter_session = session.clone();
    let waiter = thread::spawn(move || {
        waiter_host
            .browser_wait_for(
                &long_ctx,
                &waiter_session,
                BrowserWaitRequest {
                    target: BrowserWaitTarget::Selector("#missing".to_owned()),
                    condition: BrowserWaitCondition::Attached,
                    timeout_ms: Some(500),
                },
            )
            .unwrap()
            .satisfied
    });
    thread::sleep(Duration::from_millis(80));
    let lock_ctx = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_millis(120),
        CancelSignal::never(),
    );
    let started = Instant::now();
    assert_eq!(
        host.browser_wait_for(
            &lock_ctx,
            &session,
            BrowserWaitRequest {
                target: BrowserWaitTarget::Selector("#ok".to_owned()),
                condition: BrowserWaitCondition::Attached,
                timeout_ms: Some(50),
            },
        )
        .unwrap_err(),
        RuntimeError::DeadlineExceeded
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!waiter.join().unwrap());

    // Cleanup still runs when the original context is already expired.
    thread::sleep(Duration::from_millis(20));
    let expired_close = context(
        policy,
        artifact_dir.path(),
        Duration::from_millis(1),
        CancelSignal::never(),
    );
    thread::sleep(Duration::from_millis(20));
    assert_eq!(
        host.browser_close(&expired_close, &session).unwrap_err(),
        RuntimeError::DeadlineExceeded
    );
    assert_eq!(profile_count(), baseline_profiles);
}
