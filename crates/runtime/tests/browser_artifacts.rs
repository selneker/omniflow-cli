use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactPolicy, BrowserNavigateRequest, CancelSignal, ExecContext, HostRule, NetworkPolicy,
    NetworkScheme, Runtime, RuntimeError, RuntimeLimits,
};
use prsocial_runtime::{RuntimeConfig, RuntimeHost};

fn chrome_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/ms-playwright/chromium-1255/chrome-linux64/chrome")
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
    let body = "<!doctype html><html><body><h1>artifact</h1></body></html>";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn context(policy: &NetworkPolicy, artifact_policy: ArtifactPolicy) -> ExecContext {
    ExecContext::new(
        Instant::now() + Duration::from_secs(30),
        policy.clone(),
        artifact_policy,
        RuntimeLimits::default(),
        CancelSignal::never(),
    )
}

#[test]
fn screenshot_artifacts_respect_file_and_count_limits_without_partial_files() {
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
    let ctx = context(&policy, ArtifactPolicy::new(artifact_dir.path()).unwrap());
    let session = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("http://localhost:{}/", fixture.port),
        },
    )
    .unwrap();

    let mut tiny_file = ArtifactPolicy::new(artifact_dir.path()).unwrap();
    tiny_file.max_file_bytes = 10;
    let tiny_ctx = context(&policy, tiny_file);
    assert_eq!(
        host.browser_screenshot(&tiny_ctx, &session).unwrap_err(),
        RuntimeError::TooLarge
    );
    assert_eq!(std::fs::read_dir(artifact_dir.path()).unwrap().count(), 0);

    let mut one_file = ArtifactPolicy::new(artifact_dir.path()).unwrap();
    one_file.max_files = 1;
    let one_ctx = context(&policy, one_file);
    let first = host.browser_screenshot(&one_ctx, &session).unwrap();
    assert!(artifact_dir.path().join(&first.file_name).is_file());
    assert_eq!(
        host.browser_screenshot(&one_ctx, &session).unwrap_err(),
        RuntimeError::TooLarge
    );
    assert_eq!(std::fs::read_dir(artifact_dir.path()).unwrap().count(), 1);
    host.browser_close(&ctx, &session).unwrap();
}
