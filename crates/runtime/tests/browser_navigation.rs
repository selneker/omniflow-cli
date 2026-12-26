use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactPolicy, BrowserClickRequest, BrowserExtractMode, BrowserExtractRequest,
    BrowserExtractRule, BrowserNavigateRequest, BrowserPressRequest, BrowserWaitCondition,
    BrowserWaitRequest, BrowserWaitTarget, CancelSignal, ExecContext, HostRule, NetworkPolicy,
    NetworkScheme, Runtime, RuntimeLimits,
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
    let request = String::from_utf8_lossy(&bytes);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let (status, location, body) = match path {
        "/" => (
            "200 OK",
            String::new(),
            r#"<!doctype html><html><head><title>home</title></head><body>
<h1 id="page">home</h1>
<a id="slow-link" href="/slow">slow</a>
<a id="redirect-link" href="/r1">redirect</a>
<a id="press-link" href="/slow">press</a>
<button id="noop">noop</button>
<button id="add-frame" onclick="const f=document.createElement('iframe'); f.src='/frame'; document.body.appendChild(f);">frame</button>
</body></html>"#
                .to_owned(),
        ),
        "/slow" => {
            thread::sleep(Duration::from_millis(250));
            (
                "200 OK",
                String::new(),
                r#"<!doctype html><html><head><title>slow</title></head><body><h1 id="page">slow</h1></body></html>"#.to_owned(),
            )
        }
        "/r1" => ("302 Found", "Location: /r2\r\n".to_owned(), String::new()),
        "/r2" => ("302 Found", "Location: /final\r\n".to_owned(), String::new()),
        "/final" => (
            "200 OK",
            String::new(),
            r#"<!doctype html><html><head><title>final</title></head><body><h1 id="page">final</h1></body></html>"#.to_owned(),
        ),
        "/frame" => {
            thread::sleep(Duration::from_millis(400));
            (
                "200 OK",
                String::new(),
                r#"<!doctype html><html><body>frame</body></html>"#.to_owned(),
            )
        }
        _ => ("404 Not Found", String::new(), "not found".to_owned()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\n{location}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn wait_nav(timeout_ms: Option<u64>) -> BrowserWaitRequest {
    BrowserWaitRequest {
        target: BrowserWaitTarget::Navigation,
        condition: BrowserWaitCondition::NavigationComplete,
        timeout_ms,
    }
}

fn page_text(
    host: &RuntimeHost,
    ctx: &ExecContext,
    session: &prsocial_contracts::BrowserSession,
) -> String {
    let response = host
        .browser_extract(
            ctx,
            session,
            BrowserExtractRequest {
                rules: vec![BrowserExtractRule {
                    name: "page".to_owned(),
                    selector: "#page".to_owned(),
                    mode: BrowserExtractMode::Text,
                    attribute: None,
                }],
            },
        )
        .unwrap();
    response.values["page"][0].clone()
}

#[test]
fn navigation_waits_correlate_redirects_timeouts_and_interactions() {
    let chrome = chrome_path();
    assert!(chrome.is_file());
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let host = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(chrome),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let ctx = ExecContext::new(
        Instant::now() + Duration::from_secs(60),
        fixture.policy(),
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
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

    let started = Instant::now();
    assert!(
        host.browser_wait_for(&ctx, &session, wait_nav(Some(100)))
            .unwrap()
            .satisfied
    );
    assert!(started.elapsed() < Duration::from_millis(80));

    // Click-triggered navigation waits from the interaction marker without a fixed sleep.
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#slow-link".to_owned(),
        },
    )
    .unwrap();
    assert!(
        !host
            .browser_wait_for(&ctx, &session, wait_nav(Some(50)))
            .unwrap()
            .satisfied
    );
    assert!(
        host.browser_wait_for(&ctx, &session, wait_nav(Some(2000)))
            .unwrap()
            .satisfied
    );
    assert_eq!(page_text(&host, &ctx, &session), "slow");

    // Redirect chain completion is correlated to the final main-frame load.
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#redirect-link".to_owned(),
        },
    )
    .unwrap();
    assert!(
        host.browser_wait_for(&ctx, &session, wait_nav(Some(2000)))
            .unwrap()
            .satisfied
    );
    assert_eq!(page_text(&host, &ctx, &session), "final");

    // Press-triggered navigation.
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    host.browser_press(
        &ctx,
        &session,
        BrowserPressRequest {
            key: "Enter".to_owned(),
            modifiers: Vec::new(),
            selector: Some("#press-link".to_owned()),
        },
    )
    .unwrap();
    assert!(
        host.browser_wait_for(&ctx, &session, wait_nav(Some(2000)))
            .unwrap()
            .satisfied
    );
    assert_eq!(page_text(&host, &ctx, &session), "slow");

    // Interaction without navigation settles within the bounded interaction grace.
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#noop".to_owned(),
        },
    )
    .unwrap();
    let started = Instant::now();
    assert!(
        host.browser_wait_for(&ctx, &session, wait_nav(Some(1000)))
            .unwrap()
            .satisfied
    );
    assert!(started.elapsed() < Duration::from_millis(500));

    // Subframe navigation does not hold main-frame navigation completion.
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#add-frame".to_owned(),
        },
    )
    .unwrap();
    let started = Instant::now();
    assert!(
        host.browser_wait_for(&ctx, &session, wait_nav(Some(1000)))
            .unwrap()
            .satisfied
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(page_text(&host, &ctx, &session), "home");

    host.browser_close(&ctx, &session).unwrap();
}

#[test]
fn navigation_redirect_limit_is_counted_and_enforced() {
    let chrome = chrome_path();
    assert!(chrome.is_file());
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let host = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(chrome),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let origin = format!("http://localhost:{}", fixture.port);

    let mut allowed_policy = fixture.policy();
    allowed_policy.max_redirects = 2;
    let allowed_ctx = ExecContext::new(
        Instant::now() + Duration::from_secs(30),
        allowed_policy,
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let session = host.browser_open(&allowed_ctx, None).unwrap();
    host.browser_navigate(
        &allowed_ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/r1"),
        },
    )
    .unwrap();
    assert_eq!(page_text(&host, &allowed_ctx, &session), "final");
    host.browser_close(&allowed_ctx, &session).unwrap();

    let mut tight_policy = fixture.policy();
    tight_policy.max_redirects = 1;
    let tight_ctx = ExecContext::new(
        Instant::now() + Duration::from_secs(30),
        tight_policy,
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let session = host.browser_open(&tight_ctx, None).unwrap();
    let err = host
        .browser_navigate(
            &tight_ctx,
            &session,
            BrowserNavigateRequest {
                url: format!("{origin}/r1"),
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, prsocial_contracts::RuntimeError::Transport { ref code, .. } if code == "too-many-redirects"),
        "unexpected error: {err:?}"
    );
    host.browser_close(&tight_ctx, &session).unwrap();
}
