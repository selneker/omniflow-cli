use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactPolicy, BrowserClickRequest, BrowserExtractMode, BrowserExtractRequest,
    BrowserExtractRule, BrowserFillRequest, BrowserKeyModifier, BrowserNavigateRequest,
    BrowserOperation, BrowserPressRequest, BrowserWaitCondition, BrowserWaitRequest,
    BrowserWaitTarget, CancelSignal, ExecContext, HostRule, NetworkPolicy, NetworkScheme, Runtime,
    RuntimeError, RuntimeLimits, SecretString,
};
use prsocial_runtime::{RuntimeConfig, RuntimeHost};

const PAGE_TEMPLATE: &str = r#"<!doctype html>
<html>
<head><title>operations fixture</title></head>
<body>
<h1 id="heading">Hello <span>World</span></h1>
<ul id="list"><li class="item">one</li><li class="item">two</li><li class="item">three</li></ul>
<div id="box" data-token="abc">box text</div>
<input id="field" value="old" data-input-count="0" data-change-count="0">
<div id="events">idle</div>
<button id="unique" onclick="document.getElementById('events').textContent='clicked'">Click</button>
<button class="ambiguous">A</button><button class="ambiguous">B</button>
<div id="hidden" style="display:none">hidden</div>
<a id="allowed-link" href="/clicked">Allowed</a>
<a id="blocked-link" href="http://127.0.0.1:__BLOCKED__/click-nav">Blocked click</a>
<a id="press-nav" href="http://127.0.0.1:__BLOCKED__/press-nav">Blocked press</a>
<input id="keytarget">
<div id="keylog">none</div>
<button id="schedule-late" onclick="setTimeout(() => { const late = document.createElement('div'); late.id = 'late'; late.textContent = 'late'; document.body.appendChild(late); }, 250)">Schedule late</button>
<script>
const field = document.getElementById('field');
field.addEventListener('input', () => {
  field.dataset.inputCount = String(Number(field.dataset.inputCount) + 1);
});
field.addEventListener('change', () => {
  field.dataset.changeCount = String(Number(field.dataset.changeCount) + 1);
});
document.getElementById('keytarget').addEventListener('keydown', (event) => {
  document.getElementById('keylog').textContent = '[' + event.key + ']|' + event.ctrlKey + '|' + event.shiftKey;
});
</script>
</body>
</html>"#;

fn chrome_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/ms-playwright/chromium-1255/chrome-linux64/chrome")
}

fn profile_count() -> usize {
    fs::read_dir(std::env::temp_dir())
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
                        thread::spawn(move || handle_origin(stream, blocked_port));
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

    fn policy(&self) -> NetworkPolicy {
        NetworkPolicy {
            schemes: [NetworkScheme::Http].into_iter().collect(),
            allowed_hosts: vec![HostRule::new("localhost", false).unwrap()],
            allowed_ports: [self.origin_port, self.blocked_port].into_iter().collect(),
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
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

fn handle_origin(mut stream: TcpStream, blocked_port: u16) {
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
    let (status, body) = match path {
        "/" => (
            "200 OK",
            PAGE_TEMPLATE.replace("__BLOCKED__", &blocked_port.to_string()),
        ),
        "/clicked" => (
            "200 OK",
            "<!doctype html><html><head><title>clicked</title></head><body><h1 id=\"clicked\">clicked page</h1></body></html>".to_owned(),
        ),
        _ => ("404 Not Found", String::new()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn context(
    policy: NetworkPolicy,
    artifact_dir: &std::path::Path,
    deadline: Duration,
    limits: RuntimeLimits,
    cancel: CancelSignal,
) -> ExecContext {
    ExecContext::new(
        Instant::now() + deadline,
        policy,
        ArtifactPolicy::new(artifact_dir).unwrap(),
        limits,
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

fn rule(
    name: &str,
    selector: &str,
    mode: BrowserExtractMode,
    attribute: Option<&str>,
) -> BrowserExtractRule {
    BrowserExtractRule {
        name: name.to_owned(),
        selector: selector.to_owned(),
        mode,
        attribute: attribute.map(str::to_owned),
    }
}

fn extract(
    host: &RuntimeHost,
    ctx: &ExecContext,
    session: &prsocial_contracts::BrowserSession,
    rules: Vec<BrowserExtractRule>,
) -> Result<prsocial_contracts::BrowserExtractResponse, RuntimeError> {
    host.browser_extract(ctx, session, BrowserExtractRequest { rules })
}

fn wait_request(
    target: BrowserWaitTarget,
    condition: BrowserWaitCondition,
    timeout_ms: Option<u64>,
) -> BrowserWaitRequest {
    BrowserWaitRequest {
        target,
        condition,
        timeout_ms,
    }
}

#[track_caller]
fn assert_invalid<T: std::fmt::Debug>(result: Result<T, RuntimeError>) {
    let error = result.unwrap_err();
    assert!(
        matches!(error, RuntimeError::InvalidInput { .. }),
        "expected InvalidInput, got {error:?}"
    );
}

#[test]
fn browser_interactions_wait_extract_and_navigation_are_enforced() {
    let chrome = chrome_path();
    assert!(
        chrome.is_file(),
        "cached Chromium not found at {}",
        chrome.display()
    );
    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let policy = fixture.policy();
    let host = host(chrome);
    let ctx = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(60),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let session = host.browser_open(&ctx, None).unwrap();
    let origin = format!("http://localhost:{}", fixture.origin_port);
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();

    // Exact selector matching for click.
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#unique".to_owned(),
        },
    )
    .unwrap();
    let events = extract(
        &host,
        &ctx,
        &session,
        vec![rule("events", "#events", BrowserExtractMode::Text, None)],
    )
    .unwrap();
    assert_eq!(events.values["events"], ["clicked"]);
    assert_invalid(host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#missing".to_owned(),
        },
    ));
    assert_invalid(host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: ".ambiguous".to_owned(),
        },
    ));

    // Fill replaces existing content, dispatches input/change, and redacts secrets.
    let secret = "super-secret-fill-value";
    host.browser_fill(
        &ctx,
        &session,
        BrowserFillRequest {
            selector: "#field".to_owned(),
            value: SecretString::new(secret),
        },
    )
    .unwrap();
    let filled = extract(
        &host,
        &ctx,
        &session,
        vec![
            rule("value", "#field", BrowserExtractMode::Value, None),
            rule(
                "inputs",
                "#field",
                BrowserExtractMode::Attribute,
                Some("data-input-count"),
            ),
            rule(
                "changes",
                "#field",
                BrowserExtractMode::Attribute,
                Some("data-change-count"),
            ),
        ],
    )
    .unwrap();
    assert_eq!(filled.values["value"], [secret]);
    assert_eq!(filled.values["inputs"], ["1"]);
    assert_eq!(filled.values["changes"], ["1"]);
    let ambiguous_secret = "ambiguous-secret-value";
    let fill_error = host
        .browser_fill(
            &ctx,
            &session,
            BrowserFillRequest {
                selector: ".ambiguous".to_owned(),
                value: SecretString::new(ambiguous_secret),
            },
        )
        .unwrap_err();
    assert!(matches!(fill_error, RuntimeError::InvalidInput { .. }));
    assert!(!format!("{fill_error:?}").contains(ambiguous_secret));
    assert!(!format!("{fill_error}").contains(ambiguous_secret));
    let target_secret = "heading-secret-value";
    let target_error = host
        .browser_fill(
            &ctx,
            &session,
            BrowserFillRequest {
                selector: "#heading".to_owned(),
                value: SecretString::new(target_secret),
            },
        )
        .unwrap_err();
    assert!(matches!(target_error, RuntimeError::InvalidInput { .. }));
    assert!(!format!("{target_error:?}").contains(target_secret));

    // Press supports canonical keys, Space, modifiers, and optional selector targeting.
    host.browser_press(
        &ctx,
        &session,
        BrowserPressRequest {
            key: "Enter".to_owned(),
            modifiers: vec![BrowserKeyModifier::Control, BrowserKeyModifier::Shift],
            selector: Some("#keytarget".to_owned()),
        },
    )
    .unwrap();
    let keylog = extract(
        &host,
        &ctx,
        &session,
        vec![rule("log", "#keylog", BrowserExtractMode::Text, None)],
    )
    .unwrap();
    assert_eq!(keylog.values["log"], ["[Enter]|true|true"]);
    host.browser_press(
        &ctx,
        &session,
        BrowserPressRequest {
            key: "a".to_owned(),
            modifiers: Vec::new(),
            selector: None,
        },
    )
    .unwrap();
    let keylog = extract(
        &host,
        &ctx,
        &session,
        vec![rule("log", "#keylog", BrowserExtractMode::Text, None)],
    )
    .unwrap();
    assert_eq!(keylog.values["log"], ["[a]|false|false"]);
    host.browser_press(
        &ctx,
        &session,
        BrowserPressRequest {
            key: "Space".to_owned(),
            modifiers: Vec::new(),
            selector: Some("#keytarget".to_owned()),
        },
    )
    .unwrap();
    let keylog = extract(
        &host,
        &ctx,
        &session,
        vec![rule("log", "#keylog", BrowserExtractMode::Text, None)],
    )
    .unwrap();
    assert_eq!(keylog.values["log"], ["[ ]|false|false"]);
    assert_invalid(host.browser_press(
        &ctx,
        &session,
        BrowserPressRequest {
            key: "enter".to_owned(),
            modifiers: Vec::new(),
            selector: None,
        },
    ));
    assert_invalid(host.browser_press(
        &ctx,
        &session,
        BrowserPressRequest {
            key: "a".to_owned(),
            modifiers: Vec::new(),
            selector: Some(".ambiguous".to_owned()),
        },
    ));

    // All wait conditions and local timeout behavior.
    let selector_target = |selector: &str| BrowserWaitTarget::Selector(selector.to_owned());
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                selector_target("#unique"),
                BrowserWaitCondition::Attached,
                Some(100)
            )
        )
        .unwrap()
        .satisfied
    );
    assert!(
        !host
            .browser_wait_for(
                &ctx,
                &session,
                wait_request(
                    selector_target("#missing"),
                    BrowserWaitCondition::Attached,
                    Some(50)
                )
            )
            .unwrap()
            .satisfied
    );
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                selector_target("#unique"),
                BrowserWaitCondition::Visible,
                Some(100)
            )
        )
        .unwrap()
        .satisfied
    );
    assert!(
        !host
            .browser_wait_for(
                &ctx,
                &session,
                wait_request(
                    selector_target("#hidden"),
                    BrowserWaitCondition::Visible,
                    Some(50)
                )
            )
            .unwrap()
            .satisfied
    );
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                selector_target("#hidden"),
                BrowserWaitCondition::Hidden,
                Some(100)
            )
        )
        .unwrap()
        .satisfied
    );
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                selector_target("#missing"),
                BrowserWaitCondition::Hidden,
                Some(100)
            )
        )
        .unwrap()
        .satisfied
    );
    assert!(
        !host
            .browser_wait_for(
                &ctx,
                &session,
                wait_request(
                    selector_target("#unique"),
                    BrowserWaitCondition::Hidden,
                    Some(50)
                )
            )
            .unwrap()
            .satisfied
    );
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                selector_target("#missing"),
                BrowserWaitCondition::Detached,
                Some(100)
            )
        )
        .unwrap()
        .satisfied
    );
    assert!(
        !host
            .browser_wait_for(
                &ctx,
                &session,
                wait_request(
                    selector_target("#unique"),
                    BrowserWaitCondition::Detached,
                    Some(50)
                )
            )
            .unwrap()
            .satisfied
    );
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                BrowserWaitTarget::Navigation,
                BrowserWaitCondition::NavigationComplete,
                Some(100)
            )
        )
        .unwrap()
        .satisfied
    );
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#schedule-late".to_owned(),
        },
    )
    .unwrap();
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                selector_target("#late"),
                BrowserWaitCondition::Attached,
                Some(2000)
            )
        )
        .unwrap()
        .satisfied
    );

    // Browser extraction modes, order, missing attributes, injection safety, limits.
    let extracted = extract(
        &host,
        &ctx,
        &session,
        vec![
            rule("heading_text", "#heading", BrowserExtractMode::Text, None),
            rule("heading_html", "#heading", BrowserExtractMode::Html, None),
            rule("items", "#list .item", BrowserExtractMode::Text, None),
            rule("field_value", "#field", BrowserExtractMode::Value, None),
            rule(
                "token",
                "#box",
                BrowserExtractMode::Attribute,
                Some("data-token"),
            ),
            rule(
                "missing_attr",
                "#box",
                BrowserExtractMode::Attribute,
                Some("data-missing"),
            ),
            rule(
                "missing_selector",
                "#does-not-exist",
                BrowserExtractMode::Text,
                None,
            ),
            rule(
                "injected_attr",
                "#box",
                BrowserExtractMode::Attribute,
                Some("x'); document.body.dataset.pwned='1'; //"),
            ),
        ],
    )
    .unwrap();
    assert_eq!(extracted.values["heading_text"], ["Hello World"]);
    assert_eq!(
        extracted.values["heading_html"],
        ["Hello <span>World</span>"]
    );
    assert_eq!(extracted.values["items"], ["one", "two", "three"]);
    assert_eq!(extracted.values["field_value"], [secret]);
    assert_eq!(extracted.values["token"], ["abc"]);
    assert!(extracted.values["missing_attr"].is_empty());
    assert!(extracted.values["missing_selector"].is_empty());
    assert!(extracted.values["injected_attr"].is_empty());
    let not_pwned = extract(
        &host,
        &ctx,
        &session,
        vec![rule(
            "pwned",
            "#box",
            BrowserExtractMode::Attribute,
            Some("data-pwned"),
        )],
    )
    .unwrap();
    assert!(not_pwned.values["pwned"].is_empty());
    assert_invalid(extract(
        &host,
        &ctx,
        &session,
        vec![rule("bad", "[[", BrowserExtractMode::Text, None)],
    ));
    let tight_results = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(30),
        RuntimeLimits {
            max_extract_results: 1,
            ..RuntimeLimits::default()
        },
        CancelSignal::never(),
    );
    assert_eq!(
        extract(
            &host,
            &tight_results,
            &session,
            vec![rule("items", "#list .item", BrowserExtractMode::Text, None)]
        )
        .unwrap_err(),
        RuntimeError::TooLarge
    );
    let tight_values = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(30),
        RuntimeLimits {
            max_extract_value_bytes: 2,
            ..RuntimeLimits::default()
        },
        CancelSignal::never(),
    );
    assert_eq!(
        extract(
            &host,
            &tight_values,
            &session,
            vec![rule("heading", "#heading", BrowserExtractMode::Text, None)]
        )
        .unwrap_err(),
        RuntimeError::TooLarge
    );

    // Click-triggered allowed navigation completes and renders the target page.
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#allowed-link".to_owned(),
        },
    )
    .unwrap();
    thread::sleep(Duration::from_millis(400));
    assert!(
        host.browser_wait_for(
            &ctx,
            &session,
            wait_request(
                BrowserWaitTarget::Navigation,
                BrowserWaitCondition::NavigationComplete,
                Some(2000)
            )
        )
        .unwrap()
        .satisfied
    );
    let clicked = extract(
        &host,
        &ctx,
        &session,
        vec![rule("clicked", "#clicked", BrowserExtractMode::Text, None)],
    )
    .unwrap();
    assert_eq!(clicked.values["clicked"], ["clicked page"]);

    // Click- and press-triggered navigation to disallowed hosts stays blocked.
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
            selector: "#blocked-link".to_owned(),
        },
    )
    .unwrap();
    thread::sleep(Duration::from_millis(300));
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
            selector: Some("#press-nav".to_owned()),
        },
    )
    .unwrap();
    thread::sleep(Duration::from_millis(300));
    host.browser_close(&ctx, &session).unwrap();
    assert_eq!(
        fixture.blocked_connections.load(Ordering::Acquire),
        0,
        "click or press bypassed the policy proxy"
    );
}

#[test]
fn browser_capabilities_cancellation_deadline_and_cleanup() {
    let chrome = chrome_path();
    assert!(
        chrome.is_file(),
        "cached Chromium not found at {}",
        chrome.display()
    );

    let unavailable = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(PathBuf::from("/nonexistent/prsocial-chrome")),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let caps = unavailable.browser_capabilities();
    assert!(!caps.available);
    assert!(!caps.network_policy_enforced);
    assert!(caps.operations.is_empty());
    assert!(caps.extract_modes.is_empty());
    caps.validate().unwrap();

    let fixture = Fixture::start();
    let artifact_dir = tempfile::tempdir().unwrap();
    let policy = fixture.policy();
    let production = RuntimeHost::new(RuntimeConfig {
        browser_path: Some(chrome.clone()),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let production_caps = production.browser_capabilities();
    assert!(!production_caps.available);
    assert!(!production_caps.network_policy_enforced);
    assert!(production_caps.operations.is_empty());
    assert!(production_caps.extract_modes.is_empty());
    production_caps.validate().unwrap();
    let production_ctx = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(10),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    assert!(matches!(
        production.browser_open(&production_ctx, None).unwrap_err(),
        RuntimeError::PolicyDenied { .. }
    ));
    let host = host(chrome);
    let caps = host.browser_capabilities();
    assert!(caps.available);
    assert!(!caps.network_policy_enforced);
    assert!(caps.network_enforcement.http.destination);
    assert!(!caps.network_enforcement.http.response_size);
    assert!(!caps.network_enforcement.http.redirect_limit);
    assert!(caps.network_enforcement.https.connect_authority);
    assert!(!caps.network_enforcement.https.origin_destination);
    assert!(!caps.network_enforcement.https.response_size);
    assert!(!caps.network_enforcement.https.redirect_limit);
    caps.validate().unwrap();
    assert_eq!(caps.operations.len(), 10);
    for operation in [
        BrowserOperation::Open,
        BrowserOperation::Navigate,
        BrowserOperation::Click,
        BrowserOperation::Fill,
        BrowserOperation::Press,
        BrowserOperation::WaitFor,
        BrowserOperation::Extract,
        BrowserOperation::Screenshot,
        BrowserOperation::Snapshot,
        BrowserOperation::Close,
    ] {
        assert!(caps.operations.contains(&operation));
    }
    assert_eq!(caps.extract_modes.len(), 4);
    for mode in [
        BrowserExtractMode::Text,
        BrowserExtractMode::Html,
        BrowserExtractMode::Value,
        BrowserExtractMode::Attribute,
    ] {
        assert!(caps.extract_modes.contains(&mode));
    }

    let baseline_profiles = profile_count();
    let expired = ExecContext::new(
        Instant::now() - Duration::from_millis(1),
        policy.clone(),
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    assert_eq!(
        host.browser_open(&expired, None).unwrap_err(),
        RuntimeError::DeadlineExceeded
    );
    let cancelled_open = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(10),
        RuntimeLimits::default(),
        CancelSignal::new(|| true),
    );
    assert_eq!(
        host.browser_open(&cancelled_open, None).unwrap_err(),
        RuntimeError::Cancelled
    );
    assert_eq!(profile_count(), baseline_profiles);

    // Deadline during a blocking wait kills the browser process group and cleans up.
    let ctx = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(30),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let origin = format!("http://localhost:{}", fixture.origin_port);
    let session = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    let short_deadline = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_millis(100),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    assert_eq!(
        host.browser_wait_for(
            &short_deadline,
            &session,
            wait_request(
                BrowserWaitTarget::Selector("#missing".to_owned()),
                BrowserWaitCondition::Attached,
                None
            )
        )
        .unwrap_err(),
        RuntimeError::DeadlineExceeded
    );
    host.browser_close(&ctx, &session).unwrap();
    assert_eq!(profile_count(), baseline_profiles);

    // Cancellation during a blocking wait.
    let session = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancel_flag);
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        flag.store(true, Ordering::Release);
    });
    let cancellable = context(
        policy.clone(),
        artifact_dir.path(),
        Duration::from_secs(30),
        RuntimeLimits::default(),
        CancelSignal::new(move || cancel_flag.load(Ordering::Acquire)),
    );
    assert_eq!(
        host.browser_wait_for(
            &cancellable,
            &session,
            wait_request(
                BrowserWaitTarget::Selector("#missing".to_owned()),
                BrowserWaitCondition::Attached,
                None
            )
        )
        .unwrap_err(),
        RuntimeError::Cancelled
    );
    canceller.join().unwrap();
    host.browser_close(&ctx, &session).unwrap();
    assert_eq!(profile_count(), baseline_profiles);

    // A failed action keeps the session usable and still cleans up on close.
    let session = host.browser_open(&ctx, None).unwrap();
    host.browser_navigate(
        &ctx,
        &session,
        BrowserNavigateRequest {
            url: format!("{origin}/"),
        },
    )
    .unwrap();
    assert_invalid(host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: ".ambiguous".to_owned(),
        },
    ));
    host.browser_click(
        &ctx,
        &session,
        BrowserClickRequest {
            selector: "#unique".to_owned(),
        },
    )
    .unwrap();
    host.browser_close(&ctx, &session).unwrap();
    assert_eq!(profile_count(), baseline_profiles);
    assert_eq!(
        host.browser_close(&ctx, &session).unwrap_err(),
        RuntimeError::invalid("browser-session", "unknown browser session")
    );
}
