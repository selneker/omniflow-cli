use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactKind, ArtifactPolicy, ArtifactRef, BrowserCapabilities, BrowserClickRequest,
    BrowserExtractMode, BrowserExtractRequest, BrowserExtractResponse, BrowserExtractRule,
    BrowserFillRequest, BrowserHttpsEnforcement, BrowserKeyModifier, BrowserNavigateRequest,
    BrowserNavigation, BrowserNetworkEnforcement, BrowserOperation, BrowserPressRequest,
    BrowserSchemeEnforcement, BrowserSession, BrowserWaitCondition, BrowserWaitRequest,
    BrowserWaitResult, BrowserWaitTarget, CancelSignal, ExecContext, HostRule, HttpMethod,
    HttpRequest, HttpResponse, MAX_ARTIFACT_BYTES, MAX_SESSION_SNAPSHOT_BYTES, NetworkPolicy,
    NetworkScheme, Runtime, RuntimeError, RuntimeLimits, SecretBytes, SecretString,
    SessionSnapshot, TrustedNetworkConfig, WorkflowNetworkConstraints, is_safe_artifact_file_name,
};

fn artifact_policy() -> ArtifactPolicy {
    ArtifactPolicy::new(std::env::temp_dir().join("prsocial-contract-test")).unwrap()
}

fn https_policy(host: &str) -> NetworkPolicy {
    NetworkPolicy {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_hosts: vec![HostRule::new(host, false).unwrap()],
        allowed_ports: [443].into_iter().collect(),
        max_redirects: 5,
        max_response_bytes: 1024 * 1024,
        default_allow_public: false,
        allow_private_addresses: false,
    }
}

#[test]
fn default_policy_is_deny_all() {
    let policy = NetworkPolicy::default();
    assert!(!policy.default_allow_public);
    assert!(!policy.allow_private_addresses);
    assert!(policy.schemes.is_empty());
    assert!(policy.allowed_hosts.is_empty());
    assert!(policy.allowed_ports.is_empty());
    assert!(!policy.allows_endpoint(NetworkScheme::Https, "example.com", 443));
    assert!(!policy.allows_endpoint(NetworkScheme::Http, "example.com", 80));
    assert!(!policy.allows_host("example.com"));
}

#[test]
fn empty_host_rules_never_silently_allow() {
    let trusted = TrustedNetworkConfig {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_ports: [443].into_iter().collect(),
        default_allow_public: false,
        ..TrustedNetworkConfig::default()
    };
    let policy = trusted.into_policy().unwrap();
    assert!(!policy.allows_endpoint(NetworkScheme::Https, "example.com", 443));

    // Explicit trusted public-default is not an empty, silent allow: it must
    // be set by trusted configuration, never by a workflow.
    let explicit = TrustedNetworkConfig {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_ports: [443].into_iter().collect(),
        default_allow_public: true,
        ..TrustedNetworkConfig::default()
    }
    .into_policy()
    .unwrap();
    assert!(explicit.allows_endpoint(NetworkScheme::Https, "example.com", 443));
    assert!(!explicit.allow_private_addresses);
}

#[test]
fn workflow_json_cannot_enable_trusted_flags() {
    let err =
        serde_json::from_str::<WorkflowNetworkConstraints>(r#"{"default_allow_public":true}"#)
            .unwrap_err();
    assert!(err.to_string().contains("unknown field"));

    let err =
        serde_json::from_str::<WorkflowNetworkConstraints>(r#"{"allow_private_addresses":true}"#)
            .unwrap_err();
    assert!(err.to_string().contains("unknown field"));

    let err =
        serde_json::from_str::<WorkflowNetworkConstraints>(r#"{"max_response_bytes":999999999}"#)
            .unwrap_err();
    assert!(err.to_string().contains("unknown field"));
}

#[test]
fn workflow_constraints_only_narrow() {
    let trusted = NetworkPolicy {
        schemes: [NetworkScheme::Http, NetworkScheme::Https]
            .into_iter()
            .collect(),
        allowed_hosts: vec![HostRule::new("example.com", true).unwrap()],
        allowed_ports: [80, 443].into_iter().collect(),
        max_redirects: 3,
        max_response_bytes: 10_000,
        default_allow_public: false,
        allow_private_addresses: false,
    };

    let narrowed = WorkflowNetworkConstraints {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_hosts: vec![HostRule::new("api.example.com", true).unwrap()],
        allowed_ports: [443].into_iter().collect(),
    };
    let policy = trusted.narrow_with(&narrowed).unwrap();
    assert_eq!(policy.schemes, [NetworkScheme::Https].into_iter().collect());
    assert_eq!(policy.allowed_ports, [443].into_iter().collect());
    assert_eq!(policy.allowed_hosts.len(), 1);
    assert!(policy.allows_host("api.example.com"));
    assert!(policy.allows_host("v2.api.example.com"));
    assert!(!policy.allows_host("example.com"));
    assert_eq!(policy.max_redirects, 3);
    assert_eq!(policy.max_response_bytes, 10_000);

    let https_only = NetworkPolicy {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        ..trusted.clone()
    };
    let widen_scheme = WorkflowNetworkConstraints {
        schemes: [NetworkScheme::Http].into_iter().collect(),
        ..WorkflowNetworkConstraints::default()
    };
    assert!(https_only.narrow_with(&widen_scheme).is_err());

    let widen_host = WorkflowNetworkConstraints {
        allowed_hosts: vec![HostRule::new("sibling.com", false).unwrap()],
        ..WorkflowNetworkConstraints::default()
    };
    assert!(trusted.narrow_with(&widen_host).is_err());

    let widen_port = WorkflowNetworkConstraints {
        allowed_ports: [8080].into_iter().collect(),
        ..WorkflowNetworkConstraints::default()
    };
    assert!(trusted.narrow_with(&widen_port).is_err());
}

#[test]
fn trusted_wildcard_narrows_to_exact_and_wildcard_subdomains_only() {
    let trusted = NetworkPolicy {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_hosts: vec![HostRule::new("*.example.com", true).unwrap()],
        allowed_ports: [443].into_iter().collect(),
        ..NetworkPolicy::default()
    };
    let narrowed = |hosts: Vec<HostRule>| {
        trusted.narrow_with(&WorkflowNetworkConstraints {
            allowed_hosts: hosts,
            ..WorkflowNetworkConstraints::default()
        })
    };

    for (host, include_subdomains) in [
        ("www.example.com", false),
        ("www.example.com", true),
        ("api.eu.example.com", false),
        ("api.eu.example.com", true),
    ] {
        let policy = narrowed(vec![HostRule::new(host, include_subdomains).unwrap()]).unwrap();
        assert_eq!(policy.allowed_hosts.len(), 1);
        assert_eq!(policy.allowed_hosts[0].host, host);
        assert_eq!(
            policy.allowed_hosts[0].include_subdomains,
            include_subdomains
        );
    }

    let policy = narrowed(vec![HostRule::new("*.api.example.com", true).unwrap()]).unwrap();
    assert_eq!(policy.allowed_hosts[0].host, "*.api.example.com");
    assert!(policy.allows_host("www.api.example.com"));
    assert!(!policy.allows_host("api.example.com"));

    for (host, include_subdomains) in [
        ("example.com", false),
        ("example.com", true),
        ("other.com", false),
        ("www.other.com", false),
        ("www.example.com.evil.test", false),
        ("*.com", true),
        ("*.other.com", true),
    ] {
        let err = narrowed(vec![HostRule::new(host, include_subdomains).unwrap()]).unwrap_err();
        assert!(
            matches!(err, RuntimeError::PolicyDenied { ref code, .. } if code == "workflow-widens-hosts"),
            "unexpected error for {host}: {err}"
        );
    }

    // A candidate wildcard may not widen a narrower trusted wildcard.
    let narrow_trusted = NetworkPolicy {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_hosts: vec![HostRule::new("*.api.example.com", true).unwrap()],
        allowed_ports: [443].into_iter().collect(),
        ..NetworkPolicy::default()
    };
    for (host, include_subdomains) in [
        ("*.example.com", true),
        ("api.example.com", false),
        ("api.example.com", true),
        ("*.com", true),
    ] {
        let err = narrow_trusted
            .narrow_with(&WorkflowNetworkConstraints {
                allowed_hosts: vec![HostRule::new(host, include_subdomains).unwrap()],
                ..WorkflowNetworkConstraints::default()
            })
            .unwrap_err();
        assert!(matches!(err, RuntimeError::PolicyDenied { .. }));
    }
}

#[test]
fn host_matching_respects_dot_boundaries() {
    let exact = HostRule::new("example.com", false).unwrap();
    assert!(exact.matches("example.com"));
    assert!(exact.matches("EXAMPLE.COM"));
    assert!(!exact.matches("www.example.com"));
    assert!(!exact.matches("badexample.com"));

    let sub = HostRule::new("example.com", true).unwrap();
    assert!(sub.matches("example.com"));
    assert!(sub.matches("www.example.com"));
    assert!(sub.matches("a.b.example.com"));
    assert!(!sub.matches("badexample.com"));
    assert!(!sub.matches("example.com.evil.test"));

    let wildcard = HostRule::new("*.example.com", true).unwrap();
    assert!(!wildcard.matches("example.com"));
    assert!(wildcard.matches("www.example.com"));
    assert!(wildcard.matches("a.b.example.com"));
    assert!(!wildcard.matches("badexample.com"));

    assert!(HostRule::new("*", true).is_err());
    assert!(HostRule::new("*.example.com", false).is_err());
    assert!(HostRule::new("Example.com", false).is_err());
    assert!(HostRule::new("example.com:443", false).is_err());
    assert!(HostRule::new("https://example.com", false).is_err());
}

#[test]
fn explicit_scheme_and_port_checks() {
    let policy = https_policy("example.com");
    assert!(policy.allows_endpoint(NetworkScheme::Https, "example.com", 443));
    assert!(!policy.allows_endpoint(NetworkScheme::Http, "example.com", 80));
    assert!(!policy.allows_endpoint(NetworkScheme::Https, "example.com", 8443));
    assert_eq!(NetworkScheme::Http.default_port(), 80);
    assert_eq!(NetworkScheme::Https.default_port(), 443);

    let invalid = NetworkPolicy {
        allowed_ports: [0].into_iter().collect(),
        ..Default::default()
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn exec_context_honors_deadline_and_cancellation() {
    let policy = NetworkPolicy::default();
    let past = Instant::now() - Duration::from_millis(1);
    let ctx = ExecContext::new(
        past,
        policy.clone(),
        artifact_policy(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    assert_eq!(ctx.remaining(), Duration::ZERO);
    assert_eq!(ctx.check().unwrap_err(), RuntimeError::DeadlineExceeded);

    let future = Instant::now() + Duration::from_secs(30);
    let cancelled = ExecContext::new(
        future,
        policy,
        artifact_policy(),
        RuntimeLimits::default(),
        CancelSignal::new(|| true),
    );
    assert!(cancelled.is_cancelled());
    assert_eq!(cancelled.check().unwrap_err(), RuntimeError::Cancelled);

    let live = ExecContext::new(
        future,
        NetworkPolicy::default(),
        artifact_policy(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    assert!(live.check().is_ok());
    assert!(live.remaining() > Duration::ZERO);
}

#[test]
fn session_snapshot_is_opaque_and_bounded() {
    let exact = vec![7u8; MAX_SESSION_SNAPSHOT_BYTES];
    let snapshot = SessionSnapshot::from_bytes(exact.clone()).unwrap();
    assert_eq!(snapshot.len(), MAX_SESSION_SNAPSHOT_BYTES);
    assert_eq!(snapshot.as_bytes(), exact.as_slice());
    assert!(!format!("{snapshot:?}").contains('7'));

    let too_large = vec![0u8; MAX_SESSION_SNAPSHOT_BYTES + 1];
    assert_eq!(
        SessionSnapshot::from_bytes(too_large).unwrap_err(),
        RuntimeError::TooLarge
    );
}

#[test]
fn secrets_never_appear_in_debug_or_display() {
    let secret = SecretString::new("super-secret-token");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(secret.expose_secret(), "super-secret-token");

    let bytes = SecretBytes::new(b"secret-body".to_vec());
    assert!(!format!("{bytes:?}").contains("secret-body"));
    assert!(!format!("{bytes}").contains("secret-body"));

    let request = HttpRequest {
        method: HttpMethod::Post,
        url: "https://example.com/?token=secret-url".to_owned(),
        headers: vec![prsocial_contracts::Header::new("authorization", secret)],
        body: Some(bytes),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("super-secret-token"));
    assert!(!debug.contains("secret-url"));
    assert!(!debug.contains("secret-body"));
}

#[test]
fn artifact_names_and_sizes_are_confined() {
    assert!(is_safe_artifact_file_name("screenshot.png"));
    assert!(is_safe_artifact_file_name("shot-1.webp"));
    for bad in [
        "",
        ".",
        "..",
        "../x.png",
        "a/b.png",
        "/tmp/x.png",
        "a\\b.png",
        "x\0.png",
    ] {
        assert!(!is_safe_artifact_file_name(bad), "accepted {bad:?}");
    }

    let policy = artifact_policy();
    let good = ArtifactRef {
        kind: ArtifactKind::Screenshot,
        file_name: "shot.png".to_owned(),
        bytes: 10,
    };
    assert!(good.validate(&policy).is_ok());

    let traversal = ArtifactRef {
        file_name: "../shot.png".to_owned(),
        ..good.clone()
    };
    assert!(traversal.validate(&policy).is_err());

    let oversized = ArtifactRef {
        bytes: MAX_ARTIFACT_BYTES + 1,
        ..good
    };
    assert_eq!(
        oversized.validate(&policy).unwrap_err(),
        RuntimeError::TooLarge
    );
}

#[test]
fn runtime_trait_is_object_safe() {
    fn accepts(_runtime: &dyn Runtime) {}
    let _ = accepts;
}

#[test]
fn trusted_config_round_trips_and_validates() {
    let config = TrustedNetworkConfig {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_hosts: vec![HostRule::new("example.com", true).unwrap()],
        allowed_ports: [443].into_iter().collect(),
        max_redirects: 2,
        max_response_bytes: 4096,
        default_allow_public: false,
        allow_private_addresses: false,
    };
    let json = serde_json::to_string(&config).unwrap();
    let parsed: TrustedNetworkConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, config);
    let policy = parsed.into_policy().unwrap();
    assert_eq!(policy.max_redirects, 2);
    assert_eq!(policy.max_response_bytes, 4096);

    let empty = TrustedNetworkConfig::default();
    assert_eq!(empty.into_policy().unwrap(), NetworkPolicy::default());

    let bad = TrustedNetworkConfig {
        allowed_ports: BTreeSet::from([0]),
        ..TrustedNetworkConfig::default()
    };
    assert!(bad.into_policy().is_err());
}

#[test]
fn artifact_policy_requires_absolute_dir() {
    assert!(ArtifactPolicy::new(PathBuf::from("relative/path")).is_err());
    assert!(ArtifactPolicy::new(PathBuf::from("/tmp/absolute")).is_ok());
}

struct LegacyRuntime;

impl Runtime for LegacyRuntime {
    fn http(
        &self,
        _ctx: &ExecContext,
        _request: HttpRequest,
    ) -> Result<HttpResponse, RuntimeError> {
        Err(RuntimeError::Unsupported)
    }

    fn extract(
        &self,
        _ctx: &ExecContext,
        _request: prsocial_contracts::ExtractRequest,
    ) -> Result<prsocial_contracts::ExtractResponse, RuntimeError> {
        Err(RuntimeError::Unsupported)
    }

    fn browser_open(
        &self,
        _ctx: &ExecContext,
        _snapshot: Option<SessionSnapshot>,
    ) -> Result<BrowserSession, RuntimeError> {
        Err(RuntimeError::Unsupported)
    }

    fn browser_navigate(
        &self,
        _ctx: &ExecContext,
        _session: &BrowserSession,
        _request: BrowserNavigateRequest,
    ) -> Result<BrowserNavigation, RuntimeError> {
        Err(RuntimeError::Unsupported)
    }

    fn browser_screenshot(
        &self,
        _ctx: &ExecContext,
        _session: &BrowserSession,
    ) -> Result<ArtifactRef, RuntimeError> {
        Err(RuntimeError::Unsupported)
    }

    fn browser_snapshot(
        &self,
        _ctx: &ExecContext,
        _session: &BrowserSession,
    ) -> Result<SessionSnapshot, RuntimeError> {
        Err(RuntimeError::Unsupported)
    }

    fn browser_close(
        &self,
        _ctx: &ExecContext,
        _session: &BrowserSession,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::Unsupported)
    }
}

fn live_exec_context() -> ExecContext {
    ExecContext::new(
        Instant::now() + Duration::from_secs(30),
        NetworkPolicy::default(),
        artifact_policy(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    )
}

#[test]
fn default_browser_capabilities_are_fail_closed() {
    let caps = BrowserCapabilities::default();
    assert!(!caps.available);
    assert!(!caps.network_policy_enforced);
    assert_eq!(
        caps.network_enforcement,
        BrowserNetworkEnforcement::default()
    );
    assert!(!caps.network_enforcement.http.destination);
    assert!(!caps.network_enforcement.http.response_size);
    assert!(!caps.network_enforcement.http.redirect_limit);
    assert!(!caps.network_enforcement.https.connect_authority);
    assert!(!caps.network_enforcement.https.origin_destination);
    assert!(!caps.network_enforcement.https.response_size);
    assert!(!caps.network_enforcement.https.redirect_limit);
    assert!(!caps.network_enforcement.legacy_network_policy_enforced());
    assert!(caps.operations.is_empty());
    assert!(caps.extract_modes.is_empty());
    assert_eq!(LegacyRuntime.browser_capabilities(), caps);
    assert!(caps.validate().is_ok());
}

fn assert_invalid_browser_capabilities(result: Result<(), RuntimeError>) {
    match result {
        Err(RuntimeError::InvalidInput { code, .. }) => assert_eq!(code, "browser-capabilities"),
        other => panic!("expected invalid browser-capabilities, got {other:?}"),
    }
}

#[test]
fn browser_capabilities_try_new_derives_legacy_boolean_and_accepts_partial_guarantees() {
    let http_partial = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: true,
            response_size: true,
            redirect_limit: false,
        },
        ..BrowserNetworkEnforcement::default()
    };
    let caps =
        BrowserCapabilities::try_new(true, http_partial, BTreeSet::new(), BTreeSet::new()).unwrap();
    assert!(!caps.network_policy_enforced);
    assert!(caps.network_enforcement.http.response_size);
    assert!(caps.validate().is_ok());

    let connect_only = BrowserNetworkEnforcement {
        https: BrowserHttpsEnforcement {
            connect_authority: true,
            ..BrowserHttpsEnforcement::default()
        },
        ..BrowserNetworkEnforcement::default()
    };
    let caps =
        BrowserCapabilities::try_new(true, connect_only, BTreeSet::new(), BTreeSet::new()).unwrap();
    assert!(!caps.network_policy_enforced);
    assert!(caps.network_enforcement.https.connect_authority);
    assert!(!caps.network_enforcement.https.origin_destination);
    assert!(caps.validate().is_ok());

    let full_destination = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: true,
            ..BrowserSchemeEnforcement::default()
        },
        https: BrowserHttpsEnforcement {
            connect_authority: true,
            origin_destination: true,
            ..BrowserHttpsEnforcement::default()
        },
    };
    let caps =
        BrowserCapabilities::try_new(true, full_destination, BTreeSet::new(), BTreeSet::new())
            .unwrap();
    assert!(caps.network_policy_enforced);
    assert!(caps.validate().is_ok());
}

#[test]
fn browser_capabilities_validate_rejects_inconsistent_legacy_boolean() {
    let wire_true = BrowserCapabilities {
        available: true,
        network_policy_enforced: true,
        network_enforcement: BrowserNetworkEnforcement {
            http: BrowserSchemeEnforcement {
                destination: true,
                ..BrowserSchemeEnforcement::default()
            },
            ..BrowserNetworkEnforcement::default()
        },
        ..BrowserCapabilities::default()
    };
    assert_invalid_browser_capabilities(wire_true.validate());

    let missing_true = BrowserCapabilities {
        available: true,
        network_policy_enforced: false,
        network_enforcement: BrowserNetworkEnforcement {
            http: BrowserSchemeEnforcement {
                destination: true,
                ..BrowserSchemeEnforcement::default()
            },
            https: BrowserHttpsEnforcement {
                connect_authority: true,
                origin_destination: true,
                ..BrowserHttpsEnforcement::default()
            },
        },
        ..BrowserCapabilities::default()
    };
    assert_invalid_browser_capabilities(missing_true.validate());
}

#[test]
fn browser_capabilities_validate_rejects_origin_destination_without_connect_authority() {
    let caps = BrowserCapabilities {
        available: true,
        network_policy_enforced: false,
        network_enforcement: BrowserNetworkEnforcement {
            https: BrowserHttpsEnforcement {
                origin_destination: true,
                ..BrowserHttpsEnforcement::default()
            },
            ..BrowserNetworkEnforcement::default()
        },
        ..BrowserCapabilities::default()
    };
    assert_invalid_browser_capabilities(caps.validate());
}

#[test]
fn browser_capabilities_validate_rejects_enforcement_while_unavailable() {
    let caps = BrowserCapabilities {
        available: false,
        network_policy_enforced: false,
        network_enforcement: BrowserNetworkEnforcement {
            http: BrowserSchemeEnforcement {
                destination: true,
                ..BrowserSchemeEnforcement::default()
            },
            ..BrowserNetworkEnforcement::default()
        },
        ..BrowserCapabilities::default()
    };
    assert_invalid_browser_capabilities(caps.validate());
    assert!(
        BrowserCapabilities::try_new(
            false,
            caps.network_enforcement,
            BTreeSet::new(),
            BTreeSet::new(),
        )
        .is_err()
    );
}

#[test]
fn browser_capabilities_validate_rejects_unavailable_operations_and_extract_modes() {
    let with_operation = BrowserCapabilities {
        available: false,
        operations: [BrowserOperation::Open].into_iter().collect(),
        ..BrowserCapabilities::default()
    };
    assert_invalid_browser_capabilities(with_operation.validate());

    let with_extract_mode = BrowserCapabilities {
        available: false,
        extract_modes: [BrowserExtractMode::Text].into_iter().collect(),
        ..BrowserCapabilities::default()
    };
    assert_invalid_browser_capabilities(with_extract_mode.validate());
}

#[test]
fn connect_authority_alone_does_not_enable_legacy_network_policy_enforced() {
    let enforcement = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: true,
            ..BrowserSchemeEnforcement::default()
        },
        https: BrowserHttpsEnforcement {
            connect_authority: true,
            ..BrowserHttpsEnforcement::default()
        },
    };
    assert!(enforcement.https.connect_authority);
    assert!(!enforcement.https.origin_destination);
    assert!(!enforcement.legacy_network_policy_enforced());

    let caps = BrowserCapabilities {
        available: true,
        network_policy_enforced: enforcement.legacy_network_policy_enforced(),
        network_enforcement: enforcement,
        ..BrowserCapabilities::default()
    };
    assert!(!caps.network_policy_enforced);
}

#[test]
fn http_and_https_enforcement_guarantees_remain_independent() {
    let http_only = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: true,
            response_size: true,
            redirect_limit: true,
        },
        ..BrowserNetworkEnforcement::default()
    };
    assert!(http_only.http.destination);
    assert!(!http_only.https.connect_authority);
    assert!(!http_only.https.origin_destination);
    assert!(!http_only.https.response_size);
    assert!(!http_only.https.redirect_limit);
    assert!(!http_only.legacy_network_policy_enforced());

    let https_only = BrowserNetworkEnforcement {
        https: BrowserHttpsEnforcement {
            connect_authority: true,
            origin_destination: true,
            response_size: true,
            redirect_limit: true,
        },
        ..BrowserNetworkEnforcement::default()
    };
    assert!(!https_only.http.destination);
    assert!(https_only.https.connect_authority);
    assert!(https_only.https.origin_destination);
    assert!(!https_only.legacy_network_policy_enforced());
}

#[test]
fn https_origin_destination_requires_explicit_connect_authority() {
    let https = BrowserHttpsEnforcement {
        connect_authority: true,
        origin_destination: true,
        ..BrowserHttpsEnforcement::default()
    };
    assert!(https.connect_authority);
    assert!(https.origin_destination);

    // CONNECT authority is a prerequisite, never an origin-destination claim.
    let connect_only = BrowserHttpsEnforcement {
        connect_authority: true,
        ..BrowserHttpsEnforcement::default()
    };
    assert!(connect_only.connect_authority);
    assert!(!connect_only.origin_destination);
}

#[test]
fn response_and_redirect_flags_do_not_imply_destination_enforcement() {
    let enforcement = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: false,
            response_size: true,
            redirect_limit: true,
        },
        https: BrowserHttpsEnforcement {
            connect_authority: false,
            origin_destination: false,
            response_size: true,
            redirect_limit: true,
        },
    };
    assert!(!enforcement.http.destination);
    assert!(!enforcement.https.connect_authority);
    assert!(!enforcement.https.origin_destination);
    assert!(!enforcement.legacy_network_policy_enforced());
}

#[test]
fn legacy_network_policy_enforced_requires_http_and_https_origin_enforcement() {
    let full = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: true,
            ..BrowserSchemeEnforcement::default()
        },
        https: BrowserHttpsEnforcement {
            connect_authority: true,
            origin_destination: true,
            ..BrowserHttpsEnforcement::default()
        },
    };
    assert!(full.legacy_network_policy_enforced());

    let connect_only = BrowserNetworkEnforcement {
        https: BrowserHttpsEnforcement {
            connect_authority: true,
            origin_destination: false,
            ..BrowserHttpsEnforcement::default()
        },
        ..full
    };
    assert!(!connect_only.legacy_network_policy_enforced());

    let http_only = BrowserNetworkEnforcement {
        http: BrowserSchemeEnforcement {
            destination: true,
            ..BrowserSchemeEnforcement::default()
        },
        ..BrowserNetworkEnforcement::default()
    };
    assert!(!http_only.legacy_network_policy_enforced());
}

#[test]
fn unavailable_browser_capabilities_are_empty_and_false() {
    for caps in [
        BrowserCapabilities::default(),
        LegacyRuntime.browser_capabilities(),
    ] {
        assert!(!caps.available);
        assert!(!caps.network_policy_enforced);
        assert_eq!(
            caps.network_enforcement,
            BrowserNetworkEnforcement::default()
        );
        assert!(caps.operations.is_empty());
        assert!(caps.extract_modes.is_empty());
        assert!(caps.validate().is_ok());
    }
}

#[test]
fn browser_operations_default_to_unsupported_without_new_impl_methods() {
    let runtime: &dyn Runtime = &LegacyRuntime;
    let ctx = live_exec_context();
    let session = BrowserSession::from_runtime_token("test-session");

    assert_eq!(
        runtime
            .browser_click(
                &ctx,
                &session,
                BrowserClickRequest {
                    selector: "#submit".to_owned(),
                },
            )
            .unwrap_err(),
        RuntimeError::Unsupported
    );
    assert_eq!(
        runtime
            .browser_fill(
                &ctx,
                &session,
                BrowserFillRequest {
                    selector: "#name".to_owned(),
                    value: SecretString::new("value"),
                },
            )
            .unwrap_err(),
        RuntimeError::Unsupported
    );
    assert_eq!(
        runtime
            .browser_press(
                &ctx,
                &session,
                BrowserPressRequest {
                    key: "Enter".to_owned(),
                    modifiers: vec![BrowserKeyModifier::Control],
                    selector: None,
                },
            )
            .unwrap_err(),
        RuntimeError::Unsupported
    );
    assert_eq!(
        runtime
            .browser_wait_for(
                &ctx,
                &session,
                BrowserWaitRequest {
                    target: BrowserWaitTarget::Selector("#submit".to_owned()),
                    condition: BrowserWaitCondition::Visible,
                    timeout_ms: Some(100),
                },
            )
            .unwrap_err(),
        RuntimeError::Unsupported
    );
    assert_eq!(
        runtime
            .browser_extract(
                &ctx,
                &session,
                BrowserExtractRequest {
                    rules: vec![BrowserExtractRule {
                        name: "title".to_owned(),
                        selector: "h1".to_owned(),
                        mode: BrowserExtractMode::Text,
                        attribute: None,
                    }],
                },
            )
            .unwrap_err(),
        RuntimeError::Unsupported
    );
}

#[test]
fn browser_operation_and_extract_mode_representations() {
    let operations = BTreeSet::from([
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
    ]);
    assert_eq!(operations.len(), 10);
    assert!(operations.contains(&BrowserOperation::Click));
    assert!(BrowserOperation::Open < BrowserOperation::Close);

    let modes = BTreeSet::from([
        BrowserExtractMode::Text,
        BrowserExtractMode::Html,
        BrowserExtractMode::Value,
        BrowserExtractMode::Attribute,
    ]);
    assert_eq!(modes.len(), 4);
    assert!(modes.contains(&BrowserExtractMode::Attribute));
    assert!(BrowserExtractMode::Text < BrowserExtractMode::Attribute);
}

#[test]
fn fill_request_debug_never_reveals_secret_values() {
    let request = BrowserFillRequest {
        selector: "#password".to_owned(),
        value: SecretString::new("super-secret-fill-value"),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("super-secret-fill-value"));
    assert!(debug.contains("[REDACTED]"));
    assert!(request.validate().is_ok());
    assert!(
        BrowserFillRequest {
            selector: "  ".to_owned(),
            value: SecretString::new("value"),
        }
        .validate()
        .is_err()
    );
}

#[test]
fn browser_extract_response_debug_never_reveals_extracted_content() {
    let response = BrowserExtractResponse {
        values: BTreeMap::from([(
            "article".to_owned(),
            vec!["private extracted content".to_owned()],
        )]),
    };
    let debug = format!("{response:?}");
    assert!(!debug.contains("private extracted content"));
    assert!(debug.contains("[REDACTED]"));
    assert_eq!(response.values["article"], ["private extracted content"]);
}

#[test]
fn browser_wait_target_is_validated_for_its_condition() {
    let selector = BrowserWaitTarget::Selector("#ready".to_owned());
    for condition in [
        BrowserWaitCondition::Attached,
        BrowserWaitCondition::Visible,
        BrowserWaitCondition::Hidden,
        BrowserWaitCondition::Detached,
    ] {
        assert!(selector.validate_for(condition).is_ok());
    }
    assert!(
        selector
            .validate_for(BrowserWaitCondition::NavigationComplete)
            .is_err()
    );
    assert_eq!(
        BrowserWaitTarget::Selector(" ".to_owned())
            .validate_for(BrowserWaitCondition::Visible)
            .unwrap_err(),
        RuntimeError::invalid(
            "invalid-selector",
            "selector must be a non-empty CSS selector"
        )
    );

    assert!(
        BrowserWaitTarget::Navigation
            .validate_for(BrowserWaitCondition::NavigationComplete)
            .is_ok()
    );
    for condition in [
        BrowserWaitCondition::Attached,
        BrowserWaitCondition::Visible,
        BrowserWaitCondition::Hidden,
        BrowserWaitCondition::Detached,
    ] {
        assert!(
            BrowserWaitTarget::Navigation
                .validate_for(condition)
                .is_err()
        );
    }
}

#[test]
fn browser_wait_local_timeout_is_bounded_and_non_erroring() {
    let ctx = live_exec_context();
    let local = BrowserWaitRequest {
        target: BrowserWaitTarget::Selector("#ready".to_owned()),
        condition: BrowserWaitCondition::Visible,
        timeout_ms: Some(50),
    };
    assert_eq!(local.wait_budget(&ctx).unwrap(), Duration::from_millis(50));
    let immediate = BrowserWaitRequest {
        timeout_ms: Some(0),
        ..local.clone()
    };
    assert_eq!(immediate.wait_budget(&ctx).unwrap(), Duration::ZERO);

    let unbounded = BrowserWaitRequest {
        timeout_ms: None,
        ..local.clone()
    };
    let remaining = unbounded.wait_budget(&ctx).unwrap();
    assert!(remaining <= Duration::from_secs(30));
    assert!(remaining > Duration::ZERO);

    let past = ExecContext::new(
        Instant::now() - Duration::from_millis(1),
        NetworkPolicy::default(),
        artifact_policy(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    assert_eq!(
        local.wait_budget(&past).unwrap_err(),
        RuntimeError::DeadlineExceeded
    );
    let cancelled = ExecContext::new(
        Instant::now() - Duration::from_millis(1),
        NetworkPolicy::default(),
        artifact_policy(),
        RuntimeLimits::default(),
        CancelSignal::new(|| true),
    );
    assert_eq!(
        local.wait_budget(&cancelled).unwrap_err(),
        RuntimeError::Cancelled
    );
    let timeout_result = BrowserWaitResult { satisfied: false };
    assert!(!timeout_result.satisfied);
}

#[test]
fn browser_action_and_extract_requests_validate_inputs() {
    assert!(
        BrowserClickRequest {
            selector: "#submit".to_owned()
        }
        .validate()
        .is_ok()
    );
    assert!(
        BrowserClickRequest {
            selector: String::new()
        }
        .validate()
        .is_err()
    );

    for key in ["Enter", "a", "Space", "F12"] {
        assert!(
            BrowserPressRequest {
                key: key.to_owned(),
                modifiers: Vec::new(),
                selector: Some("#field".to_owned()),
            }
            .validate()
            .is_ok(),
            "rejected {key}"
        );
    }
    for key in ["", "enter", "NotAKey", "F25", "ab"] {
        assert!(
            BrowserPressRequest {
                key: key.to_owned(),
                modifiers: Vec::new(),
                selector: None,
            }
            .validate()
            .is_err(),
            "accepted {key}"
        );
    }
    assert!(
        BrowserPressRequest {
            key: "Enter".to_owned(),
            modifiers: Vec::new(),
            selector: Some(" ".to_owned()),
        }
        .validate()
        .is_err()
    );

    let valid_rule = BrowserExtractRule {
        name: "title".to_owned(),
        selector: "h1".to_owned(),
        mode: BrowserExtractMode::Text,
        attribute: None,
    };
    assert!(
        BrowserExtractRequest {
            rules: vec![valid_rule.clone()]
        }
        .validate()
        .is_ok()
    );
    assert!(
        BrowserExtractRequest {
            rules: vec![valid_rule.clone(), valid_rule.clone()]
        }
        .validate()
        .is_err()
    );
    assert!(
        BrowserExtractRule {
            attribute: Some("href".to_owned()),
            ..valid_rule.clone()
        }
        .validate()
        .is_err()
    );
    assert!(
        BrowserExtractRule {
            mode: BrowserExtractMode::Attribute,
            attribute: None,
            ..valid_rule
        }
        .validate()
        .is_err()
    );
}
