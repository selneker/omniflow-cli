use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::RuntimeError;

pub const DEFAULT_MAX_REDIRECTS: u8 = 5;
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkScheme {
    Http,
    Https,
}

impl NetworkScheme {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// A normalized host rule. `host` is lowercase ASCII without a trailing dot.
/// The only wildcard form is a leading `*.` with `include_subdomains = true`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRule {
    pub host: String,
    #[serde(default)]
    pub include_subdomains: bool,
}

impl HostRule {
    pub fn new(host: impl Into<String>, include_subdomains: bool) -> Result<Self, RuntimeError> {
        let rule = Self {
            host: host.into(),
            include_subdomains,
        };
        rule.validate()?;
        Ok(rule)
    }

    pub fn validate(&self) -> Result<(), RuntimeError> {
        let host = self.host.as_str();
        if host.is_empty() || host.len() > 253 || !host.is_ascii() {
            return Err(RuntimeError::invalid(
                "host-rule",
                "host rule is empty or not ASCII",
            ));
        }
        let (base, wildcard) = match host.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (host, false),
        };
        if wildcard && !self.include_subdomains {
            return Err(RuntimeError::invalid(
                "host-rule",
                "wildcard host rule requires include_subdomains",
            ));
        }
        if base.is_empty() || base.starts_with('.') || base.ends_with('.') || base.contains("..") {
            return Err(RuntimeError::invalid("host-rule", "invalid host rule"));
        }
        if base.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(RuntimeError::invalid(
                "host-rule",
                "host rule must be lowercase",
            ));
        }
        if base
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
        {
            return Err(RuntimeError::invalid(
                "host-rule",
                "host rule contains invalid characters",
            ));
        }
        for label in base.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
            {
                return Err(RuntimeError::invalid(
                    "host-rule",
                    "invalid DNS label in host rule",
                ));
            }
        }
        Ok(())
    }

    /// Exact host matching or dot-boundary subdomain matching. Bare `*` is
    /// never accepted; `*.example.com` excludes `example.com` itself.
    pub fn matches(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        if let Some(base) = self.host.strip_prefix("*.") {
            return host.len() > base.len()
                && host.ends_with(base)
                && host.as_bytes()[host.len() - base.len() - 1] == b'.';
        }
        if host == self.host {
            return true;
        }
        self.include_subdomains
            && host.len() > self.host.len()
            && host.ends_with(&self.host)
            && host.as_bytes()[host.len() - self.host.len() - 1] == b'.'
    }
}

/// Effective network policy supplied to Runtime.
///
/// `default_allow_public` and `allow_private_addresses` are trusted
/// configuration fields. They are never accepted from workflow JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub schemes: BTreeSet<NetworkScheme>,
    pub allowed_hosts: Vec<HostRule>,
    pub allowed_ports: BTreeSet<u16>,
    /// Maximum redirect responses followed per request chain for
    /// `Runtime::http`. Browser traffic honors this only when the matching
    /// `BrowserCapabilities::network_enforcement` scheme `redirect_limit` is
    /// true. A redirect chain crossing schemes requires `redirect_limit` for
    /// both scheme families and destination authorization for the target
    /// scheme (`http.destination` or `https.origin_destination`); otherwise the
    /// hop must be refused. `0` means no redirects are followed.
    pub max_redirects: u8,
    /// Maximum decoded response body bytes per individual HTTP response for
    /// `Runtime::http`. Browser traffic honors this only when the matching
    /// `BrowserCapabilities::network_enforcement` scheme `response_size` is
    /// true. HTTPS guarantees cannot be inferred from opaque CONNECT tunnel
    /// authorization.
    pub max_response_bytes: u64,
    pub default_allow_public: bool,
    pub allow_private_addresses: bool,
}

impl Default for NetworkPolicy {
    /// Deny-all default. No scheme, port, host, public-default, or private
    /// address is authorized until trusted configuration explicitly says so.
    fn default() -> Self {
        Self {
            schemes: BTreeSet::new(),
            allowed_hosts: Vec::new(),
            allowed_ports: BTreeSet::new(),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_allow_public: false,
            allow_private_addresses: false,
        }
    }
}

impl NetworkPolicy {
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.max_response_bytes == 0 {
            return Err(RuntimeError::invalid(
                "network-policy",
                "max_response_bytes must be positive",
            ));
        }
        if self.allowed_ports.contains(&0) {
            return Err(RuntimeError::invalid(
                "network-policy",
                "port 0 cannot be allowed",
            ));
        }
        for rule in &self.allowed_hosts {
            rule.validate()?;
        }
        Ok(())
    }

    pub fn allows_scheme(&self, scheme: NetworkScheme) -> bool {
        self.schemes.contains(&scheme)
    }

    pub fn allows_port(&self, port: u16) -> bool {
        self.allowed_ports.contains(&port)
    }

    pub fn allows_host(&self, host: &str) -> bool {
        if self.allowed_hosts.iter().any(|rule| rule.matches(host)) {
            return true;
        }
        // Empty host rules never silently authorize arbitrary destinations:
        // this branch is reachable only when trusted configuration explicitly
        // set default_allow_public. Runtime still rejects private resolved IPs.
        self.default_allow_public
    }

    /// Checks scheme, normalized explicit/default port, and host rule. Resolved
    /// IP validation remains mandatory in Runtime before every connection.
    pub fn allows_endpoint(&self, scheme: NetworkScheme, host: &str, port: u16) -> bool {
        self.allows_scheme(scheme) && self.allows_port(port) && self.allows_host(host)
    }

    /// Applies workflow constraints as a strict narrowing. Workflow JSON cannot
    /// enable public defaults, private addresses, redirect growth, response
    /// growth, or any scheme/port/host outside the trusted policy.
    pub fn narrow_with(
        &self,
        constraints: &WorkflowNetworkConstraints,
    ) -> Result<Self, RuntimeError> {
        self.validate()?;
        constraints.validate()?;

        let mut out = self.clone();

        if !constraints.schemes.is_empty() {
            if !constraints.schemes.is_subset(&self.schemes) {
                return Err(RuntimeError::policy(
                    "workflow-widens-schemes",
                    "workflow network constraints cannot widen allowed schemes",
                ));
            }
            out.schemes = constraints.schemes.clone();
        }

        if !constraints.allowed_ports.is_empty() {
            if !constraints.allowed_ports.is_subset(&self.allowed_ports) {
                return Err(RuntimeError::policy(
                    "workflow-widens-ports",
                    "workflow network constraints cannot widen allowed ports",
                ));
            }
            out.allowed_ports = constraints.allowed_ports.clone();
        }

        if !constraints.allowed_hosts.is_empty() {
            if !self.default_allow_public {
                for rule in &constraints.allowed_hosts {
                    if !self
                        .allowed_hosts
                        .iter()
                        .any(|trusted| host_rule_subset_of(rule, trusted))
                    {
                        return Err(RuntimeError::policy(
                            "workflow-widens-hosts",
                            "workflow host rule is not allowed by trusted configuration",
                        ));
                    }
                }
            }
            out.allowed_hosts = constraints.allowed_hosts.clone();
            out.default_allow_public = false;
        }

        Ok(out)
    }
}

fn host_rule_subset_of(candidate: &HostRule, trusted: &HostRule) -> bool {
    let cand_wild = candidate.host.starts_with("*.");
    let cand_base = candidate.host.strip_prefix("*.").unwrap_or(&candidate.host);
    if let Some(trusted_base) = trusted.host.strip_prefix("*.") {
        let is_strict_subdomain =
            cand_base != trusted_base && cand_base.ends_with(&format!(".{trusted_base}"));
        if cand_wild {
            return cand_base == trusted_base || is_strict_subdomain;
        }
        return is_strict_subdomain;
    }
    if cand_wild {
        return trusted.include_subdomains
            && (cand_base == trusted.host || cand_base.ends_with(&format!(".{}", trusted.host)));
    }
    if candidate.host == trusted.host {
        return !candidate.include_subdomains || trusted.include_subdomains;
    }
    trusted.include_subdomains
        && candidate.host.ends_with(&format!(".{}", trusted.host))
        && (!candidate.include_subdomains || trusted.include_subdomains)
}

/// Trusted configuration, loaded only by the owner/CLI outside workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedNetworkConfig {
    #[serde(default)]
    pub schemes: BTreeSet<NetworkScheme>,
    #[serde(default)]
    pub allowed_hosts: Vec<HostRule>,
    #[serde(default)]
    pub allowed_ports: BTreeSet<u16>,
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u8,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: u64,
    #[serde(default)]
    pub default_allow_public: bool,
    #[serde(default)]
    pub allow_private_addresses: bool,
}

const fn default_max_redirects() -> u8 {
    DEFAULT_MAX_REDIRECTS
}

const fn default_max_response_bytes() -> u64 {
    DEFAULT_MAX_RESPONSE_BYTES
}

impl Default for TrustedNetworkConfig {
    fn default() -> Self {
        Self {
            schemes: BTreeSet::new(),
            allowed_hosts: Vec::new(),
            allowed_ports: BTreeSet::new(),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_allow_public: false,
            allow_private_addresses: false,
        }
    }
}

impl TrustedNetworkConfig {
    pub fn into_policy(self) -> Result<NetworkPolicy, RuntimeError> {
        let policy = NetworkPolicy {
            schemes: self.schemes,
            allowed_hosts: self.allowed_hosts,
            allowed_ports: self.allowed_ports,
            max_redirects: self.max_redirects,
            max_response_bytes: self.max_response_bytes,
            default_allow_public: self.default_allow_public,
            allow_private_addresses: self.allow_private_addresses,
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Workflow-side narrowing only. Unknown fields (including
/// `default_allow_public`, `allow_private_addresses`, `max_redirects`, and
/// `max_response_bytes`) are rejected by serde.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowNetworkConstraints {
    #[serde(default)]
    pub schemes: BTreeSet<NetworkScheme>,
    #[serde(default)]
    pub allowed_hosts: Vec<HostRule>,
    #[serde(default)]
    pub allowed_ports: BTreeSet<u16>,
}

impl WorkflowNetworkConstraints {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.allowed_ports.contains(&0) {
            return Err(RuntimeError::invalid(
                "network-policy",
                "port 0 cannot be allowed",
            ));
        }
        for rule in &self.allowed_hosts {
            rule.validate()?;
        }
        Ok(())
    }
}

impl fmt::Display for NetworkScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
