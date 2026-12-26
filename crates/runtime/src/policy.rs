use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use prsocial_contracts::{
    AllowedScheme, HostRule, NetworkPolicy, RuntimeError, RuntimeErrorKind,
};
use url::{Host, Url};

#[derive(Clone, Debug)]
pub(crate) struct ApprovedTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub allow_private_network: bool,
}

pub(crate) fn validate_http_url(
    raw: &str,
    policy: &NetworkPolicy,
) -> Result<ApprovedTarget, RuntimeError> {
    validate_url(raw, policy, &[AllowedScheme::Http, AllowedScheme::Https])
}

#[allow(dead_code)]
pub(crate) fn validate_browser_url(
    raw: &str,
    policy: &NetworkPolicy,
) -> Result<ApprovedTarget, RuntimeError> {
    validate_url(
        raw,
        policy,
        &[
            AllowedScheme::Http,
            AllowedScheme::Https,
            AllowedScheme::Ws,
            AllowedScheme::Wss,
        ],
    )
}

fn validate_url(
    raw: &str,
    policy: &NetworkPolicy,
    accepted: &[AllowedScheme],
) -> Result<ApprovedTarget, RuntimeError> {
    let url = Url::parse(raw).map_err(|_| invalid_input("invalid URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(policy_denied("URL credentials are not allowed"));
    }
    let scheme = match url.scheme() {
        "http" => AllowedScheme::Http,
        "https" => AllowedScheme::Https,
        "ws" => AllowedScheme::Ws,
        "wss" => AllowedScheme::Wss,
        _ => return Err(policy_denied("URL scheme is not permitted")),
    };
    if !accepted.contains(&scheme) || !policy.allowed_schemes().contains(&scheme) {
        return Err(policy_denied("URL scheme is not permitted"));
    }

    let port = match url.port_or_known_default() {
        Some(port) => port,
        None => match url.scheme() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => return Err(policy_denied("URL port is not permitted")),
        },
    };
    if !policy.allowed_ports().contains(&port) {
        return Err(policy_denied("URL port is not permitted"));
    }

    let host = normalized_host(&url).ok_or_else(|| invalid_input("invalid URL host"))?;
    let allow_private_network = host_allowed(&host, policy)?;
    Ok(ApprovedTarget {
        url,
        host,
        port,
        allow_private_network,
    })
}

pub(crate) fn host_allowed(host: &str, policy: &NetworkPolicy) -> Result<bool, RuntimeError> {
    if host.is_empty() {
        return Err(invalid_input("empty host"));
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();

    let mut exact: Option<&HostRule> = None;
    let mut wildcard: Option<(&HostRule, usize)> = None;
    for rule in policy.host_rules() {
        let rule_host = rule.host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = rule_host.strip_prefix("*.") {
            if !suffix.is_empty()
                && host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                && wildcard.is_none_or(|(_, len)| suffix.len() > len)
            {
                wildcard = Some((rule, suffix.len()));
            }
        } else if host == rule_host {
            exact = Some(rule);
            break;
        }
    }
    if let Some(rule) = exact.or_else(|| wildcard.map(|(rule, _)| rule)) {
        return Ok(rule.allow_private_network);
    }
    if policy.default_allow_public() {
        Ok(false)
    } else {
        Err(policy_denied("host is not permitted by network policy"))
    }
}

pub(crate) fn validate_ip(
    ip: IpAddr,
    allow_private_network: bool,
) -> Result<bool, RuntimeError> {
    match classify_ip(ip) {
        IpClass::Public => Ok(true),
        IpClass::Private => {
            if allow_private_network {
                Ok(false)
            } else {
                Err(policy_denied("resolved destination is private or special"))
            }
        }
        IpClass::NeverAllowed => Err(policy_denied("resolved destination is not permitted")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpClass {
    Public,
    Private,
    NeverAllowed,
}

fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let octets = ip.octets();
    let value = u32::from(ip);
    let in_range = |network: [u8; 4], prefix: u32| -> bool {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        (value & mask) == (u32::from(Ipv4Addr::from(network)) & mask)
    };

    if ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
    {
        return IpClass::NeverAllowed;
    }
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || in_range([100, 64, 0, 0], 10)
        || in_range([192, 0, 0, 0], 24)
        || in_range([192, 0, 2, 0], 24)
        || in_range([198, 18, 0, 0], 15)
        || in_range([198, 51, 100, 0], 24)
        || in_range([203, 0, 113, 0], 24)
    {
        return IpClass::Private;
    }
    IpClass::Public
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    if ip.is_unspecified() || ip.is_multicast() {
        return IpClass::NeverAllowed;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if ip.is_loopback() {
        return IpClass::Private;
    }
    let segments = ip.segments();
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_unspecified_range = segments[0] == 0 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
    if is_unique_local || is_link_local || is_documentation || is_unspecified_range {
        return IpClass::Private;
    }
    IpClass::Public
}

fn normalized_host(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(domain) => Some(domain.trim_end_matches('.').to_ascii_lowercase()),
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

pub(crate) fn policy_denied(message: impl Into<String>) -> RuntimeError {
    RuntimeError::new(RuntimeErrorKind::PolicyDenied, message, false)
}

pub(crate) fn invalid_input(message: impl Into<String>) -> RuntimeError {
    RuntimeError::new(RuntimeErrorKind::InvalidInput, message, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rules: Vec<HostRule>, public: bool, ports: Vec<u16>) -> NetworkPolicy {
        NetworkPolicy::new(
            vec![AllowedScheme::Http, AllowedScheme::Https],
            ports,
            rules,
            public,
        )
    }

    #[test]
    fn default_policy_denies_everything() {
        let p = NetworkPolicy::default();
        assert!(validate_http_url("https://example.com/", &p).is_err());
    }

    #[test]
    fn host_and_scheme_and_port_are_enforced() {
        let p = policy(
            vec![HostRule {
                host: "example.com".into(),
                allow_private_network: false,
            }],
            false,
            vec![443],
        );
        assert!(validate_http_url("https://example.com/", &p).is_ok());
        assert!(validate_http_url("http://example.com/", &p).is_err());
        assert!(validate_http_url("https://example.com:8443/", &p).is_err());
        assert!(validate_http_url("https://other.example.com/", &p).is_err());
    }

    #[test]
    fn wildcard_matches_subdomain_not_apex() {
        let p = policy(
            vec![HostRule {
                host: "*.example.com".into(),
                allow_private_network: false,
            }],
            false,
            vec![443],
        );
        assert!(validate_http_url("https://api.example.com/", &p).is_ok());
        assert!(validate_http_url("https://example.com/", &p).is_err());
    }

    #[test]
    fn private_network_requires_explicit_rule() {
        let p = policy(
            vec![HostRule {
                host: "localhost".into(),
                allow_private_network: true,
            }],
            false,
            vec![80],
        );
        let target = validate_http_url("http://localhost:80/", &p).unwrap();
        assert!(target.allow_private_network);
        assert!(validate_ip("127.0.0.1".parse().unwrap(), true).is_ok());
        assert!(validate_ip("127.0.0.1".parse().unwrap(), false).is_err());
        assert!(validate_ip("0.0.0.0".parse().unwrap(), true).is_err());
    }

    #[test]
    fn credentials_in_url_are_rejected() {
        let p = policy(
            vec![HostRule {
                host: "example.com".into(),
                allow_private_network: false,
            }],
            false,
            vec![443],
        );
        assert!(validate_http_url("https://user:pass@example.com/", &p).is_err());
    }
}
