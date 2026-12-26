use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use prsocial_contracts::{NetworkPolicy, NetworkScheme, RuntimeError};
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
    let url = Url::parse(raw).map_err(|_| RuntimeError::invalid("url", "invalid URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RuntimeError::invalid(
            "url",
            "URL credentials are not allowed",
        ));
    }
    let scheme = match url.scheme() {
        "http" => NetworkScheme::Http,
        "https" => NetworkScheme::Https,
        _ => {
            return Err(RuntimeError::policy(
                "network-scheme",
                "URL scheme is not permitted",
            ));
        }
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| RuntimeError::policy("network-port", "URL port is not permitted"))?;
    let host = normalized_host(&url)
        .ok_or_else(|| RuntimeError::invalid("url", "invalid URL host"))?;
    if !policy.allows_endpoint(scheme, &host, port) {
        return Err(RuntimeError::policy(
            "network-policy",
            "destination is not permitted by network policy",
        ));
    }
    Ok(ApprovedTarget {
        url,
        host,
        port,
        allow_private_network: policy.allow_private_addresses,
    })
}

/// Browser WebSocket URLs are mapped to the corresponding HTTP scheme for
/// endpoint policy checks, then the host/port/IP are validated identically.
pub(crate) fn validate_browser_url(
    raw: &str,
    policy: &NetworkPolicy,
) -> Result<ApprovedTarget, RuntimeError> {
    let url = Url::parse(raw).map_err(|_| RuntimeError::invalid("url", "invalid URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RuntimeError::invalid(
            "url",
            "URL credentials are not allowed",
        ));
    }
    let (scheme, mapped) = match url.scheme() {
        "http" => (NetworkScheme::Http, "http"),
        "https" => (NetworkScheme::Https, "https"),
        "ws" => (NetworkScheme::Http, "ws"),
        "wss" => (NetworkScheme::Https, "wss"),
        _ => {
            return Err(RuntimeError::policy(
                "network-scheme",
                "URL scheme is not permitted",
            ));
        }
    };
    let port = url.port_or_known_default().unwrap_or(match mapped {
        "http" | "ws" => 80,
        _ => 443,
    });
    let host = normalized_host(&url)
        .ok_or_else(|| RuntimeError::invalid("url", "invalid URL host"))?;
    if !policy.allows_endpoint(scheme, &host, port) {
        return Err(RuntimeError::policy(
            "network-policy",
            "destination is not permitted by network policy",
        ));
    }
    Ok(ApprovedTarget {
        url,
        host,
        port,
        allow_private_network: policy.allow_private_addresses,
    })
}

/// CONNECT has no URL scheme; accept when either TLS-bearing scheme is enabled
/// and the host/port/private-address policy allows the destination.
pub(crate) fn validate_connect_target(
    host: &str,
    port: u16,
    policy: &NetworkPolicy,
) -> Result<bool, RuntimeError> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(RuntimeError::invalid("url", "empty host"));
    }
    let scheme_allowed = policy.allows_scheme(NetworkScheme::Https);
    if !scheme_allowed || !policy.allows_port(port) || !policy.allows_host(&host) {
        return Err(RuntimeError::policy(
            "network-policy",
            "CONNECT destination is not permitted by network policy",
        ));
    }
    Ok(policy.allow_private_addresses)
}

pub(crate) fn validate_ip(ip: IpAddr, allow_private_network: bool) -> Result<(), RuntimeError> {
    match classify_ip(ip) {
        IpClass::Public => Ok(()),
        IpClass::Private => {
            if allow_private_network {
                Ok(())
            } else {
                Err(RuntimeError::policy(
                    "private-address",
                    "resolved destination is private or special",
                ))
            }
        }
        IpClass::NeverAllowed => Err(RuntimeError::policy(
            "reserved-address",
            "resolved destination is not permitted",
        )),
    }
}

pub(crate) fn resolve_validated(
    host: &str,
    port: u16,
    allow_private_network: bool,
) -> Result<Vec<SocketAddr>, RuntimeError> {
    let raw: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        (host, port)
            .to_socket_addrs()
            .map_err(|_| RuntimeError::transport("dns", "host could not be resolved"))?
            .collect()
    };
    if raw.is_empty() {
        return Err(RuntimeError::transport("dns", "host could not be resolved"));
    }
    let mut allowed = Vec::new();
    for addr in raw {
        if validate_ip(addr.ip(), allow_private_network).is_ok() {
            allowed.push(addr);
        }
    }
    if allowed.is_empty() {
        return Err(RuntimeError::policy(
            "private-address",
            "resolved destination is private or not permitted",
        ));
    }
    Ok(allowed)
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
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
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
    let is_unspecified_range =
        segments[0] == 0 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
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

#[cfg(test)]
mod tests {
    use super::*;
    use prsocial_contracts::{HostRule, NetworkPolicy};
    use std::collections::BTreeSet;

    fn policy(host: &str, private: bool, ports: &[u16]) -> NetworkPolicy {
        NetworkPolicy {
            schemes: BTreeSet::from([NetworkScheme::Http, NetworkScheme::Https]),
            allowed_hosts: vec![HostRule::new(host, false).unwrap()],
            allowed_ports: ports.iter().copied().collect(),
            max_redirects: 5,
            max_response_bytes: 1024,
            default_allow_public: false,
            allow_private_addresses: private,
        }
    }

    #[test]
    fn default_policy_denies_everything() {
        let p = NetworkPolicy::default();
        assert!(validate_http_url("https://example.com/", &p).is_err());
    }

    #[test]
    fn host_scheme_and_port_are_enforced() {
        let p = policy("example.com", false, &[443]);
        assert!(validate_http_url("https://example.com/", &p).is_ok());
        assert!(validate_http_url("http://example.com/", &p).is_err());
        assert!(validate_http_url("https://example.com:8443/", &p).is_err());
        assert!(validate_http_url("https://other.example.com/", &p).is_err());
    }

    #[test]
    fn private_network_requires_explicit_policy_flag() {
        let p = policy("localhost", true, &[80]);
        let target = validate_http_url("http://localhost:80/", &p).unwrap();
        assert!(target.allow_private_network);
        assert!(validate_ip("127.0.0.1".parse().unwrap(), true).is_ok());
        assert!(validate_ip("127.0.0.1".parse().unwrap(), false).is_err());
        assert!(validate_ip("0.0.0.0".parse().unwrap(), true).is_err());
    }

    #[test]
    fn credentials_in_url_are_rejected() {
        let p = policy("example.com", false, &[443]);
        assert!(validate_http_url("https://user:pass@example.com/", &p).is_err());
    }
}
