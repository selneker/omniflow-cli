use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;

use prsocial_contracts::NetworkPolicy;
use ureq::Error;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

use crate::policy;

/// Resolver that validates every resolved destination against the active policy
/// and returns only validated addresses. ureq's default connector connects to
/// exactly these addresses while TLS uses the original URI hostname for SNI.
pub(crate) struct ValidatingResolver {
    policy: NetworkPolicy,
    denied: Arc<AtomicBool>,
}

impl ValidatingResolver {
    pub(crate) fn new(policy: NetworkPolicy) -> (Self, Arc<AtomicBool>) {
        let denied = Arc::new(AtomicBool::new(false));
        (
            Self {
                policy,
                denied: Arc::clone(&denied),
            },
            denied,
        )
    }

    fn deny(&self, message: &'static str) -> Error {
        self.denied.store(true, Ordering::Release);
        Error::Io(io::Error::new(io::ErrorKind::PermissionDenied, message))
    }

    fn resolve_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(Error::Io)?
            .collect();
        if addrs.is_empty() {
            return Err(Error::HostNotFound);
        }
        Ok(addrs)
    }
}

impl fmt::Debug for ValidatingResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatingResolver").finish_non_exhaustive()
    }
}

impl Resolver for ValidatingResolver {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let parsed = url::Url::parse(&uri.to_string())
            .map_err(|_| Error::BadUri("invalid request URI".to_owned()))?;
        let target = match policy::validate_http_url(parsed.as_str(), &self.policy) {
            Ok(target) => target,
            Err(_) => return Err(self.deny("destination host or port not permitted")),
        };

        let use_sync = timeout.after.is_not_happening();
        let raw_addrs = if use_sync {
            self.resolve_host(&target.host, target.port)?
        } else {
            resolve_with_timeout(target.host.clone(), target.port, timeout)?
        };

        let mut result = self.empty();
        let mut rejected = false;
        for addr in raw_addrs {
            match policy::validate_ip(addr.ip(), target.allow_private_network) {
                Ok(()) => {
                    if result.len() < 16 {
                        result.push(addr);
                    }
                }
                Err(_) => rejected = true,
            }
        }
        if result.is_empty() {
            if rejected {
                return Err(self.deny("resolved destination not permitted by network policy"));
            }
            return Err(Error::HostNotFound);
        }
        // A hostname resolving to a mix of allowed and disallowed destinations
        // is filtered to only the validated destinations; no unvalidated address
        // can ever reach the connector.
        Ok(result)
    }
}

fn resolve_with_timeout(
    host: String,
    port: u16,
    timeout: NextTimeout,
) -> Result<Vec<SocketAddr>, Error> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let result: Result<Vec<SocketAddr>, Error> = (host.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.collect())
            .map_err(Error::Io);
        let _ = tx.send(result);
    });
    match rx.recv_timeout(*timeout.after) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::Timeout(timeout.reason)),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::ConnectionFailed),
    }
}
