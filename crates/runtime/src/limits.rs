use std::time::Duration;

/// Process-wide live-worker ceiling, including quarantined workers.
pub(crate) const MAX_LIVE_WORKERS: usize = 32;
/// Blocked-worker count at which new worker admissions stop globally.
pub(crate) const QUARANTINE_THRESHOLD: usize = 8;
/// Fixed reservation for DNS work, kept distinct from ordinary admission.
pub(crate) const DNS_WORKER_RESERVATION: usize = 2;
/// Future DNS pool queue bound; the pool itself is part of F-04.
#[allow(dead_code)]
pub(crate) const DNS_QUEUE_CAPACITY: usize = 8;
/// Fixed upper bound on claimable workers inspected per admission attempt.
pub(crate) const MAX_REAP_CLAIMS_PER_ATTEMPT: usize = MAX_LIVE_WORKERS;
/// Bounded number of relevant in-flight-join waits per admission attempt.
pub(crate) const MAX_ADMISSION_RETRIES: usize = 2;
/// Bounded number of recent worker panic diagnostics retained in memory.
pub(crate) const MAX_RECORDED_PANICS: usize = 32;
/// Active proxy connections shared by all proxies of one RuntimeHost.
pub(crate) const MAX_PROXY_CONNECTIONS_PER_HOST: usize = 24;
/// Concurrent browser/CDP session reservations per RuntimeHost.
pub(crate) const MAX_CDP_RESERVATIONS_PER_HOST: usize = 4;
/// Bounded grace for cooperative worker shutdown and joining.
pub(crate) const WORKER_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

const _: () = {
    assert!(QUARANTINE_THRESHOLD < MAX_LIVE_WORKERS);
    assert!(DNS_WORKER_RESERVATION <= MAX_LIVE_WORKERS);
};
