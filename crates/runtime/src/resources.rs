use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use prsocial_contracts::RuntimeError;

use crate::limits::{
    DNS_WORKER_RESERVATION, MAX_ADMISSION_RETRIES, MAX_CDP_RESERVATIONS_PER_HOST, MAX_LIVE_WORKERS,
    MAX_PROXY_CONNECTIONS_PER_HOST, MAX_REAP_CLAIMS_PER_ATTEMPT, MAX_RECORDED_PANICS,
    QUARANTINE_THRESHOLD,
};

const COMPLETION_RECHECK_INTERVAL: Duration = Duration::from_millis(10);

type WorkerId = u64;

static NEXT_HOST_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SESSION_GENERATION: AtomicU64 = AtomicU64::new(1);
static GLOBAL_GOVERNOR: OnceLock<Arc<WorkerGovernor>> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct HostId(u64);

impl HostId {
    fn next() -> Self {
        Self(NEXT_HOST_ID.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SessionGeneration(u64);

impl SessionGeneration {
    pub(crate) fn next() -> Self {
        Self(NEXT_SESSION_GENERATION.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerCategory {
    Dns,
    HttpWatchdog,
    Browser,
    ProxyAccept,
    ProxyClient,
    ProxyRelay,
    #[cfg(test)]
    Other,
}

impl WorkerCategory {
    fn label(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::HttpWatchdog => "http-watchdog",
            Self::Browser => "browser",
            Self::ProxyAccept => "proxy-accept",
            Self::ProxyClient => "proxy-client",
            Self::ProxyRelay => "proxy-relay",
            #[cfg(test)]
            Self::Other => "worker",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct WorkerSpec {
    host_id: HostId,
    session: Option<SessionGeneration>,
    category: WorkerCategory,
    deadline: Option<Instant>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub(crate) fn request_cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerState {
    Starting,
    Running,
    Blocked,
    Completed,
    Joining,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PanicRecord {
    worker_id: WorkerId,
    host_id: HostId,
    session: Option<SessionGeneration>,
    category: WorkerCategory,
}

struct AdmissionRefusal {
    message: &'static str,
    joining_ids: Vec<WorkerId>,
}

struct WorkerEntry {
    id: WorkerId,
    owner: HostId,
    session: Option<SessionGeneration>,
    category: WorkerCategory,
    deadline: Option<Instant>,
    token: CancellationToken,
    state: WorkerState,
    was_blocked_at_claim: bool,
    handle: Option<JoinHandle<()>>,
    _resources: Arc<RuntimeResources>,
    _lease: WorkerLease,
    _session_guard: Option<SessionWorkerGuard>,
}

impl WorkerEntry {
    fn join_ready(&self) -> bool {
        self.state != WorkerState::Joining
            && self.handle.as_ref().is_some_and(JoinHandle::is_finished)
    }

    fn take_claimable_handle(&mut self) -> Option<JoinHandle<()>> {
        if !self.join_ready() {
            return None;
        }
        let handle = self.handle.take()?;
        self.was_blocked_at_claim = self.state == WorkerState::Blocked;
        self.state = WorkerState::Joining;
        Some(handle)
    }
}

struct GovernorState {
    next_id: WorkerId,
    pending: HashMap<WorkerId, WorkerSpec>,
    entries: HashMap<WorkerId, WorkerEntry>,
    panic_count: u64,
    recent_panics: VecDeque<PanicRecord>,
}

impl GovernorState {
    fn new() -> Self {
        Self {
            next_id: 1,
            pending: HashMap::new(),
            entries: HashMap::new(),
            panic_count: 0,
            recent_panics: VecDeque::with_capacity(MAX_RECORDED_PANICS),
        }
    }

    fn mark_overdue(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            if matches!(entry.state, WorkerState::Starting | WorkerState::Running)
                && entry.deadline.is_some_and(|deadline| deadline <= now)
            {
                entry.state = WorkerState::Blocked;
            }
        }
    }

    fn blocked_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                entry.state == WorkerState::Blocked
                    || (entry.state == WorkerState::Joining && entry.was_blocked_at_claim)
            })
            .count()
    }

    fn live_count(&self) -> usize {
        self.pending.len().saturating_add(self.entries.len())
    }

    fn category_live_count(&self, category: WorkerCategory) -> usize {
        self.pending
            .values()
            .filter(|spec| spec.category == category)
            .count()
            .saturating_add(
                self.entries
                    .values()
                    .filter(|entry| entry.category == category)
                    .count(),
            )
    }

    fn non_dns_live_count(&self) -> usize {
        self.pending
            .values()
            .filter(|spec| spec.category != WorkerCategory::Dns)
            .count()
            .saturating_add(
                self.entries
                    .values()
                    .filter(|entry| entry.category != WorkerCategory::Dns)
                    .count(),
            )
    }

    fn joining_ids<F>(&self, matches: F) -> Vec<WorkerId>
    where
        F: Fn(&WorkerEntry) -> bool,
    {
        self.entries
            .values()
            .filter(|entry| entry.state == WorkerState::Joining && matches(entry))
            .map(|entry| entry.id)
            .collect()
    }

    fn admit(&mut self, spec: WorkerSpec, now: Instant) -> Result<(), AdmissionRefusal> {
        self.mark_overdue(now);
        if self.blocked_count() >= QUARANTINE_THRESHOLD {
            return Err(AdmissionRefusal {
                message: "worker admission stopped by quarantine threshold",
                joining_ids: self.joining_ids(|entry| entry.was_blocked_at_claim),
            });
        }
        if self.live_count() >= MAX_LIVE_WORKERS {
            return Err(AdmissionRefusal {
                message: "global live-worker limit reached",
                joining_ids: self.joining_ids(|_| true),
            });
        }
        if spec.category == WorkerCategory::Dns {
            if self.category_live_count(WorkerCategory::Dns) >= DNS_WORKER_RESERVATION {
                return Err(AdmissionRefusal {
                    message: "DNS worker limit reached",
                    joining_ids: self.joining_ids(|entry| entry.category == WorkerCategory::Dns),
                });
            }
        } else if self.non_dns_live_count()
            >= MAX_LIVE_WORKERS.saturating_sub(DNS_WORKER_RESERVATION)
        {
            return Err(AdmissionRefusal {
                message: "ordinary worker limit reached; DNS slots are reserved",
                joining_ids: self.joining_ids(|entry| entry.category != WorkerCategory::Dns),
            });
        }
        Ok(())
    }

    fn record_panic(&mut self, record: PanicRecord) {
        self.panic_count = self.panic_count.saturating_add(1);
        if self.recent_panics.len() >= MAX_RECORDED_PANICS {
            self.recent_panics.pop_front();
        }
        self.recent_panics.push_back(record);
    }
}

struct SpawnFailure {
    error: RuntimeError,
    removed_entry: Option<Box<WorkerEntry>>,
}

pub(crate) struct WorkerGovernor {
    state: Mutex<GovernorState>,
    changed: Condvar,
    #[cfg(test)]
    fail_next_spawn: AtomicBool,
    #[cfg(test)]
    before_join_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    before_admission_wait_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl WorkerGovernor {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GovernorState::new()),
            changed: Condvar::new(),
            #[cfg(test)]
            fail_next_spawn: AtomicBool::new(false),
            #[cfg(test)]
            before_join_hook: Mutex::new(None),
            #[cfg(test)]
            before_admission_wait_hook: Mutex::new(None),
        })
    }

    pub(crate) fn global() -> Arc<Self> {
        Arc::clone(GLOBAL_GOVERNOR.get_or_init(Self::new))
    }

    fn lock(&self) -> MutexGuard<'_, GovernorState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn reserve(self: &Arc<Self>, spec: WorkerSpec) -> Result<WorkerLease, AdmissionRefusal> {
        let mut state = self.lock();
        let now = Instant::now();
        state.admit(spec, now)?;
        let id = state.next_id;
        state.next_id = state.next_id.saturating_add(1);
        state.pending.insert(id, spec);
        Ok(WorkerLease {
            governor: Arc::clone(self),
            id,
            spec,
            pending: true,
        })
    }

    fn spawn_with_lease<F>(
        self: &Arc<Self>,
        resources: Arc<RuntimeResources>,
        mut lease: WorkerLease,
        session_guard: Option<SessionWorkerGuard>,
        action: F,
    ) -> Result<WorkerHandle, SpawnFailure>
    where
        F: FnOnce(CancellationToken) + Send + 'static,
    {
        if !Arc::ptr_eq(&lease.governor, self) || !lease.pending {
            return Err(SpawnFailure {
                error: RuntimeError::internal(
                    "worker-governor",
                    "worker lease does not belong to this governor",
                ),
                removed_entry: None,
            });
        }
        let id = lease.id;
        let spec = lease.spec;
        let token = CancellationToken::default();
        let gate = Arc::new(StartGate::default());
        let mut failure_entry = None;
        let mut reservation_missing = false;
        {
            let mut state = self.lock();
            if state.pending.remove(&id).is_none() {
                reservation_missing = true;
            } else {
                lease.pending = false;
                state.entries.insert(
                    id,
                    WorkerEntry {
                        id,
                        owner: spec.host_id,
                        session: spec.session,
                        category: spec.category,
                        deadline: spec.deadline,
                        token: token.clone(),
                        state: WorkerState::Starting,
                        was_blocked_at_claim: false,
                        handle: None,
                        _resources: resources,
                        _lease: lease,
                        _session_guard: session_guard,
                    },
                );
                let worker_gate = Arc::clone(&gate);
                let worker_token = token.clone();
                let completion_governor = Arc::clone(self);
                let entry = state
                    .entries
                    .get_mut(&id)
                    .expect("inserted worker entry must exist");
                let spawn_result = {
                    #[cfg(test)]
                    let injected = self.fail_next_spawn.swap(false, Ordering::AcqRel);
                    #[cfg(not(test))]
                    let injected = false;
                    if injected {
                        Err(std::io::Error::other("injected worker spawn failure"))
                    } else {
                        thread::Builder::new()
                            .name(format!("prsocial-{}", spec.category.label()))
                            .spawn(move || {
                                struct FinishGuard {
                                    governor: Arc<WorkerGovernor>,
                                    id: WorkerId,
                                }
                                impl Drop for FinishGuard {
                                    fn drop(&mut self) {
                                        self.governor.mark_completed(self.id);
                                    }
                                }

                                worker_gate.wait();
                                let _finish = FinishGuard {
                                    governor: completion_governor,
                                    id,
                                };
                                action(worker_token);
                            })
                    }
                };
                match spawn_result {
                    Ok(handle) => {
                        entry.handle = Some(handle);
                        entry.state = WorkerState::Running;
                    }
                    Err(_) => {
                        failure_entry = state.entries.remove(&id).map(Box::new);
                    }
                }
            }
        }
        if reservation_missing {
            return Err(SpawnFailure {
                error: RuntimeError::internal(
                    "worker-governor",
                    "worker lease reservation is missing",
                ),
                removed_entry: None,
            });
        }
        if failure_entry.is_some() {
            self.changed.notify_all();
            return Err(SpawnFailure {
                error: RuntimeError::internal("worker-governor", "could not spawn worker thread"),
                removed_entry: failure_entry,
            });
        }
        gate.publish();
        self.changed.notify_all();
        Ok(WorkerHandle {
            governor: Arc::clone(self),
            id,
            token,
        })
    }

    fn mark_completed(&self, id: WorkerId) {
        {
            let mut state = self.lock();
            if let Some(entry) = state.entries.get_mut(&id) {
                if matches!(entry.state, WorkerState::Starting | WorkerState::Running) {
                    entry.state = WorkerState::Completed;
                }
            }
        }
        self.changed.notify_all();
    }

    fn reap_finished_global(self: &Arc<Self>, limit: usize) -> usize {
        let limit = limit.min(MAX_REAP_CLAIMS_PER_ATTEMPT);
        if limit == 0 {
            return 0;
        }
        let mut claims = Vec::with_capacity(limit);
        {
            let mut state = self.lock();
            for entry in state.entries.values_mut() {
                if claims.len() >= limit {
                    break;
                }
                if let Some(handle) = entry.take_claimable_handle() {
                    claims.push(JoinClaim::new(Arc::clone(self), entry.id, handle));
                }
            }
        }
        let count = claims.len();
        for claim in claims {
            claim.finish();
        }
        count
    }

    fn claim_entry(self: &Arc<Self>, state: &mut GovernorState, id: WorkerId) -> Option<JoinClaim> {
        let handle = state.entries.get_mut(&id)?.take_claimable_handle()?;
        Some(JoinClaim::new(Arc::clone(self), id, handle))
    }

    fn wait_for_removed(&self, ids: &[WorkerId]) {
        let mut state = self.lock();
        loop {
            if ids.iter().all(|id| !state.entries.contains_key(id)) {
                return;
            }
            let (guard, _) = self
                .changed
                .wait_timeout(state, COMPLETION_RECHECK_INTERVAL)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }

    pub(crate) fn cancel_host(&self, host_id: HostId) {
        self.cancel_matching(|entry| entry.owner == host_id);
    }

    pub(crate) fn cancel_session(&self, host_id: HostId, session: Option<SessionGeneration>) {
        self.cancel_matching(|entry| entry.owner == host_id && entry.session == session);
    }

    fn cancel_matching<F>(&self, matches: F)
    where
        F: Fn(&WorkerEntry) -> bool,
    {
        let tokens = {
            let state = self.lock();
            state
                .entries
                .values()
                .filter(|entry| matches(entry))
                .map(|entry| entry.token.clone())
                .collect::<Vec<_>>()
        };
        for token in tokens {
            token.request_cancel();
        }
        self.changed.notify_all();
    }

    fn join_ready_matching<F>(self: &Arc<Self>, matches: &F) -> usize
    where
        F: Fn(&WorkerEntry) -> bool,
    {
        let mut joined = 0usize;
        while joined < MAX_LIVE_WORKERS {
            let claim = {
                let mut state = self.lock();
                let Some(id) = state
                    .entries
                    .values()
                    .find(|entry| matches(entry) && entry.join_ready())
                    .map(|entry| entry.id)
                else {
                    break;
                };
                self.claim_entry(&mut state, id)
            };
            let Some(claim) = claim else {
                break;
            };
            claim.finish();
            joined = joined.saturating_add(1);
        }
        joined
    }

    fn join_matching_until<F>(self: &Arc<Self>, matches: F, deadline: Instant) -> bool
    where
        F: Fn(&WorkerEntry) -> bool,
    {
        loop {
            let _ = self.join_ready_matching(&matches);
            let mut state = self.lock();
            state.mark_overdue(Instant::now());
            if !state.entries.values().any(&matches) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                for entry in state.entries.values_mut() {
                    if matches(entry)
                        && matches!(entry.state, WorkerState::Starting | WorkerState::Running)
                    {
                        entry.state = WorkerState::Blocked;
                    }
                }
                drop(state);
                self.changed.notify_all();
                return false;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(COMPLETION_RECHECK_INTERVAL);
            let (guard, _) = self
                .changed
                .wait_timeout(state, wait)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            drop(guard);
        }
    }

    pub(crate) fn join_host_until(self: &Arc<Self>, host_id: HostId, deadline: Instant) -> bool {
        self.join_matching_until(|entry| entry.owner == host_id, deadline)
    }

    pub(crate) fn join_scope_until(
        self: &Arc<Self>,
        host_id: HostId,
        session: Option<SessionGeneration>,
        deadline: Instant,
    ) -> bool {
        self.join_matching_until(
            |entry| entry.owner == host_id && entry.session == session,
            deadline,
        )
    }

    #[cfg(test)]
    pub(crate) fn live_workers(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    pub(crate) fn live_admissions(&self) -> usize {
        self.lock().live_count()
    }

    #[cfg(test)]
    pub(crate) fn pending_reservations(&self) -> usize {
        self.lock().pending.len()
    }

    #[cfg(test)]
    pub(crate) fn blocked_workers(&self) -> usize {
        let mut state = self.lock();
        state.mark_overdue(Instant::now());
        state.blocked_count()
    }

    #[cfg(test)]
    pub(crate) fn host_workers(&self, host_id: HostId) -> usize {
        self.lock()
            .entries
            .values()
            .filter(|entry| entry.owner == host_id)
            .count()
    }

    #[cfg(test)]
    pub(crate) fn all_workers_joined(&self) -> bool {
        let state = self.lock();
        state.entries.is_empty() && state.pending.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn retained_handle_count(&self) -> usize {
        self.lock()
            .entries
            .values()
            .filter(|entry| entry.handle.is_some())
            .count()
    }

    #[cfg(test)]
    fn fail_next_spawn(&self) {
        self.fail_next_spawn.store(true, Ordering::Release);
    }

    #[cfg(test)]
    fn set_before_join_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_join_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_join_hook(&self) {
        let hook = self
            .before_join_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn set_before_admission_wait_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_admission_wait_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_admission_wait_hook(&self) {
        let hook = self
            .before_admission_wait_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn panic_count(&self) -> u64 {
        self.lock().panic_count
    }

    #[cfg(test)]
    fn recent_panics(&self) -> Vec<PanicRecord> {
        self.lock().recent_panics.iter().copied().collect()
    }

    #[cfg(test)]
    fn registry_lock_available(&self) -> bool {
        self.state.try_lock().is_ok()
    }
}

enum JoinClaimState {
    Holding(Option<JoinHandle<()>>),
    Joined { panicked: bool },
    Retired,
}

struct JoinClaim {
    governor: Arc<WorkerGovernor>,
    id: WorkerId,
    state: JoinClaimState,
}

impl JoinClaim {
    fn new(governor: Arc<WorkerGovernor>, id: WorkerId, handle: JoinHandle<()>) -> Self {
        Self {
            governor,
            id,
            state: JoinClaimState::Holding(Some(handle)),
        }
    }

    fn join_if_needed(&mut self) -> bool {
        let result = match &mut self.state {
            JoinClaimState::Holding(slot) => slot.take().map(|handle| handle.join()),
            JoinClaimState::Joined { panicked } => return *panicked,
            JoinClaimState::Retired => return false,
        };
        let panicked = match result {
            Some(Ok(())) => false,
            Some(Err(payload)) => {
                discard_panic_payload(payload);
                true
            }
            None => true,
        };
        self.state = JoinClaimState::Joined { panicked };
        panicked
    }

    fn finish(mut self) {
        let panicked = self.join_if_needed();
        self.retire_once(panicked);
    }

    fn retire_once(&mut self, panicked: bool) {
        if matches!(self.state, JoinClaimState::Retired) {
            return;
        }
        let removed = {
            let mut state = self.governor.lock();
            let removed = state.entries.remove(&self.id);
            if panicked {
                if let Some(entry) = removed.as_ref() {
                    state.record_panic(PanicRecord {
                        worker_id: entry.id,
                        host_id: entry.owner,
                        session: entry.session,
                        category: entry.category,
                    });
                }
            }
            removed
        };
        self.state = JoinClaimState::Retired;
        if let Some(entry) = removed {
            drop(entry);
            self.governor.changed.notify_all();
        }
    }
}

impl Drop for JoinClaim {
    fn drop(&mut self) {
        if matches!(self.state, JoinClaimState::Retired) {
            return;
        }
        let panicked = self.join_if_needed();
        self.retire_once(panicked);
    }
}

fn discard_panic_payload(payload: Box<dyn Any + Send>) {
    let _ = catch_unwind(AssertUnwindSafe(move || drop(payload)));
}

struct StartGate {
    published: Mutex<bool>,
    changed: Condvar,
}

impl Default for StartGate {
    fn default() -> Self {
        Self {
            published: Mutex::new(false),
            changed: Condvar::new(),
        }
    }
}

impl StartGate {
    fn wait(&self) {
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*published {
            published = self
                .changed
                .wait(published)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn publish(&self) {
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *published = true;
        self.changed.notify_all();
    }
}

pub(crate) struct WorkerLease {
    governor: Arc<WorkerGovernor>,
    id: WorkerId,
    spec: WorkerSpec,
    pending: bool,
}

impl Drop for WorkerLease {
    fn drop(&mut self) {
        if self.pending {
            let removed = {
                let mut state = self.governor.lock();
                state.pending.remove(&self.id).is_some()
            };
            if removed {
                self.governor.changed.notify_all();
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JoinStatus {
    Joined,
    NotFinished,
    Gone,
}

#[derive(Clone)]
pub(crate) struct WorkerHandle {
    governor: Arc<WorkerGovernor>,
    id: WorkerId,
    token: CancellationToken,
}

impl WorkerHandle {
    pub(crate) fn cancel(&self) {
        self.token.request_cancel();
    }

    #[cfg(test)]
    pub(crate) fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    #[cfg(test)]
    pub(crate) fn is_registered(&self) -> bool {
        self.governor.lock().entries.contains_key(&self.id)
    }

    pub(crate) fn mark_blocked(&self) {
        {
            let mut state = self.governor.lock();
            if let Some(entry) = state.entries.get_mut(&self.id) {
                if matches!(entry.state, WorkerState::Starting | WorkerState::Running) {
                    entry.state = WorkerState::Blocked;
                }
            }
        }
        self.governor.changed.notify_all();
    }

    pub(crate) fn try_join(&self) -> JoinStatus {
        let claim = {
            let mut state = self.governor.lock();
            match self.governor.claim_entry(&mut state, self.id) {
                Some(claim) => claim,
                None => {
                    return if state.entries.contains_key(&self.id) {
                        JoinStatus::NotFinished
                    } else {
                        JoinStatus::Gone
                    };
                }
            }
        };
        #[cfg(test)]
        self.governor.run_before_join_hook();
        claim.finish();
        JoinStatus::Joined
    }

    pub(crate) fn wait_until(&self, deadline: Instant) -> bool {
        let mut state = self.governor.lock();
        loop {
            let Some(entry) = state.entries.get(&self.id) else {
                return true;
            };
            if entry.join_ready() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(COMPLETION_RECHECK_INTERVAL);
            let (guard, _) = self
                .governor
                .changed
                .wait_timeout(state, wait)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }

    pub(crate) fn join_until(&self, deadline: Instant) -> JoinStatus {
        loop {
            match self.try_join() {
                JoinStatus::Joined | JoinStatus::Gone => return JoinStatus::Joined,
                JoinStatus::NotFinished => {
                    if !self.wait_until(deadline) {
                        return JoinStatus::NotFinished;
                    }
                }
            }
        }
    }
}

struct CdpSlot {
    resources: Weak<RuntimeResources>,
}

impl CdpSlot {
    fn acquire_locked(resources: &Arc<RuntimeResources>) -> Result<Self, RuntimeError> {
        if resources.try_acquire_cdp_locked() {
            Ok(Self {
                resources: Arc::downgrade(resources),
            })
        } else if resources.is_closed() {
            Err(RuntimeError::internal(
                "runtime-resources",
                "RuntimeHost is closed",
            ))
        } else {
            Err(RuntimeError::internal(
                "runtime-resources",
                "CDP reservation limit reached for RuntimeHost",
            ))
        }
    }
}

impl Drop for CdpSlot {
    fn drop(&mut self) {
        if let Some(resources) = self.resources.upgrade() {
            resources.release_cdp();
        }
    }
}

pub(crate) struct SessionPermit {
    resources: Arc<RuntimeResources>,
    generation: SessionGeneration,
    proxy_lease: Option<WorkerLease>,
    browser_lease: Option<WorkerLease>,
}

impl SessionPermit {
    pub(crate) fn acquire(resources: &Arc<RuntimeResources>) -> Result<Self, RuntimeError> {
        let _ = resources.reap_finished_workers();
        let generation = resources.register_session_with_cdp()?;
        let proxy_lease = match resources.reserve_worker_lease_inner(
            WorkerCategory::ProxyAccept,
            Some(generation),
            None,
            false,
        ) {
            Ok(lease) => lease,
            Err(error) => {
                resources.close_session(generation);
                return Err(error);
            }
        };
        let browser_lease = match resources.reserve_worker_lease_inner(
            WorkerCategory::Browser,
            Some(generation),
            None,
            false,
        ) {
            Ok(lease) => lease,
            Err(error) => {
                drop(proxy_lease);
                resources.close_session(generation);
                return Err(error);
            }
        };
        Ok(Self {
            resources: Arc::clone(resources),
            generation,
            proxy_lease: Some(proxy_lease),
            browser_lease: Some(browser_lease),
        })
    }

    pub(crate) fn generation(&self) -> SessionGeneration {
        self.generation
    }

    pub(crate) fn resources(&self) -> &Arc<RuntimeResources> {
        &self.resources
    }

    pub(crate) fn take_proxy_lease(&mut self) -> Option<WorkerLease> {
        self.proxy_lease.take()
    }

    pub(crate) fn take_browser_lease(&mut self) -> Option<WorkerLease> {
        self.browser_lease.take()
    }
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        self.resources.close_session(self.generation);
    }
}

struct SessionState {
    active: bool,
    workers: usize,
    _cdp_slot: Option<CdpSlot>,
}

struct SessionWorkerGuard {
    resources: Arc<RuntimeResources>,
    generation: SessionGeneration,
}

impl Drop for SessionWorkerGuard {
    fn drop(&mut self) {
        self.resources.release_session_worker(self.generation);
    }
}

enum LeaseAdmissionError {
    Terminal(RuntimeError),
    Retry(AdmissionRefusal),
}

pub(crate) struct RuntimeResources {
    governor: Arc<WorkerGovernor>,
    host_id: HostId,
    closed: AtomicBool,
    admission_gate: RwLock<()>,
    cdp_reservations: AtomicUsize,
    proxy_connections: AtomicUsize,
    sessions: Mutex<HashMap<SessionGeneration, SessionState>>,
}

impl RuntimeResources {
    pub(crate) fn new() -> Arc<Self> {
        Self::with_governor(WorkerGovernor::global())
    }

    fn with_governor(governor: Arc<WorkerGovernor>) -> Arc<Self> {
        Arc::new(Self {
            governor,
            host_id: HostId::next(),
            closed: AtomicBool::new(false),
            admission_gate: RwLock::new(()),
            cdp_reservations: AtomicUsize::new(0),
            proxy_connections: AtomicUsize::new(0),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    #[cfg(test)]
    pub(crate) fn isolated() -> Arc<Self> {
        Self::with_governor(WorkerGovernor::new())
    }

    #[cfg(test)]
    pub(crate) fn governor(&self) -> &Arc<WorkerGovernor> {
        &self.governor
    }

    #[cfg(test)]
    pub(crate) fn host_id(&self) -> HostId {
        self.host_id
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn close_admission(&self) {
        let _gate = self
            .admission_gate
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.closed.store(true, Ordering::Release);
    }

    fn admission_read(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.admission_gate
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_sessions(&self) -> MutexGuard<'_, HashMap<SessionGeneration, SessionState>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    fn register_session(&self, generation: SessionGeneration) -> Result<(), RuntimeError> {
        let _gate = self.admission_read();
        if self.is_closed() {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "RuntimeHost is closed",
            ));
        }
        let mut sessions = self.lock_sessions();
        if sessions.contains_key(&generation) {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "session generation is already active",
            ));
        }
        sessions.insert(
            generation,
            SessionState {
                active: true,
                workers: 0,
                _cdp_slot: None,
            },
        );
        Ok(())
    }

    fn register_session_with_cdp(self: &Arc<Self>) -> Result<SessionGeneration, RuntimeError> {
        let _gate = self.admission_read();
        if self.is_closed() {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "RuntimeHost is closed",
            ));
        }
        let cdp_slot = CdpSlot::acquire_locked(self)?;
        let generation = SessionGeneration::next();
        let mut sessions = self.lock_sessions();
        if sessions.contains_key(&generation) {
            drop(sessions);
            drop(cdp_slot);
            return Err(RuntimeError::internal(
                "runtime-resources",
                "session generation is already active",
            ));
        }
        sessions.insert(
            generation,
            SessionState {
                active: true,
                workers: 0,
                _cdp_slot: Some(cdp_slot),
            },
        );
        Ok(generation)
    }

    fn register_session_worker(
        self: &Arc<Self>,
        generation: SessionGeneration,
    ) -> Result<SessionWorkerGuard, RuntimeError> {
        let mut sessions = self.lock_sessions();
        let Some(state) = sessions.get_mut(&generation) else {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "session generation is stale",
            ));
        };
        if !state.active {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "session generation is stale",
            ));
        }
        state.workers = state.workers.saturating_add(1);
        Ok(SessionWorkerGuard {
            resources: Arc::clone(self),
            generation,
        })
    }

    fn release_session_worker(&self, generation: SessionGeneration) {
        let removed_state = {
            let mut sessions = self.lock_sessions();
            let remove = if let Some(state) = sessions.get_mut(&generation) {
                state.workers = state.workers.saturating_sub(1);
                !state.active && state.workers == 0
            } else {
                false
            };
            if remove {
                sessions.remove(&generation)
            } else {
                None
            }
        };
        drop(removed_state);
    }

    fn session_is_active(&self, generation: SessionGeneration) -> bool {
        self.lock_sessions()
            .get(&generation)
            .is_some_and(|state| state.active)
    }

    pub(crate) fn close_session(&self, generation: SessionGeneration) {
        let removed_state = {
            let _gate = self
                .admission_gate
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut sessions = self.lock_sessions();
            let remove = if let Some(state) = sessions.get_mut(&generation) {
                state.active = false;
                state.workers == 0
            } else {
                false
            };
            if remove {
                sessions.remove(&generation)
            } else {
                None
            }
        };
        drop(removed_state);
        self.governor.cancel_session(self.host_id, Some(generation));
    }

    pub(crate) fn cancel_session_workers(&self, session: Option<SessionGeneration>) {
        if let Some(generation) = session {
            self.close_session(generation);
        } else {
            self.governor.cancel_session(self.host_id, None);
        }
    }

    pub(crate) fn join_session_until(
        &self,
        session: Option<SessionGeneration>,
        deadline: Instant,
    ) -> bool {
        self.governor
            .join_scope_until(self.host_id, session, deadline)
    }

    fn reserve_locked(
        &self,
        category: WorkerCategory,
        session: Option<SessionGeneration>,
        deadline: Option<Instant>,
    ) -> Result<WorkerLease, LeaseAdmissionError> {
        if self.is_closed() {
            return Err(LeaseAdmissionError::Terminal(RuntimeError::internal(
                "runtime-resources",
                "RuntimeHost is closed",
            )));
        }
        if let Some(generation) = session {
            if !self.session_is_active(generation) {
                return Err(LeaseAdmissionError::Terminal(RuntimeError::internal(
                    "runtime-resources",
                    "session generation is stale",
                )));
            }
        }
        self.governor
            .reserve(WorkerSpec {
                host_id: self.host_id,
                session,
                category,
                deadline,
            })
            .map_err(LeaseAdmissionError::Retry)
    }

    fn reserve_worker_lease(
        &self,
        category: WorkerCategory,
        session: Option<SessionGeneration>,
        deadline: Option<Instant>,
    ) -> Result<WorkerLease, RuntimeError> {
        self.reserve_worker_lease_inner(category, session, deadline, true)
    }

    fn reserve_worker_lease_inner(
        &self,
        category: WorkerCategory,
        session: Option<SessionGeneration>,
        deadline: Option<Instant>,
        reap_before: bool,
    ) -> Result<WorkerLease, RuntimeError> {
        if reap_before {
            let _ = self.reap_finished_workers();
        }
        let mut retries = 0usize;
        loop {
            let refusal = {
                let _gate = self.admission_read();
                match self.reserve_locked(category, session, deadline) {
                    Ok(lease) => return Ok(lease),
                    Err(LeaseAdmissionError::Terminal(error)) => return Err(error),
                    Err(LeaseAdmissionError::Retry(refusal)) => refusal,
                }
            };
            if refusal.joining_ids.is_empty() || retries >= MAX_ADMISSION_RETRIES {
                return Err(RuntimeError::internal("worker-governor", refusal.message));
            }
            #[cfg(test)]
            self.governor.run_before_admission_wait_hook();
            self.governor.wait_for_removed(&refusal.joining_ids);
            retries = retries.saturating_add(1);
        }
    }

    pub(crate) fn spawn_worker<F>(
        self: &Arc<Self>,
        category: WorkerCategory,
        session: Option<SessionGeneration>,
        deadline: Option<Instant>,
        action: F,
    ) -> Result<WorkerHandle, RuntimeError>
    where
        F: FnOnce(CancellationToken) + Send + 'static,
    {
        let lease = self.reserve_worker_lease(category, session, deadline)?;
        self.spawn_worker_with_lease_inner(lease, action)
    }

    pub(crate) fn spawn_worker_with_lease<F>(
        self: &Arc<Self>,
        lease: WorkerLease,
        action: F,
    ) -> Result<WorkerHandle, RuntimeError>
    where
        F: FnOnce(CancellationToken) + Send + 'static,
    {
        let _ = self.reap_finished_workers();
        self.spawn_worker_with_lease_inner(lease, action)
    }

    fn spawn_worker_with_lease_inner<F>(
        self: &Arc<Self>,
        lease: WorkerLease,
        action: F,
    ) -> Result<WorkerHandle, RuntimeError>
    where
        F: FnOnce(CancellationToken) + Send + 'static,
    {
        if lease.spec.host_id != self.host_id {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "worker lease belongs to another RuntimeHost",
            ));
        }
        if !Arc::ptr_eq(&lease.governor, &self.governor) || !lease.pending {
            return Err(RuntimeError::internal(
                "runtime-resources",
                "worker lease is not a pending reservation for this RuntimeHost",
            ));
        }
        let mut lease = Some(lease);
        let outcome: Result<WorkerHandle, (RuntimeError, Option<Box<WorkerEntry>>)> = {
            let _gate = self.admission_read();
            if self.is_closed() {
                Err((
                    RuntimeError::internal("runtime-resources", "RuntimeHost is closed"),
                    None,
                ))
            } else {
                let lease_owned = lease.take().expect("pending lease must be present");
                let guard_result = match lease_owned.spec.session {
                    Some(generation) => self.register_session_worker(generation).map(Some),
                    None => Ok(None),
                };
                match guard_result {
                    Ok(guard) => {
                        match self.governor.spawn_with_lease(
                            Arc::clone(self),
                            lease_owned,
                            guard,
                            action,
                        ) {
                            Ok(handle) => Ok(handle),
                            Err(failure) => Err((failure.error, failure.removed_entry)),
                        }
                    }
                    Err(error) => {
                        lease = Some(lease_owned);
                        Err((error, None))
                    }
                }
            }
        };
        match outcome {
            Ok(handle) => Ok(handle),
            Err((error, removed_entry)) => {
                drop(removed_entry);
                drop(lease);
                Err(error)
            }
        }
    }

    fn try_acquire_cdp_locked(&self) -> bool {
        if self.is_closed() {
            return false;
        }
        let mut current = self.cdp_reservations.load(Ordering::Acquire);
        loop {
            if current >= MAX_CDP_RESERVATIONS_PER_HOST {
                return false;
            }
            match self.cdp_reservations.compare_exchange(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if self.is_closed() {
                        self.release_cdp();
                        return false;
                    }
                    return true;
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn release_cdp(&self) {
        self.cdp_reservations.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn try_acquire_proxy_connection(&self) -> bool {
        let _gate = self.admission_read();
        if self.is_closed() {
            return false;
        }
        let mut current = self.proxy_connections.load(Ordering::Acquire);
        loop {
            if current >= MAX_PROXY_CONNECTIONS_PER_HOST {
                return false;
            }
            match self.proxy_connections.compare_exchange(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if self.is_closed() {
                        self.release_proxy_connection();
                        return false;
                    }
                    return true;
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn release_proxy_connection(&self) {
        self.proxy_connections.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn reap_finished_workers(&self) -> usize {
        self.governor
            .reap_finished_global(MAX_REAP_CLAIMS_PER_ATTEMPT)
    }

    pub(crate) fn cancel_host_workers(&self) {
        self.governor.cancel_host(self.host_id);
    }

    pub(crate) fn join_host_workers_until(&self, deadline: Instant) -> bool {
        self.governor.join_host_until(self.host_id, deadline)
    }

    #[cfg(test)]
    pub(crate) fn shutdown_for(&self, grace: Duration) -> bool {
        self.close_admission();
        self.cancel_host_workers();
        self.join_host_workers_until(Instant::now() + grace)
    }

    #[cfg(test)]
    pub(crate) fn cdp_reservation_count(&self) -> usize {
        self.cdp_reservations.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn proxy_connection_count(&self) -> usize {
        self.proxy_connections.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::mpsc;
    use std::time::Duration;

    fn active_test_session(resources: &RuntimeResources) -> SessionGeneration {
        let generation = SessionGeneration::next();
        resources.register_session(generation).unwrap();
        generation
    }

    fn spawn_blocked(
        resources: &Arc<RuntimeResources>,
        category: WorkerCategory,
        session: Option<SessionGeneration>,
    ) -> (WorkerHandle, mpsc::Sender<()>) {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = resources
            .spawn_worker(category, session, None, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        (handle, release_tx)
    }

    fn spawn_finished_worker(
        resources: &Arc<RuntimeResources>,
        category: WorkerCategory,
        session: Option<SessionGeneration>,
    ) -> WorkerHandle {
        let (handle, release) = spawn_blocked(resources, category, session);
        let _ = release.send(());
        assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        handle
    }

    fn claim_worker(governor: &Arc<WorkerGovernor>, id: WorkerId) -> JoinClaim {
        let mut state = governor.lock();
        governor
            .claim_entry(&mut state, id)
            .expect("finished worker must be claimable")
    }

    #[test]
    fn admits_thirty_two_and_refuses_thirty_third() {
        let resources = RuntimeResources::isolated();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (started_tx, started_rx) = mpsc::channel();
        let mut handles = Vec::new();
        let categories = (0..MAX_LIVE_WORKERS).map(|index| {
            if index < MAX_LIVE_WORKERS - DNS_WORKER_RESERVATION {
                WorkerCategory::Other
            } else {
                WorkerCategory::Dns
            }
        });
        for category in categories {
            let started_tx = started_tx.clone();
            let gate = Arc::clone(&gate);
            let handle = resources
                .spawn_worker(category, None, None, move |_| {
                    let _ = started_tx.send(());
                    let mut released = gate.0.lock().unwrap();
                    while !*released {
                        released = gate.1.wait(released).unwrap();
                    }
                })
                .unwrap();
            handles.push(handle);
        }
        for _ in 0..MAX_LIVE_WORKERS {
            started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let governor = resources.governor();
        assert_eq!(governor.live_workers(), MAX_LIVE_WORKERS);
        assert_eq!(governor.live_admissions(), MAX_LIVE_WORKERS);
        assert_eq!(governor.retained_handle_count(), MAX_LIVE_WORKERS);
        assert_eq!(governor.pending_reservations(), 0);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        assert_eq!(governor.live_workers(), MAX_LIVE_WORKERS);
        assert_eq!(governor.pending_reservations(), 0);
        {
            let mut released = gate.0.lock().unwrap();
            *released = true;
            gate.1.notify_all();
        }
        for handle in handles {
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn dns_worker_limit_is_two() {
        let resources = RuntimeResources::isolated();
        let (first, first_release) = spawn_blocked(&resources, WorkerCategory::Dns, None);
        let (second, second_release) = spawn_blocked(&resources, WorkerCategory::Dns, None);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Dns, None, None, |_| {})
                .is_err()
        );
        assert_eq!(resources.governor().pending_reservations(), 0);
        let _ = first_release.send(());
        let _ = second_release.send(());
        assert_eq!(
            first.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert_eq!(
            second.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn ordinary_workers_cannot_consume_reserved_dns_slots() {
        let resources = RuntimeResources::isolated();
        let mut workers = Vec::new();
        for _ in 0..(MAX_LIVE_WORKERS - DNS_WORKER_RESERVATION) {
            workers.push(spawn_blocked(&resources, WorkerCategory::Other, None));
        }
        assert_eq!(resources.governor().live_workers(), 30);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        for _ in 0..DNS_WORKER_RESERVATION {
            workers.push(spawn_blocked(&resources, WorkerCategory::Dns, None));
        }
        assert_eq!(resources.governor().live_workers(), MAX_LIVE_WORKERS);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Dns, None, None, |_| {})
                .is_err()
        );
        for (handle, release) in workers {
            let _ = release.send(());
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn eight_blocked_workers_stop_admission() {
        let resources = RuntimeResources::isolated();
        let mut workers = Vec::new();
        for _ in 0..QUARANTINE_THRESHOLD {
            let (handle, release) = spawn_blocked(&resources, WorkerCategory::Other, None);
            handle.mark_blocked();
            workers.push((handle, release));
        }
        assert_eq!(resources.governor().blocked_workers(), QUARANTINE_THRESHOLD);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        for (handle, release) in workers {
            let _ = release.send(());
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(resources.governor().all_workers_joined());
        assert_eq!(resources.governor().blocked_workers(), 0);
    }

    #[test]
    fn nine_already_admitted_blocked_workers_retain_all_handles() {
        let resources = RuntimeResources::isolated();
        let mut leases = Vec::new();
        for _ in 0..9 {
            leases.push(
                resources
                    .reserve_worker_lease(WorkerCategory::Other, None, None)
                    .unwrap(),
            );
        }
        assert_eq!(resources.governor().pending_reservations(), 9);
        let mut workers = Vec::new();
        for lease in leases {
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            let handle = resources
                .spawn_worker_with_lease(lease, move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                })
                .unwrap();
            started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            handle.mark_blocked();
            workers.push((handle, release_tx));
        }
        let governor = resources.governor();
        assert_eq!(governor.live_workers(), 9);
        assert_eq!(governor.live_admissions(), 9);
        assert_eq!(governor.blocked_workers(), 9);
        assert_eq!(governor.retained_handle_count(), 9);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        for (handle, release) in workers {
            assert!(handle.is_registered());
            let _ = release.send(());
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn quarantine_accounting_releases_after_join() {
        let resources = RuntimeResources::isolated();
        let mut workers = Vec::new();
        for _ in 0..QUARANTINE_THRESHOLD {
            let (handle, release) = spawn_blocked(&resources, WorkerCategory::Other, None);
            handle.mark_blocked();
            workers.push((handle, release));
        }
        let governor = resources.governor();
        assert_eq!(governor.live_admissions(), QUARANTINE_THRESHOLD);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        assert_eq!(governor.live_admissions(), QUARANTINE_THRESHOLD);
        assert_eq!(governor.pending_reservations(), 0);

        let (first, release) = workers.remove(0);
        let _ = release.send(());
        assert_eq!(
            first.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert_eq!(governor.blocked_workers(), QUARANTINE_THRESHOLD - 1);
        assert_eq!(governor.live_admissions(), QUARANTINE_THRESHOLD - 1);

        let (replacement, replacement_release) =
            spawn_blocked(&resources, WorkerCategory::Other, None);
        assert_eq!(governor.live_admissions(), QUARANTINE_THRESHOLD);
        let _ = replacement_release.send(());
        assert_eq!(
            replacement.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        for (handle, release) in workers {
            let _ = release.send(());
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn lease_is_released_only_after_join() {
        let resources = RuntimeResources::isolated();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = resources
            .spawn_worker(WorkerCategory::Other, None, None, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let _ = release_tx.send(());
        assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        let governor = resources.governor();
        assert_eq!(governor.live_workers(), 1);
        assert_eq!(governor.live_admissions(), 1);
        assert_eq!(governor.retained_handle_count(), 1);
        assert_eq!(handle.try_join(), JoinStatus::Joined);
        assert_eq!(governor.live_workers(), 0);
        assert_eq!(governor.live_admissions(), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn join_runs_without_holding_registry_lock() {
        let resources = RuntimeResources::isolated();
        let governor = Arc::clone(resources.governor());
        let (available_tx, available_rx) = mpsc::channel();
        let hook_governor = Arc::clone(&governor);
        governor.set_before_join_hook(move || {
            let _ = available_tx.send(hook_governor.registry_lock_available());
        });
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = resources
            .spawn_worker(WorkerCategory::Other, None, None, move |_| {
                let _ = release_rx.recv();
            })
            .unwrap();
        let _ = release_tx.send(());
        assert_eq!(
            handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(
            available_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("join hook must run")
        );
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn spawn_failure_releases_reservation() {
        let resources = RuntimeResources::isolated();
        resources.governor().fail_next_spawn();
        let result = resources.spawn_worker(WorkerCategory::Other, None, None, |_| {});
        assert!(result.is_err());
        let governor = resources.governor();
        assert_eq!(governor.pending_reservations(), 0);
        assert_eq!(governor.live_workers(), 0);
        assert_eq!(governor.live_admissions(), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn host_shutdown_cancels_only_its_workers() {
        let governor = WorkerGovernor::new();
        let first = RuntimeResources::with_governor(Arc::clone(&governor));
        let second = RuntimeResources::with_governor(Arc::clone(&governor));
        let (first_started_tx, first_started_rx) = mpsc::channel();
        let first_handle = first
            .spawn_worker(WorkerCategory::Other, None, None, move |token| {
                let _ = first_started_tx.send(());
                while !token.is_cancelled() {
                    thread::yield_now();
                }
            })
            .unwrap();
        let (second_started_tx, second_started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let second_handle = second
            .spawn_worker(WorkerCategory::Other, None, None, move |_| {
                let _ = second_started_tx.send(());
                let _ = release_rx.recv();
            })
            .unwrap();
        first_started_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        second_started_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(first.shutdown_for(Duration::from_secs(1)));
        assert_eq!(governor.host_workers(first.host_id()), 0);
        assert_eq!(governor.host_workers(second.host_id()), 1);
        assert!(!second.is_closed());
        assert!(!second_handle.token().is_cancelled());
        assert!(
            first_handle.join_until(Instant::now() + Duration::from_secs(1)) == JoinStatus::Joined
        );
        let _ = release_tx.send(());
        assert_eq!(
            second_handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert_eq!(governor.host_workers(second.host_id()), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn unfinished_worker_ownership_survives_resources_drop() {
        let resources = RuntimeResources::isolated();
        let governor = Arc::clone(resources.governor());
        let host_id = resources.host_id();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = resources
            .spawn_worker(WorkerCategory::Other, None, None, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let weak = Arc::downgrade(&resources);
        let started = Instant::now();
        assert!(!resources.shutdown_for(Duration::from_millis(30)));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(governor.host_workers(host_id), 1);
        assert_eq!(governor.blocked_workers(), 1);
        assert!(handle.is_registered());
        assert!(governor.retained_handle_count() == 1);
        drop(resources);
        assert!(weak.upgrade().is_some());
        let _ = release_tx.send(());
        assert_eq!(
            handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(weak.upgrade().is_none());
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn session_permit_reserves_and_refuses_over_limit() {
        let resources = RuntimeResources::isolated();
        let mut permits = Vec::new();
        for _ in 0..MAX_CDP_RESERVATIONS_PER_HOST {
            permits.push(SessionPermit::acquire(&resources).unwrap());
        }
        assert_eq!(
            resources.cdp_reservation_count(),
            MAX_CDP_RESERVATIONS_PER_HOST
        );
        assert_eq!(resources.governor().pending_reservations(), 8);
        assert!(SessionPermit::acquire(&resources).is_err());
        assert_eq!(
            resources.cdp_reservation_count(),
            MAX_CDP_RESERVATIONS_PER_HOST
        );
        assert_eq!(resources.governor().pending_reservations(), 8);
        drop(permits.pop().unwrap());
        assert_eq!(
            resources.cdp_reservation_count(),
            MAX_CDP_RESERVATIONS_PER_HOST - 1
        );
        assert_eq!(resources.governor().pending_reservations(), 6);
        permits.push(SessionPermit::acquire(&resources).unwrap());
        drop(permits);
        assert_eq!(resources.cdp_reservation_count(), 0);
        assert_eq!(resources.governor().pending_reservations(), 0);
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn closed_host_and_stale_session_refuse_admission() {
        let resources = RuntimeResources::isolated();
        let mut permit = SessionPermit::acquire(&resources).unwrap();
        let stale_generation = permit.generation();
        assert!(resources.session_is_active(stale_generation));
        let stale_lease = permit.take_proxy_lease().unwrap();
        drop(permit);
        assert!(!resources.session_is_active(stale_generation));
        assert!(
            resources
                .spawn_worker_with_lease(stale_lease, |_| {})
                .is_err()
        );
        assert_eq!(resources.governor().pending_reservations(), 0);
        let fresh = SessionPermit::acquire(&resources).unwrap();
        assert_ne!(fresh.generation(), stale_generation);
        drop(fresh);

        resources.close_admission();
        assert!(SessionPermit::acquire(&resources).is_err());
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        assert_eq!(resources.cdp_reservation_count(), 0);
        assert_eq!(resources.governor().pending_reservations(), 0);
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn repeated_cancellation_is_idempotent_without_leaks() {
        let resources = RuntimeResources::isolated();
        let (started_tx, started_rx) = mpsc::channel();
        let handle = resources
            .spawn_worker(WorkerCategory::Other, None, None, move |token| {
                let _ = started_tx.send(());
                while !token.is_cancelled() {
                    thread::yield_now();
                }
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..100 {
            handle.cancel();
        }
        assert_eq!(
            handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        for _ in 0..100 {
            handle.cancel();
        }
        assert_eq!(handle.try_join(), JoinStatus::Gone);
        assert_eq!(resources.governor().live_workers(), 0);
        assert_eq!(resources.governor().live_admissions(), 0);
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn overdue_workers_are_detected_and_quarantined() {
        let resources = RuntimeResources::isolated();
        let expired = Some(Instant::now() - Duration::from_millis(1));
        let mut workers = Vec::new();
        for _ in 0..QUARANTINE_THRESHOLD {
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            let handle = resources
                .spawn_worker(WorkerCategory::Other, None, expired, move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                })
                .unwrap();
            started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            workers.push((handle, release_tx));
        }
        assert_eq!(resources.governor().blocked_workers(), QUARANTINE_THRESHOLD);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                .is_err()
        );
        for (handle, release) in workers {
            let _ = release.send(());
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn proxy_connection_cap_is_twenty_four_per_host() {
        let resources = RuntimeResources::isolated();
        for _ in 0..MAX_PROXY_CONNECTIONS_PER_HOST {
            assert!(resources.try_acquire_proxy_connection());
        }
        assert!(!resources.try_acquire_proxy_connection());
        assert_eq!(
            resources.proxy_connection_count(),
            MAX_PROXY_CONNECTIONS_PER_HOST
        );
        resources.release_proxy_connection();
        assert!(resources.try_acquire_proxy_connection());
        for _ in 0..MAX_PROXY_CONNECTIONS_PER_HOST {
            resources.release_proxy_connection();
        }
        assert_eq!(resources.proxy_connection_count(), 0);
    }

    #[test]
    fn dropping_worker_handle_keeps_registry_handle_and_lease_until_join() {
        let resources = RuntimeResources::isolated();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let worker = resources
            .spawn_worker(WorkerCategory::Other, None, None, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(worker);
        let governor = resources.governor();
        assert_eq!(governor.live_workers(), 1);
        assert_eq!(governor.live_admissions(), 1);
        assert_eq!(governor.retained_handle_count(), 1);
        let _ = release_tx.send(());
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut reaped = 0;
        while Instant::now() < deadline {
            reaped = resources.reap_finished_workers();
            if reaped > 0 {
                break;
            }
            thread::yield_now();
        }
        assert_eq!(reaped, 1);
        assert_eq!(governor.live_workers(), 0);
        assert_eq!(governor.live_admissions(), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn session_permit_refuses_launch_when_worker_admission_is_stopped() {
        let resources = RuntimeResources::isolated();
        let mut workers = Vec::new();
        for _ in 0..QUARANTINE_THRESHOLD {
            let (handle, release) = spawn_blocked(&resources, WorkerCategory::Other, None);
            handle.mark_blocked();
            workers.push((handle, release));
        }
        assert!(SessionPermit::acquire(&resources).is_err());
        assert_eq!(resources.cdp_reservation_count(), 0);
        assert_eq!(resources.governor().pending_reservations(), 0);
        for (handle, release) in workers {
            let _ = release.send(());
            assert_eq!(
                handle.join_until(Instant::now() + Duration::from_secs(2)),
                JoinStatus::Joined
            );
        }
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn worker_cancellation_scope_is_per_session_and_barrier_safe() {
        let resources = RuntimeResources::isolated();
        let session = active_test_session(&resources);
        let barrier = Arc::new(Barrier::new(2));
        let worker_barrier = Arc::clone(&barrier);
        let handle = resources
            .spawn_worker(WorkerCategory::Browser, Some(session), None, move |token| {
                worker_barrier.wait();
                while !token.is_cancelled() {
                    thread::yield_now();
                }
            })
            .unwrap();
        barrier.wait();
        resources.close_session(session);
        assert_eq!(
            handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn global_reaping_runs_before_every_admission_path() {
        let governor = WorkerGovernor::new();
        let draining = RuntimeResources::with_governor(Arc::clone(&governor));
        let admitting = RuntimeResources::with_governor(Arc::clone(&governor));

        let finished = spawn_finished_worker(&draining, WorkerCategory::Other, None);
        let lease = admitting
            .reserve_worker_lease(WorkerCategory::Other, None, None)
            .unwrap();
        assert_eq!(governor.host_workers(draining.host_id()), 0);
        assert_eq!(finished.try_join(), JoinStatus::Gone);
        drop(lease);

        let finished = spawn_finished_worker(&draining, WorkerCategory::Other, None);
        let spawned = admitting
            .spawn_worker(WorkerCategory::Other, None, None, |_| {})
            .unwrap();
        assert_eq!(governor.host_workers(draining.host_id()), 0);
        assert_eq!(finished.try_join(), JoinStatus::Gone);
        assert_eq!(
            spawned.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );

        let lease = admitting
            .reserve_worker_lease(WorkerCategory::Other, None, None)
            .unwrap();
        let finished = spawn_finished_worker(&draining, WorkerCategory::Other, None);
        let spawned = admitting.spawn_worker_with_lease(lease, |_| {}).unwrap();
        assert_eq!(governor.host_workers(draining.host_id()), 0);
        assert_eq!(finished.try_join(), JoinStatus::Gone);
        assert_eq!(
            spawned.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn session_permit_acquires_reap_globally_before_admission() {
        let governor = WorkerGovernor::new();
        let draining = RuntimeResources::with_governor(Arc::clone(&governor));
        let admitting = RuntimeResources::with_governor(Arc::clone(&governor));
        let finished = spawn_finished_worker(&draining, WorkerCategory::Other, None);
        let permit = SessionPermit::acquire(&admitting).unwrap();
        assert_eq!(governor.host_workers(draining.host_id()), 0);
        assert_eq!(finished.try_join(), JoinStatus::Gone);
        drop(permit);
        assert_eq!(admitting.cdp_reservation_count(), 0);
        assert_eq!(governor.pending_reservations(), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn admission_waits_only_for_relevant_joining_workers() {
        let resources = RuntimeResources::isolated();
        let governor = Arc::clone(resources.governor());
        let (dns_finished, dns_finished_release) =
            spawn_blocked(&resources, WorkerCategory::Dns, None);
        let (ordinary_finished, ordinary_finished_release) =
            spawn_blocked(&resources, WorkerCategory::Other, None);
        let (dns_running, dns_release) = spawn_blocked(&resources, WorkerCategory::Dns, None);
        let _ = dns_finished_release.send(());
        let _ = ordinary_finished_release.send(());
        assert!(dns_finished.wait_until(Instant::now() + Duration::from_secs(2)));
        assert!(ordinary_finished.wait_until(Instant::now() + Duration::from_secs(2)));
        let dns_claim = claim_worker(&governor, dns_finished.id);
        let ordinary_claim = claim_worker(&governor, ordinary_finished.id);

        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel::<()>();
        let hook_governor = Arc::clone(&governor);
        governor.set_before_admission_wait_hook(move || {
            assert!(hook_governor.registry_lock_available());
            let _ = waiting_tx.send(());
            let _ = proceed_rx.recv();
        });
        let admitting = Arc::clone(&resources);
        let admission =
            thread::spawn(move || admitting.reserve_worker_lease(WorkerCategory::Dns, None, None));
        waiting_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("DNS admission must wait for the relevant joining DNS worker");
        drop(dns_claim);
        let _ = proceed_tx.send(());
        let lease = admission.join().unwrap().unwrap();
        assert!(governor.lock().entries.contains_key(&ordinary_finished.id));
        drop(ordinary_claim);
        drop(lease);
        let _ = dns_release.send(());
        assert_eq!(
            dns_running.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn concurrent_admission_and_reaping_do_not_double_claim() {
        let resources = RuntimeResources::isolated();
        let mut workers = Vec::new();
        for _ in 0..12 {
            workers.push(spawn_blocked(&resources, WorkerCategory::Other, None));
        }
        for (_, release) in workers.iter() {
            let _ = release.send(());
        }
        for (handle, _) in workers.iter() {
            assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        }
        let finished = workers
            .into_iter()
            .map(|(handle, _)| handle)
            .collect::<Vec<_>>();
        let barrier = Arc::new(Barrier::new(4));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let admitting = Arc::clone(&resources);
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                barrier.wait();
                let handle = admitting
                    .spawn_worker(WorkerCategory::Other, None, None, |_| {})
                    .unwrap();
                assert_eq!(
                    handle.join_until(Instant::now() + Duration::from_secs(2)),
                    JoinStatus::Joined
                );
            }));
        }
        let reaping = Arc::clone(&resources);
        let reaper_barrier = Arc::clone(&barrier);
        let reaper = thread::spawn(move || {
            reaper_barrier.wait();
            reaping.reap_finished_workers()
        });
        barrier.wait();
        let reaped = reaper.join().unwrap();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(reaped <= MAX_REAP_CLAIMS_PER_ATTEMPT);
        for handle in finished {
            assert_eq!(handle.try_join(), JoinStatus::Gone);
        }
        assert_eq!(resources.governor().live_workers(), 0);
        assert_eq!(resources.governor().pending_reservations(), 0);
        assert_eq!(resources.governor().panic_count(), 0);
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn worker_panic_is_recorded_once_on_join() {
        let resources = RuntimeResources::isolated();
        let handle = resources
            .spawn_worker(WorkerCategory::Other, None, None, |_| {
                panic!("intentional worker panic");
            })
            .unwrap();
        assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        assert_eq!(resources.governor().live_workers(), 1);
        assert_eq!(
            handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        let governor = resources.governor();
        assert_eq!(governor.panic_count(), 1);
        let records = governor.recent_panics();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].worker_id, handle.id);
        assert_eq!(records[0].host_id, resources.host_id());
        assert_eq!(records[0].session, None);
        assert_eq!(records[0].category, WorkerCategory::Other);
        assert_eq!(handle.try_join(), JoinStatus::Gone);
        assert_eq!(governor.panic_count(), 1);
        assert_eq!(governor.live_workers(), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn panic_history_is_bounded_and_counter_saturates() {
        let governor = WorkerGovernor::new();
        let host_id = HostId::next();
        let total = MAX_RECORDED_PANICS + 5;
        let mut state = governor.lock();
        for index in 0..total {
            state.record_panic(PanicRecord {
                worker_id: index as u64 + 1,
                host_id,
                session: None,
                category: WorkerCategory::Other,
            });
        }
        assert_eq!(state.panic_count, total as u64);
        assert_eq!(state.recent_panics.len(), MAX_RECORDED_PANICS);
        assert_eq!(
            state.recent_panics.front().unwrap().worker_id,
            (total - MAX_RECORDED_PANICS + 1) as u64
        );
        assert_eq!(state.recent_panics.back().unwrap().worker_id, total as u64);
        state.panic_count = u64::MAX;
        state.record_panic(PanicRecord {
            worker_id: total as u64 + 1,
            host_id,
            session: None,
            category: WorkerCategory::Other,
        });
        assert_eq!(state.panic_count, u64::MAX);
    }

    #[test]
    fn join_claim_drop_joins_and_records_panic_once() {
        let resources = RuntimeResources::isolated();
        let governor = Arc::clone(resources.governor());
        let handle = resources
            .spawn_worker(WorkerCategory::Other, None, None, |_| {
                panic!("intentional drop-claim panic");
            })
            .unwrap();
        assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        let claim = claim_worker(&governor, handle.id);
        assert_eq!(governor.live_workers(), 1);
        assert_eq!(governor.live_admissions(), 1);
        assert_eq!(governor.retained_handle_count(), 0);
        drop(claim);
        assert_eq!(governor.panic_count(), 1);
        assert_eq!(governor.live_workers(), 0);
        assert_eq!(governor.live_admissions(), 0);
        assert_eq!(handle.try_join(), JoinStatus::Gone);
        assert_eq!(governor.panic_count(), 1);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn blocked_session_worker_retains_cdp_until_finished_and_reaped() {
        let resources = RuntimeResources::isolated();
        let permit = SessionPermit::acquire(&resources).unwrap();
        let session = permit.generation();
        let (handle, release) = spawn_blocked(&resources, WorkerCategory::Browser, Some(session));
        handle.mark_blocked();
        drop(permit);
        assert!(!resources.session_is_active(session));
        assert_eq!(resources.cdp_reservation_count(), 1);
        assert_eq!(resources.governor().blocked_workers(), 1);
        assert!(
            resources
                .spawn_worker(WorkerCategory::Browser, Some(session), None, |_| {})
                .is_err()
        );
        assert_eq!(resources.cdp_reservation_count(), 1);
        let _ = release.send(());
        assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        assert_eq!(resources.cdp_reservation_count(), 1);
        assert_eq!(resources.reap_finished_workers(), 1);
        assert_eq!(resources.cdp_reservation_count(), 0);
        assert_eq!(handle.try_join(), JoinStatus::Gone);
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn join_in_progress_retains_entry_lease_and_cdp_until_join_returns() {
        let resources = RuntimeResources::isolated();
        let permit = SessionPermit::acquire(&resources).unwrap();
        let session = permit.generation();
        let (handle, release) = spawn_blocked(&resources, WorkerCategory::Browser, Some(session));
        handle.mark_blocked();
        let _ = release.send(());
        assert!(handle.wait_until(Instant::now() + Duration::from_secs(2)));
        let governor = Arc::clone(resources.governor());
        let (claimed_tx, claimed_rx) = mpsc::channel();
        let (release_join_tx, release_join_rx) = mpsc::channel::<()>();
        governor.set_before_join_hook(move || {
            let _ = claimed_tx.send(());
            let _ = release_join_rx.recv();
        });
        let joining =
            thread::spawn(move || handle.join_until(Instant::now() + Duration::from_secs(2)));
        claimed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("join hook must run after the handle is claimed");
        assert_eq!(governor.live_workers(), 1);
        assert_eq!(governor.live_admissions(), 3);
        assert_eq!(governor.blocked_workers(), 1);
        assert_eq!(governor.retained_handle_count(), 0);
        drop(permit);
        assert!(!resources.session_is_active(session));
        assert_eq!(governor.pending_reservations(), 0);
        assert_eq!(governor.live_admissions(), 1);
        assert_eq!(resources.cdp_reservation_count(), 1);
        let _ = release_join_tx.send(());
        assert_eq!(joining.join().unwrap(), JoinStatus::Joined);
        assert_eq!(governor.live_workers(), 0);
        assert_eq!(governor.live_admissions(), 0);
        assert_eq!(governor.blocked_workers(), 0);
        assert_eq!(resources.cdp_reservation_count(), 0);
        assert!(governor.all_workers_joined());
    }

    #[test]
    fn spawn_failure_rolls_back_session_guard_once() {
        let resources = RuntimeResources::isolated();
        let mut permit = SessionPermit::acquire(&resources).unwrap();
        let session = permit.generation();
        let lease = permit.take_browser_lease().unwrap();
        resources.governor().fail_next_spawn();
        assert!(resources.spawn_worker_with_lease(lease, |_| {}).is_err());
        assert_eq!(resources.governor().live_workers(), 0);
        assert_eq!(resources.governor().live_admissions(), 1);
        assert_eq!(resources.governor().pending_reservations(), 1);
        assert_eq!(resources.cdp_reservation_count(), 1);
        assert_eq!(
            resources
                .lock_sessions()
                .get(&session)
                .map(|state| state.workers),
            Some(0)
        );
        let handle = resources
            .spawn_worker(WorkerCategory::Browser, Some(session), None, |_| {})
            .unwrap();
        assert_eq!(
            handle.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        drop(permit);
        assert_eq!(resources.cdp_reservation_count(), 0);
        assert_eq!(resources.governor().pending_reservations(), 0);
        assert!(resources.governor().all_workers_joined());
    }

    #[test]
    fn session_close_races_with_worker_spawn_without_leaks() {
        for _ in 0..12 {
            let resources = RuntimeResources::isolated();
            let permit = SessionPermit::acquire(&resources).unwrap();
            let session = permit.generation();
            let barrier = Arc::new(Barrier::new(2));
            let spawner_resources = Arc::clone(&resources);
            let spawner_barrier = Arc::clone(&barrier);
            let spawner = thread::spawn(move || {
                spawner_barrier.wait();
                spawner_resources.spawn_worker(WorkerCategory::Browser, Some(session), None, |_| {})
            });
            barrier.wait();
            drop(permit);
            if let Ok(handle) = spawner.join().unwrap() {
                assert_eq!(
                    handle.join_until(Instant::now() + Duration::from_secs(2)),
                    JoinStatus::Joined
                );
            }
            assert!(!resources.session_is_active(session));
            assert_eq!(resources.cdp_reservation_count(), 0);
            assert_eq!(resources.governor().pending_reservations(), 0);
            assert!(resources.governor().all_workers_joined());
        }
    }
}
