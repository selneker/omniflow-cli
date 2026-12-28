use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use prsocial_contracts::{NetworkPolicy, RuntimeError};

use crate::limits::WORKER_SHUTDOWN_GRACE;
use crate::policy;
use crate::resources::{
    JoinStatus, RuntimeResources, SessionGeneration, SessionPermit, WorkerCategory, WorkerHandle,
};

#[derive(Clone, Copy)]
pub(crate) struct ProxyLimits {
    pub(crate) max_clients: usize,
    pub(crate) max_header_bytes: usize,
    pub(crate) max_line_bytes: usize,
    pub(crate) max_headers: usize,
    pub(crate) connect_timeout: Duration,
    pub(crate) handshake_timeout: Duration,
    pub(crate) relay_idle_timeout: Duration,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_clients: 16,
            max_header_bytes: 64 * 1024,
            max_line_bytes: 8 * 1024,
            max_headers: 100,
            connect_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(5),
            relay_idle_timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProxyDecision {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) allowed: bool,
    pub(crate) reason: &'static str,
}

pub(crate) struct ProxyObserver {
    decisions: Mutex<Vec<ProxyDecision>>,
}

impl ProxyObserver {
    #[cfg(all(
        test,
        feature = "browser-test-enforcement",
        prsocial_test_enforcement,
        debug_assertions
    ))]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            decisions: Mutex::new(Vec::new()),
        })
    }

    fn record(&self, method: &str, target: &str, allowed: bool, reason: &'static str) {
        lock_unpoisoned(&self.decisions).push(ProxyDecision {
            method: method.to_owned(),
            target: target.to_owned(),
            allowed,
            reason,
        });
    }

    #[cfg(all(
        test,
        feature = "browser-test-enforcement",
        prsocial_test_enforcement,
        debug_assertions
    ))]
    pub(crate) fn decisions(&self) -> Vec<ProxyDecision> {
        lock_unpoisoned(&self.decisions).clone()
    }
}

struct ProxyState {
    limits: ProxyLimits,
    stop: AtomicBool,
    active_clients: AtomicUsize,
    rejected: AtomicUsize,
    sockets: Arc<SocketRegistry>,
    workers: ProxyWorkers,
    observer: Option<Arc<ProxyObserver>>,
    resources: Arc<RuntimeResources>,
    session: SessionGeneration,
}

impl ProxyState {
    fn try_acquire_client(&self) -> bool {
        let mut current = self.active_clients.load(Ordering::Acquire);
        loop {
            if current >= self.limits.max_clients {
                return false;
            }
            match self.active_clients.compare_exchange(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        if !self.resources.try_acquire_proxy_connection() {
            self.active_clients.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    fn release_client(&self) {
        self.resources.release_proxy_connection();
        self.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ActiveGuard {
    state: Arc<ProxyState>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.state.release_client();
    }
}

struct SocketRegistry {
    next_id: AtomicU64,
    sockets: Mutex<HashMap<u64, TcpStream>>,
}

impl SocketRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            sockets: Mutex::new(HashMap::new()),
        })
    }

    fn register(self: &Arc<Self>, stream: &TcpStream) -> io::Result<SocketGuard> {
        let clone = stream.try_clone()?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        lock_unpoisoned(&self.sockets).insert(id, clone);
        Ok(SocketGuard {
            registry: Arc::clone(self),
            id,
        })
    }

    fn shutdown_all(&self) {
        let sockets = lock_unpoisoned(&self.sockets);
        for stream in sockets.values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn unregister(&self, id: u64) {
        lock_unpoisoned(&self.sockets).remove(&id);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock_unpoisoned(&self.sockets).len()
    }
}

struct SocketGuard {
    registry: Arc<SocketRegistry>,
    id: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.registry.unregister(self.id);
    }
}

struct ProxyWorkers {
    handles: Mutex<Vec<WorkerHandle>>,
}

impl ProxyWorkers {
    fn new() -> Self {
        Self {
            handles: Mutex::new(Vec::new()),
        }
    }

    fn push(&self, handle: WorkerHandle) {
        lock_unpoisoned(&self.handles).push(handle);
    }

    fn reap_finished(&self) {
        let handles = std::mem::take(&mut *lock_unpoisoned(&self.handles));
        let mut unfinished = Vec::new();
        for handle in handles {
            if handle.try_join() == JoinStatus::NotFinished {
                unfinished.push(handle);
            }
        }
        if !unfinished.is_empty() {
            lock_unpoisoned(&self.handles).extend(unfinished);
        }
    }

    fn take_all(&self) -> Vec<WorkerHandle> {
        std::mem::take(&mut *lock_unpoisoned(&self.handles))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock_unpoisoned(&self.handles).len()
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Loopback-only forward proxy enforcing NetworkPolicy on every request and
/// CONNECT tunnel opened by the owned Chromium process.
pub(crate) struct PolicyProxy {
    addr: SocketAddr,
    state: Arc<ProxyState>,
    accept_worker: Option<WorkerHandle>,
    permit: SessionPermit,
    shut_down: bool,
}

impl PolicyProxy {
    #[cfg(test)]
    pub(crate) fn start(policy: NetworkPolicy) -> Result<Self, RuntimeError> {
        Self::start_with_limits(policy, ProxyLimits::default())
    }

    #[cfg(test)]
    pub(crate) fn start_with_limits(
        policy: NetworkPolicy,
        limits: ProxyLimits,
    ) -> Result<Self, RuntimeError> {
        let resources = RuntimeResources::isolated();
        let permit = SessionPermit::acquire(&resources)?;
        Self::start_inner(policy, limits, None, permit)
    }

    pub(crate) fn start_inner(
        policy: NetworkPolicy,
        limits: ProxyLimits,
        observer: Option<Arc<ProxyObserver>>,
        mut permit: SessionPermit,
    ) -> Result<Self, RuntimeError> {
        let resources = Arc::clone(permit.resources());
        let session = permit.generation();
        let accept_lease = permit.take_proxy_lease().ok_or_else(|| {
            RuntimeError::internal("browser-proxy", "proxy worker reservation is missing")
        })?;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|_| RuntimeError::internal("browser-proxy", "could not bind local proxy"))?;
        let addr = listener
            .local_addr()
            .map_err(|_| RuntimeError::internal("browser-proxy", "could not read proxy address"))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| RuntimeError::internal("browser-proxy", "could not configure proxy"))?;
        let state = Arc::new(ProxyState {
            limits,
            stop: AtomicBool::new(false),
            active_clients: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
            sockets: SocketRegistry::new(),
            workers: ProxyWorkers::new(),
            observer,
            resources: Arc::clone(&resources),
            session,
        });
        let accept_state = Arc::clone(&state);
        let accept_worker = resources.spawn_worker_with_lease(accept_lease, move |token| {
            while !accept_state.stop.load(Ordering::Acquire) && !token.is_cancelled() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if accept_state.stop.load(Ordering::Acquire) || token.is_cancelled() {
                            let _ = stream.shutdown(Shutdown::Both);
                            break;
                        }
                        if !accept_state.try_acquire_client() {
                            accept_state.rejected.fetch_add(1, Ordering::AcqRel);
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let guard = ActiveGuard {
                            state: Arc::clone(&accept_state),
                        };
                        let worker_state = Arc::clone(&accept_state);
                        let worker_policy = policy.clone();
                        let worker_resources = Arc::clone(&accept_state.resources);
                        let worker_session = accept_state.session;
                        if worker_resources
                            .spawn_worker(
                                WorkerCategory::ProxyClient,
                                Some(worker_session),
                                None,
                                move |_token| {
                                    let _guard = guard;
                                    let _ = handle_client(stream, worker_policy, &worker_state);
                                },
                            )
                            .map(|handle| accept_state.workers.push(handle))
                            .is_err()
                        {
                            accept_state.rejected.fetch_add(1, Ordering::AcqRel);
                        }
                        accept_state.workers.reap_finished();
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })?;
        Ok(Self {
            addr,
            state,
            accept_worker: Some(accept_worker),
            permit,
            shut_down: false,
        })
    }

    pub(crate) fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(crate) fn resources(&self) -> &Arc<RuntimeResources> {
        self.permit.resources()
    }

    pub(crate) fn session(&self) -> SessionGeneration {
        self.permit.generation()
    }

    pub(crate) fn take_browser_lease(&mut self) -> Option<crate::resources::WorkerLease> {
        self.permit.take_browser_lease()
    }

    pub(crate) fn shutdown_until(&mut self, deadline: Instant) {
        if self.shut_down {
            return;
        }
        self.shut_down = true;
        self.state.stop.store(true, Ordering::Release);
        self.state.sockets.shutdown_all();
        if let Some(accept) = self.accept_worker.take() {
            accept.cancel();
            if accept.join_until(deadline) == JoinStatus::NotFinished {
                accept.mark_blocked();
            }
        }
        self.state.sockets.shutdown_all();
        let workers = self.state.workers.take_all();
        for worker in &workers {
            worker.cancel();
        }
        for worker in workers {
            if worker.join_until(deadline) == JoinStatus::NotFinished {
                worker.mark_blocked();
            }
        }
        self.state.sockets.shutdown_all();
    }

    pub(crate) fn shutdown(&mut self) {
        self.shutdown_until(Instant::now() + WORKER_SHUTDOWN_GRACE);
    }
}

impl Drop for PolicyProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn record_decision(
    state: &ProxyState,
    method: &str,
    target: &str,
    allowed: bool,
    reason: &'static str,
) {
    if let Some(observer) = &state.observer {
        observer.record(method, target, allowed, reason);
    }
}

fn handle_client(client: TcpStream, policy: NetworkPolicy, state: &ProxyState) -> io::Result<()> {
    let _client_guard = state.sockets.register(&client)?;
    configure_timeouts(&client, state.limits.handshake_timeout)?;
    let mut reader = BufReader::new(client);
    let mut header_bytes = 0usize;
    let Some(request_line) = read_line_limited(
        &mut reader,
        state.limits.max_line_bytes,
        state.limits.max_header_bytes,
        &mut header_bytes,
    )?
    else {
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return send_error(&mut reader, 400, "Bad Request");
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1].to_owned();
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let Some(line) = read_line_limited(
            &mut reader,
            state.limits.max_line_bytes,
            state.limits.max_header_bytes,
            &mut header_bytes,
        )?
        else {
            return Ok(());
        };
        if line.is_empty() {
            break;
        }
        if headers.len() >= state.limits.max_headers {
            return send_error(&mut reader, 431, "Request Header Fields Too Large");
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    if state.stop.load(Ordering::Acquire) {
        return Ok(());
    }

    if method == "CONNECT" {
        return handle_connect(reader, &target, policy, state);
    }

    let Ok(target_url) = url::Url::parse(&target) else {
        return send_error(&mut reader, 400, "Bad Request");
    };
    let target_label = target_url.as_str().to_owned();
    let target = match policy::validate_browser_url(target_url.as_str(), &policy) {
        Ok(target) => target,
        Err(_) => {
            record_decision(state, &method, &target_label, false, "policy-denied");
            return send_error(&mut reader, 403, "Forbidden");
        }
    };
    let scheme = target_url.scheme();
    if scheme != "http" && scheme != "ws" {
        record_decision(state, &method, &target_label, false, "scheme-denied");
        return send_error(&mut reader, 403, "Forbidden");
    }
    let addrs =
        match policy::resolve_validated(&target.host, target.port, target.allow_private_network) {
            Ok(addrs) => addrs,
            Err(_) => {
                record_decision(state, &method, &target_label, false, "address-denied");
                return send_error(&mut reader, 403, "Forbidden");
            }
        };
    record_decision(state, &method, &target_label, true, "allowed");
    let upstream = match connect_any(&addrs, state.limits.connect_timeout) {
        Ok(stream) => stream,
        Err(_) => return send_error(&mut reader, 502, "Bad Gateway"),
    };
    let _upstream_guard = state.sockets.register(&upstream)?;
    configure_timeouts(&upstream, state.limits.relay_idle_timeout)?;
    configure_timeouts(reader.get_ref(), state.limits.relay_idle_timeout)?;

    let upgrade = headers.iter().any(|(name, value)| {
        name == "upgrade"
            || (name == "connection" && value.to_ascii_lowercase().contains("upgrade"))
    });
    let path = match target_url.query() {
        Some(query) => format!("{}?{}", target_url.path(), query),
        None => target_url.path().to_owned(),
    };
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    let host_header = host_header(&target_url);
    let mut out = format!("{method} {path} {}\r\n", parts[2]);
    for (name, value) in &headers {
        if name == "host" || name == "proxy-connection" || name == "proxy-authorization" {
            continue;
        }
        if name == "connection" && !upgrade {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("host: {host_header}\r\n"));
    if !upgrade {
        out.push_str("connection: close\r\n");
    }
    out.push_str("\r\n");

    let mut upstream_writer = upstream;
    upstream_writer.write_all(out.as_bytes())?;
    if upgrade {
        relay(reader, upstream_writer, state)
    } else {
        relay_http_response(reader, upstream_writer, &policy, state.limits, state)
    }
}

fn handle_connect(
    mut reader: BufReader<TcpStream>,
    target: &str,
    policy: NetworkPolicy,
    state: &ProxyState,
) -> io::Result<()> {
    let Some((host, port)) = parse_authority(target) else {
        return send_error(&mut reader, 400, "Bad Request");
    };
    let allow_private = match policy::validate_connect_target(&host, port, &policy) {
        Ok(allow_private) => allow_private,
        Err(_) => {
            record_decision(state, "CONNECT", target, false, "policy-denied");
            return send_error(&mut reader, 403, "Forbidden");
        }
    };
    let addrs = match policy::resolve_validated(&host, port, allow_private) {
        Ok(addrs) => addrs,
        Err(_) => {
            record_decision(state, "CONNECT", target, false, "address-denied");
            return send_error(&mut reader, 403, "Forbidden");
        }
    };
    record_decision(state, "CONNECT", target, true, "allowed");
    let upstream = match connect_any(&addrs, state.limits.connect_timeout) {
        Ok(stream) => stream,
        Err(_) => return send_error(&mut reader, 502, "Bad Gateway"),
    };
    let _upstream_guard = state.sockets.register(&upstream)?;
    configure_timeouts(&upstream, state.limits.relay_idle_timeout)?;
    configure_timeouts(reader.get_ref(), state.limits.relay_idle_timeout)?;
    {
        let writer = reader.get_mut();
        writer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        writer.flush()?;
    }
    relay(reader, upstream, state)
}

fn relay_http_response(
    reader: BufReader<TcpStream>,
    upstream: TcpStream,
    policy: &NetworkPolicy,
    limits: ProxyLimits,
    state: &ProxyState,
) -> io::Result<()> {
    let mut client_writer = reader.get_ref().try_clone()?;
    let upstream_read = upstream.try_clone()?;
    let mut upstream_reader = BufReader::new(upstream_read);
    let forward = state
        .resources
        .spawn_worker(
            WorkerCategory::ProxyRelay,
            Some(state.session),
            None,
            move |_token| {
                let mut client_reader = reader;
                let mut upstream_writer = upstream;
                let _ = io::copy(&mut client_reader, &mut upstream_writer);
                let _ = upstream_writer.shutdown(Shutdown::Both);
                let _ = client_reader.get_ref().shutdown(Shutdown::Both);
            },
        )
        .map_err(|_| io::Error::other("proxy relay worker admission refused"))?;
    state.workers.push(forward.clone());
    let result = forward_http_response(&mut upstream_reader, &mut client_writer, policy, limits);
    let _ = upstream_reader.get_ref().shutdown(Shutdown::Both);
    let _ = client_writer.shutdown(Shutdown::Both);
    if forward.join_until(Instant::now() + WORKER_SHUTDOWN_GRACE) == JoinStatus::NotFinished {
        forward.mark_blocked();
    }
    state.workers.reap_finished();
    result
}

fn forward_http_response(
    upstream: &mut BufReader<TcpStream>,
    client: &mut TcpStream,
    policy: &NetworkPolicy,
    limits: ProxyLimits,
) -> io::Result<()> {
    let mut header_bytes = 0usize;
    let status_line = read_line_limited(
        upstream,
        limits.max_line_bytes,
        limits.max_header_bytes,
        &mut header_bytes,
    )?
    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing response status"))?;
    let mut header_lines = vec![status_line];
    let mut content_length: Option<u64> = None;
    loop {
        let Some(line) = read_line_limited(
            upstream,
            limits.max_line_bytes,
            limits.max_header_bytes,
            &mut header_bytes,
        )?
        else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete response headers",
            ));
        };
        if line.is_empty() {
            header_lines.push(line);
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<u64>().ok();
            }
        }
        header_lines.push(line);
    }
    let max_bytes = policy.max_response_bytes;
    if content_length.is_some_and(|length| length > max_bytes) {
        client.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )?;
        client.flush()?;
        return Ok(());
    }
    for line in header_lines {
        client.write_all(line.as_bytes())?;
        client.write_all(b"\r\n")?;
    }
    client.flush()?;
    let mut forwarded = 0u64;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let read = upstream.read(&mut buf)?;
        if read == 0 {
            return Ok(());
        }
        if forwarded.saturating_add(read as u64) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response exceeds max_response_bytes",
            ));
        }
        client.write_all(&buf[..read])?;
        forwarded = forwarded.saturating_add(read as u64);
    }
}

fn relay(reader: BufReader<TcpStream>, upstream: TcpStream, state: &ProxyState) -> io::Result<()> {
    let client_writer = reader.get_ref().try_clone()?;
    let mut upstream_reader = upstream.try_clone()?;
    let mut upstream_writer = upstream;
    let forward = state
        .resources
        .spawn_worker(
            WorkerCategory::ProxyRelay,
            Some(state.session),
            None,
            move |_token| {
                let mut client_reader = reader;
                let _ = io::copy(&mut client_reader, &mut upstream_writer);
                let _ = upstream_writer.shutdown(Shutdown::Both);
                let _ = client_reader.get_ref().shutdown(Shutdown::Both);
            },
        )
        .map_err(|_| io::Error::other("proxy relay worker admission refused"))?;
    state.workers.push(forward.clone());
    let mut client_writer = client_writer;
    let _ = io::copy(&mut upstream_reader, &mut client_writer);
    let _ = client_writer.shutdown(Shutdown::Both);
    if forward.join_until(Instant::now() + WORKER_SHUTDOWN_GRACE) == JoinStatus::NotFinished {
        forward.mark_blocked();
    }
    state.workers.reap_finished();
    Ok(())
}

fn configure_timeouts(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

fn connect_any(addrs: &[SocketAddr], timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::other("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn read_line_limited<R: BufRead>(
    reader: &mut R,
    line_limit: usize,
    header_limit: usize,
    total: &mut usize,
) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (consume, found_newline) = match buf.iter().position(|&byte| byte == b'\n') {
            Some(position) => (position + 1, true),
            None => (buf.len(), false),
        };
        if line.len().saturating_add(consume) > line_limit
            || total.saturating_add(consume) > header_limit
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
        line.extend_from_slice(&buf[..consume]);
        *total = total.saturating_add(consume);
        reader.consume(consume);
        if found_newline {
            break;
        }
    }
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_owned(), port.parse().ok()?));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((host.to_owned(), port.parse().ok()?))
}

fn host_header(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match url.port() {
        Some(port) if Some(port) != url.port_or_known_default() => format!("{host}:{port}"),
        _ => host,
    }
}

fn send_error(reader: &mut BufReader<TcpStream>, code: u16, reason: &str) -> io::Result<()> {
    let writer = reader.get_mut();
    write!(
        writer,
        "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )?;
    writer.flush()
}
#[cfg(test)]
mod tests {
    use super::*;
    use prsocial_contracts::{HostRule, NetworkPolicy, NetworkScheme};
    use std::io::Read;
    use std::time::Instant;

    fn policy(
        host: &str,
        ports: &[u16],
        schemes: &[NetworkScheme],
        private: bool,
    ) -> NetworkPolicy {
        NetworkPolicy {
            schemes: schemes.iter().copied().collect(),
            allowed_hosts: vec![HostRule::new(host, false).unwrap()],
            allowed_ports: ports.iter().copied().collect(),
            max_redirects: 5,
            max_response_bytes: 1024 * 1024,
            default_allow_public: false,
            allow_private_addresses: private,
        }
    }

    fn send_raw(proxy: &PolicyProxy, request: &str) -> String {
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response
    }

    #[test]
    fn allows_configured_plain_http_destination() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let proxy =
            PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Http], true)).unwrap();
        let response = send_raw(
            &proxy,
            &format!(
                "GET http://127.0.0.1:{port}/path?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("ok"));
        server.join().unwrap();
    }

    #[test]
    fn strips_proxy_authorization_from_upstream_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0u8; 1024];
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
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        });
        let proxy =
            PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Http], true)).unwrap();
        let response = send_raw(
            &proxy,
            &format!(
                "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: Basic secret-token\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let received = server.join().unwrap().to_ascii_lowercase();
        assert!(!received.contains("proxy-authorization"));
        assert!(!received.contains("secret-token"));
    }

    #[test]
    fn blocks_disallowed_host_without_connecting() {
        let blocked = TcpListener::bind("127.0.0.1:0").unwrap();
        blocked.set_nonblocking(true).unwrap();
        let blocked_port = blocked.local_addr().unwrap().port();
        let proxy = PolicyProxy::start(policy(
            "allowed.test",
            &[blocked_port],
            &[NetworkScheme::Http],
            true,
        ))
        .unwrap();
        let response = send_raw(
            &proxy,
            &format!(
                "GET http://blocked.test:{blocked_port}/ HTTP/1.1\r\nHost: blocked.test\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 403"));
        assert!(blocked.accept().is_err());
    }

    #[test]
    fn blocks_private_destination_when_policy_forbids_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Http], false))
            .unwrap();
        let response = send_raw(
            &proxy,
            &format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"));
        drop(listener);
    }

    #[test]
    fn connect_tunnel_requires_allowed_host_port_and_private_permission() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });
        let proxy = PolicyProxy::start(policy("127.0.0.1", &[port], &[NetworkScheme::Https], true))
            .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        write!(
            stream,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = [0u8; 39];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(&head[..12], b"HTTP/1.1 200");
        stream.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"ping");
        echo.join().unwrap();

        let denied =
            PolicyProxy::start(policy("other.test", &[port], &[NetworkScheme::Https], true))
                .unwrap();
        let response = send_raw(
            &denied,
            &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"));
    }

    fn test_limits(max_clients: usize) -> ProxyLimits {
        ProxyLimits {
            max_clients,
            max_header_bytes: 256,
            max_line_bytes: 128,
            max_headers: 10,
            connect_timeout: Duration::from_millis(200),
            handshake_timeout: Duration::from_millis(250),
            relay_idle_timeout: Duration::from_millis(150),
        }
    }

    #[test]
    fn rejects_connections_over_limit() {
        let proxy = PolicyProxy::start_with_limits(
            policy("127.0.0.1", &[80], &[NetworkScheme::Http], true),
            test_limits(1),
        )
        .unwrap();
        let first = TcpStream::connect(proxy.addr).unwrap();
        thread::sleep(Duration::from_millis(30));
        let second = TcpStream::connect(proxy.addr).unwrap();
        let mut second = second;
        let mut buf = [0u8; 1];
        let _ = second.set_read_timeout(Some(Duration::from_millis(300)));
        let _ = second.read(&mut buf);
        assert!(proxy.state.rejected.load(Ordering::Acquire) >= 1);
        assert_eq!(proxy.state.active_clients.load(Ordering::Acquire), 1);
        drop(first);
    }

    #[test]
    fn rejects_overlong_line_and_headers() {
        let proxy = PolicyProxy::start_with_limits(
            policy("127.0.0.1", &[80], &[NetworkScheme::Http], true),
            test_limits(4),
        )
        .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let overlong = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(200));
        let _ = stream.write_all(overlong.as_bytes());
        let mut response = [0u8; 64];
        let _ = stream.read(&mut response);

        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let huge = format!(
            "GET http://127.0.0.1:80/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Big: {}\r\n\r\n",
            "b".repeat(300)
        );
        let _ = stream.write_all(huge.as_bytes());
        let _ = stream.read(&mut response);
    }

    #[test]
    fn times_out_slow_headers_and_idle_tunnel() {
        let proxy = PolicyProxy::start_with_limits(
            policy("127.0.0.1", &[80], &[NetworkScheme::Http], true),
            test_limits(4),
        )
        .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        stream.write_all(b"GET ").unwrap();
        let mut buf = [0u8; 1];
        let started = Instant::now();
        let _ = stream.read(&mut buf);
        assert!(started.elapsed() < Duration::from_secs(1));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf);
        });
        let proxy = PolicyProxy::start_with_limits(
            policy("127.0.0.1", &[port], &[NetworkScheme::Https], true),
            ProxyLimits {
                relay_idle_timeout: Duration::from_millis(120),
                ..test_limits(4)
            },
        )
        .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write!(
            stream,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = [0u8; 39];
        stream.read_exact(&mut head).unwrap();
        let started = Instant::now();
        let _ = stream.read(&mut buf);
        assert!(started.elapsed() < Duration::from_secs(1));
        let _ = server.join();
    }

    #[test]
    fn shutdown_closes_active_tunnels_and_joins_workers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            let _ = stream.read(&mut buf);
        });
        let mut proxy = PolicyProxy::start_with_limits(
            policy("127.0.0.1", &[port], &[NetworkScheme::Https], true),
            ProxyLimits {
                relay_idle_timeout: Duration::from_secs(30),
                ..test_limits(4)
            },
        )
        .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write!(
            stream,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = [0u8; 39];
        stream.read_exact(&mut head).unwrap();
        stream.write_all(b"ping").unwrap();
        let started = Instant::now();
        proxy.shutdown();
        assert!(started.elapsed() < Duration::from_secs(1));
        let mut buf = [0u8; 4];
        let _ = stream.read(&mut buf);
        assert_eq!(proxy.state.active_clients.load(Ordering::Acquire), 0);
        assert_eq!(proxy.state.workers.len(), 0);
        assert_eq!(proxy.state.sockets.len(), 0);
        let _ = server.join();
    }

    #[test]
    fn shutdown_closes_active_upgrade_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let mut eof = [0u8; 1];
            let _ = stream.read(&mut eof);
        });
        let mut proxy = PolicyProxy::start_with_limits(
            policy("127.0.0.1", &[port], &[NetworkScheme::Http], true),
            ProxyLimits {
                relay_idle_timeout: Duration::from_secs(30),
                ..test_limits(4)
            },
        )
        .unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write!(
            stream,
            "GET http://127.0.0.1:{port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        )
        .unwrap();
        thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        proxy.shutdown();
        assert!(started.elapsed() < Duration::from_secs(1));
        let mut buf = [0u8; 1];
        let _ = stream.read(&mut buf);
        assert_eq!(proxy.state.active_clients.load(Ordering::Acquire), 0);
        assert_eq!(proxy.state.workers.len(), 0);
        assert_eq!(proxy.state.sockets.len(), 0);
        let _ = server.join();
    }

    #[test]
    fn plain_http_response_size_limits_bound_content_length_and_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for body in ["12345", "123456", "12345"] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let headers = if body == "123456" {
                    "Content-Length: 6\r\nConnection: close\r\n".to_owned()
                } else {
                    "Connection: close\r\n".to_owned()
                };
                let response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n{body}");
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let mut policy = policy("127.0.0.1", &[port], &[NetworkScheme::Http], true);
        policy.max_response_bytes = 5;
        let proxy = PolicyProxy::start_with_limits(policy, test_limits(4)).unwrap();
        let request = format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let ok = send_raw(&proxy, &request);
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert!(ok.ends_with("12345"));
        let over_header = send_raw(&proxy, &request);
        assert!(over_header.starts_with("HTTP/1.1 502"), "{over_header}");
        let streamed = send_raw(&proxy, &request);
        assert!(streamed.starts_with("HTTP/1.1 200"));
        assert!(
            streamed.len() < 100,
            "streamed response too large: {streamed}"
        );
        assert!(!streamed.contains("123456"));
        server.join().unwrap();
    }
}
