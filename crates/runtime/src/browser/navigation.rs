use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use headless_chrome::Tab;
use headless_chrome::protocol::cdp::Network;
use headless_chrome::protocol::cdp::types::Event;
use prsocial_contracts::{BrowserWaitResult, ExecContext, RuntimeError};

const INTERACTION_NAVIGATION_GRACE: Duration = Duration::from_millis(100);

struct NavigationRecord {
    sequence: u64,
    loader_id: String,
    redirects: u32,
    terminal: bool,
    failed: bool,
}

struct TrackerState {
    next_sequence: u64,
    current: Option<NavigationRecord>,
    pending_interaction: Option<Instant>,
    document_requests: HashMap<String, String>,
}

pub(crate) struct NavigationTracker {
    main_frame_id: String,
    state: Mutex<TrackerState>,
}

impl NavigationTracker {
    pub(crate) fn attach(tab: &Tab) -> Result<Arc<Self>, RuntimeError> {
        tab.call_method(Network::Enable {
            max_total_buffer_size: None,
            max_resource_buffer_size: None,
            max_post_data_size: None,
            report_direct_socket_traffic: None,
            enable_durable_messages: None,
        })
        .map_err(|_| {
            RuntimeError::protocol("browser-navigation", "could not enable network events")
        })?;
        let frame_tree = tab
            .call_method(headless_chrome::protocol::cdp::Page::GetFrameTree(None))
            .map_err(|_| {
                RuntimeError::protocol("browser-navigation", "could not read frame tree")
            })?;
        let tracker = Arc::new(Self {
            main_frame_id: frame_tree.frame_tree.frame.id,
            state: Mutex::new(TrackerState {
                next_sequence: 0,
                current: None,
                pending_interaction: None,
                document_requests: HashMap::new(),
            }),
        });
        let listener_tracker = Arc::clone(&tracker);
        tab.add_event_listener(Arc::new(move |event: &Event| {
            listener_tracker.handle_event(event);
        }))
        .map_err(|_| {
            RuntimeError::protocol(
                "browser-navigation",
                "could not listen for navigation events",
            )
        })?;
        Ok(tracker)
    }

    pub(crate) fn mark_interaction(&self) {
        let mut state = lock_state(&self.state);
        state.pending_interaction = Some(Instant::now());
    }

    pub(crate) fn sequence(&self) -> u64 {
        lock_state(&self.state).next_sequence
    }

    pub(crate) fn wait_complete(
        &self,
        ctx: &ExecContext,
        budget: Duration,
    ) -> Result<BrowserWaitResult, RuntimeError> {
        let local_deadline = Instant::now() + budget;
        loop {
            ctx.check()?;
            {
                let mut state = lock_state(&self.state);
                let active = state
                    .current
                    .as_ref()
                    .is_some_and(|record| !record.terminal);
                if active {
                    // Wait for the active main-frame navigation to terminate.
                } else if let Some(started) = state.pending_interaction {
                    if started.elapsed() < INTERACTION_NAVIGATION_GRACE {
                        // Give an interaction-triggered navigation a brief startup window.
                    } else {
                        state.pending_interaction = None;
                        return Ok(BrowserWaitResult { satisfied: true });
                    }
                } else {
                    return Ok(BrowserWaitResult { satisfied: true });
                }
            }
            ctx.check()?;
            let now = Instant::now();
            if now >= local_deadline {
                return Ok(BrowserWaitResult { satisfied: false });
            }
            thread::sleep((local_deadline - now).min(Duration::from_millis(10)));
        }
    }

    pub(crate) fn wait_for_new_navigation(
        &self,
        before: u64,
        ctx: &ExecContext,
        budget: Duration,
        max_redirects: u8,
    ) -> Result<(), RuntimeError> {
        let local_deadline = Instant::now() + budget;
        loop {
            ctx.check()?;
            {
                let state = lock_state(&self.state);
                if let Some(record) = &state.current {
                    if record.sequence > before {
                        if record.redirects > u32::from(max_redirects) {
                            return Err(RuntimeError::transport(
                                "too-many-redirects",
                                "too many browser redirects",
                            ));
                        }
                        if record.terminal {
                            if record.failed {
                                return Err(RuntimeError::transport(
                                    "browser-navigate",
                                    "navigation failed",
                                ));
                            }
                            return Ok(());
                        }
                    }
                }
            }
            ctx.check()?;
            let now = Instant::now();
            if now >= local_deadline {
                return Err(RuntimeError::transport(
                    "browser-navigate",
                    "navigation timed out",
                ));
            }
            thread::sleep((local_deadline - now).min(Duration::from_millis(10)));
        }
    }

    fn handle_event(&self, event: &Event) {
        let mut state = lock_state(&self.state);
        match event {
            Event::PageFrameStartedNavigating(event)
                if event.params.frame_id == self.main_frame_id =>
            {
                state.start(&event.params.loader_id);
            }
            Event::PageFrameNavigated(event) if event.params.frame.id == self.main_frame_id => {
                state.ensure(&event.params.frame.loader_id);
            }
            Event::PageLifecycleEvent(event) if event.params.frame_id == self.main_frame_id => {
                let name = event.params.name.as_str();
                if name == "init" {
                    state.ensure(&event.params.loader_id);
                } else if name == "load" || name == "networkAlmostIdle" {
                    state.finish(Some(&event.params.loader_id), false);
                }
            }
            Event::PageFrameStoppedLoading(event)
                if event.params.frame_id == self.main_frame_id =>
            {
                let current_loader = state
                    .current
                    .as_ref()
                    .map(|record| record.loader_id.clone());
                if let Some(loader_id) = current_loader {
                    state.finish(Some(&loader_id), false);
                }
            }
            Event::NetworkRequestWillBeSent(event) => {
                let is_main_document =
                    matches!(event.params.Type, Some(Network::ResourceType::Document))
                        && event.params.frame_id.as_deref() == Some(self.main_frame_id.as_str());
                if is_main_document {
                    let loader_id = event.params.loader_id.clone();
                    if event.params.redirect_response.is_some() {
                        if let Some(record) = state.current.as_mut() {
                            if record.loader_id == loader_id {
                                record.redirects = record.redirects.saturating_add(1);
                            }
                        }
                    } else {
                        state.ensure(&loader_id);
                    }
                    state
                        .document_requests
                        .insert(event.params.request_id.clone(), loader_id);
                }
            }
            Event::NetworkLoadingFailed(event) => {
                if matches!(event.params.Type, Network::ResourceType::Document) {
                    if let Some(loader_id) = state
                        .document_requests
                        .get(&event.params.request_id)
                        .cloned()
                    {
                        state.finish(Some(&loader_id), true);
                    }
                }
            }
            _ => {}
        }
    }
}

impl TrackerState {
    fn start(&mut self, loader_id: &str) {
        let same_active = self
            .current
            .as_ref()
            .is_some_and(|record| record.loader_id == loader_id && !record.terminal);
        if same_active {
            self.pending_interaction = None;
            return;
        }
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.current = Some(NavigationRecord {
            sequence: self.next_sequence,
            loader_id: loader_id.to_owned(),
            redirects: 0,
            terminal: false,
            failed: false,
        });
        self.pending_interaction = None;
    }

    fn ensure(&mut self, loader_id: &str) {
        if self
            .current
            .as_ref()
            .is_some_and(|record| record.loader_id == loader_id && !record.terminal)
        {
            return;
        }
        self.start(loader_id);
    }

    fn finish(&mut self, loader_id: Option<&str>, failed: bool) {
        if let Some(record) = self.current.as_mut() {
            if loader_id.is_none_or(|expected| expected == record.loader_id) {
                record.terminal = true;
                record.failed |= failed;
                self.pending_interaction = None;
            }
        }
    }
}

fn lock_state(mutex: &Mutex<TrackerState>) -> MutexGuard<'_, TrackerState> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
