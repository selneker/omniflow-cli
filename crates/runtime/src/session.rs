use std::io::Cursor;

use cookie_store::CookieStore;
use prsocial_contracts::{RuntimeError, SessionSnapshot};

/// Runtime-owned in-memory cookie store. Core persists the opaque snapshot.
pub(crate) struct CookieSession {
    store: CookieStore,
}

impl CookieSession {
    pub(crate) fn new() -> Self {
        Self {
            store: CookieStore::new(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn from_snapshot(snapshot: Option<&SessionSnapshot>) -> Result<Self, RuntimeError> {
        let Some(snapshot) = snapshot else {
            return Ok(Self::new());
        };
        if snapshot.as_bytes().is_empty() {
            return Ok(Self::new());
        }
        let store = cookie_store::serde::json::load_all(Cursor::new(snapshot.as_bytes())).map_err(
            |_| RuntimeError::protocol("session-snapshot", "stored session snapshot is invalid"),
        )?;
        Ok(Self { store })
    }

    pub(crate) fn store_response_cookies(&mut self, url: &url::Url, set_cookie: &str) {
        // Malformed Set-Cookie headers are ignored, matching normal browser behavior.
        let _ = self.store.parse(set_cookie, url);
    }

    pub(crate) fn cookie_header(&self, url: &url::Url) -> Option<String> {
        let values: Vec<String> = self
            .store
            .get_request_values(url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        if values.is_empty() {
            None
        } else {
            Some(values.join("; "))
        }
    }

    #[allow(dead_code)]
    pub(crate) fn snapshot(&self) -> Result<SessionSnapshot, RuntimeError> {
        let mut bytes = Vec::new();
        cookie_store::serde::json::save_incl_expired_and_nonpersistent(&self.store, &mut bytes)
            .map_err(|_| {
                RuntimeError::protocol("session-snapshot", "could not serialize session snapshot")
            })?;
        SessionSnapshot::from_bytes(bytes)
    }
}
