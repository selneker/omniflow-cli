use std::io::Cursor;

use cookie_store::CookieStore;
use prsocial_contracts::{RuntimeError, RuntimeErrorKind, SessionInput, SessionSnapshot};

pub(crate) const SESSION_SNAPSHOT_VERSION: u16 = 1;

/// Runtime-owned in-memory cookie store. Core persists the opaque snapshot.
pub(crate) struct CookieSession {
    store: CookieStore,
    persist: bool,
}

impl CookieSession {
    pub(crate) fn load(input: &SessionInput) -> Result<Self, RuntimeError> {
        if input.account.is_none() {
            return Ok(Self {
                store: CookieStore::new(),
                persist: false,
            });
        }
        let store = match input.snapshot.as_ref() {
            None => CookieStore::new(),
            Some(snapshot) => {
                if snapshot.version() != SESSION_SNAPSHOT_VERSION {
                    return Err(session_error("unsupported session snapshot version"));
                }
                if snapshot.as_bytes().is_empty() {
                    CookieStore::new()
                } else {
                    cookie_store::serde::json::load_all(Cursor::new(snapshot.as_bytes()))
                        .map_err(|_| session_error("stored session snapshot is invalid"))?
                }
            }
        };
        Ok(Self {
            store,
            persist: true,
        })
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

    pub(crate) fn snapshot(&self) -> Result<Option<SessionSnapshot>, RuntimeError> {
        if !self.persist {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        cookie_store::serde::json::save_incl_expired_and_nonpersistent(&self.store, &mut bytes)
            .map_err(|_| session_error("could not serialize session snapshot"))?;
        let snapshot = SessionSnapshot::from_parts(SESSION_SNAPSHOT_VERSION, bytes)?;
        Ok(Some(snapshot))
    }
}

fn session_error(message: &'static str) -> RuntimeError {
    RuntimeError::new(RuntimeErrorKind::SessionInvalid, message, false)
}
