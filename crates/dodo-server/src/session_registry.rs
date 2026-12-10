//! In-memory session registry for multi-client stub (kick closes QUIC).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use dodo_transport::Connection;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("session limit reached ({limit})")]
    LimitReached { limit: usize },
    #[error("unknown session token")]
    Unknown,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub token: String,
    pub remote: String,
}

struct Entry {
    remote: String,
    conn: Connection,
}

struct Inner {
    sessions: HashMap<String, Entry>,
    max_clients: usize,
}

#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<Inner>>,
}

impl SessionRegistry {
    pub fn new(max_clients: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                sessions: HashMap::new(),
                max_clients: max_clients.max(1),
            })),
        }
    }

    pub fn register(
        &self,
        token: String,
        remote: String,
        conn: Connection,
    ) -> Result<(), SessionError> {
        let mut g = self.inner.lock().expect("session lock");
        // Same token reconnect / takeover: close previous QUIC leg.
        if let Some(old) = g.sessions.remove(&token) {
            old.conn.close(3u32.into(), b"session replaced");
        }
        if g.sessions.len() >= g.max_clients {
            return Err(SessionError::LimitReached {
                limit: g.max_clients,
            });
        }
        g.sessions.insert(token, Entry { remote, conn });
        Ok(())
    }

    pub fn unregister(&self, token: &str, id: usize) {
        let mut g = self.inner.lock().expect("session lock");
        if g.sessions
            .get(token)
            .is_some_and(|entry| entry.conn.stable_id() == id)
        {
            g.sessions.remove(token);
        }
    }

    /// Remove session and close its QUIC connection.
    pub fn kick(&self, token: &str) -> Result<SessionInfo, SessionError> {
        let mut g = self.inner.lock().expect("session lock");
        let entry = g.sessions.remove(token).ok_or(SessionError::Unknown)?;
        entry.conn.close(2u32.into(), b"kicked");
        Ok(SessionInfo {
            token: token.to_string(),
            remote: entry.remote,
        })
    }

    pub fn list(&self) -> Vec<SessionInfo> {
        let g = self.inner.lock().expect("session lock");
        g.sessions
            .iter()
            .map(|(token, e)| SessionInfo {
                token: token.clone(),
                remote: e.remote.clone(),
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("session lock").sessions.len()
    }

    #[cfg(test)]
    pub fn max_clients(&self) -> usize {
        self.inner.lock().expect("session lock").max_clients
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kick_unknown() {
        let r = SessionRegistry::new(2);
        assert!(matches!(r.kick("nope"), Err(SessionError::Unknown)));
        assert_eq!(r.max_clients(), 2);
    }

    #[test]
    fn max_clients_at_least_one() {
        let r = SessionRegistry::new(0);
        assert_eq!(r.max_clients(), 1);
    }
}
