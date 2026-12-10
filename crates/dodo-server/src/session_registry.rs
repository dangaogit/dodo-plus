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
    /// Accepts either the stored opaque session key (e.g. `tok:<fingerprint>` or username)
    /// or the raw bearer token.
    pub fn kick(&self, key_or_raw_token: &str) -> Result<SessionInfo, SessionError> {
        let mut g = self.inner.lock().expect("session lock");
        let (resolved_key, entry) = match g.sessions.remove_entry(key_or_raw_token) {
            Some(pair) => pair,
            None => {
                let hashed = hash_session_token(key_or_raw_token);
                g.sessions
                    .remove_entry(&hashed)
                    .ok_or(SessionError::Unknown)?
            }
        };
        entry.conn.close(2u32.into(), b"kicked");
        Ok(SessionInfo {
            token: resolved_key,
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

/// Non-reversible session identifier (`tok:<16-hex>`) derived from SHA-256 of the raw bearer token.
pub fn hash_session_token(token: &str) -> String {
    let digest = sha256(token.as_bytes());
    let mut out = String::with_capacity(4 + 16);
    out.push_str("tok:");
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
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

    #[test]
    fn hash_session_token_is_deterministic_non_reversible_and_nist_sha256() {
        let hex = |d: [u8; 32]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let secret = "super-secret-bearer-token-value";
        let fp = hash_session_token(secret);
        assert!(fp.starts_with("tok:"));
        assert_eq!(fp.len(), 20);
        assert!(!fp.contains(secret));
        assert_eq!(fp, hash_session_token(secret));
        assert_ne!(fp, hash_session_token("other-token"));
    }
}
