//! Keep short IP bursts off the reliable stream. The binding lock serializes
//! admission, dequeue and send-half teardown. No task is kept alive when idle.
use super::{DatagramCounters, DatagramError, H3Session, recovery};
use ::h3::ConnectionState;
use bytes::Bytes;
use std::{
    collections::VecDeque,
    sync::{Arc, Weak, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// At most 24,000 payload bytes within the 160 KiB QUIC recovery reservation
// alongside 64 KiB reassembly and 33 pending protected copies.
const MAX_PACKETS: usize = 16;
const MAX_AGE: Duration = Duration::from_millis(20);
const RETRY_DELAY: Duration = Duration::from_millis(1);

#[derive(Default)]
pub(super) struct Queue(VecDeque<(Instant, Bytes)>);

impl Queue {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn cancel(&mut self, stats: &DatagramCounters) {
        stats
            .burst_cancelled
            .fetch_add(self.0.len() as u64, Ordering::Relaxed);
        self.0.clear();
    }
}

impl DatagramCounters {
    // Counts pressure observations, including repeated backpressure on the
    // same head. These are distinct from actual drops and logical attempts.
    pub(super) fn pressure(&self, full: bool, len: usize) {
        let counter = if full {
            &self.pressure_buffer
        } else {
            &self.pressure_pacing
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.last_pressure_bytes
            .store(len as u64, Ordering::Relaxed);
        self.last_pressure_unix_ms.store(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            Ordering::Relaxed,
        );
    }
}

impl H3Session {
    pub(crate) fn send_datagram(
        self: &Arc<Self>,
        packet: &[u8],
        buffered: bool,
    ) -> Result<(), DatagramError> {
        let stats = &self.datagrams.stats;
        stats.original_attempts.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.datagrams.binding.lock().unwrap();
        let binding = guard.as_mut().ok_or(DatagramError::Disabled)?;
        if !binding.committed
            || !binding.send_open
            || !self.datagrams.settings.settings().enable_datagram()
        {
            return Err(DatagramError::Disabled);
        }
        let first = binding.pending.is_empty();
        let result = if first {
            self.send_original(binding, packet)
        } else if packet.len() > self.payload_limit(binding).ok_or(DatagramError::Disabled)? {
            // Keep oversized packets on their normal reliable fallback.
            Err(DatagramError::TooLarge)
        } else {
            // Never let a smaller, later packet jump over a pending original.
            Err(DatagramError::Blocked)
        };
        match result {
            Ok(()) => &stats.originals_admitted,
            Err(DatagramError::Blocked) if buffered && packet.len() <= recovery::IP_MTU => {
                if binding.pending.0.len() < MAX_PACKETS {
                    binding
                        .pending
                        .0
                        .push_back((Instant::now(), Bytes::copy_from_slice(packet)));
                    stats.burst_queued.fetch_add(1, Ordering::Relaxed);
                    if first {
                        self.datagrams
                            .runtime
                            .spawn(retry(Arc::downgrade(self), binding.id));
                    }
                    return Ok(());
                }
                stats.burst_full.fetch_add(1, Ordering::Relaxed);
                &stats.originals_blocked
            }
            Err(DatagramError::Blocked) => &stats.originals_blocked,
            Err(DatagramError::TooLarge) => &stats.originals_too_large,
            Err(DatagramError::Disabled) => return result,
        }
        .fetch_add(1, Ordering::Relaxed);
        result
    }

    // Returns true only if backpressure remains. The caller drops the
    // association lock and session reference before waiting for another try.
    fn drain_burst(&self, id: u64) -> bool {
        let mut guard = self.datagrams.binding.lock().unwrap();
        let Some(binding) = guard.as_mut().filter(|b| b.id == id) else {
            return false;
        };
        let stats = &self.datagrams.stats;
        if !binding.send_open || !binding.committed || self.quic.close_reason().is_some() {
            binding.pending.cancel(stats);
            return false;
        }
        while let Some((queued, bytes)) = binding.pending.0.pop_front() {
            if queued.elapsed() >= MAX_AGE {
                stats.burst_expired.fetch_add(1, Ordering::Relaxed);
                stats.originals_blocked.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match self.send_original(binding, &bytes) {
                Ok(()) => {
                    stats.burst_recovered.fetch_add(1, Ordering::Relaxed);
                    stats.originals_admitted.fetch_add(1, Ordering::Relaxed);
                }
                Err(DatagramError::Blocked) => {
                    binding.pending.0.push_front((queued, bytes));
                    return true;
                }
                Err(DatagramError::Disabled | DatagramError::TooLarge) => {
                    // Connection or path changed. Never replay on a new route.
                    stats.burst_cancelled.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        false
    }
}

async fn retry(session: Weak<H3Session>, id: u64) {
    tokio::task::yield_now().await;
    while session.upgrade().is_some_and(|s| s.drain_burst(id)) {
        tokio::time::sleep(RETRY_DELAY).await;
    }
}
