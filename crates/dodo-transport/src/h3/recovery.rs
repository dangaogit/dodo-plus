use super::{Datagrams, datagram_queue_budget};
use crate::protected_datagram::{Encoded, Receiver, Sender};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

// Standard-size IP packets remain usable across a change in QUIC path MTU.
// Larger offload/jumbo packets can still use the negotiated reliable Capsule.
pub(super) const IP_MTU: usize = 1500;
const COPY_DELAY: Duration = Duration::from_millis(6);
const COPY_DEADLINE: Duration = Duration::from_millis(20);
const COPY_SLOTS: usize = 32;

#[derive(Default)]
pub(super) struct Recovery {
    pub(super) sender: Sender,
    pub(super) receiver: Receiver,
    last_loss: u64,
    copy_until: Option<Instant>,
    copies: Option<mpsc::Sender<CopyPacket>>,
}

impl Recovery {
    pub(super) fn recently_lossy(&mut self, path: &quinn::PathStats, now: Instant) -> bool {
        // Quinn excludes PLPMTUD probes from lost_packets.
        let lost = path.lost_packets;
        if lost > self.last_loss {
            self.copy_until =
                Some(now + (path.rtt * 8).clamp(Duration::from_secs(2), Duration::from_secs(10)));
        }
        self.last_loss = lost;
        self.copy_until.is_some_and(|until| now < until)
    }

    pub(super) fn schedule_copy(
        &mut self,
        conn: &quinn::Connection,
        association: &Arc<Datagrams>,
        id: u64,
        frames: Encoded,
        cost: usize,
        now: Instant,
    ) {
        let tx = self.copies.get_or_insert_with(|| {
            let (tx, rx) = mpsc::channel(COPY_SLOTS);
            association.runtime.spawn(send_copies(
                conn.clone(),
                Arc::downgrade(association),
                id,
                rx,
            ));
            tx
        });
        // The original was already sent; optional copies never block capture.
        let _ = tx.try_send(CopyPacket {
            frames,
            cost,
            queued: now,
        });
    }

    pub(super) fn stop_sending(&mut self) {
        self.copies.take();
    }
}

struct CopyPacket {
    frames: Encoded,
    cost: usize,
    queued: Instant,
}

/// Preserve room for original packets when sending an optional delayed copy.
pub(super) fn admits(
    capacity: usize,
    space: usize,
    cost: usize,
    path: &quinn::PathStats,
    copy: bool,
) -> bool {
    let queued = capacity.saturating_sub(space);
    if copy {
        // A copy can use at most half of the pacing budget. When the window
        // is small, only submit it to an empty datagram queue. Also reserve
        // physical space for a full-size original and its fragment headers.
        let budget = datagram_queue_budget(capacity, cost.saturating_mul(2), path.cwnd, path.rtt);
        cost <= space.saturating_sub(2048) && queued.saturating_add(cost) <= budget / 2
    } else {
        // TUN and the relay can release a small burst in one scheduler poll.
        let budget = datagram_queue_budget(capacity, cost.saturating_mul(8), path.cwnd, path.rtt);
        cost <= space && queued.saturating_add(cost) <= budget
    }
}

pub(super) fn payload_limit(raw: usize, prefix: usize, max_wire: usize, capacity: usize) -> usize {
    let fits = |len| {
        crate::protected_datagram::wire_cost(prefix, len, max_wire)
            .is_some_and(|cost| cost <= capacity)
    };
    if fits(IP_MTU) {
        return IP_MTU;
    }
    // Only unusual peer datagram limits or tiny send buffers need this search.
    let (mut lo, mut hi) = (raw, IP_MTU);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

async fn send_copies(
    conn: quinn::Connection,
    association: Weak<Datagrams>,
    id: u64,
    mut copies: mpsc::Receiver<CopyPacket>,
) {
    loop {
        let packet = tokio::select! {
            _ = conn.closed() => return,
            item = copies.recv() => match item { Some(item) => item, None => return },
        };
        // Delay the second enqueue to reduce correlated losses in a QUIC/GSO
        // burst. Discard a stale copy if the runtime was busy.
        tokio::time::sleep_until((packet.queued + COPY_DELAY).into()).await;
        if packet.queued.elapsed() > COPY_DEADLINE {
            continue;
        }
        let Some(association) = association.upgrade() else {
            return;
        };
        let binding = association.binding.lock().unwrap();
        if !binding
            .as_ref()
            .is_some_and(|b| b.id == id && b.committed && b.send_open)
        {
            return;
        }
        // A deferred original always takes precedence over a speculative copy.
        if binding.as_ref().is_some_and(|b| !b.pending.is_empty()) {
            continue;
        }
        if admits(
            association.send_capacity,
            conn.datagram_send_buffer_space(),
            packet.cost,
            &conn.stats().path,
            true,
        ) {
            for frame in packet.frames {
                if conn.send_datagram(frame).is_err() {
                    break;
                }
                association
                    .stats
                    .copy_frames
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_follow_new_data_loss_and_stop_after_recovery() {
        let mut recovery = Recovery::default();
        let mut path = quinn::PathStats::default();
        path.rtt = Duration::from_millis(180);
        path.lost_plpmtud_probes = 4;
        let start = Instant::now();
        assert!(!recovery.recently_lossy(&path, start));
        path.lost_packets = 1;
        assert!(recovery.recently_lossy(&path, start));
        assert!(recovery.recently_lossy(&path, start + Duration::from_secs(1)));
        assert!(!recovery.recently_lossy(&path, start + Duration::from_secs(2)));
        path.lost_packets = 2;
        assert!(recovery.recently_lossy(&path, start + Duration::from_secs(3)));
    }

    #[test]
    fn optional_copies_leave_admission_room_for_originals() {
        let mut path = quinn::PathStats::default();
        path.rtt = Duration::from_millis(180);
        path.cwnd = 12_000;
        let capacity = 64 * 1024;
        let cost = 1200;
        let space = capacity - 7 * cost;
        assert!(admits(capacity, space, cost, &path, false));
        assert!(!admits(capacity, space, cost, &path, true));
        assert!(!admits(capacity, capacity - cost, cost, &path, true));
        assert!(admits(capacity, capacity, cost, &path, true));
        assert!(!admits(capacity, cost - 1, cost, &path, false));
    }
}
