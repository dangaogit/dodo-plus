//! Nonblocking packet admission with a byte budget shared across queues.
//! The permit stays with the packet during I/O, including cancellation paths.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Queued,
    Full,
    Closed,
}

pub struct Packet {
    pub bytes: bytes::Bytes,
    _permit: OwnedSemaphorePermit,
    _slot: Option<OwnedSemaphorePermit>,
}

struct PacketSlots {
    reserved: Arc<Semaphore>,
    overflow: Option<Arc<Semaphore>>,
}

pub struct PacketSender {
    tx: mpsc::Sender<Packet>,
    budget: Arc<Semaphore>,
    dropped: Arc<AtomicU64>,
    queued: Option<Arc<AtomicU64>>,
    label: &'static str,
    slots: Option<PacketSlots>,
}

pub fn channel(
    depth: usize,
    budget: Arc<Semaphore>,
    label: &'static str,
) -> (PacketSender, mpsc::Receiver<Packet>) {
    channel_with_dropped(depth, budget, label, Arc::new(AtomicU64::new(0)), None)
}

/// Same admission path, but drop / queue gauges are shared with `get_status`.
pub fn channel_with_dropped(
    depth: usize,
    budget: Arc<Semaphore>,
    label: &'static str,
    dropped: Arc<AtomicU64>,
    queued: Option<Arc<AtomicU64>>,
) -> (PacketSender, mpsc::Receiver<Packet>) {
    let (tx, rx) = mpsc::channel(depth);
    (
        PacketSender {
            tx,
            budget,
            dropped,
            queued,
            label,
            slots: None,
        },
        rx,
    )
}

impl PacketSender {
    pub(crate) fn with_packet_slots(
        mut self,
        reserved: usize,
        overflow: Option<Arc<Semaphore>>,
    ) -> Self {
        self.slots = Some(PacketSlots {
            reserved: Arc::new(Semaphore::new(reserved)),
            overflow,
        });
        self
    }

    pub fn try_send(&self, bytes: &[u8]) -> SendOutcome {
        let result = if self.tx.is_closed() {
            SendOutcome::Closed
        } else if let Ok(slot) = self.tx.try_reserve() {
            match self.admit(bytes) {
                Some(packet) => {
                    slot.send(packet);
                    SendOutcome::Queued
                }
                None => SendOutcome::Full,
            }
        } else if self.tx.is_closed() {
            SendOutcome::Closed
        } else {
            SendOutcome::Full
        };
        if result != SendOutcome::Queued {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            // Exponential sampling bounds logging even under sustained packet loss.
            if dropped.is_power_of_two() {
                tracing::warn!(queue = self.label, ?result, dropped, "PROXY packet dropped");
            }
        }
        self.note_queued();
        result
    }

    fn admit(&self, bytes: &[u8]) -> Option<Packet> {
        let slot = match &self.slots {
            Some(slots) => Some(
                slots
                    .reserved
                    .clone()
                    .try_acquire_owned()
                    .ok()
                    .or_else(|| slots.overflow.as_ref()?.clone().try_acquire_owned().ok())?,
            ),
            None => None,
        };
        let permit = self
            .budget
            .clone()
            .try_acquire_many_owned(bytes.len() as u32)
            .ok()?;
        Some(Packet {
            bytes: bytes::Bytes::copy_from_slice(bytes),
            _permit: permit,
            _slot: slot,
        })
    }

    fn note_queued(&self) {
        if let Some(gauge) = &self.queued {
            let depth = self.tx.max_capacity().saturating_sub(self.tx.capacity()) as u64;
            gauge.store(depth, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn budget_covers_all_queues_and_inflight_packets_until_drop() {
        let budget = Arc::new(Semaphore::new(6));
        let (a, mut a_rx) = channel(2, budget.clone(), "test-a");
        let (b, mut b_rx) = channel(2, budget.clone(), "test-b");
        assert_eq!(a.try_send(b"four"), SendOutcome::Queued);
        let inflight = a_rx.recv().await.unwrap();
        assert_eq!(b.try_send(b"two"), SendOutcome::Full);
        assert_eq!(b.try_send(b"ok"), SendOutcome::Queued);
        assert_eq!(budget.available_permits(), 0);
        drop(inflight);
        assert_eq!(a.try_send(b"four"), SendOutcome::Queued);
        drop(a_rx);
        drop(b_rx.recv().await);
        assert_eq!(budget.available_permits(), 6);
        assert_eq!(a.try_send(b"x"), SendOutcome::Closed);
        assert_eq!(budget.available_permits(), 6);
    }

    #[tokio::test]
    async fn full_channel_does_not_reserve_bytes_or_reorder_packets() {
        let budget = Arc::new(Semaphore::new(100));
        let (tx, mut rx) = channel(1, budget.clone(), "test");
        assert_eq!(tx.try_send(b"one"), SendOutcome::Queued);
        assert_eq!(tx.try_send(b"two"), SendOutcome::Full);
        assert_eq!(budget.available_permits(), 97);
        assert_eq!(tx.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(rx.recv().await.unwrap().bytes.as_ref(), b"one");
        assert_eq!(tx.try_send(b"two"), SendOutcome::Queued);
        assert_eq!(rx.recv().await.unwrap().bytes.as_ref(), b"two");
        assert_eq!(budget.available_permits(), 100);
    }

    #[tokio::test]
    async fn sharded_slots_share_overflow_and_reserve_capacity_for_each_shard() {
        let budget = Arc::new(Semaphore::new(4));
        let overflow = Arc::new(Semaphore::new(2));
        let (a, mut a_rx) = channel(3, budget.clone(), "shard-a");
        let (b, b_rx) = channel(3, budget.clone(), "shard-b");
        let a = a.with_packet_slots(1, Some(overflow.clone()));
        let b = b.with_packet_slots(1, Some(overflow.clone()));

        assert_eq!(a.try_send(b"a"), SendOutcome::Queued);
        let inflight = a_rx.recv().await.unwrap();
        assert_eq!(
            a.try_send(b"too large for remaining bytes"),
            SendOutcome::Full
        );
        assert_eq!(overflow.available_permits(), 2);
        assert_eq!(a.try_send(b"b"), SendOutcome::Queued);
        assert_eq!(a.try_send(b"c"), SendOutcome::Queued);
        assert_eq!(overflow.available_permits(), 0);
        // The physical queue has room, but the in-flight packet still owns a
        // slot and the last slot is reserved for the other shard.
        assert_eq!(a.try_send(b"d"), SendOutcome::Full);
        assert_eq!(
            b.try_send(b"too large for remaining bytes"),
            SendOutcome::Full
        );
        assert_eq!(b.try_send(b"d"), SendOutcome::Queued);
        assert_eq!(budget.available_permits(), 0);
        assert_eq!(b.try_send(b"e"), SendOutcome::Full);

        drop(inflight);
        assert_eq!(a.try_send(b"f"), SendOutcome::Queued);
        drop(a_rx);
        assert_eq!(a.try_send(b"g"), SendOutcome::Closed);
        assert_eq!(overflow.available_permits(), 2);
        assert_eq!(budget.available_permits(), 3);
        assert_eq!(b.try_send(b"h"), SendOutcome::Queued);
        assert_eq!(b.try_send(b"i"), SendOutcome::Queued);
        assert_eq!(overflow.available_permits(), 0);
        drop(b_rx);
        assert_eq!(overflow.available_permits(), 2);
        assert_eq!(budget.available_permits(), 4);
    }
}
