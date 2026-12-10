//! Payload framing for the Dodo IP request's negotiated protected HTTP Datagram context.
//!
//! All integers are big-endian. The first eight bytes hold a 63-bit sequence
//! number and a fragment flag in the high bit. A whole packet follows that
//! header directly. A fragment has a two-byte original length, a two-byte
//! fragment stride, and a one-byte zero-based index before the fragment data.
//! The stride fixes every offset and the length of every fragment, including
//! the final one. Redundant copies reuse the same frame bytes.

use bytes::{BufMut, Bytes, BytesMut};
use std::time::{Duration, Instant};

const SEQUENCE_LEN: usize = 8;
const FRAGMENT_HEADER_LEN: usize = SEQUENCE_LEN + 5;
const FRAGMENT_FLAG: u64 = 1 << 63;
pub(crate) const MAX_PACKET: usize = 8 * 1024;
const MIN_FRAGMENT_STRIDE: usize = 256;
const MAX_FRAGMENTS: usize = 16;

const WINDOW_LEN: u64 = 1024;
const WORD_BITS: u64 = u64::BITS as u64;
// A window that starts mid-word can span one extra word.
const WINDOW_WORDS: usize = (WINDOW_LEN / WORD_BITS + 1) as usize;
const MAX_PARTIALS: usize = 16;
const MAX_PARTIAL_BYTES: usize = 64 * 1024;
const PARTIAL_LIFETIME: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(crate) struct Sender {
    next: u64,
}

impl Sender {
    pub(crate) fn take_sequence(&mut self) -> Option<u64> {
        if self.next == FRAGMENT_FLAG {
            return None;
        }
        let sequence = self.next;
        self.next += 1;
        Some(sequence)
    }
}

#[derive(Clone)]
pub(crate) struct Encoded {
    first: Bytes,
    rest: Vec<Bytes>,
}

impl Encoded {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Bytes> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

impl IntoIterator for Encoded {
    type Item = Bytes;
    type IntoIter = std::iter::Chain<std::iter::Once<Bytes>, std::vec::IntoIter<Bytes>>;

    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.first).chain(self.rest)
    }
}

enum Layout {
    Whole,
    Fragmented { stride: usize, count: usize },
}

fn layout(prefix_len: usize, payload_len: usize, max_wire_len: usize) -> Option<Layout> {
    if !(1..=MAX_PACKET).contains(&payload_len) {
        return None;
    }
    let available = max_wire_len.checked_sub(prefix_len)?;
    if payload_len + SEQUENCE_LEN <= available {
        return Some(Layout::Whole);
    }

    let stride = available.checked_sub(FRAGMENT_HEADER_LEN)?;
    if stride < MIN_FRAGMENT_STRIDE {
        return None;
    }
    let count = payload_len.div_ceil(stride);
    (count <= MAX_FRAGMENTS).then_some(Layout::Fragmented { stride, count })
}

pub(crate) fn wire_cost(
    prefix_len: usize,
    payload_len: usize,
    max_wire_len: usize,
) -> Option<usize> {
    let (header_len, count) = match layout(prefix_len, payload_len, max_wire_len)? {
        Layout::Whole => (SEQUENCE_LEN, 1),
        Layout::Fragmented { count, .. } => (FRAGMENT_HEADER_LEN, count),
    };
    (prefix_len + header_len)
        .checked_mul(count)?
        .checked_add(payload_len)
}

pub(crate) fn encode(
    prefix: &[u8],
    sequence: u64,
    packet: &[u8],
    max_wire_len: usize,
) -> Option<Encoded> {
    if sequence >= FRAGMENT_FLAG {
        return None;
    }
    let Layout::Fragmented { stride, .. } = layout(prefix.len(), packet.len(), max_wire_len)?
    else {
        let mut wire = BytesMut::with_capacity(prefix.len() + SEQUENCE_LEN + packet.len());
        wire.extend_from_slice(prefix);
        wire.put_u64(sequence);
        wire.extend_from_slice(packet);
        return Some(Encoded {
            first: wire.freeze(),
            rest: Vec::new(),
        });
    };
    let mut fragments = packet.chunks(stride).enumerate().map(|(index, fragment)| {
        let mut wire = BytesMut::with_capacity(prefix.len() + FRAGMENT_HEADER_LEN + fragment.len());
        wire.extend_from_slice(prefix);
        wire.put_u64(sequence | FRAGMENT_FLAG);
        wire.put_u16(packet.len() as u16);
        wire.put_u16(stride as u16);
        wire.put_u8(index as u8);
        wire.extend_from_slice(fragment);
        wire.freeze()
    });
    Some(Encoded {
        first: fragments.next()?,
        rest: fragments.collect(),
    })
}

#[derive(Default)]
struct Word {
    generation: u64,
    delivered: u64,
}

#[derive(Default)]
pub(crate) struct Receiver {
    newest: Option<u64>,
    window: [Word; WINDOW_WORDS],
    partials: Vec<Partial>,
    partial_bytes: usize,
}

struct Partial {
    sequence: u64,
    created: Instant,
    stride: usize,
    remaining: usize,
    received: u16,
    packet: BytesMut,
}

impl Receiver {
    pub(crate) fn receive(&mut self, wire: Bytes) -> Option<Bytes> {
        self.receive_inner(wire, Instant::now)
    }

    fn receive_inner(&mut self, wire: Bytes, now: impl FnOnce() -> Instant) -> Option<Bytes> {
        let header = u64::from_be_bytes(wire.get(..SEQUENCE_LEN)?.try_into().ok()?);
        let sequence = header & !FRAGMENT_FLAG;
        if self.is_stale(sequence) || self.was_delivered(sequence) {
            return None;
        }
        if header & FRAGMENT_FLAG == 0 {
            if !(1..=MAX_PACKET).contains(&(wire.len() - SEQUENCE_LEN)) {
                return None;
            }
            self.record_delivery(sequence);
            if !self.partials.is_empty() {
                self.prune(now(), Some(sequence));
            }
            return Some(wire.slice(SEQUENCE_LEN..));
        }

        let fields = wire.get(SEQUENCE_LEN..FRAGMENT_HEADER_LEN)?;
        let total = u16::from_be_bytes([fields[0], fields[1]]) as usize;
        let stride = u16::from_be_bytes([fields[2], fields[3]]) as usize;
        let index = fields[4] as usize;
        if total > MAX_PACKET || stride < MIN_FRAGMENT_STRIDE || stride >= total {
            return None;
        }
        let fragments = total.div_ceil(stride);
        if fragments > MAX_FRAGMENTS || index >= fragments {
            return None;
        }
        let offset = index * stride;
        let data = &wire[FRAGMENT_HEADER_LEN..];
        if data.len() != stride.min(total - offset) {
            return None;
        }

        let now = now();
        self.prune(now, None);
        let position = match self.partials.iter().position(|p| p.sequence == sequence) {
            Some(position) => position,
            None => {
                while self.partials.len() >= MAX_PARTIALS
                    || self.partial_bytes + total > MAX_PARTIAL_BYTES
                {
                    let evicted = self.partials.remove(0);
                    self.partial_bytes -= evicted.packet.len();
                }
                self.partial_bytes += total;
                self.partials.push(Partial {
                    sequence,
                    created: now,
                    stride,
                    remaining: fragments,
                    received: 0,
                    packet: BytesMut::zeroed(total),
                });
                self.partials.len() - 1
            }
        };
        let partial = &mut self.partials[position];
        let bit = 1 << index;
        if partial.stride != stride || partial.packet.len() != total || partial.received & bit != 0
        {
            return None;
        }
        partial.packet[offset..offset + data.len()].copy_from_slice(data);
        partial.received |= bit;
        partial.remaining -= 1;
        if partial.remaining != 0 {
            return None;
        }
        let complete = self.partials.remove(position).packet;
        self.partial_bytes -= complete.len();
        self.record_delivery(sequence);
        self.prune(now, None);
        Some(complete.freeze())
    }

    fn is_stale(&self, sequence: u64) -> bool {
        self.newest
            .is_some_and(|newest| newest.saturating_sub(sequence) >= WINDOW_LEN)
    }

    fn was_delivered(&self, sequence: u64) -> bool {
        let generation = sequence / WORD_BITS;
        let word = &self.window[(generation % WINDOW_WORDS as u64) as usize];
        word.generation == generation && word.delivered & (1 << (sequence % WORD_BITS)) != 0
    }

    fn record_delivery(&mut self, sequence: u64) {
        self.newest = Some(self.newest.unwrap_or(sequence).max(sequence));
        let generation = sequence / WORD_BITS;
        let word = &mut self.window[(generation % WINDOW_WORDS as u64) as usize];
        if word.generation != generation {
            *word = Word {
                generation,
                delivered: 0,
            };
        }
        word.delivered |= 1 << (sequence % WORD_BITS);
    }

    fn prune(&mut self, now: Instant, delivered: Option<u64>) {
        let oldest = self.newest.unwrap_or(0).saturating_sub(WINDOW_LEN - 1);
        self.partials.retain(|partial| {
            let keep = Some(partial.sequence) != delivered
                && partial.sequence >= oldest
                && now.duration_since(partial.created) < PARTIAL_LIFETIME;
            if !keep {
                self.partial_bytes -= partial.packet.len();
            }
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(sequence: u64) -> Bytes {
        encode(&[], sequence, b"packet", 1200)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
    }

    fn fragments(sequence: u64, total: usize, stride: usize) -> Vec<Bytes> {
        let packet: Vec<_> = (0..total).map(|index| index as u8).collect();
        encode(&[], sequence, &packet, stride + FRAGMENT_HEADER_LEN)
            .unwrap()
            .into_iter()
            .collect()
    }

    fn malformed(total: u16, stride: u16, index: u8, data_len: usize) -> Bytes {
        let mut wire = BytesMut::new();
        wire.put_u64(FRAGMENT_FLAG | (FRAGMENT_FLAG - 1));
        wire.put_u16(total);
        wire.put_u16(stride);
        wire.put_u8(index);
        wire.resize(FRAGMENT_HEADER_LEN + data_len, 0);
        wire.freeze()
    }

    #[test]
    fn sequence_lifetime_is_local_to_one_direction() {
        let mut first = Sender::default();
        let mut second = Sender::default();
        assert_eq!(first.take_sequence(), Some(0));
        assert_eq!(first.take_sequence(), Some(1));
        assert_eq!(second.take_sequence(), Some(0));

        let mut end = Sender {
            next: FRAGMENT_FLAG - 1,
        };
        assert_eq!(end.take_sequence(), Some(FRAGMENT_FLAG - 1));
        assert_eq!(end.take_sequence(), None);
        assert_eq!(end.take_sequence(), None);

        let mut first = Receiver::default();
        let mut second = Receiver::default();
        assert!(first.receive(whole(64)).is_some());
        assert!(first.receive(whole(64)).is_none());
        assert!(second.receive(whole(64)).is_some());
    }

    #[test]
    fn reordered_whole_duplicates_drop_at_window_edges_and_after_jumps() {
        let mut rx = Receiver::default();
        assert!(rx.receive(whole(63)).is_some());
        assert!(rx.receive(whole(1086)).is_some());
        assert!(rx.receive(whole(63)).is_none());
        assert!(rx.receive(whole(64)).is_some());
        assert!(rx.receive(whole(62)).is_none());
        assert!(rx.receive(whole(1087)).is_some());
        assert!(rx.receive(whole(63)).is_none());
        assert!(rx.receive(whole(64)).is_none());

        let last = FRAGMENT_FLAG - 1;
        assert!(rx.receive(whole(last)).is_some());
        assert!(rx.receive(whole(1087)).is_none());
        assert!(rx.receive(whole(last - WINDOW_LEN + 1)).is_some());
        assert!(rx.receive(whole(last - WINDOW_LEN + 1)).is_none());
        assert!(rx.receive(whole(last - WINDOW_LEN)).is_none());
    }

    #[test]
    fn preflight_agrees_with_actual_wire_sizes() {
        let prefix = [40, 1];
        for (payload_len, wire_limit, expected_count) in
            [(1228, 1160, 2), (1480, 1490, 1), (8192, 527, 16)]
        {
            let packet = vec![17; payload_len];
            let encoded = encode(&prefix, 42, &packet, wire_limit).unwrap();
            assert_eq!(encoded.iter().count(), expected_count);
            assert_eq!(
                wire_cost(prefix.len(), packet.len(), wire_limit),
                Some(encoded.iter().map(Bytes::len).sum())
            );
            let mut rx = Receiver::default();
            let mut decoded = None;
            for wire in encoded {
                assert_eq!(wire[..prefix.len()], prefix);
                assert!(wire.len() <= wire_limit);
                decoded = rx.receive(wire.slice(prefix.len()..)).or(decoded);
            }
            assert_eq!(decoded.unwrap(), packet);
        }
        assert!(wire_cost(prefix.len(), 8192, 526).is_none());
        assert!(wire_cost(prefix.len(), 0, 1160).is_none());
        assert!(wire_cost(prefix.len(), 8193, 1160).is_none());
        assert!(wire_cost(prefix.len(), 1228, 1).is_none());
    }

    #[test]
    fn fragments_complete_once_after_reordering_and_interleaved_copies() {
        let a = fragments(4, 1228, 1100);
        let b = fragments(5, 1480, 1100);
        let mut rx = Receiver::default();
        assert!(rx.receive(a[1].clone()).is_none());
        assert!(rx.receive(a[1].clone()).is_none());
        assert!(rx.receive(b[0].clone()).is_none());
        assert!(rx.receive(b[1].clone()).is_some());
        assert!(rx.receive(b[0].clone()).is_none());
        let packet = rx.receive(a[0].clone()).unwrap();
        assert_eq!(packet.len(), 1228);
        assert!(packet.iter().enumerate().all(|(i, byte)| *byte == i as u8));
        assert!(rx.receive(a[0].clone()).is_none());
        assert!(rx.receive(a[1].clone()).is_none());
        assert_eq!(rx.partial_bytes, 0);
    }

    #[test]
    fn malformed_fragments_do_not_allocate_or_advance_the_window() {
        let mut rx = Receiver::default();
        let cases = [
            Bytes::from_static(&[0]),
            Bytes::copy_from_slice(&FRAGMENT_FLAG.to_be_bytes()),
            Bytes::copy_from_slice(&(FRAGMENT_FLAG - 1).to_be_bytes()),
            malformed(8193, 1100, 0, 1100),
            malformed(1480, 0, 0, 0),
            malformed(1480, 255, 0, 255),
            malformed(1480, 1480, 0, 1480),
            malformed(1480, 1100, 2, 0),
            malformed(1480, 1100, 1, 381),
            malformed(8192, 256, 0, 256),
        ];
        for wire in cases {
            assert!(rx.receive(wire).is_none());
        }
        assert_eq!(rx.partial_bytes, 0);
        assert!(rx.partials.is_empty());
        assert!(rx.receive(whole(0)).is_some());
    }

    #[test]
    fn conflicting_fragment_layout_does_not_change_existing_assembly() {
        let expected = fragments(4, 1228, 1100);
        let conflict = fragments(4, 1200, 1000);
        let mut rx = Receiver::default();
        assert!(rx.receive(expected[0].clone()).is_none());
        assert!(rx.receive(conflict[1].clone()).is_none());
        let packet = rx.receive(expected[1].clone()).unwrap();
        assert_eq!(packet.len(), 1228);
    }

    #[test]
    fn assemblies_expire_from_their_first_fragment_and_drop_on_sequence_jump() {
        let a = fragments(4, 1228, 1100);
        let initial = Instant::now();
        let mut rx = Receiver::default();
        assert!(rx.receive_inner(a[0].clone(), || initial).is_none());
        assert!(
            rx.receive_inner(a[0].clone(), || initial + PARTIAL_LIFETIME / 2)
                .is_none()
        );
        assert!(
            rx.receive_inner(a[1].clone(), || initial + PARTIAL_LIFETIME)
                .is_none()
        );
        assert!(
            rx.receive_inner(a[0].clone(), || initial + PARTIAL_LIFETIME)
                .is_some()
        );
        let far = fragments(1 << 40, 1228, 1100);
        assert!(rx.receive(far[0].clone()).is_none());
        assert!(rx.receive(whole(3)).is_some());
        assert!(rx.receive(far[1].clone()).is_some());
        assert!(rx.receive(whole(3)).is_none());

        let pending = fragments(1 << 41, 1228, 1100);
        assert!(rx.receive(pending[0].clone()).is_none());
        assert!(rx.receive(whole((1 << 41) + WINDOW_LEN)).is_some());
        assert!(rx.receive(pending[1].clone()).is_none());
        assert_eq!(rx.partial_bytes, 0);
    }

    #[test]
    fn reassembly_enforces_both_memory_and_count_limits() {
        let mut rx = Receiver::default();
        for sequence in 0..17 {
            let wires = fragments(sequence, MAX_PACKET, 1100);
            assert!(rx.receive(wires[0].clone()).is_none());
        }
        assert_eq!(rx.partials.len(), 8);
        assert_eq!(rx.partial_bytes, MAX_PARTIAL_BYTES);
        assert_eq!(rx.partials[0].sequence, 9);

        for sequence in 17..33 {
            let wires = fragments(sequence, 1228, 1100);
            assert!(rx.receive(wires[0].clone()).is_none());
        }
        assert_eq!(rx.partials.len(), MAX_PARTIALS);
        assert_eq!(rx.partial_bytes, MAX_PARTIALS * 1228);
        assert_eq!(rx.partials[0].sequence, 17);
    }
}
