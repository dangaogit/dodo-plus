//! Bounded IPv4 fragment reassembly at the client capture boundary.
use crate::lru::LruMap;
use bytes::Bytes;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub const REASSEMBLY_BUDGET: usize = 256 * 1024;
const SLOT_CHARGE: usize = 256;
const PART_CHARGE: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy)]
pub struct Ipv4Frag {
    pub id: u16,
    pub offset: u16,
    pub more: bool,
}
pub fn ipv4_frag(ip: &[u8]) -> Option<Ipv4Frag> {
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    let header = usize::from(ip[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if header < 20 || total < header || total > ip.len() {
        return None;
    }
    let flags = u16::from_be_bytes([ip[6], ip[7]]);
    (flags & 0x3fff != 0).then_some(Ipv4Frag {
        id: u16::from_be_bytes([ip[4], ip[5]]),
        offset: (flags & 0x1fff) * 8,
        more: flags & 0x2000 != 0,
    })
}
type Key = ([u8; 4], [u8; 4], u8, u16);
struct Slot {
    first_seen: Instant,
    header: Option<Vec<u8>>,
    parts: BTreeMap<usize, Bytes>,
    total: Option<usize>,
    poisoned: bool,
    charge: usize,
}
#[derive(Default, Debug, Clone, Copy)]
pub struct Stats {
    pub reassembled: u64,
    pub dropped: u64,
    pub timeout: u64,
}
pub struct Reassembler {
    slots: LruMap<Key, Slot>,
    bytes: usize,
    stats: Stats,
}
impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}
impl Reassembler {
    pub fn new() -> Self {
        Self {
            slots: LruMap::new(64),
            bytes: 0,
            stats: Stats::default(),
        }
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    /// Includes conservative metadata charges, not just payload storage.
    pub fn buffered_bytes(&self) -> usize {
        self.bytes
    }
    pub fn expire(&mut self, now: Instant) {
        while let Some((_, slot)) = self
            .slots
            .pop_where(|_, s| now.saturating_duration_since(s.first_seen) >= TIMEOUT)
        {
            self.bytes -= slot.charge;
            if !slot.poisoned {
                self.stats.timeout += 1;
            }
        }
    }
    pub fn push(&mut self, ip: &[u8], now: Instant) -> Option<Bytes> {
        self.expire(now);
        let frag = ipv4_frag(ip)?;
        let header = usize::from(ip[0] & 15) * 4;
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        let payload = &ip[header..total];
        let start = usize::from(frag.offset);
        let end = start + payload.len();
        let key: Key = (
            ip[12..16].try_into().unwrap(),
            ip[16..20].try_into().unwrap(),
            ip[9],
            frag.id,
        );
        let mut slot = self
            .slots
            .remove(&key)
            .map(|s| {
                self.bytes -= s.charge;
                s
            })
            .unwrap_or(Slot {
                first_seen: now,
                header: None,
                parts: BTreeMap::new(),
                total: None,
                poisoned: false,
                charge: SLOT_CHARGE,
            });
        if slot.poisoned {
            self.insert(key, slot);
            return None;
        }
        if ip[6] & 0xc0 == 0
            && !(frag.more && payload.len() % 8 != 0)
            && !(!frag.more && slot.parts.keys().any(|&off| off > start))
            && slot
                .parts
                .get(&start)
                .is_some_and(|existing| existing.as_ref() == payload)
            && slot
                .total
                .is_none_or(|len| (!frag.more && end == len) || (frag.more && end < len))
        {
            self.insert(key, slot);
            return None;
        }
        let invalid = payload.is_empty()
            || (frag.more && payload.len() % 8 != 0)
            || ip[6] & 0xc0 != 0
            || end > 65535 - 20
            || slot.parts.len() >= 128
            || slot.total.is_some_and(|len| {
                end > len || (!frag.more && end != len) || (frag.more && end == len)
            })
            || (!frag.more && slot.parts.iter().any(|(off, p)| off + p.len() > end))
            || slot
                .parts
                .iter()
                .any(|(off, p)| start < off + p.len() && *off < end);
        if invalid {
            slot.poisoned = true;
            slot.parts.clear();
            slot.header = None;
            slot.charge = SLOT_CHARGE;
            self.stats.dropped += 1;
            self.insert(key, slot);
            return None;
        }
        // Reserve before copying, including the slot temporarily removed from
        // the LRU, so transient allocations obey the same global budget.
        let additional = payload.len() + PART_CHARGE + if start == 0 { header } else { 0 };
        while self.bytes + slot.charge + additional > REASSEMBLY_BUDGET {
            let Some((_, old)) = self.slots.pop_where(|_, _| true) else {
                self.stats.dropped += 1;
                return None;
            };
            self.bytes -= old.charge;
            if !old.poisoned {
                self.stats.dropped += 1;
            }
        }
        if start == 0 {
            slot.header = Some(ip[..header].to_vec());
            slot.charge += header;
        }
        if !frag.more {
            slot.total = Some(end);
        }
        slot.parts.insert(start, Bytes::copy_from_slice(payload));
        slot.charge += payload.len() + PART_CHARGE;
        if let (Some(header), Some(total)) = (&slot.header, slot.total) {
            let mut next = 0;
            for (off, bytes) in &slot.parts {
                if *off != next {
                    break;
                }
                next += bytes.len();
            }
            if next == total {
                if header.len() + total > 65535 {
                    self.stats.dropped += 1;
                    return None;
                }
                // Charge the completed output during the temporary overlap
                // with fragment storage, before allocating its contiguous body.
                while self.bytes + slot.charge + header.len() + total > REASSEMBLY_BUDGET {
                    let Some((_, old)) = self.slots.pop_where(|_, _| true) else {
                        break;
                    };
                    self.bytes -= old.charge;
                    if !old.poisoned {
                        self.stats.dropped += 1;
                    }
                }
                let mut packet = Vec::with_capacity(header.len() + total);
                packet.extend_from_slice(header);
                for part in slot.parts.values() {
                    packet.extend_from_slice(part);
                }
                let len = packet.len() as u16;
                packet[2..4].copy_from_slice(&len.to_be_bytes());
                packet[6..8].fill(0);
                packet[10..12].fill(0);
                let sum = crate::ipv4_udp::internet_checksum(&packet[..header.len()]);
                packet[10..12].copy_from_slice(&sum.to_be_bytes());
                self.stats.reassembled += 1;
                return Some(packet.into());
            }
        }
        self.insert(key, slot);
        None
    }
    fn insert(&mut self, key: Key, slot: Slot) {
        while self.bytes + slot.charge > REASSEMBLY_BUDGET {
            let Some((_, old)) = self.slots.pop_where(|_, _| true) else {
                return;
            };
            self.bytes -= old.charge;
            if !old.poisoned {
                self.stats.dropped += 1;
            }
        }
        self.bytes += slot.charge;
        if let Some((_, old)) = self.slots.insert(key, slot) {
            self.bytes -= old.charge;
            if !old.poisoned {
                self.stats.dropped += 1;
            }
        }
    }
}
