//! Bounded LRU storage with constant-time lookup, promotion and removal.

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug)]
struct Entry<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug)]
pub struct LruMap<K, V> {
    index: HashMap<K, usize>,
    entries: Vec<Option<Entry<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    capacity: usize,
}

impl<K: Eq + Hash + Clone, V> LruMap<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            index: HashMap::new(),
            entries: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            capacity,
        }
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    pub fn clear(&mut self) {
        self.index.clear();
        self.entries.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }
    /// Inspect without changing recency.
    pub fn peek(&self, key: &K) -> Option<&V> {
        let i = *self.index.get(key)?;
        Some(&self.entries[i].as_ref()?.value)
    }
    pub fn get(&mut self, key: &K) -> Option<&V> {
        self.get_mut(key).map(|value| &*value)
    }
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let i = *self.index.get(key)?;
        self.promote(i);
        Some(&mut self.entries[i].as_mut().expect("indexed entry").value)
    }
    /// Return only a capacity eviction. Updating an existing key is not an eviction.
    pub fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(&i) = self.index.get(&key) {
            self.entries[i].as_mut().expect("indexed entry").value = value;
            self.promote(i);
            return None;
        }
        if self.capacity == 0 {
            return Some((key, value));
        }
        let evicted = if self.len() == self.capacity {
            self.pop_where(|_, _| true)
        } else {
            None
        };
        let i = self.free.pop().unwrap_or_else(|| {
            self.entries.push(None);
            self.entries.len() - 1
        });
        self.index.insert(key.clone(), i);
        self.entries[i] = Some(Entry {
            key,
            value,
            prev: None,
            next: None,
        });
        self.link_front(i);
        evicted
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let i = *self.index.get(key)?;
        Some(self.remove_at(i).1)
    }
    /// Evict the least-recent eligible entry; scan only on the caller's cold path.
    pub fn pop_where(&mut self, mut eligible: impl FnMut(&K, &V) -> bool) -> Option<(K, V)> {
        let mut cursor = self.tail;
        while let Some(i) = cursor {
            let entry = self.entries[i].as_ref().expect("linked entry");
            cursor = entry.prev;
            if eligible(&entry.key, &entry.value) {
                return Some(self.remove_at(i));
            }
        }
        None
    }
    fn remove_at(&mut self, i: usize) -> (K, V) {
        self.unlink(i);
        let entry = self.entries[i].take().expect("indexed entry");
        self.index.remove(&entry.key);
        self.free.push(i);
        (entry.key, entry.value)
    }
    fn promote(&mut self, i: usize) {
        if self.head != Some(i) {
            self.unlink(i);
            self.link_front(i);
        }
    }
    fn unlink(&mut self, i: usize) {
        let entry = self.entries[i].as_ref().expect("linked entry");
        let (prev, next) = (entry.prev, entry.next);
        if let Some(prev) = prev {
            self.entries[prev].as_mut().unwrap().next = next;
        } else {
            self.head = next;
        }
        if let Some(next) = next {
            self.entries[next].as_mut().unwrap().prev = prev;
        } else {
            self.tail = prev;
        }
    }
    fn link_front(&mut self, i: usize) {
        let entry = self.entries[i].as_mut().expect("indexed entry");
        entry.prev = None;
        entry.next = self.head;
        if let Some(head) = self.head {
            self.entries[head].as_mut().unwrap().prev = Some(i);
        } else {
            self.tail = Some(i);
        }
        self.head = Some(i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_replacement_and_selective_eviction_preserve_other_entries() {
        let mut lru = LruMap::new(3);
        lru.insert(1, "one");
        lru.insert(2, "two");
        lru.insert(3, "three");
        assert_eq!(lru.insert(2, "updated"), None);
        assert_eq!(lru.pop_where(|key, _| *key == 3), Some((3, "three")));
        assert_eq!(lru.pop_where(|_, value| *value == "missing"), None);
        assert_eq!(lru.pop_where(|_, _| true), Some((1, "one")));
        assert_eq!(lru.get(&2), Some(&"updated"));
        lru.clear();
        assert!(lru.is_empty());
        assert_eq!(lru.insert(4, "four"), None);
        assert_eq!(lru.remove(&4), Some("four"));
        assert!(lru.is_empty());
    }

    #[test]
    fn zero_capacity_retains_nothing() {
        let mut lru = LruMap::new(0);
        assert_eq!(lru.insert(1, 2), Some((1, 2)));
        assert_eq!(lru.get(&1), None);
    }

    #[test]
    fn lru_promotes_hits_and_reuses_removed_slots() {
        let mut lru = LruMap::new(2);
        assert_eq!(lru.insert(1, "one"), None);
        assert_eq!(lru.insert(2, "two"), None);
        assert_eq!(lru.get(&1), Some(&"one"));
        assert_eq!(lru.insert(3, "three"), Some((2, "two")));
        assert_eq!(lru.remove(&1), Some("one"));
        assert_eq!(lru.insert(4, "four"), None);
        assert_eq!(lru.insert(5, "five"), Some((3, "three")));
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.get(&4), Some(&"four"));
        assert_eq!(lru.get(&5), Some(&"five"));
    }
}
