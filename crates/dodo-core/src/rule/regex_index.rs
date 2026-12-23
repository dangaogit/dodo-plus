//! Search an ordered set of domain patterns without allocating packet-time
//! scratch space, including on a worker's first lookup.
use regex_automata::{
    Input, MatchKind,
    dfa::{Automaton, OverlappingState, dense},
    nfa::thompson::{NFA, State},
    util::primitives::StateID,
};
use std::sync::Mutex;

use super::{MAX_REGEX_SIZE_LIMIT, RuleError};

// Overlapping patterns can otherwise cause exponential state growth.
const DFA_BUDGET: usize = 64 * 1024;

pub(super) enum RegexIndex {
    Combined(Box<dense::DFA<Vec<u32>>>),
    Individual(Vec<NFA>, Mutex<[States; 2]>),
}

impl RegexIndex {
    pub(super) fn build(rules: &[(String, String)]) -> Result<Self, RuleError> {
        let patterns: Vec<_> = rules.iter().map(|(p, _)| p.as_str()).collect();
        let mut compiler = NFA::compiler();
        compiler.configure(NFA::config().nfa_size_limit(Some(MAX_REGEX_SIZE_LIMIT)));
        let nfas = patterns
            .iter()
            .map(|p| {
                compiler
                    .build(p)
                    .map_err(|e| RuleError::InvalidDomainRegex(format!("{p}: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let combined = dense::Builder::new()
            .configure(
                dense::Config::new()
                    .match_kind(MatchKind::All)
                    .dfa_size_limit(Some(DFA_BUDGET))
                    .determinize_size_limit(Some(DFA_BUDGET)),
            )
            .build_many(&patterns);
        if let Ok(dfa) = combined {
            return Ok(Self::Combined(Box::new(dfa)));
        }

        // A large set or a Unicode word boundary may not admit a bounded DFA.
        // Reuse two state lists sized for the largest individual expression.
        let size = nfas.iter().map(|nfa| nfa.states().len()).max().unwrap_or(0);
        let scratch = Mutex::new([States::new(size), States::new(size)]);
        // Some platforms lazily allocate the native mutex on its first lock.
        drop(scratch.lock().unwrap());
        Ok(Self::Individual(nfas, scratch))
    }

    pub(super) fn find(&self, domain: &str) -> Option<usize> {
        match self {
            Self::Combined(dfa) => {
                let input = Input::new(domain);
                let mut state = OverlappingState::start();
                let mut first = None;
                loop {
                    dfa.try_search_overlapping_fwd(&input, &mut state)
                        .expect("unanchored DFA has no quit bytes");
                    let Some(hit) = state.get_match() else {
                        return first;
                    };
                    let index = hit.pattern().as_usize();
                    if index == 0 {
                        return Some(0);
                    }
                    first = Some(first.map_or(index, |i: usize| i.min(index)));
                }
            }
            Self::Individual(nfas, scratch) => {
                let mut lists = scratch.lock().unwrap();
                nfas.iter().position(|nfa| matches(nfa, domain, &mut lists))
            }
        }
    }
}

// Each state is visited at most once per byte, even for empty repetitions.
pub(super) struct States {
    ids: Vec<StateID>,
    seen: Vec<bool>,
}

impl States {
    fn new(size: usize) -> Self {
        Self {
            ids: Vec::with_capacity(size),
            seen: vec![false; size],
        }
    }

    fn add(&mut self, id: StateID) {
        if !self.seen[id.as_usize()] {
            self.seen[id.as_usize()] = true;
            self.ids.push(id);
        }
    }

    fn clear(&mut self) {
        for id in self.ids.drain(..) {
            self.seen[id.as_usize()] = false;
        }
    }
}

/// Only existence matters here. Follow zero-width transitions in the current
/// list and consuming transitions in the next, without tracking captures.
fn matches(nfa: &NFA, domain: &str, [current, next]: &mut [States; 2]) -> bool {
    let bytes = domain.as_bytes();
    current.clear();
    current.add(nfa.start_unanchored());
    for at in 0..=bytes.len() {
        next.clear();
        let mut i = 0;
        while i < current.ids.len() {
            let state = nfa.state(current.ids[i]);
            i += 1;
            match state {
                State::Match { .. } if domain.is_char_boundary(at) => return true,
                State::Capture { next, .. } => current.add(*next),
                State::Look { look, next } if nfa.look_matcher().matches(*look, bytes, at) => {
                    current.add(*next)
                }
                State::Union { alternates } => {
                    for &id in alternates {
                        current.add(id);
                    }
                }
                State::BinaryUnion { alt1, alt2 } => {
                    current.add(*alt1);
                    current.add(*alt2);
                }
                State::ByteRange { trans } if trans.matches(bytes, at) => next.add(trans.next),
                State::Sparse(t) => {
                    if let Some(id) = t.matches(bytes, at) {
                        next.add(id);
                    }
                }
                State::Dense(t) => {
                    if let Some(id) = t.matches(bytes, at) {
                        next.add(id);
                    }
                }
                _ => {}
            }
        }
        if next.ids.is_empty() {
            break;
        }
        std::mem::swap(current, next);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_matching_pattern_agrees_with_regex_in_both_engines() {
        for boundary in [r"(?-u:\b)xyz", r"\bxyz"] {
            let patterns = [r"end$", r"b.*", boundary, r"(x|a?)*β", r"^foo", r"^$"];
            let rules = patterns.map(|p| (p.to_string(), String::new()));
            let index = RegexIndex::build(&rules).unwrap();
            let linear = patterns.map(|p| regex::Regex::new(p).unwrap());
            for host in ["", "b.xyz.end", "foo", "xyz", "x.xyz", "aβ", "βxyz", "miss"] {
                assert_eq!(
                    index.find(host),
                    linear.iter().position(|re| re.is_match(host)),
                    "{host}"
                );
            }
        }
    }
}
