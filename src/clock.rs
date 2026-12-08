// SPDX-License-Identifier: MIT
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct VectorClock(pub BTreeMap<String, u64>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockOrdering {
    Equal,
    SelfDominates,
    OtherDominates,
    Concurrent,
}

/// Key of the clock entry that holds the share's clock generation
/// (`clockgen.rs`). Not a peer id, so it can't collide with one; absent in
/// generation 0, so clocks from before generations are unchanged.
pub const GENERATION_KEY: &str = "generation";

impl VectorClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty clock in `generation`.
    pub fn in_generation(generation: u64) -> Self {
        let mut clock = Self::new();
        if generation > 0 {
            clock.0.insert(GENERATION_KEY.to_string(), generation);
        }
        clock
    }

    /// The generation this clock is in: 0 unless the share's clocks were
    /// reset. Two clocks are only compared within one generation.
    pub fn generation(&self) -> u64 {
        self.0.get(GENERATION_KEY).copied().unwrap_or(0)
    }

    pub fn increment(&mut self, peer: &str) {
        // Saturating: a remote clock can carry any value (u64::MAX would
        // otherwise panic in debug builds and wrap to 0 in release).
        let counter = self.0.entry(peer.to_string()).or_insert(0);
        *counter = counter.saturating_add(1);
    }

    pub fn merge(&mut self, other: &VectorClock) {
        for (peer, &v) in &other.0 {
            let our = self.0.entry(peer.clone()).or_insert(0);
            if v > *our {
                *our = v;
            }
        }
    }

    pub fn compare(&self, other: &VectorClock) -> ClockOrdering {
        let mut self_ahead = false;
        let mut other_ahead = false;
        let keys: BTreeSet<&String> = self.0.keys().chain(other.0.keys()).collect();
        for key in keys {
            let s = self.0.get(key).copied().unwrap_or(0);
            let o = other.0.get(key).copied().unwrap_or(0);
            if s > o {
                self_ahead = true;
            }
            if o > s {
                other_ahead = true;
            }
        }
        match (self_ahead, other_ahead) {
            (false, false) => ClockOrdering::Equal,
            (true, false) => ClockOrdering::SelfDominates,
            (false, true) => ClockOrdering::OtherDominates,
            (true, true) => ClockOrdering::Concurrent,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn increment_saturates_instead_of_overflowing() {
        let mut c = super::VectorClock::new();
        c.0.insert("peer".into(), u64::MAX);
        c.increment("peer");
        assert_eq!(c.0["peer"], u64::MAX);
    }

    use super::*;

    #[test]
    fn equal() {
        let a = VectorClock::new();
        let b = VectorClock::new();
        assert_eq!(a.compare(&b), ClockOrdering::Equal);
    }

    #[test]
    fn dominates_after_increment() {
        let mut a = VectorClock::new();
        let b = VectorClock::new();
        a.increment("p1");
        assert_eq!(a.compare(&b), ClockOrdering::SelfDominates);
        assert_eq!(b.compare(&a), ClockOrdering::OtherDominates);
    }

    #[test]
    fn concurrent_when_each_ahead_on_different_peer() {
        let mut a = VectorClock::new();
        let mut b = VectorClock::new();
        a.increment("p1");
        b.increment("p2");
        assert_eq!(a.compare(&b), ClockOrdering::Concurrent);
        assert_eq!(b.compare(&a), ClockOrdering::Concurrent);
    }

    #[test]
    fn merge_takes_per_peer_max() {
        let mut a = VectorClock::new();
        a.increment("p1");
        a.increment("p1");
        a.increment("p2");
        let mut b = VectorClock::new();
        b.increment("p1");
        b.increment("p3");
        b.merge(&a);
        assert_eq!(b.0.get("p1"), Some(&2));
        assert_eq!(b.0.get("p2"), Some(&1));
        assert_eq!(b.0.get("p3"), Some(&1));
    }

    #[test]
    fn a_clock_carries_its_generation_through_edits_and_merges() {
        assert_eq!(VectorClock::new().generation(), 0);
        assert_eq!(VectorClock::in_generation(0), VectorClock::new());
        let mut a = VectorClock::in_generation(3);
        let mut b = VectorClock::in_generation(3);
        assert_eq!(a.generation(), 3);
        assert_eq!(a.compare(&b), ClockOrdering::Equal);
        a.increment("p1");
        b.increment("p2");
        assert_eq!(a.compare(&b), ClockOrdering::Concurrent);
        a.merge(&b);
        assert_eq!(a.generation(), 3);
        assert_eq!(a.compare(&b), ClockOrdering::SelfDominates);
    }
}
