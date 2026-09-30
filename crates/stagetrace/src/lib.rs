//! Stage tracing (implementation plan, chunk 0).
//!
//! Each thread owns a [`Tracer`] with a preallocated buffer. `record` reads
//! the clock and appends one fixed-size event; it never allocates, locks or
//! blocks. When the buffer is full, events are counted as dropped rather than
//! slowing the traced code. Buffers are drained and merged off the hot path,
//! then joined by ID to build stage-to-stage latency histograms.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use hdrhistogram::Histogram;

/// Source of timestamps in nanoseconds. Simulation injects a manual clock.
pub trait Clock: Send + Sync {
    fn now_ns(&self) -> u64;
}

impl<C: Clock + ?Sized> Clock for &C {
    fn now_ns(&self) -> u64 {
        (**self).now_ns()
    }
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now_ns(&self) -> u64 {
        (**self).now_ns()
    }
}

/// Monotonic wall time since the clock was created. Clones share the origin.
#[derive(Clone, Copy, Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl MonotonicClock {
    pub fn new() -> Self {
        MonotonicClock { origin: Instant::now() }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    #[inline]
    fn now_ns(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }
}

/// A clock that only moves when told to.
#[derive(Debug, Default)]
pub struct ManualClock {
    ns: AtomicU64,
}

impl ManualClock {
    pub fn set(&self, ns: u64) {
        self.ns.store(ns, Ordering::Relaxed);
    }

    pub fn advance(&self, ns: u64) {
        self.ns.fetch_add(ns, Ordering::Relaxed);
    }
}

impl Clock for ManualClock {
    #[inline]
    fn now_ns(&self) -> u64 {
        self.ns.load(Ordering::Relaxed)
    }
}

/// Pipeline stages, in the order an order passes through them.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Ingress,
    Included,
    Finalized,
    TdReceived,
    PreValidated,
    Applied,
    Acked,
    Committed,
    Snapshotted,
}

impl Stage {
    pub const ALL: [Stage; 9] = [
        Stage::Ingress,
        Stage::Included,
        Stage::Finalized,
        Stage::TdReceived,
        Stage::PreValidated,
        Stage::Applied,
        Stage::Acked,
        Stage::Committed,
        Stage::Snapshotted,
    ];
}

/// One timestamp: `id` passed `stage` at `t_ns`. The ID is whatever the
/// stage tracks (an order ID for per-order stages, a height for per-block ones).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub t_ns: u64,
    pub id: u64,
    pub stage: Stage,
}

pub struct Tracer<C: Clock> {
    clock: C,
    events: Vec<Event>,
    dropped: u64,
}

impl<C: Clock> Tracer<C> {
    pub fn with_capacity(clock: C, capacity: usize) -> Self {
        Tracer {
            clock,
            events: Vec::with_capacity(capacity),
            dropped: 0,
        }
    }

    #[inline]
    pub fn record(&mut self, stage: Stage, id: u64) {
        let t_ns = self.clock.now_ns();
        if self.events.len() < self.events.capacity() {
            self.events.push(Event { t_ns, id, stage });
        } else {
            self.dropped += 1;
        }
    }

    /// Takes the buffered events, keeping the buffer's capacity.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::with_capacity(self.events.len());
        out.append(&mut self.events);
        out
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Latency from `from` to `to` for every ID that has both events, in
/// nanoseconds. If an ID passes a stage more than once, the first time counts.
pub fn stage_latency(events: &[Event], from: Stage, to: Stage) -> Histogram<u64> {
    let mut start: BTreeMap<u64, u64> = BTreeMap::new();
    for e in events.iter().filter(|e| e.stage == from) {
        start.entry(e.id).or_insert(e.t_ns);
    }
    let mut end: BTreeMap<u64, u64> = BTreeMap::new();
    for e in events.iter().filter(|e| e.stage == to) {
        end.entry(e.id).or_insert(e.t_ns);
    }
    let mut h = new_histogram();
    for (id, t0) in start {
        if let Some(&t1) = end.get(&id) {
            h.saturating_record(t1.saturating_sub(t0).max(1));
        }
    }
    h
}

/// Histogram for nanosecond latencies from 1 ns to 1 hour, 3 significant digits.
pub fn new_histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 3_600_000_000_000, 3).expect("valid bounds")
}

/// One-line summary of a nanosecond histogram, in microseconds.
pub fn summarize(h: &Histogram<u64>) -> String {
    if h.is_empty() {
        return "n=0".into();
    }
    let us = |q: f64| h.value_at_quantile(q) as f64 / 1_000.0;
    format!(
        "n={} p50={:.1}us p90={:.1}us p99={:.1}us p99.9={:.1}us max={:.1}us",
        h.len(),
        us(0.5),
        us(0.9),
        us(0.99),
        us(0.999),
        h.max() as f64 / 1_000.0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_joins_by_id() {
        let clock = ManualClock::default();
        let mut t = Tracer::with_capacity(&clock, 16);
        for id in 0..3 {
            clock.set(id * 1_000);
            t.record(Stage::Ingress, id);
        }
        clock.set(10_000);
        t.record(Stage::Acked, 0);
        t.record(Stage::Acked, 2);
        t.record(Stage::Acked, 2); // repeat: first one wins
        let events = t.drain();
        assert!(t.is_empty());
        let h = stage_latency(&events, Stage::Ingress, Stage::Acked);
        assert_eq!(h.len(), 2);
        assert_eq!(h.min(), 8_000);
        assert!(h.equivalent(h.max(), 10_000), "max {}", h.max());
    }

    #[test]
    fn full_buffer_drops_instead_of_growing() {
        let clock = ManualClock::default();
        let mut t = Tracer::with_capacity(&clock, 4);
        let cap = t.events.capacity();
        for id in 0..(cap as u64 + 10) {
            t.record(Stage::Applied, id);
        }
        assert_eq!(t.len(), cap);
        assert_eq!(t.dropped(), 10);
        assert_eq!(t.events.capacity(), cap);
        t.drain();
        assert_eq!(t.events.capacity(), cap, "drain keeps capacity");
    }

    #[test]
    fn monotonic_clock_does_not_go_backwards() {
        let c = MonotonicClock::new();
        let mut last = 0;
        for _ in 0..10_000 {
            let now = c.now_ns();
            assert!(now >= last);
            last = now;
        }
    }
}
