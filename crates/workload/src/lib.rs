//! Seeded, versioned workload generation (implementation plan, chunk 0).
//!
//! A workload is a header (config and genesis) plus a sequence of order
//! intents with arrival times. It is generated with integer-only arithmetic
//! from `detrand`, so a given config produces byte-identical logs on every
//! machine.

mod generate;
pub mod log;
mod model;
pub mod perps;
mod profile;

use std::fmt;

use borsh::{BorshDeserialize, BorshSerialize};

pub use generate::{WorkloadConfig, generate};
pub use model::*;
pub use profile::Profile;

pub const LOG_MAGIC: [u8; 8] = *b"VTOBWLOG";
/// Version of the on-disk layout.
pub const LOG_FORMAT_VERSION: u16 = 1;
/// Version of the generator's behavior. Bump on any change that alters
/// generated entries, and update the golden digests in `tests/golden.rs`.
pub const GENERATOR_VERSION: u16 = 1;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub magic: [u8; 8],
    pub format_version: u16,
    pub generator_version: u16,
    pub config: WorkloadConfig,
    pub genesis: Genesis,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workload {
    pub header: Header,
    pub entries: Vec<Entry>,
}

impl Workload {
    /// Absolute arrival time of each entry.
    pub fn arrival_times(&self) -> Vec<u64> {
        let mut t = 0u64;
        self.entries
            .iter()
            .map(|e| {
                t += e.delta_ns;
                t
            })
            .collect()
    }

    pub fn stats(&self) -> Stats {
        let mut s = Stats {
            entries: self.entries.len() as u64,
            ..Stats::default()
        };
        for e in &self.entries {
            s.span_ns += e.delta_ns;
            match e.op {
                Op::Place { kind, .. } => {
                    s.places += 1;
                    if matches!(kind, PlaceKind::Ioc | PlaceKind::Market) {
                        s.takes += 1;
                    }
                }
                Op::Cancel { .. } => s.cancels += 1,
                Op::CancelAll { .. } => s.cancel_alls += 1,
            }
            if !e.fault.is_none() {
                s.faults += 1;
            }
            if e.delta_ns == 0 {
                s.simultaneous += 1;
            }
        }
        s
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub entries: u64,
    pub places: u64,
    /// IOC and market orders.
    pub takes: u64,
    pub cancels: u64,
    pub cancel_alls: u64,
    pub faults: u64,
    /// Entries arriving at the same instant as the previous one.
    pub simultaneous: u64,
    pub span_ns: u64,
}

impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pct = |n: u64| {
            if self.entries == 0 {
                0.0
            } else {
                100.0 * n as f64 / self.entries as f64
            }
        };
        let secs = self.span_ns as f64 / 1e9;
        writeln!(
            f,
            "entries      {:>12}  over {secs:.3} s ({:.0}/s)",
            self.entries,
            self.entries as f64 / secs.max(1e-9)
        )?;
        writeln!(
            f,
            "places       {:>12}  {:5.1}%  (of which IOC/market {})",
            self.places,
            pct(self.places),
            self.takes
        )?;
        writeln!(f, "cancels      {:>12}  {:5.1}%", self.cancels, pct(self.cancels))?;
        writeln!(
            f,
            "cancel-alls  {:>12}  {:5.1}%",
            self.cancel_alls,
            pct(self.cancel_alls)
        )?;
        writeln!(f, "faults       {:>12}  {:5.1}%", self.faults, pct(self.faults))?;
        write!(
            f,
            "simultaneous {:>12}  {:5.1}%",
            self.simultaneous,
            pct(self.simultaneous)
        )
    }
}
