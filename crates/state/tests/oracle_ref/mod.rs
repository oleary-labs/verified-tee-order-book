//! A reference oracle aggregator for tests, written from the perps plan's
//! P2 rules rather than from `state`'s code. It sees only what's public or
//! in the log: quotes, block times, and the book's best bid and ask.

use std::collections::BTreeMap;

use state::MAX_PERP_PRICE_TICKS;
use types::system::OracleConfig;

/// The basis EMA's fixed-point scale (part of the spec: replicas must agree
/// on every rounding).
pub const SCALE: i128 = 1 << 16;

#[derive(Clone, Debug)]
pub struct RefOracle {
    pub config: OracleConfig,
    /// source → (price, publish time)
    quotes: BTreeMap<u16, (u64, u64)>,
    pub index: Option<u64>,
    pub stale: bool,
    pub ema: i128,
    pub mark: Option<u64>,
}

impl RefOracle {
    pub fn new(config: OracleConfig) -> Self {
        RefOracle {
            config,
            quotes: BTreeMap::new(),
            index: None,
            stale: true,
            ema: 0,
            mark: None,
        }
    }

    /// Whether a quote is accepted at block time `now`; records it if so.
    pub fn quote(&mut self, source: u16, price: u64, time: u64, now: u64) -> bool {
        let ok = self.config.sources.contains(&source)
            && price >= 1
            && price <= MAX_PERP_PRICE_TICKS
            && (time as u128) <= now as u128 + self.config.future_tolerance_ns as u128
            && self.quotes.get(&source).is_none_or(|q| time > q.1);
        if ok {
            self.quotes.insert(source, (price, time));
        }
        ok
    }

    /// The end-of-block step at block time `now`, given the book's best bid
    /// and ask.
    pub fn end_block(&mut self, now: u64, bid: Option<u64>, ask: Option<u64>) {
        let newest = self.quotes.values().map(|q| q.1).max();
        let mut fresh: Vec<u64> = Vec::new();
        if let Some(newest) = newest {
            for &(p, t) in self.quotes.values() {
                let age = if now > t { now - t } else { 0 };
                if age <= self.config.max_age_ns && newest - t <= self.config.max_lag_ns {
                    fresh.push(p);
                }
            }
        }
        if fresh.len() >= self.config.min_sources as usize {
            fresh.sort();
            let k = fresh.len();
            let median = if k % 2 == 1 {
                fresh[k / 2]
            } else {
                ((fresh[k / 2 - 1] as u128 + fresh[k / 2] as u128) / 2) as u64
            };
            let next = match (self.index, self.config.max_move_bps) {
                (Some(prev), bps) if bps > 0 => {
                    let step = std::cmp::max(1, prev as u128 * bps as u128 / 10_000) as u64;
                    let lo = std::cmp::max(1, prev.saturating_sub(step));
                    let hi = prev.saturating_add(step);
                    median.max(lo).min(hi)
                }
                _ => median,
            };
            self.index = Some(next);
            self.stale = false;
        } else {
            self.stale = true;
        }
        let mid = match (bid, ask) {
            (Some(b), Some(a)) => Some(((b as u128 + a as u128) / 2) as u64),
            _ => None,
        };
        if let Some(index) = self.index {
            if let Some(m) = mid {
                let target = (m as i128 - index as i128) * SCALE;
                self.ema += (target - self.ema) / self.config.ema_blocks as i128;
            }
            let basis = (index as i128 + self.ema / SCALE).clamp(1, MAX_PERP_PRICE_TICKS as i128) as u64;
            let mut three = [index, basis, mid.unwrap_or(index)];
            three.sort();
            self.mark = Some(three[1]);
        }
    }
}
