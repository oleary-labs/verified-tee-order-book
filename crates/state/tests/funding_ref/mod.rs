//! A reference funding model for tests, written from the perps plan's P4
//! rules rather than from `state`'s code: one per market. It samples the
//! premium from the book, computes each interval's rate, and accrues every
//! position at every tick in exact units of 10^-9.

use std::collections::BTreeMap;

use state::State;
use types::order::Side;
use types::system::{FUNDING_SCALE, FundingConfig};

/// The model's impact price for `notional` against `side`: the notional
/// over the lots a fill takes, the last level's fraction counted to 10^-9
/// of a lot; in quote units per lot × 10^9.
fn impact(book: &book::Book, side: Side, tick: u64, notional: u128) -> Option<i128> {
    let levels = book.depth(side, 256);
    let mut remaining = notional;
    let mut nano_lots = 0u128;
    for (price_ticks, qty, _) in levels {
        let price = price_ticks as u128 * tick as u128;
        if remaining == 0 {
            break;
        }
        let take = remaining.min(price * qty);
        nano_lots += if take == price * qty {
            qty * 1_000_000_000
        } else {
            take * 1_000_000_000 / price
        };
        remaining -= take;
    }
    (remaining == 0 && nano_lots > 0).then(|| (notional * 1_000_000_000_000_000_000 / nano_lots) as i128)
}

/// Funding as the plan states it, and every position accrued at every
/// tick.
#[derive(Clone)]
pub struct Model {
    cfg: FundingConfig,
    /// The market's tick size: a price in ticks times this is one lot's, in
    /// quote units.
    tick: u64,
    accounts: u32,
    sum: i128,
    samples: i128,
    interval: Option<u64>,
    index: i128,
    /// Exact accrual since each account's last settlement, × 10^9.
    pub owed: BTreeMap<u32, i128>,
    pub settled: i128,
    pub settlements: u64,
    pub stats: BTreeMap<&'static str, u64>,
}

impl Model {
    pub fn new(cfg: FundingConfig, tick: u64, accounts: u32) -> Self {
        Model {
            cfg,
            tick,
            accounts,
            sum: 0,
            samples: 0,
            interval: None,
            index: 0,
            owed: BTreeMap::new(),
            settled: 0,
            settlements: 0,
            stats: BTreeMap::new(),
        }
    }

    pub fn market(&self) -> u16 {
        self.cfg.market
    }

    /// The engine settled a position's funding for `amount`.
    pub fn settle(&mut self, account: u32, amount: i128) {
        assert_eq!(amount, self.rounded(account), "settlement, account {account}");
        assert_ne!(amount, 0, "an empty settlement recorded");
        self.owed.insert(account, 0);
        self.settled += amount;
        self.settlements += 1;
    }

    /// A position changed. It settles first: what's left owed is under a
    /// unit, and is dropped.
    pub fn changed(&mut self, account: u32) {
        assert_eq!(self.rounded(account), 0, "unsettled change, account {account}");
        self.owed.insert(account, 0);
    }

    /// The block's funding step: a premium sample, then a tick at a new
    /// interval. Returns the tick the engine should have recorded.
    pub fn step(&mut self, s: &State, time_ns: u64) -> Option<(i64, i128)> {
        let (market, impact_notional) = (self.cfg.market, self.cfg.impact_notional);
        let fresh = !s.is_stale(market);
        if fresh && let Some(index) = s.index(market) {
            let book = s.book(market).unwrap();
            if let (Some(bid), Some(ask)) = (
                impact(book, Side::Bid, self.tick, impact_notional),
                impact(book, Side::Ask, self.tick, impact_notional),
            ) {
                let idx = index as i128 * self.tick as i128 * FUNDING_SCALE;
                let premium = ((bid - idx).max(0) - (idx - ask).max(0)) * FUNDING_SCALE / idx;
                self.sum += premium;
                self.samples += 1;
            } else {
                *self.stats.entry("block without a sample: thin book").or_default() += 1;
            }
        }
        let now = time_ns / self.cfg.interval_ns;
        let last = *self.interval.get_or_insert(now);
        if now <= last {
            return None;
        }
        self.interval = Some(now);
        let avg = if self.samples > 0 {
            self.sum.div_euclid(self.samples)
        } else {
            0
        };
        (self.sum, self.samples) = (0, 0);
        let (interest, cap) = (self.cfg.interest_ppb as i128, self.cfg.cap_ppb as i128);
        let rate = (avg + (interest - avg).clamp(-500_000, 500_000)).clamp(-cap, cap);
        let Some(mark) = s.mark(market).filter(|_| fresh) else {
            // A boundary on a stale mark rolls over without a charge.
            *self.stats.entry("interval rolled over stale").or_default() += 1;
            return None;
        };
        *self
            .stats
            .entry(if rate.abs() == cap { "tick at the cap" } else { "tick" })
            .or_default() += 1;
        let per_lot_rate = rate * mark as i128 * self.tick as i128;
        self.index += per_lot_rate;
        for a in 0..self.accounts {
            let size = s.position(a, market).0 as i128;
            if size != 0 {
                *self.owed.entry(a).or_default() -= size * per_lot_rate;
            }
        }
        Some((rate as i64, self.index))
    }

    pub fn rounded(&self, a: u32) -> i128 {
        self.owed.get(&a).copied().unwrap_or(0).div_euclid(FUNDING_SCALE)
    }
}
