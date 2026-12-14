//! Funding (perps plan, P4): the payment between longs and shorts that
//! keeps a perp near its index.
//!
//! - **Premium, every block** (after the oracle step): how far the impact
//!   bid sits above the index, less how far the impact ask sits below it,
//!   over the index. An impact price is the average price of a fill of the
//!   configured notional against one side of the book. No sample is taken
//!   while the mark is stale or a side is too thin to fill it.
//! - **Rate, at each boundary** of block time that is a multiple of the
//!   interval since the epoch: the interval's average premium, plus the
//!   interest less that premium clamped to ±5 bps, all clamped to the cap.
//!   A block crossing several boundaries ticks once.
//! - **Cumulative index:** each tick adds the rate times the mark per lot.
//!   A position records the index at its last settlement; what it owes or
//!   is owed is `size × (index − recorded)`. That counts in its equity at
//!   once, and is paid when the position next changes (see
//!   [`State::settle_funding`]), as a transfer with the protocol account,
//!   which pools funding between payers and receivers settling at
//!   different times. Payers round up and receivers down, so the pool
//!   keeps the residue.
//!
//! Rates and the index are in parts per 10^9 ([`FUNDING_SCALE`]); a
//! positive rate means longs pay shorts.

use book::Book;
use types::order::Side;
use types::system::{FUNDING_SCALE, FundingConfig};
use types::{AccountId, MarketId};

use crate::outcome::Effect;
use crate::perp::Slot;
use crate::{Leaf, PROTOCOL_ACCOUNT, State};

/// The interest's pull on the rate: within ±5 bps of the average premium.
const INTEREST_BAND: i128 = 500_000;
/// Book levels walked for an impact price; past them, the side is too thin.
const IMPACT_LEVELS: usize = 256;

/// A perp market's funding state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Funding {
    pub config: FundingConfig,
    /// Cumulative funding per lot, in quote units × 10^9.
    pub index: i128,
    /// Premium samples since the last tick: their sum (ppb) and count.
    pub premium_sum: i128,
    pub samples: u64,
    /// The interval the last tick (or the config) fell in: block time over
    /// the interval. `None` until the first block after the config.
    pub last_interval: Option<u64>,
    /// The last tick's rate, ppb.
    pub rate: i64,
}

impl Funding {
    pub fn new(config: FundingConfig) -> Self {
        Funding {
            config,
            index: 0,
            premium_sum: 0,
            samples: 0,
            last_interval: None,
            rate: 0,
        }
    }

    /// Replaces the config, keeping the index. A new interval starts the
    /// sampling over.
    pub fn reconfigure(&mut self, config: FundingConfig) {
        if config.interval_ns != self.config.interval_ns {
            self.premium_sum = 0;
            self.samples = 0;
            self.last_interval = None;
        }
        self.config = config;
    }

    /// The rate for an interval with these samples.
    pub fn rate_for(&self) -> i64 {
        let avg = if self.samples == 0 {
            0
        } else {
            self.premium_sum.div_euclid(self.samples as i128)
        };
        let cap = self.config.cap_ppb as i128;
        let pull = (self.config.interest_ppb as i128 - avg).clamp(-INTEREST_BAND, INTEREST_BAND);
        (avg + pull).clamp(-cap, cap) as i64
    }
}

/// What a position owes (negative) or is owed since its funding index was
/// last recorded, in quote units: payers round up, receivers down.
pub(crate) fn pending(slot: &Slot, index: i128) -> i128 {
    let owed = -(slot.size as i128) * (index - slot.funding_entry);
    // The liquidation scan computes this for every position, and 64-bit
    // division by a constant is a multiply; 128-bit is a library call. Same
    // result either way.
    match i64::try_from(owed) {
        Ok(v) => v.div_euclid(FUNDING_SCALE as i64) as i128,
        Err(_) => owed.div_euclid(FUNDING_SCALE),
    }
}

/// The premium of the book over `index_per_lot` (quote units), ppb, if
/// both sides can fill `notional`.
pub(crate) fn premium(book: &Book, tick: u128, index_per_lot: u128, notional: u128) -> Option<i128> {
    let bid = impact(book, Side::Bid, tick, notional)?;
    let ask = impact(book, Side::Ask, tick, notional)?;
    let index = index_per_lot as i128 * FUNDING_SCALE;
    let above = (bid - index).max(0);
    let below = (index - ask).max(0);
    Some((above - below) * FUNDING_SCALE / index)
}

/// The average price per lot of a fill of `notional` against `side`, in
/// quote units × 10^9: `notional` over the lots it takes, counting the
/// last level's fraction to 10^-9 of a lot.
fn impact(book: &Book, side: Side, tick: u128, notional: u128) -> Option<i128> {
    let mut left = notional;
    let mut lots_scaled: u128 = 0;
    for (price, qty, _) in book.depth(side, IMPACT_LEVELS) {
        let per_lot = price as u128 * tick;
        let level = per_lot * qty;
        if left >= level {
            lots_scaled += qty * FUNDING_SCALE as u128;
            left -= level;
        } else {
            lots_scaled += left * FUNDING_SCALE as u128 / per_lot;
            left = 0;
        }
        if left == 0 {
            break;
        }
    }
    if left > 0 || lots_scaled == 0 {
        return None;
    }
    Some((notional * FUNDING_SCALE as u128 * FUNDING_SCALE as u128 / lots_scaled) as i128)
}

impl State {
    /// The end-of-block funding step, after the oracle step: each funded
    /// market samples its premium, and ticks at a new interval.
    pub(crate) fn fund(&mut self, now_ns: u64, fx: &mut Vec<Effect>) {
        let mut changed = Vec::new();
        for (&id, m) in self.markets.iter_mut() {
            let Some(f) = m.perp.as_mut().and_then(|p| p.funding.as_mut()) else {
                continue;
            };
            let tick = m.config.tick_size as u128;
            let oracle = m.oracle.as_ref().filter(|o| !o.stale);
            let (index, mark) = match oracle {
                Some(o) => (o.index, o.mark),
                None => (None, None),
            };
            if let Some(index) = index
                && let Some(p) = premium(&m.book, tick, index as u128 * tick, f.config.impact_notional)
            {
                f.premium_sum += p;
                f.samples += 1;
            }
            let interval = now_ns / f.config.interval_ns;
            match f.last_interval {
                None => f.last_interval = Some(interval),
                Some(last) if interval > last => {
                    // At a boundary with no mark, the interval rolls over
                    // without a charge.
                    let rate = f.rate_for();
                    if let Some(mark) = mark {
                        f.index += rate as i128 * (mark as u128 * tick) as i128;
                        f.rate = rate;
                        fx.push(Effect::FundingTick {
                            market: id,
                            rate_ppb: rate,
                            index: f.index,
                        });
                    }
                    f.premium_sum = 0;
                    f.samples = 0;
                    f.last_interval = Some(interval);
                }
                Some(_) => {}
            }
            changed.push(id);
        }
        self.dirty.extend(changed.into_iter().map(Leaf::Funding));
    }

    /// A perp market's cumulative funding index (0 without funding).
    pub(crate) fn funding_index(&self, market: MarketId) -> i128 {
        self.markets
            .get(&market)
            .and_then(|m| m.perp.as_ref()?.funding.as_ref())
            .map_or(0, |f| f.index)
    }

    /// Pays a position's pending funding, as a transfer with the protocol
    /// account, and records the index it's now settled to. Called before
    /// every change to the position.
    pub(crate) fn settle_funding(&mut self, account: AccountId, market: MarketId, fx: &mut Vec<Effect>) {
        let index = self.funding_index(market);
        let Some(slot) = self.slots.get_mut(&(account, market)) else {
            return;
        };
        if slot.funding_entry == index {
            return;
        }
        let amount = pending(slot, index);
        slot.funding_entry = index;
        if slot.size != 0 {
            self.dirty.insert(Leaf::Position(account, market));
        }
        if amount != 0 {
            self.cash_delta(account, amount);
            self.cash_delta(PROTOCOL_ACCOUNT, -amount);
            fx.push(Effect::FundingSettled {
                market,
                account,
                amount,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payers_round_up_and_receivers_down() {
        let slot = |size, entry| Slot {
            size,
            funding_entry: entry,
            ..Slot::default()
        };
        // Index up 1.5 quote units per lot (×10^9): longs pay, shorts receive.
        let index = 1_500_000_000;
        assert_eq!(pending(&slot(3, 0), index), -5); // owes 4.5, pays 5
        assert_eq!(pending(&slot(-3, 0), index), 4); // owed 4.5, gets 4
        assert_eq!(pending(&slot(2, 0), index), -3);
        assert_eq!(pending(&slot(0, 0), index), 0);
        // Recorded at the current index: nothing pending.
        assert_eq!(pending(&slot(7, index), index), 0);
        // Past 64 bits, the same rounding.
        let big = 1i128 << 70;
        assert_eq!(pending(&slot(3, 0), big), (-3 * big).div_euclid(1_000_000_000));
        assert_eq!(pending(&slot(-3, 0), big), (3 * big).div_euclid(1_000_000_000));
    }

    fn config() -> FundingConfig {
        FundingConfig {
            market: 0,
            interval_ns: 60_000_000_000,
            interest_ppb: 100_000,
            cap_ppb: 3_000_000,
            impact_notional: 1_000,
        }
    }

    #[test]
    fn the_rate_is_the_premium_pulled_towards_interest_and_capped() {
        let mut f = Funding::new(config());
        // No samples: just the interest.
        assert_eq!(f.rate_for(), 100_000);
        // A 2 bp average premium: interest is within 5 bps of it.
        (f.premium_sum, f.samples) = (4 * 200_000, 4);
        assert_eq!(f.rate_for(), 100_000);
        // A 20 bp premium: interest pulls at most 5 bps.
        (f.premium_sum, f.samples) = (2_000_000, 1);
        assert_eq!(f.rate_for(), 1_500_000);
        // 50 bps: capped at 30.
        (f.premium_sum, f.samples) = (5_000_000, 1);
        assert_eq!(f.rate_for(), 3_000_000);
        // −50 bps: capped at −30.
        (f.premium_sum, f.samples) = (-5_000_000, 1);
        assert_eq!(f.rate_for(), -3_000_000);
        // Averages round down (−3.5 to −4); the interest is within the band.
        (f.premium_sum, f.samples) = (-7, 2);
        assert_eq!(f.rate_for(), 100_000);
    }
}
