//! Perps ledger and cross margin (perps plan, chunk P1).
//!
//! A perp market has no locks. An account's perp markets each hold a
//! [`Slot`]: its position (signed lots and signed entry cost) and the lots
//! its resting orders could still add on each side. Margin is evaluated at
//! current marks whenever it is needed, from the account's own slots and
//! collateral only, so no input ever touches another account's data.
//!
//! Money: realized P&L and fees move perps *cash*. Positive cash is swept
//! into the settlement asset's free balance at once, and losses come out of
//! that free balance first, so cash is never positive: what remains is a
//! debt backed by the account's other collateral. Fills are zero-sum, so
//! `Σ settlement balances + Σ cash − Σ entry cost = settlement supply`.

use types::system::{PerpRisk, RiskTier};

/// Largest price on a perp market.
pub const MAX_PERP_PRICE_TICKS: u64 = 1 << 40;
/// Largest order quantity, and largest exposure on either side of a perp
/// market, in lots. With [`MAX_PERP_PRICE_TICKS`] and the tick-size bound,
/// every notional stays below 2^112.
pub const MAX_PERP_LOTS: u64 = 1 << 48;
/// Collateral values are capped here, which only ever undervalues.
const MAX_COLLATERAL_VALUE: u128 = 1 << 112;
const BPS: u128 = 10_000;

/// A perp market's risk state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Perp {
    pub risk: PerpRisk,
    /// Total long lots, which always equals total short lots.
    pub open_interest: u64,
    /// Funding, once configured (P4).
    pub funding: Option<crate::funding::Funding>,
}

/// One account's state in one perp market.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Slot {
    /// Signed lots: positive is long.
    pub size: i64,
    /// Signed entry cost in quote units: what was paid for a long (positive)
    /// or received for a short (negative), less what has been realized.
    pub cost: i128,
    /// Lots resting on each side.
    pub bids: u64,
    pub asks: u64,
    /// The market's funding index when this position's funding was last
    /// settled (see [`crate::funding`]).
    pub funding_entry: i128,
}

impl Slot {
    pub fn is_empty(&self) -> bool {
        self.size == 0 && self.bids == 0 && self.asks == 0
    }

    /// Exposure on the worse side if every resting order filled, in lots.
    pub fn worse_side(&self) -> u128 {
        let size = self.size as i128;
        (size + self.bids as i128)
            .unsigned_abs()
            .max((size - self.asks as i128).unsigned_abs())
    }

    /// Applies a fill of `qty` lots at `price` quote units per lot, buying if
    /// `buy`. Returns the P&L it realizes.
    pub fn fill(&mut self, buy: bool, qty: u64, price: u128) -> i128 {
        let q = qty as i128;
        let signed = if buy { q } else { -q };
        let p = price as i128;
        let size = self.size as i128;
        let mut realized = 0;
        // The part of the fill that reduces the position, at its average entry.
        let reducing = if size != 0 && (size > 0) != buy {
            q.min(size.abs())
        } else {
            0
        };
        if reducing > 0 {
            let removed = if reducing == size.abs() {
                self.cost
            } else {
                // `cost × reducing / |size|` without overflow, rounded toward
                // zero. Any residue stays in the remaining cost, so the
                // ledger stays exact.
                let n = size.abs();
                self.cost / n * reducing + self.cost % n * reducing / n
            };
            self.cost -= removed;
            // Closing a long sells (receives), closing a short buys (pays).
            realized = if size > 0 {
                reducing * p - removed
            } else {
                -(reducing * p) - removed
            };
        }
        let opening = q - reducing;
        if opening > 0 {
            self.cost += if buy { opening * p } else { -(opening * p) };
        }
        self.size = i64::try_from(size + signed).expect("position within MAX_PERP_LOTS");
        realized
    }

    /// Unrealized P&L at `mark` quote units per lot.
    pub fn unrealized(&self, mark: u128) -> i128 {
        self.size as i128 * mark as i128 - self.cost
    }
}

/// Which rate of a bracket to charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rate {
    Initial,
    Maintenance,
}

/// The requirement for `notional`, bracket by bracket and rounded up. A
/// mark move can carry a position past the last bracket; the excess is
/// charged at the last bracket's rate. (Orders can't add exposure there:
/// see [`max_notional`].)
pub(crate) fn requirement(risk: &PerpRisk, notional: u128, rate: Rate) -> u128 {
    let mut floor = 0u128;
    let mut charged = 0u128;
    for (i, t) in risk.tiers.iter().enumerate() {
        if notional <= floor {
            break;
        }
        let ceiling = if i + 1 == risk.tiers.len() {
            notional
        } else {
            notional.min(t.notional_ceiling)
        };
        charged += (ceiling - floor) * rate_bps(t, rate) as u128;
        floor = ceiling;
    }
    charged.div_ceil(BPS)
}

/// How much of a position's `notional` a liquidation may leave open: the
/// largest `n ≤ notional` with
///
/// `maintenance(n) + fee_bps × (notional − n) ≤ budget`,
///
/// where `budget` is the account's equity less its other markets'
/// maintenance, and `fee_bps` what closing costs (the liquidation fee plus
/// the taker fee). Closing at the mark doesn't change equity, so this is the
/// least a close must take for the account to end above maintenance. Both
/// sides are piecewise linear in `n`, so it's a walk over the brackets, not
/// a search. A negative budget, or one the fees alone exceed, leaves 0.
/// Rounding can leave the account a unit short; the caller rechecks.
pub(crate) fn liquidation_remainder(risk: &PerpRisk, notional: u128, budget: i128, fee_bps: u32) -> u128 {
    if budget <= 0 {
        return 0;
    }
    // Everything in bps-scaled units: h(n) = Σ rate × segment + fee × (notional − n).
    let limit = (budget as u128).saturating_mul(BPS);
    let fee = fee_bps as u128;
    let mut h = fee.saturating_mul(notional);
    if h > limit {
        return 0;
    }
    let mut floor = 0u128;
    for (i, t) in risk.tiers.iter().enumerate() {
        let last = i + 1 == risk.tiers.len();
        let ceiling = if last {
            notional
        } else {
            notional.min(t.notional_ceiling)
        };
        if ceiling <= floor {
            break;
        }
        let rate = t.maintenance_bps as u128;
        let span = ceiling - floor;
        if rate > fee {
            // h rises through this bracket: stop where it reaches the limit.
            let room = (limit - h) / (rate - fee);
            if room < span {
                return floor + room;
            }
            h += span * (rate - fee);
        } else {
            // Closing here costs more in fees than it frees: h doesn't rise.
            h -= span * (fee - rate);
        }
        floor = ceiling;
    }
    notional
}

/// The largest notional an order may take a side to.
pub(crate) fn max_notional(risk: &PerpRisk) -> u128 {
    risk.tiers.last().map_or(0, |t| t.notional_ceiling)
}

fn rate_bps(t: &RiskTier, rate: Rate) -> u16 {
    match rate {
        Rate::Initial => t.initial_bps,
        Rate::Maintenance => t.maintenance_bps,
    }
}

/// `amount` base units at `price_ticks` per lot, less `haircut_bps`, in
/// quote units: rounded down and capped, so never overvalued.
pub(crate) fn collateral_value(amount: u128, price_ticks: u64, tick: u64, lot: u64, haircut_bps: u16) -> u128 {
    let per_unit = price_ticks as u128 * tick as u128;
    let gross = amount.saturating_mul(per_unit) / lot as u128;
    let net = gross.min(MAX_COLLATERAL_VALUE) * (BPS - haircut_bps as u128) / BPS;
    net.min(MAX_COLLATERAL_VALUE)
}

/// An account's margin at current marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Margin {
    /// Collateral value plus cash plus unrealized P&L.
    pub equity: i128,
    /// Initial requirement, including resting orders' worse side.
    pub initial: u128,
    /// Maintenance requirement on positions.
    pub maintenance: u128,
}

impl Margin {
    pub fn meets_initial(&self) -> bool {
        self.equity >= 0 && self.equity as u128 >= self.initial
    }

    pub fn meets_maintenance(&self) -> bool {
        self.equity >= 0 && self.equity as u128 >= self.maintenance
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn risk() -> PerpRisk {
        PerpRisk {
            tiers: vec![
                RiskTier {
                    notional_ceiling: 1_000,
                    initial_bps: 1_000,
                    maintenance_bps: 500,
                },
                RiskTier {
                    notional_ceiling: 10_000,
                    initial_bps: 2_000,
                    maintenance_bps: 1_000,
                },
            ],
            liquidation_fee_bps: 0,
        }
    }

    #[test]
    fn brackets_charge_marginally_and_continuously() {
        let r = risk();
        assert_eq!(requirement(&r, 0, Rate::Initial), 0);
        assert_eq!(requirement(&r, 1_000, Rate::Initial), 100);
        // 1,000 at 10% plus 1,000 at 20%: the cumulative-offset form gives
        // 2,000 × 20% − 100 = 300 too.
        assert_eq!(requirement(&r, 2_000, Rate::Initial), 300);
        assert_eq!(requirement(&r, 2_000, Rate::Maintenance), 150);
        assert_eq!(requirement(&r, 10_000, Rate::Initial), 1_900);
        // Past the last bracket, its rate continues.
        assert_eq!(requirement(&r, 20_000, Rate::Initial), 3_900);
        assert_eq!(max_notional(&r), 10_000);
        // Rounds up.
        assert_eq!(requirement(&r, 1, Rate::Maintenance), 1);
    }

    #[test]
    fn liquidation_leaves_the_most_that_stays_above_maintenance() {
        let r = risk();
        // 5,000 notional needs 50 + 400 = 450 maintenance.
        assert_eq!(requirement(&r, 5_000, Rate::Maintenance), 450);
        // With 450 to spend and no fee, nothing needs closing.
        assert_eq!(liquidation_remainder(&r, 5_000, 450, 0), 5_000);
        // With 250: keep n where 50 + 10% × (n − 1,000) ≤ 250, so n = 3,000.
        assert_eq!(liquidation_remainder(&r, 5_000, 250, 0), 3_000);
        // A 1% fee on what's closed: 50 + 10%(n − 1,000) + 1%(5,000 − n) ≤ 250
        // gives n ≤ 2,777.7.
        assert_eq!(liquidation_remainder(&r, 5_000, 250, 100), 2_777);
        let n = liquidation_remainder(&r, 5_000, 250, 100);
        assert!(requirement(&r, n, Rate::Maintenance) + (5_000 - n).div_ceil(100) <= 251);
        // Inside the first bracket: 5%(n) + 1%(5,000 − n) ≤ 60 → n ≤ 250.
        assert_eq!(liquidation_remainder(&r, 5_000, 60, 100), 250);
        // The fees alone exceed the budget, or there's none: close it all.
        assert_eq!(liquidation_remainder(&r, 5_000, 40, 100), 0);
        assert_eq!(liquidation_remainder(&r, 5_000, -1, 0), 0);
        // Past the last bracket its rate continues.
        assert_eq!(liquidation_remainder(&r, 20_000, 1_450, 0), 15_000);
    }

    #[test]
    fn fills_realize_at_average_entry() {
        let mut s = Slot::default();
        assert_eq!(s.fill(true, 10, 100), 0);
        assert_eq!(s.fill(true, 10, 200), 0);
        assert_eq!((s.size, s.cost), (20, 3_000));
        // Sell 5 at 160 against an average entry of 150.
        assert_eq!(s.fill(false, 5, 160), 50);
        assert_eq!((s.size, s.cost), (15, 2_250));
        // Sell 25 at 100: close 15 (realize −750), open 10 short.
        assert_eq!(s.fill(false, 25, 100), -750);
        assert_eq!((s.size, s.cost), (-10, -1_000));
        assert_eq!(s.unrealized(90), 100);
        // Buy back 10 at 90.
        assert_eq!(s.fill(true, 10, 90), 100);
        assert_eq!((s.size, s.cost), (0, 0));
    }

    #[test]
    fn rounding_residue_stays_in_cost() {
        let mut s = Slot::default();
        s.fill(true, 3, 10);
        s.cost += 1; // 31 for 3 lots
        let r1 = s.fill(false, 1, 10);
        let r2 = s.fill(false, 1, 10);
        let r3 = s.fill(false, 1, 10);
        assert_eq!(r1 + r2 + r3, 30 - 31);
        assert_eq!(s.cost, 0);
    }

    #[test]
    fn worse_side_counts_resting_orders() {
        let s = Slot {
            size: 5,
            cost: 0,
            bids: 3,
            asks: 20,
            funding_entry: 0,
        };
        assert_eq!(s.worse_side(), 15);
    }

    #[test]
    fn collateral_is_never_overvalued() {
        // 3 units at 7 ticks per 2-unit lot, tick 1, 10% haircut: 10.5 → 10 → 9.
        assert_eq!(collateral_value(3, 7, 1, 2, 1_000), 9);
        assert_eq!(collateral_value(u128::MAX, u64::MAX, 1, 1, 0), MAX_COLLATERAL_VALUE);
    }
}
