//! TWAP orders (perps plan, P5).
//!
//! - **Placing:** an account operation; the TWAP is named by its nonce. An
//!   IOC or market order kind (optionally reduce-only), a total, a number
//!   of slices and an interval in blocks. An account holds at most
//!   [`MAX_TWAPS_PER_ACCOUNT`].
//! - **Children:** at the start of each scheduled block, after channel
//!   collection and before the inputs, every TWAP due emits one child, in
//!   order of account and ID: what's still unfilled over the slices left,
//!   rounded up, placed through the ordinary path as order
//!   `OrderId::Nonce(twap)`. The first child comes the block after the
//!   TWAP is placed. A child refused, or filling nothing, is a failure.
//! - **Ending:** after its last slice, once the total has filled, after
//!   [`TWAP_MAX_FAILURES`] failures, or when cancelled: by its owner, by a
//!   cancel-all in its market, or by its owner's liquidation.

use types::account::TwapOrder;
use types::order::{OrderId, OrderKind};
use types::{AccountId, Height, MarketId};

use crate::outcome::{Code, Effect, OrderKey, Status, TwapEnd};
use crate::perp::MAX_PERP_LOTS;
use crate::{Leaf, State};

/// Live TWAPs one account may hold.
pub const MAX_TWAPS_PER_ACCOUNT: usize = 16;
/// Failed children that end a TWAP.
pub const TWAP_MAX_FAILURES: u16 = 3;
const MAX_SLICES: u16 = 1_000;
const MAX_INTERVAL_BLOCKS: u16 = 10_000;

/// A live TWAP: its order and progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub(crate) struct Twap {
    pub order: TwapOrder,
    /// The height its next child runs at.
    pub next: Height,
    /// Children emitted so far.
    pub done: u16,
    pub filled: u64,
    pub failures: u16,
}

impl Twap {
    pub fn valid(o: &TwapOrder) -> bool {
        matches!(o.side_kind.kind(), OrderKind::Ioc | OrderKind::Market)
            && (1..=MAX_PERP_LOTS).contains(&o.total_lots)
            && (1..=MAX_SLICES).contains(&o.slices)
            && (1..=MAX_INTERVAL_BLOCKS).contains(&o.interval_blocks)
            && o.limit_ticks > 0
    }
}

impl State {
    /// Starts a TWAP, named by the operation's nonce: its first child runs
    /// at the start of the next block.
    pub(crate) fn place_twap(
        &mut self,
        h: Height,
        account: AccountId,
        id: u64,
        o: TwapOrder,
        fx: &mut Vec<Effect>,
    ) -> Result<(), Code> {
        let m = self.markets.get(&o.market).ok_or(Code::Context)?;
        if m.config.status != types::system::MarketStatus::Active {
            return Err(Code::Context);
        }
        let held = self.twaps.range((account, 0)..=(account, u64::MAX)).count();
        if !Twap::valid(&o) || held >= MAX_TWAPS_PER_ACCOUNT {
            return Err(Code::Twap);
        }
        let t = Twap {
            order: o,
            next: h + 1,
            done: 0,
            filled: 0,
            failures: 0,
        };
        self.twaps.insert((account, id), t);
        self.twap_schedule.insert((t.next, account, id));
        self.dirty.insert(Leaf::Twap(account, id));
        fx.push(Effect::TwapPlaced {
            market: o.market,
            account,
            twap: id,
        });
        Ok(())
    }

    fn end_twap(&mut self, account: AccountId, id: u64, end: TwapEnd, fx: &mut Vec<Effect>) -> bool {
        let Some(t) = self.twaps.remove(&(account, id)) else {
            return false;
        };
        self.twap_schedule.remove(&(t.next, account, id));
        self.dirty.insert(Leaf::Twap(account, id));
        fx.push(Effect::TwapEnded {
            market: t.order.market,
            account,
            twap: id,
            end,
        });
        true
    }

    pub(crate) fn cancel_twap(&mut self, account: AccountId, id: u64, fx: &mut Vec<Effect>) -> Result<(), Code> {
        if self.end_twap(account, id, TwapEnd::Cancelled, fx) {
            Ok(())
        } else {
            Err(Code::Twap)
        }
    }

    /// Ends the account's TWAPs: in one market (a cancel-all), or all of
    /// them (its liquidation).
    pub(crate) fn cancel_twaps(
        &mut self,
        account: AccountId,
        market: Option<MarketId>,
        end: TwapEnd,
        fx: &mut Vec<Effect>,
    ) {
        let ids: Vec<u64> = self
            .twaps
            .range((account, 0)..=(account, u64::MAX))
            .filter(|(_, t)| market.is_none_or(|m| t.order.market == m))
            .map(|(&(_, id), _)| id)
            .collect();
        for id in ids {
            self.end_twap(account, id, end, fx);
        }
    }

    /// The start-of-block TWAP step: every TWAP due at `h` emits one child.
    pub(crate) fn run_twaps(&mut self, h: Height, fx: &mut Vec<Effect>) {
        let due: Vec<(AccountId, u64)> = self
            .twap_schedule
            .range(..=(h, AccountId::MAX, u64::MAX))
            .map(|&(_, a, id)| (a, id))
            .collect();
        for (account, id) in due {
            let mut t = self.twaps[&(account, id)];
            self.twap_schedule.remove(&(t.next, account, id));
            let o = t.order;
            let left = (o.slices - t.done) as u64;
            let qty = (o.total_lots - t.filled).div_ceil(left);
            let me = OrderKey {
                account,
                id: OrderId::Nonce(id),
            };
            let from = fx.len();
            let status = match self.place_order(h, me, o.market, o.side_kind, o.limit_ticks, qty, u32::MAX, fx) {
                Ok(()) => Status::Accepted,
                Err(code) => Status::Rejected(code),
            };
            let filled: u64 = fx[from..]
                .iter()
                .map(|e| match e {
                    Effect::Fill { taker, qty_lots, .. } if *taker == me => *qty_lots,
                    _ => 0,
                })
                .sum();
            t.done += 1;
            t.filled += filled;
            if status != Status::Accepted || filled == 0 {
                t.failures += 1;
            }
            fx.push(Effect::TwapSlice {
                market: o.market,
                account,
                twap: id,
                slice: t.done,
                qty_lots: qty,
                filled_lots: filled,
                status,
            });
            self.twaps.insert((account, id), t);
            self.dirty.insert(Leaf::Twap(account, id));
            let end = if t.failures >= TWAP_MAX_FAILURES {
                Some(TwapEnd::Failed)
            } else if t.done == o.slices || t.filled == o.total_lots {
                Some(TwapEnd::Completed)
            } else {
                None
            };
            match end {
                Some(end) => {
                    self.end_twap(account, id, end, fx);
                }
                None => {
                    let next = h + o.interval_blocks as Height;
                    self.twaps.get_mut(&(account, id)).expect("live").next = next;
                    self.twap_schedule.insert((next, account, id));
                }
            }
        }
    }

    /// An account's live TWAPs: ID, order, children so far, lots filled,
    /// failures, and the height of the next child.
    pub fn twaps_of(&self, account: AccountId) -> Vec<(u64, TwapOrder, u16, u64, u16, Height)> {
        self.twaps
            .range((account, 0)..=(account, u64::MAX))
            .map(|(&(_, id), t)| (id, t.order, t.done, t.filled, t.failures, t.next))
            .collect()
    }
}
