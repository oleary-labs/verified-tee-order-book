//! Stop and take-profit triggers (perps plan, P5).
//!
//! - **Placing:** an account operation; the trigger is named by its nonce.
//!   It must be a perp market with a mark, an IOC or market order, and on
//!   the far side of the mark: a trigger that would fire at once is
//!   refused. An account holds at most [`MAX_TRIGGERS_PER_ACCOUNT`].
//! - **Waiting:** in a per-market trigger book ordered by direction and
//!   price. Nothing is reserved: margin is checked when it fires.
//! - **Firing:** once per block, after the oracle step and before funding
//!   and liquidation, in each market whose mark is fresh. Every trigger the
//!   mark reached fires, in the order the mark reached it (rising prices
//!   for `Above`, falling for `Below`), then account and trigger ID, each
//!   placing its order (reduce-only orders clipped then) through the
//!   ordinary path, as order `OrderId::Nonce(trigger)`. A fired trigger is
//!   gone, whether its order was accepted or refused.
//! - **The cap:** a block runs at most `scheduled_cap` triggers and TWAP
//!   children together. Triggers left over have still fired: the market
//!   records how far the mark got ([`State::trigger_due`]), and they run in
//!   the next blocks, in the same order, wherever the mark goes. Recording
//!   the price, not each trigger, keeps that constant work. Until they've
//!   run, a new trigger within that range is refused. Markets take turns to
//!   go first, so one with a long backlog can't hold back the others.
//! - **Cancelling:** by the account, or by a cancel-all in its market.

use types::account::{TriggerDirection, TriggerOrder};
use types::order::{OrderId, OrderKind};
use types::{AccountId, Height, MarketId};

use crate::outcome::{Code, Effect, OrderKey, Status};
use crate::perp::{MAX_PERP_LOTS, MAX_PERP_PRICE_TICKS};
use crate::{Leaf, State};

/// Where a price sits in the order the mark reaches triggers: rising for
/// `Above`, falling for `Below`. A mark fires every trigger ranked at or
/// below its own price.
pub(crate) fn rank(direction: TriggerDirection, price: u64) -> u64 {
    match direction {
        TriggerDirection::Above => price,
        TriggerDirection::Below => u64::MAX - price,
    }
}

/// A trigger's place in the trigger book: (market, direction, rank of its
/// price, account, ID).
pub(crate) type BookKey = (MarketId, TriggerDirection, u64, AccountId, u64);

pub(crate) fn book_key(t: &TriggerOrder, account: AccountId, id: u64) -> BookKey {
    (t.market, t.direction, rank(t.direction, t.trigger_ticks), account, id)
}

/// Fired triggers and TWAP children a block may run unless an admin sets
/// otherwise.
pub const DEFAULT_SCHEDULED_CAP: u32 = 8_192;

/// Resting triggers one account may hold.
pub const MAX_TRIGGERS_PER_ACCOUNT: usize = 64;

impl State {
    /// Places a trigger, named by the operation's nonce.
    pub(crate) fn place_trigger(
        &mut self,
        account: AccountId,
        id: u64,
        t: TriggerOrder,
        fx: &mut Vec<Effect>,
    ) -> Result<(), Code> {
        let m = self.markets.get(&t.market).ok_or(Code::Context)?;
        if m.perp.is_none() || m.config.status != types::system::MarketStatus::Active {
            return Err(Code::Context);
        }
        let mark = m.mark().ok_or(Code::Context)?;
        let in_range = |p: u64| (1..=MAX_PERP_PRICE_TICKS).contains(&p);
        if !matches!(t.side_kind.kind(), OrderKind::Ioc | OrderKind::Market)
            || !in_range(t.trigger_ticks)
            || !in_range(t.limit_ticks)
            || t.qty_lots == 0
            || t.qty_lots > MAX_PERP_LOTS
        {
            return Err(Code::Trigger);
        }
        // On the far side of the mark, and of any it already fired that
        // still wait their turn: one that would fire at once is refused.
        let reached = self.trigger_due.get(&(t.market, t.direction)).copied().unwrap_or(0);
        let waits = rank(t.direction, t.trigger_ticks) > rank(t.direction, mark).max(reached);
        let held = self.triggers.range((account, 0)..=(account, u64::MAX)).count();
        if !waits || held >= MAX_TRIGGERS_PER_ACCOUNT {
            return Err(Code::Trigger);
        }
        self.triggers.insert((account, id), t);
        self.trigger_book.insert(book_key(&t, account, id));
        self.dirty.insert(Leaf::Trigger(account, id));
        fx.push(Effect::TriggerPlaced {
            market: t.market,
            account,
            trigger: id,
        });
        Ok(())
    }

    /// Removes one of the account's triggers. `cancel_all` records why.
    fn remove_trigger(&mut self, account: AccountId, id: u64, cancel_all: bool, fx: &mut Vec<Effect>) -> bool {
        let Some(t) = self.triggers.remove(&(account, id)) else {
            return false;
        };
        self.trigger_book.remove(&book_key(&t, account, id));
        self.dirty.insert(Leaf::Trigger(account, id));
        fx.push(Effect::TriggerCancelled {
            market: t.market,
            account,
            trigger: id,
            cancel_all,
        });
        true
    }

    pub(crate) fn cancel_trigger(&mut self, account: AccountId, id: u64, fx: &mut Vec<Effect>) -> Result<(), Code> {
        if self.remove_trigger(account, id, false, fx) {
            Ok(())
        } else {
            Err(Code::Trigger)
        }
    }

    /// A cancel-all cancels the account's triggers in that market too.
    pub(crate) fn cancel_triggers_in(&mut self, account: AccountId, market: MarketId, fx: &mut Vec<Effect>) {
        let ids: Vec<u64> = self
            .triggers
            .range((account, 0)..=(account, u64::MAX))
            .filter(|(_, t)| t.market == market)
            .map(|(&(_, id), _)| id)
            .collect();
        for id in ids {
            self.remove_trigger(account, id, true, fx);
        }
    }

    /// The end-of-block trigger step: runs up to `cap` of the triggers
    /// fresh marks have reached, in this block or before.
    pub(crate) fn fire_triggers(&mut self, h: Height, cap: usize, fx: &mut Vec<Effect>) {
        use TriggerDirection::{Above, Below};
        let mut books: Vec<(MarketId, TriggerDirection, u64)> = self
            .markets
            .iter()
            .filter_map(|(&id, m)| {
                m.perp.as_ref()?;
                let o = m.oracle.as_ref().filter(|o| !o.stale)?;
                Some((id, o.mark?))
            })
            .flat_map(|(id, mark)| [Above, Below].map(|d| (id, d, rank(d, mark))))
            .collect();
        if books.is_empty() {
            return;
        }
        // Each market goes first in turn.
        let n = books.len();
        books.rotate_left(h as usize % n);
        let mut due: Vec<(AccountId, u64)> = Vec::new();
        for (market, direction, mark) in books {
            let was = self.trigger_due.get(&(market, direction)).copied();
            let reached = mark.max(was.unwrap_or(0));
            let mut crossed = self
                .trigger_book
                .range((market, direction, 0, 0, 0)..=(market, direction, reached, AccountId::MAX, u64::MAX))
                .map(|&(_, _, _, account, id)| (account, id));
            due.extend(crossed.by_ref().take(cap - due.len()));
            // What's left over has fired all the same, and waits its turn.
            let now = crossed.next().map(|_| reached);
            if now != was {
                match now {
                    Some(r) => self.trigger_due.insert((market, direction), r),
                    None => self.trigger_due.remove(&(market, direction)),
                };
                self.dirty.insert(Leaf::TriggerDue(market, direction));
            }
        }
        for (account, id) in due {
            let t = self.triggers.remove(&(account, id)).expect("indexed trigger");
            self.trigger_book.remove(&book_key(&t, account, id));
            self.dirty.insert(Leaf::Trigger(account, id));
            let me = OrderKey {
                account,
                id: OrderId::Nonce(id),
            };
            // In a market with a speed bump, the order waits like any other.
            let placed = if self.delayed(t.market, t.side_kind.kind()) {
                let source = crate::speed::Source::Trigger;
                self.enqueue(
                    h,
                    me,
                    t.market,
                    t.side_kind,
                    t.limit_ticks,
                    t.qty_lots,
                    u32::MAX,
                    source,
                    fx,
                )
            } else {
                self.place_order(h, me, t.market, t.side_kind, t.limit_ticks, t.qty_lots, u32::MAX, fx)
            };
            let status = match placed {
                Ok(()) => Status::Accepted,
                Err(code) => Status::Rejected(code),
            };
            fx.push(Effect::TriggerFired {
                market: t.market,
                account,
                trigger: id,
                status,
            });
        }
    }

    /// An account's resting triggers, by ID.
    pub fn triggers_of(&self, account: AccountId) -> Vec<(u64, TriggerOrder)> {
        self.triggers
            .range((account, 0)..=(account, u64::MAX))
            .map(|(&(_, id), &t)| (id, t))
            .collect()
    }
}
