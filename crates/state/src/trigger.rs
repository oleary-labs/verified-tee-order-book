//! Stop and take-profit triggers (perps plan, P5).
//!
//! - **Placing:** an account operation; the trigger is named by its nonce.
//!   It must be a perp market with a mark, an IOC or market order, and on
//!   the far side of the mark: a trigger that would fire at once is
//!   refused. An account holds at most [`MAX_TRIGGERS_PER_ACCOUNT`].
//! - **Waiting:** in a per-market trigger book ordered by direction and
//!   price. Nothing is reserved: margin is checked when it fires.
//! - **Firing:** once per block, after the oracle step and before funding
//!   and liquidation, against the new mark, if it's fresh. Every trigger it
//!   crossed fires, in order of trigger price, then account and trigger ID,
//!   each placing its order (reduce-only orders clipped then) through the
//!   ordinary path, as order `OrderId::Nonce(trigger)`. A fired trigger is
//!   gone, whether its order was accepted or refused.
//! - **Cancelling:** by the account, or by a cancel-all in its market.

use types::account::{TriggerDirection, TriggerOrder};
use types::order::{OrderId, OrderKind};
use types::{AccountId, Height, MarketId};

use crate::outcome::{Code, Effect, OrderKey, Status};
use crate::perp::{MAX_PERP_LOTS, MAX_PERP_PRICE_TICKS};
use crate::{Leaf, State};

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
        // On the far side of the mark: one that would fire at once is refused.
        let waits = match t.direction {
            TriggerDirection::Above => t.trigger_ticks > mark,
            TriggerDirection::Below => t.trigger_ticks < mark,
        };
        let held = self.triggers.range((account, 0)..=(account, u64::MAX)).count();
        if !waits || held >= MAX_TRIGGERS_PER_ACCOUNT {
            return Err(Code::Trigger);
        }
        self.triggers.insert((account, id), t);
        self.trigger_book
            .insert((t.market, t.direction, t.trigger_ticks, account, id));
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
        self.trigger_book
            .remove(&(t.market, t.direction, t.trigger_ticks, account, id));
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

    /// The end-of-block trigger step: every trigger its market's fresh mark
    /// crossed fires, by trigger price, then account and ID.
    pub(crate) fn fire_triggers(&mut self, h: Height, fx: &mut Vec<Effect>) {
        let mut due: Vec<(u64, AccountId, u64)> = Vec::new();
        let perps: Vec<(MarketId, u64)> = self
            .markets
            .iter()
            .filter_map(|(&id, m)| {
                m.perp.as_ref()?;
                let o = m.oracle.as_ref().filter(|o| !o.stale)?;
                Some((id, o.mark?))
            })
            .collect();
        for (market, mark) in perps {
            use TriggerDirection::{Above, Below};
            let last = (AccountId::MAX, u64::MAX);
            let above = self
                .trigger_book
                .range((market, Above, 0, 0, 0)..=(market, Above, mark, last.0, last.1));
            let below = self
                .trigger_book
                .range((market, Below, mark, 0, 0)..=(market, Below, u64::MAX, last.0, last.1));
            let mut crossed: Vec<(u64, AccountId, u64)> =
                above.chain(below).map(|&(_, _, p, a, id)| (p, a, id)).collect();
            crossed.sort_unstable();
            due.extend(crossed);
        }
        for (_, account, id) in due {
            let t = self.triggers.remove(&(account, id)).expect("indexed trigger");
            self.trigger_book
                .remove(&(t.market, t.direction, t.trigger_ticks, account, id));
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
