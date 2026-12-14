//! The speed bump (perps plan, P5).
//!
//! In a market with a speed bump of `N` blocks, an order that can match on
//! arrival (limit, IOC, market) received at height `h` executes at the
//! start of block `h + N`; post-only orders and cancels apply at once, so
//! makers can pull stale quotes before takers reach them. Liquidation
//! closes never wait. Fired triggers and TWAP children wait like any
//! other taker order.
//!
//! - **On arrival,** the order is checked as if it were resting, and
//!   reserves what a resting order would: a perp order's lots on its side
//!   (counted in the account's initial margin), a spot order's lock. It
//!   waits in a committed queue keyed by (target height, height queued,
//!   position), so the queue keeps arrival order.
//! - **At the start of block `h + N`,** before the TWAP step and the
//!   inputs, each due order releases its reservation and is placed through
//!   the ordinary path, checked again against that block's state. One that
//!   fails is rejected, never executed.
//! - **Cancelling a queued order:** by its ID, by a cancel-all in its
//!   market, or by its owner's liquidation, which releases its reservation.

use types::order::{OrderKind, SideKind};
use types::{AccountId, Height, MarketId};

use crate::outcome::{CancelReason, Code, Effect, OrderKey, Status};
use crate::{Leaf, Lock, State, lock_for, open_lots};

/// The longest speed bump a market may have, in blocks.
pub const MAX_SPEED_BUMP: u8 = 20;

/// Who queued an order: an input, a fired trigger, or a TWAP's child.
#[derive(Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub(crate) enum Source {
    Input,
    Trigger,
    Twap,
}

/// An order waiting out a speed bump.
#[derive(Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub(crate) struct Queued {
    pub key: OrderKey,
    pub market: MarketId,
    pub side_kind: SideKind,
    pub price_ticks: u64,
    pub qty_lots: u64,
    pub expiry: u32,
    pub source: Source,
}

/// Where a queued order sits: (target height, height queued, position).
pub(crate) type QueuePos = (Height, Height, u32);

impl State {
    /// Whether an order of this kind in this market waits out a speed bump.
    pub(crate) fn delayed(&self, market: MarketId, kind: OrderKind) -> bool {
        kind != OrderKind::PostOnly && self.markets.get(&market).is_some_and(|m| m.speed_bump > 0)
    }

    /// Queues an order: checks it as if it rested, and reserves what a
    /// resting order would.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enqueue(
        &mut self,
        h: Height,
        key: OrderKey,
        market: MarketId,
        side_kind: SideKind,
        price_ticks: u64,
        mut qty_lots: u64,
        expiry: u32,
        source: Source,
        fx: &mut Vec<Effect>,
    ) -> Result<(), Code> {
        let m = self.markets.get(&market).ok_or(Code::Context)?;
        if m.config.status != types::system::MarketStatus::Active {
            return Err(Code::Context);
        }
        if self.resting.contains_key(&key) || self.queued.contains_key(&key) {
            return Err(Code::Book);
        }
        // What the book would refuse as malformed never waits.
        if !(1..=book::MAX_QTY_LOTS).contains(&qty_lots) || !(1..=book::MAX_PRICE_TICKS).contains(&price_ticks) {
            return Err(Code::Book);
        }
        let (bump, cfg, perp) = (m.speed_bump, m.config, m.perp.is_some());
        let side = side_kind.side();
        if side_kind.is_reduce_only() {
            // Clipped to the position now, so it reserves no more than
            // that, and again when it executes.
            qty_lots = self.reduce_only_qty(key.account, market, side_kind, qty_lots)?;
        }
        if perp {
            self.check_perp_order(key.account, market, side, price_ticks, qty_lots)?;
            let slot = self.slots.entry((key.account, market)).or_default();
            *open_lots(slot, side) += qty_lots;
            self.perp_orders.insert(key, (side, qty_lots));
        } else {
            self.lock_spot(key.account, &cfg, side, price_ticks, qty_lots, key)?;
        }
        let pos = (h + bump as Height, h, self.queue_next);
        self.queue_next += 1;
        self.queue.insert(
            pos,
            Queued {
                key,
                market,
                side_kind,
                price_ticks,
                qty_lots,
                expiry,
                source,
            },
        );
        self.queued.insert(key, pos);
        self.dirty.insert(Leaf::Queued(pos.0, pos.1, pos.2));
        fx.push(Effect::Queued {
            market,
            order: key,
            until: pos.0,
        });
        Ok(())
    }

    /// Takes an order out of the queue and releases its reservation.
    fn dequeue(&mut self, pos: QueuePos) -> Queued {
        let q = self.queue.remove(&pos).expect("queued");
        self.queued.remove(&q.key);
        self.dirty.insert(Leaf::Queued(pos.0, pos.1, pos.2));
        if let Some((side, lots)) = self.perp_orders.remove(&q.key) {
            let slot = self.slots.get_mut(&(q.key.account, q.market)).expect("reserved slot");
            *open_lots(slot, side) -= lots;
            if slot.is_empty() {
                self.slots.remove(&(q.key.account, q.market));
            }
        } else if let Some(l) = self.locks.remove(&q.key) {
            let b = self
                .balances
                .get_mut(&(q.key.account, l.asset))
                .expect("locked balance exists");
            b.locked -= l.amount;
            b.free += l.amount;
            self.dirty.insert(Leaf::Balance(q.key.account, l.asset));
        }
        q
    }

    /// The start-of-block step: every queued order due at `h` executes, in
    /// arrival order.
    pub(crate) fn release_queued(&mut self, h: Height, fx: &mut Vec<Effect>) {
        let due: Vec<QueuePos> = self
            .queue
            .range(..=(h, Height::MAX, u32::MAX))
            .map(|(&p, _)| p)
            .collect();
        for pos in due {
            let q = self.dequeue(pos);
            let from = fx.len();
            let result = if (q.expiry as Height) < h {
                Err(Code::Expired)
            } else {
                self.place_order(h, q.key, q.market, q.side_kind, q.price_ticks, q.qty_lots, q.expiry, fx)
            };
            let status = match result {
                Ok(()) => Status::Accepted,
                Err(code) => Status::Rejected(code),
            };
            if q.source == Source::Twap {
                let filled = fx[from..]
                    .iter()
                    .map(|e| match e {
                        Effect::Fill { taker, qty_lots, .. } if *taker == q.key => *qty_lots,
                        _ => 0,
                    })
                    .sum();
                let id = match q.key.id {
                    types::order::OrderId::Nonce(n) => n,
                    _ => unreachable!("a TWAP child is named by its TWAP"),
                };
                self.resolve_twap_child(h, q.key.account, id, q.qty_lots, status, filled, fx);
            }
            fx.push(Effect::QueuedReleased {
                market: q.market,
                order: q.key,
                status,
            });
        }
    }

    /// Cancels a queued order, releasing its reservation. False if `key`
    /// isn't queued.
    pub(crate) fn cancel_queued(&mut self, key: OrderKey, reason: CancelReason, fx: &mut Vec<Effect>) -> bool {
        let Some(&pos) = self.queued.get(&key) else {
            return false;
        };
        let q = self.dequeue(pos);
        if q.source == Source::Twap {
            self.twap_child_cancelled(key);
        }
        fx.push(Effect::Cancelled {
            market: q.market,
            order: key,
            qty_lots: q.qty_lots,
            reason,
        });
        true
    }

    /// Cancels the account's queued orders: in one market, or all of them.
    pub(crate) fn cancel_queued_for(
        &mut self,
        account: AccountId,
        market: Option<MarketId>,
        reason: CancelReason,
        fx: &mut Vec<Effect>,
    ) {
        let lo = OrderKey {
            account,
            id: types::order::OrderId::Nonce(0),
        };
        let keys: Vec<OrderKey> = self
            .queued
            .range(lo..)
            .take_while(|(k, _)| k.account == account)
            .filter(|(_, p)| market.is_none_or(|m| self.queue[*p].market == m))
            .map(|(&k, _)| k)
            .collect();
        for k in keys {
            self.cancel_queued(k, reason, fx);
        }
    }

    /// What a queued order reserves: its spot lock, recomputed from the
    /// order (for snapshot restore).
    pub(crate) fn queued_lock(&self, q: &Queued) -> Option<Lock> {
        let m = self.markets.get(&q.market)?;
        if m.perp.is_some() {
            return None;
        }
        let (asset, amount) = lock_for(&m.config, q.side_kind.side(), q.price_ticks, q.qty_lots)?;
        Some(Lock { asset, amount })
    }

    /// An account's queued orders: market, order, and the height each runs
    /// at.
    pub fn queued_of(&self, account: AccountId) -> Vec<(MarketId, OrderKey, u64, Height)> {
        self.queue
            .iter()
            .filter(|(_, q)| q.key.account == account)
            .map(|(p, q)| (q.market, q.key, q.qty_lots, p.0))
            .collect()
    }
}
