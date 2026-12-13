//! Random operation streams for differential and invariant tests.

use book::{NewOrder, OrderRef, Resting};
use detrand::Rng;
use types::order::{OrderId, OrderKind, Side, Stp};

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Place(NewOrder, u64),
    Cancel(OrderRef),
    CancelAll(u32),
}

pub struct Gen {
    pub rng: Rng,
    pub accounts: u32,
    pub mid: u64,
    pub spread: u64,
    pub height: u64,
    /// Percent of operations that cancel a resting order; low values grow deep books.
    pub cancel_pct: u64,
    /// Parts per million of operations that are a CancelAll.
    pub cancel_all_ppm: u32,
    next_nonce: u64,
}

impl Gen {
    pub fn new(seed: u64, accounts: u32) -> Self {
        Gen {
            rng: Rng::new(seed),
            accounts,
            mid: 1_000,
            spread: 12,
            height: 1,
            cancel_pct: 25,
            cancel_all_ppm: 20_000,
            next_nonce: 1,
        }
    }

    /// The next operation, given the book's current resting orders.
    pub fn next(&mut self, resting: &[Resting]) -> Op {
        let r = &mut self.rng;
        if r.chance_ppm(20_000) {
            self.height += r.range(1, 3);
        }
        if r.chance_ppm(10_000) {
            self.mid = (self.mid as i64 + r.range(0, 4) as i64 - 2).max(50) as u64;
        }
        let account = r.below(self.accounts as u64) as u32;
        let roll = r.below(100);
        if roll < self.cancel_pct && !resting.is_empty() {
            let x = resting[r.below(resting.len() as u64) as usize];
            return Op::Cancel(x.order);
        }
        if (95..97).contains(&roll) {
            let id = if r.below(2) == 0 {
                OrderId::Nonce(0)
            } else {
                OrderId::Channel { channel: 9, seq: 9 }
            };
            return Op::Cancel(OrderRef { account, id });
        }
        if r.chance_ppm(self.cancel_all_ppm) {
            return Op::CancelAll(account);
        }
        let side = if r.below(2) == 0 { Side::Bid } else { Side::Ask };
        let kind = match r.below(10) {
            0..=5 => OrderKind::Limit,
            6 => OrderKind::PostOnly,
            7 | 8 => OrderKind::Ioc,
            _ => OrderKind::Market,
        };
        // Cancel-maker is the default (perps plan, P5); the others stay
        // covered.
        let stp = match r.below(6) {
            0 => Stp::CancelTaker,
            1 => Stp::CancelBoth,
            _ => Stp::CancelMaker,
        };
        let offset = r.below(self.spread) as i64 - (self.spread / 3) as i64;
        let price = match side {
            Side::Bid => self.mid as i64 - offset,
            Side::Ask => self.mid as i64 + offset,
        }
        .max(1) as u64;
        let qty = match r.below(40) {
            0 => 0,
            1 => book::MAX_QTY_LOTS + 1,
            2 | 3 => r.range(50, 500),
            _ => r.range(1, 20),
        };
        let price = if r.chance_ppm(5_000) { 0 } else { price };
        let expiry = match r.below(4) {
            0 => (self.height + r.below(30)) as u32,
            1 if r.chance_ppm(100_000) => self.height.saturating_sub(1) as u32,
            _ => u32::MAX,
        };
        let id = if r.below(3) == 0 {
            OrderId::Channel {
                channel: account,
                seq: self.next_nonce as u32,
            }
        } else {
            OrderId::Nonce(self.next_nonce)
        };
        // Occasionally reuse a resting order's ID, to exercise duplicates.
        let id = if r.chance_ppm(10_000) && !resting.is_empty() {
            let x = resting[r.below(resting.len() as u64) as usize];
            return Op::Place(
                NewOrder {
                    account: x.order.account,
                    id: x.order.id,
                    side,
                    kind,
                    stp,
                    price_ticks: price.max(1),
                    qty_lots: qty.max(1),
                    expiry_height: expiry,
                },
                self.height,
            );
        } else {
            id
        };
        self.next_nonce += 1;
        Op::Place(
            NewOrder {
                account,
                id,
                side,
                kind,
                stp,
                price_ticks: price,
                qty_lots: qty,
                expiry_height: expiry,
            },
            self.height,
        )
    }
}
