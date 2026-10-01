//! A naive reference book, written independently of `Book`: one flat list
//! of resting orders, scanned in full for every decision. O(n) per
//! operation, and obviously correct.

#![allow(dead_code)]

pub mod opgen;

use book::{CancelReason, Event, Fees, NewOrder, OrderRef, RejectReason, Resting};
use types::order::{OrderKind, Side, Stp};

pub struct Reference {
    pub fees: Fees,
    pub orders: Vec<Resting>,
    next_seq: u64,
}

fn opposite(s: Side) -> Side {
    if s == Side::Bid { Side::Ask } else { Side::Bid }
}

impl Reference {
    pub fn new(fees: Fees) -> Self {
        Reference {
            fees,
            orders: Vec::new(),
            next_seq: 0,
        }
    }

    /// Index of the best order on `side`: best price, then earliest.
    fn best(&self, side: Side) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (i, o) in self.orders.iter().enumerate() {
            if o.side != side {
                continue;
            }
            best = match best {
                None => Some(i),
                Some(j) => {
                    let b = &self.orders[j];
                    let better = match side {
                        Side::Bid => o.price_ticks > b.price_ticks,
                        Side::Ask => o.price_ticks < b.price_ticks,
                    };
                    let same_earlier = o.price_ticks == b.price_ticks && o.seq < b.seq;
                    if better || same_earlier { Some(i) } else { Some(j) }
                }
            };
        }
        best
    }

    pub fn place(&mut self, o: NewOrder, height: u64, out: &mut Vec<Event>) {
        let me = o.order_ref();
        if o.qty_lots == 0 {
            return out.push(Event::Rejected {
                order: me,
                reason: RejectReason::ZeroQuantity,
            });
        }
        if o.price_ticks == 0 {
            return out.push(Event::Rejected {
                order: me,
                reason: RejectReason::ZeroPrice,
            });
        }
        if o.price_ticks > book::MAX_PRICE_TICKS || o.qty_lots > book::MAX_QTY_LOTS {
            return out.push(Event::Rejected {
                order: me,
                reason: RejectReason::OutOfRange,
            });
        }
        if (o.expiry_height as u64) < height {
            return out.push(Event::Rejected {
                order: me,
                reason: RejectReason::Expired,
            });
        }
        if self.orders.iter().any(|r| r.order == me) {
            return out.push(Event::Rejected {
                order: me,
                reason: RejectReason::DuplicateId,
            });
        }
        let crosses = |p: u64| match o.side {
            Side::Bid => p <= o.price_ticks,
            Side::Ask => p >= o.price_ticks,
        };
        if o.kind == OrderKind::PostOnly {
            while let Some(i) = self.best(opposite(o.side)) {
                if (self.orders[i].expiry_height as u64) >= height {
                    break;
                }
                let r = self.orders.remove(i);
                out.push(Event::Cancelled {
                    order: r.order,
                    qty_lots: r.qty_lots,
                    reason: CancelReason::Expired,
                });
            }
            if self
                .best(opposite(o.side))
                .is_some_and(|i| crosses(self.orders[i].price_ticks))
            {
                return out.push(Event::Rejected {
                    order: me,
                    reason: RejectReason::PostOnlyWouldCross,
                });
            }
        }
        let mut left = o.qty_lots;
        let mut done = false;
        while left > 0 {
            let Some(i) = self.best(opposite(o.side)) else { break };
            let m = self.orders[i];
            if !crosses(m.price_ticks) {
                break;
            }
            if (m.expiry_height as u64) < height {
                self.orders.remove(i);
                out.push(Event::Cancelled {
                    order: m.order,
                    qty_lots: m.qty_lots,
                    reason: CancelReason::Expired,
                });
                continue;
            }
            if m.order.account == o.account {
                if o.stp != Stp::CancelTaker {
                    self.orders.remove(i);
                    out.push(Event::Cancelled {
                        order: m.order,
                        qty_lots: m.qty_lots,
                        reason: CancelReason::SelfTrade,
                    });
                }
                if o.stp != Stp::CancelMaker {
                    out.push(Event::Cancelled {
                        order: me,
                        qty_lots: left,
                        reason: CancelReason::SelfTrade,
                    });
                    left = 0;
                    done = true;
                }
                continue;
            }
            let q = left.min(m.qty_lots);
            let (maker_fee, taker_fee) = self.fees.for_fill(m.price_ticks as u128 * q as u128);
            out.push(Event::Fill {
                maker: m.order,
                taker: me,
                taker_side: o.side,
                price_ticks: m.price_ticks,
                qty_lots: q,
                maker_fee,
                taker_fee,
            });
            left -= q;
            if q == m.qty_lots {
                self.orders.remove(i);
            } else {
                self.orders[i].qty_lots -= q;
            }
        }
        if left > 0 && !done {
            if matches!(o.kind, OrderKind::Limit | OrderKind::PostOnly) {
                let seq = self.next_seq;
                self.next_seq += 1;
                self.orders.push(Resting {
                    order: me,
                    side: o.side,
                    price_ticks: o.price_ticks,
                    qty_lots: left,
                    expiry_height: o.expiry_height,
                    seq,
                });
                out.push(Event::Rested {
                    order: me,
                    side: o.side,
                    price_ticks: o.price_ticks,
                    qty_lots: left,
                });
            } else {
                out.push(Event::Cancelled {
                    order: me,
                    qty_lots: left,
                    reason: CancelReason::Unfilled,
                });
            }
        }
    }

    pub fn cancel(&mut self, r: OrderRef, out: &mut Vec<Event>) {
        match self.orders.iter().position(|x| x.order == r) {
            Some(i) => {
                let x = self.orders.remove(i);
                out.push(Event::Cancelled {
                    order: r,
                    qty_lots: x.qty_lots,
                    reason: CancelReason::User,
                });
            }
            None => out.push(Event::Rejected {
                order: r,
                reason: RejectReason::UnknownOrder,
            }),
        }
    }

    pub fn cancel_all(&mut self, account: u32, out: &mut Vec<Event>) {
        let mut mine: Vec<Resting> = self
            .orders
            .iter()
            .filter(|x| x.order.account == account)
            .copied()
            .collect();
        mine.sort_by_key(|x| x.order);
        self.orders.retain(|x| x.order.account != account);
        for x in mine {
            out.push(Event::Cancelled {
                order: x.order,
                qty_lots: x.qty_lots,
                reason: CancelReason::CancelAll,
            });
        }
    }

    /// The book in `Book::orders` order: bids best first, then asks, each in time priority.
    pub fn snapshot(&self) -> Vec<Resting> {
        let mut bids: Vec<Resting> = self.orders.iter().filter(|o| o.side == Side::Bid).copied().collect();
        let mut asks: Vec<Resting> = self.orders.iter().filter(|o| o.side == Side::Ask).copied().collect();
        bids.sort_by(|a, b| b.price_ticks.cmp(&a.price_ticks).then(a.seq.cmp(&b.seq)));
        asks.sort_by(|a, b| a.price_ticks.cmp(&b.price_ticks).then(a.seq.cmp(&b.seq)));
        bids.extend(asks);
        bids
    }
}
