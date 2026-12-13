//! Matching core (implementation plan, chunk 2).
//!
//! One [`Book`] per market: a single-writer, price-time-priority limit order
//! book with integer prices (ticks), quantities (lots) and fees. It is fully
//! deterministic: no clocks, no randomness, no hash-order iteration. The same
//! calls in the same order always produce the same events and the same book.
//!
//! The book only matches. It doesn't know balances: the state machine
//! (chunk 3) checks and locks funds before calling it, and settles the
//! [`Event`]s it emits.
//!
//! Layout: per side, a `BTreeMap` from price to a [`Level`]; per level, a
//! FIFO doubly linked list threaded through a slab of nodes, so cancel by
//! handle is O(1) plus index maintenance; an index from `(account, OrderId)`
//! to handle, ordered so CancelAll is a range scan.

use std::collections::BTreeMap;

use types::order::{OrderId, OrderKind, Side, Stp};
use types::{AccountId, MarketId};

const NIL: u32 = u32::MAX;
const BPS: u128 = 10_000;

/// Largest accepted price and quantity. Notional stays below 2^124, so every
/// fee fits in an `i128` with room to spare.
pub const MAX_PRICE_TICKS: u64 = 1 << 62;
pub const MAX_QTY_LOTS: u64 = 1 << 62;

/// `n * bps / 10^4` without overflow, rounded down or up.
fn bps_of(n: u128, bps: u128, round_up: bool) -> u128 {
    let (q, r) = (n / BPS, n % BPS);
    let rem = r * bps;
    q * bps + if round_up { rem.div_ceil(BPS) } else { rem / BPS }
}

/// Fee schedule in basis points of notional. A negative maker fee is a
/// rebate. Valid only if `taker_bps >= -maker_bps`, so that no fill pays out
/// more than it collects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fees {
    pub maker_bps: i16,
    pub taker_bps: u16,
}

impl Fees {
    pub const ZERO: Fees = Fees {
        maker_bps: 0,
        taker_bps: 0,
    };

    pub fn validate(&self) -> Result<(), &'static str> {
        if (self.taker_bps as i32) < -(self.maker_bps as i32) {
            return Err("maker rebate exceeds taker fee");
        }
        if self.taker_bps as u128 > BPS || self.maker_bps.unsigned_abs() as u128 > BPS {
            return Err("fee above 100%");
        }
        Ok(())
    }

    /// Fees for one fill. Charges round up and rebates round down, so
    /// rounding always favors the protocol. Returns `(maker_fee, taker_fee)`;
    /// a negative maker fee is a rebate paid to the maker.
    /// `notional` must be below 2^124, which [`MAX_PRICE_TICKS`] and
    /// [`MAX_QTY_LOTS`] guarantee for fills.
    pub fn for_fill(&self, notional: u128) -> (i128, u128) {
        debug_assert!(notional < 1 << 124, "notional out of range");
        let taker = bps_of(notional, self.taker_bps as u128, true);
        let maker = if self.maker_bps >= 0 {
            bps_of(notional, self.maker_bps as u128, true) as i128
        } else {
            -(bps_of(notional, self.maker_bps.unsigned_abs() as u128, false) as i128)
        };
        (maker, taker)
    }
}

/// Names an order: its account and its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrderRef {
    pub account: AccountId,
    pub id: OrderId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewOrder {
    pub account: AccountId,
    pub id: OrderId,
    pub side: Side,
    pub kind: OrderKind,
    pub stp: Stp,
    /// Limit price; the protection limit for `Market`.
    pub price_ticks: u64,
    pub qty_lots: u64,
    /// Last height at which the order may execute.
    pub expiry_height: u32,
}

impl NewOrder {
    pub fn order_ref(&self) -> OrderRef {
        OrderRef {
            account: self.account,
            id: self.id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    /// Cancelled by its owner.
    User,
    /// Removed by its owner's CancelAll.
    CancelAll,
    /// The unfilled remainder of an IOC or market order.
    Unfilled,
    /// Self-trade prevention.
    SelfTrade,
    /// Reached during matching after its expiry height.
    Expired,
    /// Cancelled because its owner is being liquidated.
    Liquidation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    ZeroQuantity,
    ZeroPrice,
    /// Price above [`MAX_PRICE_TICKS`] or quantity above [`MAX_QTY_LOTS`].
    OutOfRange,
    /// `(account, id)` is already resting.
    DuplicateId,
    PostOnlyWouldCross,
    Expired,
    /// Cancel of an order that isn't resting.
    UnknownOrder,
}

/// Everything the book does, in order. The state machine settles these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Fill {
        maker: OrderRef,
        taker: OrderRef,
        /// The taker's side.
        taker_side: Side,
        /// Always the maker's price.
        price_ticks: u64,
        qty_lots: u64,
        /// Negative for a rebate.
        maker_fee: i128,
        taker_fee: u128,
    },
    /// The order's remainder now rests on the book.
    Rested {
        order: OrderRef,
        side: Side,
        price_ticks: u64,
        qty_lots: u64,
    },
    /// Quantity removed without filling. `qty_lots` is what was removed.
    Cancelled {
        order: OrderRef,
        qty_lots: u64,
        reason: CancelReason,
    },
    Rejected {
        order: OrderRef,
        reason: RejectReason,
    },
}

#[derive(Clone, Copy, Debug)]
struct Node {
    account: AccountId,
    id: OrderId,
    side: Side,
    price: u64,
    qty: u64,
    expiry: u32,
    seq: u64,
    prev: u32,
    next: u32,
}

/// One price level: a FIFO of resting orders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level {
    head: u32,
    tail: u32,
    /// Total resting quantity at this price.
    pub qty: u128,
    pub count: u32,
}

/// A resting order, as seen from outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resting {
    pub order: OrderRef,
    pub side: Side,
    pub price_ticks: u64,
    pub qty_lots: u64,
    pub expiry_height: u32,
    /// Time priority: lower arrived earlier.
    pub seq: u64,
}

#[derive(Clone)]
pub struct Book {
    market: MarketId,
    fees: Fees,
    nodes: Vec<Node>,
    free: Vec<u32>,
    bids: BTreeMap<u64, Level>,
    asks: BTreeMap<u64, Level>,
    index: BTreeMap<OrderRef, u32>,
    next_seq: u64,
    /// Levels changed since the last [`Book::take_level_changes`], with
    /// their `(qty, count)` before the first change.
    touched: BTreeMap<(Side, u64), (u128, u32)>,
}

/// A price level's aggregate after a change; `count == 0` means it's gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelChange {
    pub side: Side,
    pub price_ticks: u64,
    pub qty: u128,
    pub count: u32,
}

impl Book {
    pub fn new(market: MarketId, fees: Fees) -> Self {
        fees.validate().expect("valid fee schedule");
        Book {
            market,
            fees,
            nodes: Vec::new(),
            free: Vec::new(),
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            index: BTreeMap::new(),
            next_seq: 0,
            touched: BTreeMap::new(),
        }
    }

    pub fn market(&self) -> MarketId {
        self.market
    }

    pub fn fees(&self) -> Fees {
        self.fees
    }

    /// Number of resting orders.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn best_bid(&self) -> Option<u64> {
        self.bids.last_key_value().map(|(p, _)| *p)
    }

    pub fn best_ask(&self) -> Option<u64> {
        self.asks.first_key_value().map(|(p, _)| *p)
    }

    /// Aggregated depth, best price first: `(price, total qty, order count)`.
    pub fn depth(&self, side: Side, levels: usize) -> Vec<(u64, u128, u32)> {
        let row = |(p, l): (&u64, &Level)| (*p, l.qty, l.count);
        match side {
            Side::Bid => self.bids.iter().rev().take(levels).map(row).collect(),
            Side::Ask => self.asks.iter().take(levels).map(row).collect(),
        }
    }

    /// The time-priority number the next resting order will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Rebuilds a book from its resting orders (in any order) and its next
    /// priority number, as recorded in a snapshot. Matching on the result is
    /// identical to matching on the original: levels are FIFO by `seq`.
    pub fn restore(
        market: MarketId,
        fees: Fees,
        next_seq: u64,
        mut orders: Vec<Resting>,
    ) -> Result<Self, &'static str> {
        fees.validate()?;
        orders.sort_unstable_by_key(|o| o.seq);
        let mut book = Book::new(market, fees);
        for (i, r) in orders.iter().enumerate() {
            if i > 0 && orders[i - 1].seq == r.seq {
                return Err("duplicate priority number");
            }
            if r.seq >= next_seq {
                return Err("priority number at or past next_seq");
            }
            if r.qty_lots == 0 || r.qty_lots > MAX_QTY_LOTS || r.price_ticks == 0 || r.price_ticks > MAX_PRICE_TICKS {
                return Err("resting order out of range");
            }
            if book.index.contains_key(&r.order) {
                return Err("duplicate order");
            }
            let o = NewOrder {
                account: r.order.account,
                id: r.order.id,
                side: r.side,
                kind: OrderKind::Limit,
                stp: Stp::CancelTaker,
                price_ticks: r.price_ticks,
                qty_lots: r.qty_lots,
                expiry_height: r.expiry_height,
            };
            book.insert_at(o, r.qty_lots, r.seq);
        }
        if let (Some(b), Some(a)) = (book.best_bid(), book.best_ask())
            && b >= a
        {
            return Err("crossed book");
        }
        book.next_seq = next_seq;
        book.touched.clear();
        Ok(book)
    }

    /// Levels whose aggregate changed since the last call, by side then
    /// price, with their new `(qty, count)`. A level changed and changed
    /// back is left out.
    pub fn take_level_changes(&mut self) -> Vec<LevelChange> {
        let touched = std::mem::take(&mut self.touched);
        touched
            .into_iter()
            .filter_map(|((side, price), before)| {
                let now = self.level_value(side, price);
                (now != before).then_some(LevelChange {
                    side,
                    price_ticks: price,
                    qty: now.0,
                    count: now.1,
                })
            })
            .collect()
    }

    fn level_value(&self, side: Side, price: u64) -> (u128, u32) {
        let levels = match side {
            Side::Bid => &self.bids,
            Side::Ask => &self.asks,
        };
        levels.get(&price).map_or((0, 0), |l| (l.qty, l.count))
    }

    /// Records a level's value before its first change in this period.
    fn touch(&mut self, side: Side, price: u64) {
        if !self.touched.contains_key(&(side, price)) {
            let v = self.level_value(side, price);
            self.touched.insert((side, price), v);
        }
    }

    /// Slots in the order slab, live or free. Bounded by the peak number of
    /// resting orders, since freed slots are reused.
    pub fn slab_len(&self) -> usize {
        self.nodes.len()
    }

    pub fn get(&self, order: &OrderRef) -> Option<Resting> {
        self.index.get(order).map(|&h| self.resting(h))
    }

    /// Every resting order: bids best first, then asks best first, each
    /// level in time priority. Deterministic.
    pub fn orders(&self) -> Vec<Resting> {
        let mut out = Vec::with_capacity(self.len());
        for level in self.bids.values().rev().chain(self.asks.values()) {
            let mut h = level.head;
            while h != NIL {
                out.push(self.resting(h));
                h = self.nodes[h as usize].next;
            }
        }
        out
    }

    fn resting(&self, h: u32) -> Resting {
        let n = &self.nodes[h as usize];
        Resting {
            order: OrderRef {
                account: n.account,
                id: n.id,
            },
            side: n.side,
            price_ticks: n.price,
            qty_lots: n.qty,
            expiry_height: n.expiry,
            seq: n.seq,
        }
    }

    /// Submits an order at block `height`.
    pub fn place(&mut self, o: NewOrder, height: u64, out: &mut Vec<Event>) {
        let order = o.order_ref();
        let reject = |out: &mut Vec<Event>, reason| out.push(Event::Rejected { order, reason });
        if o.qty_lots == 0 {
            return reject(out, RejectReason::ZeroQuantity);
        }
        if o.price_ticks == 0 {
            return reject(out, RejectReason::ZeroPrice);
        }
        if o.price_ticks > MAX_PRICE_TICKS || o.qty_lots > MAX_QTY_LOTS {
            return reject(out, RejectReason::OutOfRange);
        }
        if (o.expiry_height as u64) < height {
            return reject(out, RejectReason::Expired);
        }
        if self.index.contains_key(&order) {
            return reject(out, RejectReason::DuplicateId);
        }
        if o.kind == OrderKind::PostOnly {
            self.purge_expired_top(o.side.opposite(), height, out);
            if self.crosses(o.side, o.price_ticks) {
                return reject(out, RejectReason::PostOnlyWouldCross);
            }
        }

        let mut remaining = o.qty_lots;
        let mut taker_done = false;
        while remaining > 0 {
            let Some((price, head)) = self.top(o.side.opposite()) else {
                break;
            };
            let crosses = match o.side {
                Side::Bid => price <= o.price_ticks,
                Side::Ask => price >= o.price_ticks,
            };
            if !crosses {
                break;
            }
            let maker = self.nodes[head as usize];
            let maker_ref = OrderRef {
                account: maker.account,
                id: maker.id,
            };
            if (maker.expiry as u64) < height {
                self.remove(head);
                out.push(Event::Cancelled {
                    order: maker_ref,
                    qty_lots: maker.qty,
                    reason: CancelReason::Expired,
                });
                continue;
            }
            if maker.account == o.account {
                if matches!(o.stp, Stp::CancelMaker | Stp::CancelBoth) {
                    self.remove(head);
                    out.push(Event::Cancelled {
                        order: maker_ref,
                        qty_lots: maker.qty,
                        reason: CancelReason::SelfTrade,
                    });
                }
                if matches!(o.stp, Stp::CancelTaker | Stp::CancelBoth) {
                    out.push(Event::Cancelled {
                        order,
                        qty_lots: remaining,
                        reason: CancelReason::SelfTrade,
                    });
                    remaining = 0;
                    taker_done = true;
                }
                continue;
            }
            let qty = remaining.min(maker.qty);
            let (maker_fee, taker_fee) = self.fees.for_fill(price as u128 * qty as u128);
            out.push(Event::Fill {
                maker: maker_ref,
                taker: order,
                taker_side: o.side,
                price_ticks: price,
                qty_lots: qty,
                maker_fee,
                taker_fee,
            });
            remaining -= qty;
            self.touch(maker.side, price);
            if qty == maker.qty {
                self.remove(head);
            } else {
                self.nodes[head as usize].qty -= qty;
                self.level_mut(maker.side, price).qty -= qty as u128;
            }
        }

        if remaining > 0 && !taker_done {
            match o.kind {
                OrderKind::Limit | OrderKind::PostOnly => {
                    self.insert(o, remaining);
                    out.push(Event::Rested {
                        order,
                        side: o.side,
                        price_ticks: o.price_ticks,
                        qty_lots: remaining,
                    });
                }
                OrderKind::Ioc | OrderKind::Market => {
                    out.push(Event::Cancelled {
                        order,
                        qty_lots: remaining,
                        reason: CancelReason::Unfilled,
                    });
                }
            }
        }
    }

    pub fn cancel(&mut self, order: OrderRef, out: &mut Vec<Event>) {
        self.cancel_for(order, CancelReason::User, out)
    }

    /// Cancels a resting order, recording `reason`.
    pub fn cancel_for(&mut self, order: OrderRef, reason: CancelReason, out: &mut Vec<Event>) {
        match self.index.get(&order).copied() {
            Some(h) => {
                let qty = self.nodes[h as usize].qty;
                self.remove(h);
                out.push(Event::Cancelled {
                    order,
                    qty_lots: qty,
                    reason,
                });
            }
            None => out.push(Event::Rejected {
                order,
                reason: RejectReason::UnknownOrder,
            }),
        }
    }

    /// Cancels every resting order of `account`, in `OrderId` order.
    pub fn cancel_all(&mut self, account: AccountId, out: &mut Vec<Event>) {
        let lo = OrderRef {
            account,
            id: OrderId::Nonce(0),
        };
        let hi = OrderRef {
            account,
            id: OrderId::Channel {
                channel: u32::MAX,
                seq: u32::MAX,
            },
        };
        let victims: Vec<(OrderRef, u32)> = self.index.range(lo..=hi).map(|(r, h)| (*r, *h)).collect();
        for (order, h) in victims {
            let qty = self.nodes[h as usize].qty;
            self.remove(h);
            out.push(Event::Cancelled {
                order,
                qty_lots: qty,
                reason: CancelReason::CancelAll,
            });
        }
    }

    fn crosses(&self, side: Side, price: u64) -> bool {
        match side {
            Side::Bid => self.best_ask().is_some_and(|a| a <= price),
            Side::Ask => self.best_bid().is_some_and(|b| b >= price),
        }
    }

    /// Best price on `side` and the order first in line there.
    fn top(&self, side: Side) -> Option<(u64, u32)> {
        let entry = match side {
            Side::Bid => self.bids.last_key_value(),
            Side::Ask => self.asks.first_key_value(),
        };
        entry.map(|(p, l)| (*p, l.head))
    }

    /// Removes expired orders from the top of `side` until the first live one.
    fn purge_expired_top(&mut self, side: Side, height: u64, out: &mut Vec<Event>) {
        while let Some((_, head)) = self.top(side) {
            let n = self.nodes[head as usize];
            if (n.expiry as u64) >= height {
                break;
            }
            self.remove(head);
            out.push(Event::Cancelled {
                order: OrderRef {
                    account: n.account,
                    id: n.id,
                },
                qty_lots: n.qty,
                reason: CancelReason::Expired,
            });
        }
    }

    fn level_mut(&mut self, side: Side, price: u64) -> &mut Level {
        let levels = match side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        levels.get_mut(&price).expect("level exists for a resting order")
    }

    fn insert(&mut self, o: NewOrder, qty: u64) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.insert_at(o, qty, seq);
    }

    fn insert_at(&mut self, o: NewOrder, qty: u64, seq: u64) {
        self.touch(o.side, o.price_ticks);
        let node = Node {
            account: o.account,
            id: o.id,
            side: o.side,
            price: o.price_ticks,
            qty,
            expiry: o.expiry_height,
            seq,
            prev: NIL,
            next: NIL,
        };
        let h = match self.free.pop() {
            Some(h) => {
                self.nodes[h as usize] = node;
                h
            }
            None => {
                assert!(self.nodes.len() < NIL as usize, "order slab full");
                self.nodes.push(node);
                (self.nodes.len() - 1) as u32
            }
        };
        let levels = match o.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let level = levels.entry(o.price_ticks).or_insert(Level {
            head: NIL,
            tail: NIL,
            qty: 0,
            count: 0,
        });
        let tail = level.tail;
        level.tail = h;
        if tail == NIL {
            level.head = h;
        }
        level.qty += qty as u128;
        level.count += 1;
        if tail != NIL {
            self.nodes[tail as usize].next = h;
            self.nodes[h as usize].prev = tail;
        }
        self.index.insert(o.order_ref(), h);
    }

    /// Unlinks a resting order and frees its slot.
    fn remove(&mut self, h: u32) {
        let n = self.nodes[h as usize];
        self.touch(n.side, n.price);
        if n.prev != NIL {
            self.nodes[n.prev as usize].next = n.next;
        }
        if n.next != NIL {
            self.nodes[n.next as usize].prev = n.prev;
        }
        let levels = match n.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let level = levels.get_mut(&n.price).expect("level exists for a resting order");
        if level.head == h {
            level.head = n.next;
        }
        if level.tail == h {
            level.tail = n.prev;
        }
        level.qty -= n.qty as u128;
        level.count -= 1;
        if level.count == 0 {
            levels.remove(&n.price);
        }
        self.index.remove(&OrderRef {
            account: n.account,
            id: n.id,
        });
        self.free.push(h);
    }

    /// Checks internal consistency; for tests. Panics on any violation.
    pub fn check_invariants(&self) {
        if let (Some(b), Some(a)) = (self.best_bid(), self.best_ask()) {
            assert!(b < a, "crossed book: bid {b} >= ask {a}");
        }
        let mut seen = 0usize;
        for (side, levels) in [(Side::Bid, &self.bids), (Side::Ask, &self.asks)] {
            for (&price, level) in levels {
                let (mut h, mut prev, mut qty, mut count, mut last_seq) = (level.head, NIL, 0u128, 0u32, None);
                assert!(level.count > 0, "empty level kept at {price}");
                while h != NIL {
                    let n = &self.nodes[h as usize];
                    assert_eq!((n.side, n.price, n.prev), (side, price, prev), "broken link at {price}");
                    assert!(n.qty > 0, "zero-quantity resting order");
                    assert!(last_seq.is_none_or(|s| s < n.seq), "time priority broken at {price}");
                    assert_eq!(
                        self.index.get(&OrderRef {
                            account: n.account,
                            id: n.id
                        }),
                        Some(&h),
                        "index mismatch"
                    );
                    last_seq = Some(n.seq);
                    qty += n.qty as u128;
                    count += 1;
                    prev = h;
                    h = n.next;
                }
                assert_eq!(
                    (level.tail, level.qty, level.count),
                    (prev, qty, count),
                    "level totals wrong at {price}"
                );
                seen += count as usize;
            }
        }
        assert_eq!(seen, self.index.len(), "index has orders not on the book");
        assert_eq!(self.nodes.len() - self.free.len(), seen, "slab leak");
    }
}

/// The opposite side.
pub trait Opposite {
    fn opposite(self) -> Self;
}

impl Opposite for Side {
    fn opposite(self) -> Self {
        match self {
            Side::Bid => Side::Ask,
            Side::Ask => Side::Bid,
        }
    }
}
