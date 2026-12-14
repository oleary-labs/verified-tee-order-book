//! A reference liquidation pass for tests, written from the perps plan's
//! P3 rules rather than from `state`'s code. Given the state the pass
//! starts from (after the block's inputs and oracle step), it works out
//! every effect the pass should record and every balance it should leave,
//! on its own ledger. Where `state` solves in closed form, this searches.
//!
//! It shares two things with `state`: the book crate, whose matching it
//! drives on copies of the books, and the rules' definitions themselves.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use book::{Book, CancelReason as BookCancel, Event, NewOrder, OrderRef};
use state::{CancelReason, Deferral, Effect, INSURANCE_ACCOUNT, OrderKey, PROTOCOL_ACCOUNT, State, TwapEnd};
use types::order::{OrderId, OrderKind, Side, Stp};
use types::system::{MarketConfig, PerpRisk};

const BPS: i128 = 10_000;

/// What the reference needs to know about the chain's configuration.
pub struct Params {
    pub settlement: u16,
    pub perps: BTreeMap<u16, (MarketConfig, PerpRisk)>,
    /// Spot markets whose orders may lock collateral.
    pub spots: BTreeMap<u16, MarketConfig>,
    /// Non-settlement collateral: asset → (pricing spot market, haircut bps).
    pub collateral: BTreeMap<u16, (u16, u16)>,
    pub cap: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct M {
    equity: i128,
    maintenance: i128,
}

impl M {
    fn ok(&self) -> bool {
        self.equity >= 0 && self.equity >= self.maintenance
    }
}

/// A resting order: its key, market, and the (asset, amount) it locks.
type Resting = (OrderKey, u16, Option<(u16, u128)>);
/// ADL scores per (market, holders long): (score, account).
type Scores = BTreeMap<(u16, bool), Vec<(u128, u32)>>;

/// The reference's own copy of everything the pass reads and writes.
pub struct Ledger<'a> {
    p: &'a Params,
    h: u64,
    accounts: u32,
    pos: BTreeMap<(u32, u16), (i128, i128)>,
    /// Funding each position owes (negative) or is owed, not yet settled:
    /// it counts in equity, and is paid when the position changes.
    funding: BTreeMap<(u32, u16), i128>,
    /// (free, locked) per (account, asset), the insurance fund included.
    bal: BTreeMap<(u32, u16), (u128, u128)>,
    cash: BTreeMap<u32, i128>,
    books: BTreeMap<u16, Book>,
    /// Resting orders per account: key, market, and (asset, amount) locked.
    orders: BTreeMap<u32, Vec<Resting>>,
    /// Live TWAPs, as (ID, market), and orders waiting out a speed bump, as
    /// market and lots. Only perps may have one here: a queued spot order's
    /// lock isn't modelled.
    twaps: BTreeMap<u32, Vec<(u64, u16)>>,
    queued: BTreeMap<u32, BTreeMap<OrderKey, (u16, u64)>>,
    marks: BTreeMap<u16, Option<u64>>,
    stale: BTreeMap<u16, bool>,
    index: BTreeMap<u16, Option<u64>>,
    fx: Vec<Effect>,
    left: u32,
    seq: u32,
    /// ADL queues per (market, holders long), sorted when first needed
    /// from scores taken, for every market, at the pass's first ADL.
    queues: BTreeMap<(u16, bool), VecDeque<u32>>,
    scored: Option<Scores>,
}

impl<'a> Ledger<'a> {
    /// Copies what the pass needs from `s`, the state it starts from.
    pub fn new(p: &'a Params, s: &State, h: u64) -> Self {
        let accounts = s.account_count() as u32;
        let mut l = Ledger {
            p,
            h,
            accounts,
            pos: BTreeMap::new(),
            funding: BTreeMap::new(),
            bal: BTreeMap::new(),
            cash: BTreeMap::new(),
            books: BTreeMap::new(),
            orders: BTreeMap::new(),
            twaps: BTreeMap::new(),
            queued: BTreeMap::new(),
            marks: BTreeMap::new(),
            stale: BTreeMap::new(),
            index: BTreeMap::new(),
            fx: Vec::new(),
            left: p.cap,
            seq: 0,
            queues: BTreeMap::new(),
            scored: None,
        };
        for &m in p.perps.keys().chain(p.spots.keys()) {
            l.books.insert(m, s.book(m).expect("market").clone());
            l.marks.insert(m, s.mark(m));
            l.stale.insert(m, s.is_stale(m));
            l.index.insert(m, s.index(m));
        }
        for a in (0..accounts).chain([INSURANCE_ACCOUNT, PROTOCOL_ACCOUNT]) {
            for &m in p.perps.keys() {
                let (size, cost) = s.position(a, m);
                if size != 0 {
                    l.pos.insert((a, m), (size as i128, cost));
                }
                let owed = s.pending_funding(a, m);
                if owed != 0 {
                    l.funding.insert((a, m), owed);
                }
            }
            for (asset, b) in s.balances_of(a) {
                l.bal.insert((a, asset), (b.free, b.locked));
            }
            if s.cash(a) != 0 {
                l.cash.insert(a, s.cash(a));
            }
            let mut orders = Vec::new();
            for (m, r, locked) in s.orders_of(a) {
                let k = OrderKey {
                    account: r.order.account,
                    id: r.order.id,
                };
                let lock = p.spots.get(&m).map(|c| {
                    let asset = if r.side == Side::Bid {
                        c.quote_asset
                    } else {
                        c.base_asset
                    };
                    (asset, locked)
                });
                orders.push((k, m, lock));
            }
            orders.sort_by_key(|o| o.0);
            l.orders.insert(a, orders);
            l.twaps
                .insert(a, s.twaps_of(a).iter().map(|t| (t.0, t.1.market)).collect());
            let queued = s.queued_of(a).into_iter().map(|(m, k, lots, _)| (k, (m, lots)));
            l.queued.insert(a, queued.collect());
        }
        l
    }

    /// Runs the pass; returns its effects.
    pub fn run(mut self) -> (Vec<Effect>, Self) {
        let all: Vec<u32> = (0..self.accounts)
            .filter(|&a| self.cash(a) != 0 || self.p.perps.keys().any(|&m| self.size(a, m) != 0))
            .collect();
        let mut queue = self.rank(all);
        let mut seen = BTreeSet::new();
        'pass: while !queue.is_empty() {
            let mut touched = BTreeSet::new();
            for (i, &a) in queue.clone().iter().enumerate() {
                seen.insert(a);
                if !self.account(a, &mut touched) {
                    for &rest in &queue[i + 1..] {
                        self.defer(rest, Deferral::Cap);
                    }
                    break 'pass;
                }
            }
            queue = self.rank(touched.into_iter().filter(|a| !seen.contains(a)).collect());
        }
        (std::mem::take(&mut self.fx), self)
    }

    /// Checks every balance, position and debt against `s`, the state after
    /// the real pass.
    pub fn check(&self, s: &State) {
        for a in (0..self.accounts).chain([INSURANCE_ACCOUNT, PROTOCOL_ACCOUNT]) {
            for &m in self.p.perps.keys() {
                let (size, cost) = s.position(a, m);
                assert_eq!(
                    (size as i128, cost),
                    self.pos.get(&(a, m)).copied().unwrap_or((0, 0)),
                    "position, account {a}, market {m}"
                );
            }
            let got: BTreeMap<u16, (u128, u128)> = s
                .balances_of(a)
                .into_iter()
                .map(|(x, b)| (x, (b.free, b.locked)))
                .collect();
            let want: BTreeMap<u16, (u128, u128)> = self
                .bal
                .range((a, 0)..=(a, u16::MAX))
                .filter(|(_, b)| **b != (0, 0))
                .map(|(&(_, x), &b)| (x, b))
                .collect();
            assert_eq!(got, want, "balances, account {a}");
            assert_eq!(s.cash(a), self.cash(a), "cash, account {a}");
        }
    }

    // --- reading the ledger ---

    fn size(&self, a: u32, m: u16) -> i128 {
        self.pos.get(&(a, m)).map_or(0, |p| p.0)
    }

    fn cash(&self, a: u32) -> i128 {
        self.cash.get(&a).copied().unwrap_or(0)
    }

    fn free(&self, a: u32, asset: u16) -> u128 {
        self.bal.get(&(a, asset)).map_or(0, |b| b.0)
    }

    fn per_lot(&self, m: u16) -> i128 {
        self.marks[&m].unwrap_or(0) as i128 * self.p.perps[&m].0.tick_size as i128
    }

    /// Haircut value of `amount` of a collateral asset, rounded down.
    fn value(&self, asset: u16, amount: u128) -> Option<i128> {
        let (spot, haircut) = self.p.collateral[&asset];
        let price = self.index[&spot]?;
        let c = &self.p.spots[&spot];
        let gross = amount * price as u128 * c.tick_size as u128 / c.lot_size as u128;
        Some((gross * (10_000 - haircut as u128) / 10_000) as i128)
    }

    /// `notional × rate − cumulative offset` in bps-scaled units, unrounded.
    fn scaled_requirement(risk: &PerpRisk, notional: i128) -> i128 {
        let t = &risk.tiers;
        let k = t
            .iter()
            .position(|x| notional <= x.notional_ceiling as i128)
            .unwrap_or(t.len() - 1);
        let offset: i128 = (0..k)
            .map(|j| t[j].notional_ceiling as i128 * (t[j + 1].maintenance_bps as i128 - t[j].maintenance_bps as i128))
            .sum();
        notional * t[k].maintenance_bps as i128 - offset
    }

    fn mm(&self, m: u16, size: i128) -> i128 {
        let n = size.abs() * self.per_lot(m);
        (Self::scaled_requirement(&self.p.perps[&m].1, n) + BPS - 1).div_euclid(BPS)
    }

    fn margin(&self, a: u32) -> M {
        let mut equity = self.cash(a) + self.free(a, self.p.settlement) as i128;
        for &asset in self.p.collateral.keys() {
            let f = self.free(a, asset);
            if f > 0 {
                equity += self.value(asset, f).unwrap_or(0);
            }
        }
        let mut maintenance = 0;
        for &m in self.p.perps.keys() {
            if let Some(&(size, cost)) = self.pos.get(&(a, m)) {
                equity += size * self.per_lot(m) - cost;
                maintenance += self.mm(m, size);
            }
            equity += self.funding.get(&(a, m)).copied().unwrap_or(0);
        }
        M { equity, maintenance }
    }

    fn fund_free(&self) -> u128 {
        self.free(INSURANCE_ACCOUNT, self.p.settlement)
    }

    // --- the pass ---

    /// Accounts below maintenance, worst shortfall ratio first, then ID.
    fn rank(&self, accounts: Vec<u32>) -> Vec<u32> {
        let mut v: Vec<(M, u32)> = accounts
            .into_iter()
            .filter(|&a| a != INSURANCE_ACCOUNT && a != PROTOCOL_ACCOUNT)
            .map(|a| (self.margin(a), a))
            .filter(|(m, _)| !m.ok())
            .collect();
        // equity / maintenance ascending; nothing required (and so in debt) first.
        v.sort_by(|(x, a), (y, b)| {
            let o = match (x.maintenance, y.maintenance) {
                (0, 0) => x.equity.cmp(&y.equity),
                (0, _) => std::cmp::Ordering::Less,
                (_, 0) => std::cmp::Ordering::Greater,
                _ => (x.equity * y.maintenance).cmp(&(y.equity * x.maintenance)),
            };
            o.then(a.cmp(b))
        });
        v.into_iter().map(|(_, a)| a).collect()
    }

    fn defer(&mut self, a: u32, reason: Deferral) {
        self.fx.push(Effect::LiquidationDeferred { account: a, reason });
    }

    /// One account. False if the cap ran out during it.
    fn account(&mut self, a: u32, touched: &mut BTreeSet<u32>) -> bool {
        let held: Vec<u16> = self.p.perps.keys().copied().filter(|&m| self.size(a, m) != 0).collect();
        if held.iter().any(|m| self.stale[m] || self.marks[m].is_none()) {
            self.defer(a, Deferral::Stale);
            return true;
        }
        let collateral_stale =
            self.p.collateral.iter().any(|(&asset, &(spot, _))| {
                self.stale[&spot] && self.bal.get(&(a, asset)).is_some_and(|b| b.0 + b.1 > 0)
            });
        if collateral_stale {
            self.defer(a, Deferral::Stale);
            return true;
        }
        if self.left == 0 {
            self.defer(a, Deferral::Cap);
            return false;
        }
        self.cancel_all(a);
        let mut dry = BTreeSet::new();
        loop {
            let m = self.margin(a);
            if m.ok() {
                return true;
            }
            let Some(market) = self.largest(a, &dry) else {
                if m.equity > 0 {
                    self.defer(a, Deferral::NoLiquidity);
                    return true;
                }
                return self.bankrupt(a, touched);
            };
            let (side, qty, limit) = self.close(a, market, &m);
            if limit == 0 {
                dry.insert(market);
                continue;
            }
            // Placed only if something rests within the limit; otherwise
            // the market is dry, with no order and no cap spent.
            let book = &self.books[&market];
            let fillable = match side {
                Side::Ask => book.best_bid().is_some_and(|p| p >= limit),
                Side::Bid => book.best_ask().is_some_and(|p| p <= limit),
            };
            if !fillable {
                dry.insert(market);
                continue;
            }
            if self.left == 0 {
                self.defer(a, Deferral::Cap);
                return false;
            }
            self.left -= 1;
            if self.ioc(a, market, side, qty, limit, touched) == 0 {
                dry.insert(market);
            }
        }
    }

    /// The held market with the largest maintenance requirement (then the
    /// lowest ID), outside `skip`.
    fn largest(&self, a: u32, skip: &BTreeSet<u16>) -> Option<u16> {
        let mut best: Option<(i128, u16)> = None;
        for &m in self.p.perps.keys() {
            let size = self.size(a, m);
            if size == 0 || skip.contains(&m) {
                continue;
            }
            let mm = self.mm(m, size);
            if best.is_none_or(|(b, _)| mm > b) {
                best = Some((mm, m));
            }
        }
        best.map(|(_, m)| m)
    }

    /// Its TWAPs end first, each taking its queued child with it; then its
    /// other queued orders; then its resting ones.
    fn cancel_all(&mut self, a: u32) {
        let mut queued = self.queued.remove(&a).unwrap_or_default();
        let gone = |order, (market, qty_lots), reason| Effect::Cancelled {
            market,
            order,
            qty_lots,
            reason,
        };
        for (twap, market) in self.twaps.remove(&a).unwrap_or_default() {
            let child = OrderKey {
                account: a,
                id: OrderId::Nonce(twap),
            };
            if let Some(q) = queued.remove(&child) {
                self.fx.push(gone(child, q, CancelReason::User));
            }
            self.fx.push(Effect::TwapEnded {
                market,
                account: a,
                twap,
                end: TwapEnd::Liquidated,
            });
        }
        for (order, q) in queued {
            self.fx.push(gone(order, q, CancelReason::Liquidation));
        }
        for (k, m, lock) in self.orders.remove(&a).unwrap_or_default() {
            let mut ev = Vec::new();
            self.books.get_mut(&m).unwrap().cancel_for(
                OrderRef {
                    account: k.account,
                    id: k.id,
                },
                BookCancel::Liquidation,
                &mut ev,
            );
            let [Event::Cancelled { qty_lots, .. }] = ev[..] else {
                panic!("cancel of a resting order: {ev:?}");
            };
            self.fx.push(Effect::Cancelled {
                market: m,
                order: k,
                qty_lots,
                reason: CancelReason::Liquidation,
            });
            if let Some((asset, amount)) = lock {
                let b = self.bal.get_mut(&(a, asset)).unwrap();
                b.1 -= amount;
                b.0 += amount;
            }
        }
    }

    /// The closing order for `market`: side, the least quantity whose close
    /// at the mark restores maintenance (searched), and the bankruptcy price.
    fn close(&self, a: u32, market: u16, m: &M) -> (Side, u64, u64) {
        let (cfg, risk) = &self.p.perps[&market];
        let (size, _) = self.pos[&(a, market)];
        let per_lot = self.per_lot(market);
        let n = size.unsigned_abs() as i128;
        let fee = (risk.liquidation_fee_bps + cfg.taker_fee_bps) as i128;
        let budget = m.equity - (m.maintenance - self.mm(market, size));
        // Largest kept r with requirement(r) + fee × (closed) ≤ budget, in
        // bps-scaled units. Monotone in r, since the fee is below every rate.
        let fits = |r: i128| Self::scaled_requirement(risk, r * per_lot) + fee * (n - r) * per_lot <= budget * BPS;
        let keep = if budget <= 0 || !fits(0) {
            0
        } else {
            let (mut lo, mut hi) = (0, n);
            while lo < hi {
                let mid = (lo + hi + 1) / 2;
                if fits(mid) { lo = mid } else { hi = mid - 1 }
            }
            lo
        };
        let q = (n - keep).max(1);
        // Bankrupt accounts (equity ≤ 0) may go past their own price by what
        // the fund holds.
        let equity = if m.equity <= 0 {
            m.equity + self.fund_free() as i128
        } else {
            m.equity
        };
        let tick = cfg.tick_size as i128;
        let t = cfg.taker_fee_bps as i128;
        let max = state::MAX_PERP_PRICE_TICKS as i128;
        if size > 0 {
            // Least p with q·p·tick·(1 − t) ≥ q·mark − equity.
            let need = q * per_lot - equity;
            let p = if need <= 0 {
                1
            } else {
                let den = q * tick * (BPS - t);
                (need * BPS + den - 1) / den
            };
            (Side::Ask, q as u64, p.clamp(1, max) as u64)
        } else {
            // Greatest p with q·p·tick·(1 + t) ≤ q·mark + equity.
            let room = q * per_lot + equity;
            let p = if room <= 0 {
                0
            } else {
                room * BPS / (q * tick * (BPS + t))
            };
            (Side::Bid, q as u64, p.min(max) as u64)
        }
    }

    /// Average-entry fill of one side; returns realized P&L.
    fn fill(&mut self, a: u32, m: u16, buy: bool, qty: u64, price: i128) -> i128 {
        let (mut size, mut cost) = self.pos.get(&(a, m)).copied().unwrap_or((0, 0));
        let q = qty as i128;
        let sign = if buy { 1 } else { -1 };
        let mut realized = 0;
        let close = if size != 0 && size.signum() != sign {
            q.min(size.abs())
        } else {
            0
        };
        if close > 0 {
            let removed = cost * close / size.abs();
            realized = -sign * close * price - removed;
            cost -= removed;
            size += sign * close;
        }
        size += sign * (q - close);
        cost += sign * (q - close) * price;
        if size == 0 && cost == 0 {
            self.pos.remove(&(a, m));
        } else {
            self.pos.insert((a, m), (size, cost));
        }
        realized
    }

    /// Perps cash: gains repay debt then go to the free settlement balance;
    /// losses come from the free settlement balance, then become debt. No
    /// change moves nothing (an account may hold a free balance and a debt
    /// at once: deposits don't repay debt).
    fn cash_delta(&mut self, a: u32, d: i128) {
        if d == 0 {
            return;
        }
        let s = self.p.settlement;
        let v = self.cash(a) + d;
        let free = self.free(a, s);
        let (free, cash) = if v > 0 {
            (free + v as u128, 0)
        } else {
            let take = free.min(v.unsigned_abs());
            (free - take, v + take as i128)
        };
        self.bal.entry((a, s)).or_default().0 = free;
        if cash == 0 {
            self.cash.remove(&a);
        } else {
            self.cash.insert(a, cash);
        }
    }

    /// Pays a position's pending funding before it changes, as a transfer
    /// with the protocol account's pool.
    fn settle(&mut self, a: u32, m: u16) {
        let owed = self.funding.remove(&(a, m)).unwrap_or(0);
        if owed != 0 {
            self.cash_delta(a, owed);
            self.cash_delta(PROTOCOL_ACCOUNT, -owed);
            self.fx.push(Effect::FundingSettled {
                market: m,
                account: a,
                amount: owed,
            });
        }
    }

    fn position_effect(&mut self, m: u16, a: u32, realized: i128) {
        let size = self.size(a, m) as i64;
        self.fx.push(Effect::Position {
            market: m,
            account: a,
            size,
            realized,
        });
    }

    /// Places a closing order on the reference's copy of the book, settles
    /// it, and charges the fee. Returns lots filled.
    fn ioc(&mut self, a: u32, m: u16, side: Side, qty: u64, limit: u64, touched: &mut BTreeSet<u32>) -> u64 {
        let id = OrderId::Liquidation { seq: self.seq };
        let me = OrderKey { account: a, id };
        self.seq += 1;
        let mut ev = Vec::new();
        self.books.get_mut(&m).unwrap().place(
            NewOrder {
                account: a,
                id,
                side,
                kind: OrderKind::Ioc,
                stp: Stp::CancelTaker,
                price_ticks: limit,
                qty_lots: qty,
                expiry_height: u32::MAX,
            },
            self.h,
            &mut ev,
        );
        let tick = self.p.perps[&m].0.tick_size as i128;
        let (mut filled, mut notional) = (0u64, 0i128);
        for e in ev {
            match e {
                Event::Fill {
                    maker,
                    price_ticks,
                    qty_lots,
                    maker_fee,
                    taker_fee,
                    ..
                } => {
                    let mk = OrderKey {
                        account: maker.account,
                        id: maker.id,
                    };
                    let price = price_ticks as i128 * tick;
                    self.fx.push(Effect::Fill {
                        market: m,
                        maker: mk,
                        taker: me,
                        taker_side: if side == Side::Bid { 0 } else { 1 },
                        price_ticks,
                        qty_lots,
                        quote_amount: (price * qty_lots as i128) as u128,
                        maker_fee: maker_fee * tick,
                        taker_fee: taker_fee * tick as u128,
                    });
                    let buy = side == Side::Bid;
                    self.settle(a, m);
                    let r = self.fill(a, m, buy, qty_lots, price);
                    self.cash_delta(a, r - taker_fee as i128 * tick);
                    self.position_effect(m, a, r);
                    self.settle(maker.account, m);
                    let r = self.fill(maker.account, m, !buy, qty_lots, price);
                    self.cash_delta(maker.account, r - maker_fee * tick);
                    self.position_effect(m, maker.account, r);
                    // Trading fees, net of the maker's rebate, to the protocol.
                    let net = taker_fee as i128 * tick + maker_fee * tick;
                    self.bal.entry((PROTOCOL_ACCOUNT, self.p.settlement)).or_default().0 += net as u128;
                    // The maker's order shrank or left the book.
                    let rest = self.books[&m].get(&maker).map(|r| r.qty_lots);
                    if rest.is_none()
                        && let Some(v) = self.orders.get_mut(&maker.account)
                    {
                        v.retain(|o| o.0 != mk);
                    }
                    filled += qty_lots;
                    notional += price * qty_lots as i128;
                    touched.insert(maker.account);
                }
                Event::Cancelled {
                    order,
                    qty_lots,
                    reason,
                } => {
                    let reason = match reason {
                        BookCancel::Unfilled => CancelReason::Unfilled,
                        BookCancel::Expired => CancelReason::Expired,
                        r => panic!("unexpected cancel reason {r:?}"),
                    };
                    self.fx.push(Effect::Cancelled {
                        market: m,
                        order: OrderKey {
                            account: order.account,
                            id: order.id,
                        },
                        qty_lots,
                        reason,
                    });
                }
                e => panic!("unexpected book event {e:?}"),
            }
        }
        let after = self.margin(a);
        let room = (after.equity.max(0) - after.maintenance).max(0);
        let bps = self.p.perps[&m].1.liquidation_fee_bps as i128;
        let fee = ((notional * bps + BPS - 1) / BPS).min(room);
        if fee > 0 {
            self.cash_delta(a, -fee);
            self.bal.entry((INSURANCE_ACCOUNT, self.p.settlement)).or_default().0 += fee as u128;
        }
        self.fx.push(Effect::Liquidation {
            market: m,
            account: a,
            seq: self.seq - 1,
            side: if side == Side::Bid { 0 } else { 1 },
            qty_lots: qty,
            limit_ticks: limit,
            filled_lots: filled,
            fee: fee as u128,
        });
        filled
    }

    /// Deleverage what's left, take collateral against debt, cover the
    /// deficit from the fund. False if the cap ran out.
    fn bankrupt(&mut self, a: u32, touched: &mut BTreeSet<u32>) -> bool {
        while let Some(m) = self.largest(a, &BTreeSet::new()) {
            if self.left == 0 {
                self.defer(a, Deferral::Cap);
                return false;
            }
            self.left -= 1;
            self.adl(a, m, touched);
        }
        self.seize(a);
        let e = self.margin(a).equity;
        if e < 0 {
            let pay = e.unsigned_abs().min(self.fund_free());
            if pay > 0 {
                self.bal.get_mut(&(INSURANCE_ACCOUNT, self.p.settlement)).unwrap().0 -= pay;
                self.cash_delta(a, pay as i128);
                self.fx.push(Effect::InsurancePayout {
                    account: a,
                    amount: pay,
                });
            }
            if pay < e.unsigned_abs() {
                self.defer(a, Deferral::Bankrupt);
            }
        }
        true
    }

    fn adl(&mut self, a: u32, m: u16, touched: &mut BTreeSet<u32>) {
        let (size, _) = self.pos[&(a, m)];
        let long = size > 0;
        let q = size.abs();
        let mark = self.per_lot(m);
        let max = state::MAX_PERP_PRICE_TICKS as i128 * self.p.perps[&m].0.tick_size as i128;
        let backing = self.margin(a).equity + self.fund_free() as i128;
        let price = if long {
            let need = q * mark - backing;
            let p = if need <= 0 { 0 } else { (need + q - 1) / q };
            p.max(mark).min(max)
        } else {
            let room = q * mark + backing;
            let p = if room <= 0 { 0 } else { room / q };
            p.min(mark)
        };
        // Opposing holders by profit ratio × leverage (bps, saturating),
        // highest first, then ID: every market scored at the pass's first
        // ADL, each queue sorted when first used, holders taken at their
        // current sizes; rescored if it runs out.
        let mut left = q;
        while left > 0 {
            let Some(&o) = self.queues.get(&(m, !long)).and_then(|q| q.front()) else {
                if self.scored.is_none() {
                    self.scored = Some(self.scores(None));
                }
                let mut v = match self.scored.as_mut().unwrap().remove(&(m, !long)) {
                    Some(v) => v,
                    None => self.scores(Some((m, !long))).remove(&(m, !long)).unwrap_or_default(),
                };
                assert!(!v.is_empty(), "the opposing side covers the position");
                v.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
                self.queues.insert((m, !long), v.into_iter().map(|(_, o)| o).collect());
                continue;
            };
            let s = self.size(o, m);
            if s == 0 || (s > 0) == long {
                self.queues.get_mut(&(m, !long)).unwrap().pop_front();
                continue;
            }
            let qty = left.min(s.abs());
            if qty == s.abs() {
                self.queues.get_mut(&(m, !long)).unwrap().pop_front();
            }
            left -= qty;
            self.settle(a, m);
            let r = self.fill(a, m, !long, qty as u64, price);
            self.cash_delta(a, r);
            self.fx.push(Effect::Adl {
                market: m,
                bankrupt: a,
                account: o,
                side: u8::from(long),
                qty_lots: qty as u64,
                price: price as u128,
            });
            self.position_effect(m, a, r);
            self.settle(o, m);
            let r = self.fill(o, m, long, qty as u64, price);
            self.cash_delta(o, r);
            self.position_effect(m, o, r);
            touched.insert(o);
        }
    }

    /// ADL scores of every open position per (market, holders long), or
    /// only `only`'s.
    fn scores(&self, only: Option<(u16, bool)>) -> Scores {
        let mut out: Scores = BTreeMap::new();
        for (&(o, m), &(s, c)) in &self.pos {
            let key = (m, s > 0);
            if s == 0 || only.is_some_and(|k| k != key) {
                continue;
            }
            let mark = self.marks[&m].unwrap_or(0) as i128 * self.p.perps[&m].0.tick_size as i128;
            let unrealized = s * mark - c;
            let profit = if unrealized > 0 && c != 0 {
                (unrealized as u128).saturating_mul(10_000) / c.unsigned_abs()
            } else {
                0
            };
            let e = self.margin(o).equity;
            let leverage = if e <= 0 {
                u128::MAX
            } else {
                ((s.abs() * mark) as u128).saturating_mul(10_000) / e as u128
            };
            out.entry(key).or_default().push((profit.saturating_mul(leverage), o));
        }
        out
    }

    fn seize(&mut self, a: u32) {
        let assets: Vec<u16> = self.p.collateral.keys().copied().collect();
        for asset in assets {
            let debt = self.cash(a).unsigned_abs();
            if debt == 0 {
                return;
            }
            let free = self.free(a, asset);
            let Some(all) = self.value(asset, free) else { continue };
            if all == 0 {
                continue;
            }
            let all = all as u128;
            let amount = if all > debt {
                (free * debt).div_ceil(all).min(free)
            } else {
                free
            };
            let value = self.value(asset, amount).unwrap();
            self.bal.get_mut(&(a, asset)).unwrap().0 -= amount;
            self.bal.entry((INSURANCE_ACCOUNT, asset)).or_default().0 += amount;
            self.cash_delta(a, value);
            if value > 0 {
                *self.cash.entry(INSURANCE_ACCOUNT).or_default() -= value;
            }
            self.fx.push(Effect::CollateralSeized {
                account: a,
                asset,
                amount,
                value: value as u128,
            });
        }
    }
}
