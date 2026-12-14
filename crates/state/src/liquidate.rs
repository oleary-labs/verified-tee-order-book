//! Liquidation (perps plan, chunk P3).
//!
//! Runs once per block, after the oracle step, against the marks that step
//! just set. Liquidation fills don't move the mark until the next block, so
//! every check in a block uses the same marks.
//!
//! - **Scan:** every account with a position or a debt is checked exactly.
//!   Those below maintenance margin are liquidated in order of shortfall
//!   ratio, `(maintenance − equity) / maintenance`, worst first, then
//!   account ID.
//! - **Skipped:** an account holding a position in a stale or inactive
//!   market, or with collateral priced by a stale market, waits for the next
//!   block. So does everything after the block's cap on liquidation orders.
//! - **Liquidating an account:** cancel all its orders, spot included. Then,
//!   until it's back above maintenance: take the market with the largest
//!   maintenance requirement, and close the least that brings the account
//!   back above maintenance at the mark, with an IOC order no worse than
//!   the bankruptcy price (where the account's equity would reach zero).
//!   It's placed only if the book holds something within that limit, so a
//!   market with nothing to fill costs no order and none of the cap.
//!   A fee on what fills goes to the insurance fund, capped so it never
//!   takes the account back below maintenance.
//! - **Bankruptcy:** an account at or below zero equity may fill past its
//!   own bankruptcy price, by as much as the insurance fund holds. What the
//!   book still can't take is auto-deleveraged: opposing positions, ranked
//!   by profit ratio × effective leverage, are reduced against it at the
//!   mark, or past the mark by what the fund can't cover. Once flat, its
//!   remaining collateral passes to the fund at its haircut index value,
//!   and the fund takes on that much of its debt, backed by the collateral.
//!   Then the fund covers any deficit from its free balance. What's left is
//!   bad debt, recorded.
//! - **Fixed point:** the makers those orders filled against, and the
//!   positions deleveraged, are rechecked, and liquidated in turn, until no
//!   account is found.
//!
//! Every account's outcome is recorded: its closing orders, or why it waits.
//!
//! The two walks over every account, the scan and the ADL scores, run on
//! several threads. They only read, and their parts are joined in account
//! order, so the thread count changes nothing but the time.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use book::{Event, NewOrder, OrderRef};
use types::order::{OrderId, OrderKind, Side, Stp};
use types::system::{CollateralPrice, MarketStatus, PerpRisk};
use types::{AccountId, AssetId, Height, MarketId};

use crate::outcome::{Deferral, Effect, OrderKey};
use crate::perp::{MAX_PERP_PRICE_TICKS, Margin, Rate, Slot, collateral_value, liquidation_remainder, requirement};
use crate::{Leaf, State, side_byte};

/// Holds the insurance fund: liquidation fees in, bankruptcy losses out.
/// Like [`crate::PROTOCOL_ACCOUNT`], not a real account.
pub const INSURANCE_ACCOUNT: AccountId = AccountId::MAX - 1;
/// Liquidation orders a block may place unless an admin sets otherwise.
pub const DEFAULT_LIQUIDATION_CAP: u32 = 4_096;
const BPS: u128 = 10_000;

/// How the walks over every account are run. None of it is state: replicas
/// may differ in it and still agree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Walks {
    pub threads: usize,
    /// With fewer accounts than this, one thread is faster.
    pub min_accounts: usize,
    /// ADL queue entries sorted at a time.
    pub adl_batch: usize,
}

impl Default for Walks {
    fn default() -> Self {
        Walks {
            threads: 4,
            min_accounts: 10_000,
            adl_batch: 4_096,
        }
    }
}

/// Parts per thread. Accounts hold different numbers of positions and cores
/// differ in speed, so threads take small parts as they go.
const PARTS_PER_THREAD: usize = 8;

/// The block's remaining liquidation work.
struct Budget {
    left: u32,
    /// The next closing order's sequence number.
    seq: u32,
    adl: AdlQueues,
}

/// ADL scores per (market, side held), unsorted: (score, account).
type Scores = BTreeMap<(MarketId, bool), Vec<(u128, AccountId)>>;

/// The pass's ADL queues, per market and side held (long = `true`). The
/// first time the pass needs one, every position in every market is scored
/// in one walk. A queue that runs out is rebuilt from the positions as they
/// are then.
#[derive(Default)]
struct AdlQueues {
    /// Scores not yet made into a queue, in the walk's parts: `None` until
    /// the first walk.
    scored: Option<Vec<Scores>>,
    queues: BTreeMap<(MarketId, bool), AdlQueue>,
}

/// One queue: highest score first, then lowest account. A block takes a few
/// thousand entries of what may be millions, so they're sorted a batch at a
/// time.
#[derive(Default)]
struct AdlQueue {
    next: VecDeque<AccountId>,
    /// Everything after `next`, unsorted.
    rest: Vec<(u128, AccountId)>,
}

impl AdlQueue {
    fn new(scores: Vec<(u128, AccountId)>, batch: usize) -> Self {
        let mut q = AdlQueue {
            next: VecDeque::new(),
            rest: scores,
        };
        q.refill(batch);
        q
    }

    /// Moves the best `batch` of the rest into `next`, in order.
    fn refill(&mut self, batch: usize) {
        // Best last, so taking them off doesn't move the others.
        let worst_first = |x: &(u128, AccountId), y: &(u128, AccountId)| x.0.cmp(&y.0).then(y.1.cmp(&x.1));
        let from = self.rest.len().saturating_sub(batch.max(1));
        if from > 0 {
            self.rest.select_nth_unstable_by(from, worst_first);
        }
        let mut best = self.rest.split_off(from);
        best.sort_unstable_by(worst_first);
        self.next.extend(best.into_iter().rev().map(|(_, a)| a));
    }
}

/// A closing order to place.
struct Close {
    market: MarketId,
    side: Side,
    qty: u64,
    limit: u64,
}

/// What liquidating one account came to.
enum Done {
    /// Back above maintenance, or waiting with its reason recorded.
    Finished,
    /// The block's cap ran out while liquidating it.
    Capped,
}

impl State {
    /// The end-of-block liquidation pass. Effects go to `fx`.
    pub(crate) fn liquidate(&mut self, h: Height, fx: &mut Vec<Effect>) {
        if self.settlement.is_none() {
            return;
        }
        let mut budget = Budget {
            left: self.liquidation_cap,
            seq: 0,
            adl: AdlQueues::default(),
        };
        let mut seen: BTreeSet<AccountId> = BTreeSet::new();
        let mut queue = ranked(self.walk_parts(|accounts| self.below_maintenance(accounts)).concat());
        while !queue.is_empty() {
            let mut touched = BTreeSet::new();
            for (i, &account) in queue.iter().enumerate() {
                seen.insert(account);
                if let Done::Capped = self.liquidate_account(h, account, &mut budget, &mut touched, fx) {
                    for &rest in &queue[i + 1..] {
                        fx.push(Effect::LiquidationDeferred {
                            account: rest,
                            reason: Deferral::Cap,
                        });
                    }
                    return;
                }
            }
            // Makers filled by closing orders: their positions moved at
            // prices away from the mark.
            let next = touched.into_iter().filter(|a| !seen.contains(a)).collect();
            queue = self.rank(next);
        }
    }

    /// Runs `walk` over every account, split into ranges over the threads.
    /// The results come back in account order, whatever ran where.
    fn walk_parts<T: Send>(&self, walk: impl Fn(RangeInclusive<AccountId>) -> T + Sync) -> Vec<T> {
        let accounts = self.accounts.len();
        let threads = self.walks.threads;
        if threads <= 1 || accounts < self.walks.min_accounts.max(1) {
            return vec![walk(0..=AccountId::MAX)];
        }
        let parts = (threads * PARTS_PER_THREAD).min(accounts);
        let start = |i: usize| (i * accounts / parts) as AccountId;
        // The last part takes in the reserved accounts at the top.
        let range = |i: usize| {
            let end = if i + 1 == parts {
                AccountId::MAX
            } else {
                start(i + 1) - 1
            };
            start(i)..=end
        };
        let next = AtomicUsize::new(0);
        let work = || {
            let mut done = Vec::new();
            loop {
                let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                if i >= parts {
                    return done;
                }
                done.push((i, walk(range(i))));
            }
        };
        let mut done = std::thread::scope(|s| {
            let others: Vec<_> = (1..threads).map(|_| s.spawn(work)).collect();
            let mut done = work();
            for t in others {
                done.extend(t.join().expect("walk thread"));
            }
            done
        });
        done.sort_unstable_by_key(|&(i, _)| i);
        done.into_iter().map(|(_, t)| t).collect()
    }

    /// Every account below maintenance, with its margin. The accounts that
    /// can be are those with a position or a debt (without either, equity
    /// is collateral and nothing is required).
    pub(crate) fn below_maintenance(&self, accounts: RangeInclusive<AccountId>) -> Vec<(Margin, AccountId)> {
        let mut out = Vec::new();
        self.walk_margins(accounts, |account, m, in_debt, slots| {
            let exposed = in_debt || slots.iter().any(|(_, s)| s.size != 0);
            if exposed && !m.meets_maintenance() && account != INSURANCE_ACCOUNT && account != crate::PROTOCOL_ACCOUNT {
                out.push((*m, account));
            }
        });
        out
    }

    /// Calls `visit` with the margin, whether it's in debt, and the slots of
    /// every account in range that has a slot or a debt, in account order. The same margins as
    /// [`State::margin`], computed in one ordered walk of the slots, debts
    /// and balances, which are all keyed by account first, rather than with
    /// a lookup per account in each.
    fn walk_margins(
        &self,
        accounts: RangeInclusive<AccountId>,
        mut visit: impl FnMut(AccountId, &Margin, bool, &[(MarketId, &Slot)]),
    ) {
        let (lo, hi) = (*accounts.start(), *accounts.end());
        // Per perp market: value per lot at the mark, its risk tiers, and its
        // funding index (if it has funding).
        let perps: BTreeMap<MarketId, (u128, &PerpRisk, Option<i128>)> = self
            .markets
            .iter()
            .filter_map(|(&id, mk)| {
                let per_lot = mk.mark().unwrap_or(0) as u128 * mk.config.tick_size as u128;
                let p = mk.perp.as_ref()?;
                Some((id, (per_lot, &p.risk, p.funding.as_ref().map(|f| f.index))))
            })
            .collect();
        let mut slots = self.slots.range((lo, 0)..=(hi, MarketId::MAX)).peekable();
        let mut cash = self.cash.range(lo..=hi).peekable();
        let mut balances = self.balances.range((lo, 0)..=(hi, AssetId::MAX)).peekable();
        let mut held: Vec<(MarketId, &Slot)> = Vec::new();
        loop {
            let next_slot = slots.peek().map(|(k, _)| k.0);
            let next_debt = cash.peek().map(|(a, _)| **a);
            let Some(account) = next_slot.into_iter().chain(next_debt).min() else {
                break;
            };
            let debt = cash.next_if(|(a, _)| **a == account).map(|(_, &c)| c);
            let mut m = Margin {
                equity: debt.unwrap_or(0),
                ..Margin::default()
            };
            while balances.next_if(|(k, _)| k.0 < account).is_some() {}
            while let Some((&(_, asset), b)) = balances.next_if(|(k, _)| k.0 == account) {
                if let Some(c) = self.collateral.get(&asset)
                    && b.free > 0
                {
                    m.equity = m.equity.saturating_add(self.collateral_worth(c, b.free) as i128);
                }
            }
            held.clear();
            while let Some((&(_, market), s)) = slots.next_if(|(k, _)| k.0 == account) {
                let (per_lot, risk, funding) = perps[&market];
                m.equity = m.equity.saturating_add(s.unrealized(per_lot));
                if let Some(index) = funding {
                    m.equity = m.equity.saturating_add(crate::funding::pending(s, index));
                }
                m.initial = m
                    .initial
                    .saturating_add(requirement(risk, s.worse_side() * per_lot, Rate::Initial));
                m.maintenance = m.maintenance.saturating_add(requirement(
                    risk,
                    s.size.unsigned_abs() as u128 * per_lot,
                    Rate::Maintenance,
                ));
                held.push((market, s));
            }
            debug_assert_eq!(m, self.margin(account), "account {account}");
            visit(account, &m, debt.is_some(), &held);
        }
    }

    /// The accounts below maintenance, worst shortfall ratio first, then
    /// account ID.
    fn rank(&self, accounts: Vec<AccountId>) -> Vec<AccountId> {
        ranked(
            accounts
                .into_iter()
                .filter(|&a| a != INSURANCE_ACCOUNT && a != crate::PROTOCOL_ACCOUNT)
                .map(|a| (self.margin(a), a))
                .filter(|(m, _)| !m.meets_maintenance())
                .collect(),
        )
    }

    /// Why an account can't be liquidated this block, if it can't.
    fn blocked(&self, account: AccountId) -> Option<Deferral> {
        let stale = |id: MarketId| self.markets[&id].oracle.as_ref().is_some_and(|o| o.stale);
        for (&(_, id), s) in self.slots.range((account, 0)..=(account, MarketId::MAX)) {
            if s.size == 0 {
                continue;
            }
            let m = &self.markets[&id];
            if m.oracle.as_ref().is_none_or(|o| o.stale || o.mark.is_none()) {
                return Some(Deferral::Stale);
            }
            if m.config.status != MarketStatus::Active {
                return Some(Deferral::Halted);
            }
        }
        for (&asset, c) in &self.collateral {
            if let CollateralPrice::Market(id) = c.price
                && stale(id)
                && self
                    .balances
                    .get(&(account, asset))
                    .is_some_and(|b| b.free + b.locked > 0)
            {
                return Some(Deferral::Stale);
            }
        }
        None
    }

    fn liquidate_account(
        &mut self,
        h: Height,
        account: AccountId,
        budget: &mut Budget,
        touched: &mut BTreeSet<AccountId>,
        fx: &mut Vec<Effect>,
    ) -> Done {
        let defer = |fx: &mut Vec<Effect>, reason| fx.push(Effect::LiquidationDeferred { account, reason });
        if let Some(reason) = self.blocked(account) {
            defer(fx, reason);
            return Done::Finished;
        }
        // An account the cap stops is left untouched, orders and all.
        if budget.left == 0 {
            defer(fx, Deferral::Cap);
            return Done::Capped;
        }
        self.cancel_orders(account, fx);
        // Markets where the book couldn't fill a closing order this block.
        let mut dry: BTreeSet<MarketId> = BTreeSet::new();
        loop {
            let m = self.margin(account);
            if m.meets_maintenance() {
                return Done::Finished;
            }
            let Some(close) = self.next_close(account, &m, &dry) else {
                if m.equity > 0 {
                    // Solvent: the book may refill by the next block.
                    defer(fx, Deferral::NoLiquidity);
                    return Done::Finished;
                }
                return self.resolve_bankruptcy(account, budget, touched, fx);
            };
            if close.limit == 0 {
                // No price can close it without passing the bankruptcy price.
                dry.insert(close.market);
                continue;
            }
            if !self.fillable(&close) {
                // Nothing rests within the limit: an order would fill
                // nothing, so none is placed, and the cap isn't spent.
                dry.insert(close.market);
                continue;
            }
            if budget.left == 0 {
                defer(fx, Deferral::Cap);
                return Done::Capped;
            }
            budget.left -= 1;
            let filled = self.place_close(h, account, &close, budget.seq, touched, fx);
            budget.seq += 1;
            if filled == 0 {
                dry.insert(close.market);
            }
        }
    }

    /// Cancels every order the account has resting, in any market.
    /// Also ends its TWAPs: a liquidated account's schedule shouldn't keep
    /// trading for it.
    fn cancel_orders(&mut self, account: AccountId, fx: &mut Vec<Effect>) {
        self.cancel_twaps(account, None, crate::outcome::TwapEnd::Liquidated, fx);
        self.cancel_queued_for(account, None, crate::outcome::CancelReason::Liquidation, fx);
        let lo = OrderKey {
            account,
            id: OrderId::Nonce(0),
        };
        let hi = OrderKey {
            account,
            id: OrderId::Liquidation { seq: u32::MAX },
        };
        let orders: Vec<(OrderKey, MarketId)> = self.resting.range(lo..=hi).map(|(&k, &m)| (k, m)).collect();
        for (k, market) in orders {
            let mut events = Vec::new();
            let r = OrderRef { account, id: k.id };
            let m = self.markets.get_mut(&market).expect("resting order's market");
            m.book.cancel_for(r, book::CancelReason::Liquidation, &mut events);
            self.settle(market, &events, None, fx);
        }
    }

    /// The next closing order: in the market with the largest maintenance
    /// requirement (then the lowest market ID) the book hasn't run dry in,
    /// the least that brings the account back above maintenance at the
    /// mark, no worse than the bankruptcy price. A `limit` of 0 means no
    /// price is good enough.
    fn next_close(&self, account: AccountId, m: &Margin, dry: &BTreeSet<MarketId>) -> Option<Close> {
        let mut best: Option<(u128, MarketId)> = None;
        for (&(_, id), s) in self.slots.range((account, 0)..=(account, MarketId::MAX)) {
            if s.size == 0 || dry.contains(&id) {
                continue;
            }
            let mk = &self.markets[&id];
            let per_lot = mk.mark().unwrap_or(0) as u128 * mk.config.tick_size as u128;
            let risk = &mk.perp.as_ref().expect("perp market").risk;
            let mm = requirement(risk, s.size.unsigned_abs() as u128 * per_lot, Rate::Maintenance);
            if best.is_none_or(|(b, _)| mm > b) {
                best = Some((mm, id));
            }
        }
        let (mm, market) = best?;
        let mk = &self.markets[&market];
        let s = self.slots[&(account, market)];
        let tick = mk.config.tick_size as u128;
        let mark = mk.mark().expect("checked not stale") as u128;
        let per_lot = mark * tick;
        let risk = &mk.perp.as_ref().expect("perp market").risk;
        let taker = mk.config.taker_fee_bps as u32;
        let size = s.size.unsigned_abs();
        let others = m.maintenance - mm;
        let budget = m.equity.saturating_sub(others as i128);
        let keep = liquidation_remainder(
            risk,
            size as u128 * per_lot,
            budget,
            risk.liquidation_fee_bps as u32 + taker,
        );
        let qty = (size - (keep / per_lot) as u64).max(1);
        // Bankruptcy price for `qty` lots, net of the taker fee: closing at
        // it leaves equity at zero with everything else at the mark.
        //   long:  qty × p × (1 − t) = qty × mark − equity
        //   short: qty × p × (1 + t) = qty × mark + equity
        // A bankrupt account (equity ≤ 0, so it closes everything) may go
        // past its own by what the insurance fund holds.
        let equity = if m.equity <= 0 {
            m.equity + self.fund_free() as i128
        } else {
            m.equity
        };
        // Solved exactly, in ticks, with one rounding: up for a seller (it
        // may not accept less), down for a buyer (it may not pay more).
        let q = qty as u128;
        let max = MAX_PERP_PRICE_TICKS as u128;
        let (side, limit) = if s.size > 0 {
            let need = q as i128 * per_lot as i128 - equity;
            let ticks = match BPS.checked_sub(taker as u128) {
                _ if need <= 0 => 1,
                Some(d) if d > 0 => ratio(need as u128, q * tick * d, max + 1, true),
                _ => max,
            };
            (Side::Ask, ticks.clamp(1, max) as u64)
        } else {
            let room = q as i128 * per_lot as i128 + equity;
            let ticks = if room <= 0 {
                0
            } else {
                ratio(room as u128, q * tick * (BPS + taker as u128), max + 1, false)
            };
            (Side::Bid, ticks.min(max) as u64)
        };
        Some(Close {
            market,
            side,
            qty,
            limit,
        })
    }

    /// Whether the book holds an order a closing order could fill against:
    /// a best price on the other side at or within its limit. (An expired
    /// order there still counts; the closing order clears it.)
    fn fillable(&self, close: &Close) -> bool {
        let book = &self.markets[&close.market].book;
        match close.side {
            Side::Ask => book.best_bid().is_some_and(|b| b >= close.limit),
            Side::Bid => book.best_ask().is_some_and(|a| a <= close.limit),
        }
    }

    /// Places one closing order and charges the liquidation fee on what
    /// filled. Returns the lots filled.
    fn place_close(
        &mut self,
        h: Height,
        account: AccountId,
        close: &Close,
        seq: u32,
        touched: &mut BTreeSet<AccountId>,
        fx: &mut Vec<Effect>,
    ) -> u64 {
        let id = OrderId::Liquidation { seq };
        let order = NewOrder {
            account,
            id,
            side: close.side,
            kind: OrderKind::Ioc,
            stp: Stp::CancelTaker,
            price_ticks: close.limit,
            qty_lots: close.qty,
            expiry_height: u32::MAX,
        };
        let mut events = Vec::new();
        let mk = self.markets.get_mut(&close.market).expect("perp market");
        let tick = mk.config.tick_size as u128;
        let fee_bps = mk.perp.as_ref().expect("perp market").risk.liquidation_fee_bps as u128;
        mk.book.place(order, h, &mut events);
        let (mut filled, mut notional) = (0u64, 0u128);
        for e in &events {
            if let Event::Fill {
                maker,
                price_ticks,
                qty_lots,
                ..
            } = *e
            {
                filled += qty_lots;
                notional += price_ticks as u128 * qty_lots as u128 * tick;
                touched.insert(maker.account);
            }
        }
        self.settle(close.market, &events, Some(OrderKey { account, id }), fx);
        // The fee never takes the account back below maintenance (or, once
        // flat, below zero equity), so it can't cause another round.
        let m = self.margin(account);
        let room = (m.equity.max(0) as u128).saturating_sub(m.maintenance);
        let fee = (notional * fee_bps).div_ceil(BPS).min(room);
        if fee > 0 {
            let settlement = self.settlement.expect("perps need a settlement asset");
            self.cash_delta(account, -(fee as i128));
            self.credit(INSURANCE_ACCOUNT, settlement, fee);
        }
        fx.push(Effect::Liquidation {
            market: close.market,
            account,
            seq,
            side: side_byte(close.side),
            qty_lots: close.qty,
            limit_ticks: close.limit,
            filled_lots: filled,
            fee,
        });
        filled
    }

    /// The insurance fund's free settlement balance: what it can pay out.
    fn fund_free(&self) -> u128 {
        self.settlement.map_or(0, |a| self.balance(INSURANCE_ACCOUNT, a).free)
    }

    /// A bankrupt account the book can't close further: deleverage what's
    /// left, take its collateral against its debt, and cover its deficit
    /// from the fund as far as the fund allows.
    fn resolve_bankruptcy(
        &mut self,
        account: AccountId,
        budget: &mut Budget,
        touched: &mut BTreeSet<AccountId>,
        fx: &mut Vec<Effect>,
    ) -> Done {
        let none = BTreeSet::new();
        loop {
            let m = self.margin(account);
            // Largest maintenance first, as for closing orders.
            let Some(close) = self.next_close(account, &m, &none) else {
                break;
            };
            if budget.left == 0 {
                fx.push(Effect::LiquidationDeferred {
                    account,
                    reason: Deferral::Cap,
                });
                return Done::Capped;
            }
            budget.left -= 1;
            self.deleverage(account, close.market, &m, &mut budget.adl, touched, fx);
        }
        self.seize_collateral(account, fx);
        let deficit = self.margin(account).equity;
        if deficit < 0 {
            let pay = deficit.unsigned_abs().min(self.fund_free());
            if pay > 0 {
                let settlement = self.settlement.expect("perps need a settlement asset");
                self.debit_free(INSURANCE_ACCOUNT, settlement, pay);
                self.cash_delta(account, pay as i128);
                fx.push(Effect::InsurancePayout { account, amount: pay });
            }
            if pay < deficit.unsigned_abs() {
                fx.push(Effect::LiquidationDeferred {
                    account,
                    reason: Deferral::Bankrupt,
                });
            }
        }
        Done::Finished
    }

    /// Closes a bankrupt account's whole position in `market` against
    /// opposing positions, in the order of the market's ADL queue for that
    /// side (see [`State::adl_scores`]). The price is the mark if the fund
    /// can cover the account's deficit, and otherwise the price at which the
    /// account's equity plus the whole fund reaches zero: the opposing
    /// holders bear the rest. Rounded in the fund's favour.
    ///
    /// The queue is shared by every bankrupt account in the pass (see
    /// [`AdlQueues`]): each holder is taken at its current size, dropped
    /// once taken entirely, and dropped unconsidered if its position is now
    /// flat or no longer opposes.
    fn deleverage(
        &mut self,
        account: AccountId,
        market: MarketId,
        m: &Margin,
        queues: &mut AdlQueues,
        touched: &mut BTreeSet<AccountId>,
        fx: &mut Vec<Effect>,
    ) {
        let s = self.slots[&(account, market)];
        let mk = &self.markets[&market];
        let tick = mk.config.tick_size as u128;
        let mark = mk.mark().expect("checked not stale") as u128 * tick;
        let max = MAX_PERP_PRICE_TICKS as u128 * tick;
        let q = s.size.unsigned_abs() as i128;
        let backing = m.equity + self.fund_free() as i128;
        let long = s.size > 0;
        let price = if long {
            // q × p = q × mark − backing, at least the mark.
            let need = q * mark as i128 - backing;
            let p = if need <= 0 {
                0
            } else {
                (need as u128).div_ceil(q as u128)
            };
            p.max(mark).min(max)
        } else {
            // q × p = q × mark + backing, at most the mark.
            let room = q * mark as i128 + backing;
            let p = if room <= 0 { 0 } else { room as u128 / q as u128 };
            p.min(mark)
        };
        let key = (market, !long);
        let mut left = s.size.unsigned_abs();
        while left > 0 {
            let queue = &mut self.adl_queue(queues, key).next;
            let other = *queue
                .front()
                .expect("open interest balances, so the other side covers it");
            let size = self.slots.get(&(other, market)).map_or(0, |s| s.size);
            if size == 0 || (size > 0) == long {
                queue.pop_front();
                continue;
            }
            let qty = left.min(size.unsigned_abs());
            if qty == size.unsigned_abs() {
                queue.pop_front();
            }
            left -= qty;
            for (who, buy) in [(account, !long), (other, long)] {
                self.settle_funding(who, market, fx);
                let realized = self.perp_fill(who, market, buy, qty, price);
                self.cash_delta(who, realized);
                let slot = self.slots[&(who, market)];
                if slot.is_empty() {
                    self.slots.remove(&(who, market));
                }
                if who == account {
                    fx.push(Effect::Adl {
                        market,
                        bankrupt: account,
                        account: other,
                        side: u8::from(long),
                        qty_lots: qty,
                        price,
                    });
                }
                fx.push(Effect::Position {
                    market,
                    account: who,
                    size: slot.size,
                    realized,
                });
            }
            touched.insert(other);
        }
    }

    /// The ADL queue for `key`, with its next entry in `next`: made from the
    /// scores the first time it's used, or rebuilt if it has run out.
    fn adl_queue<'q>(&self, q: &'q mut AdlQueues, key: (MarketId, bool)) -> &'q mut AdlQueue {
        let batch = self.walks.adl_batch;
        let queue = q.queues.entry(key).or_default();
        if queue.next.is_empty() {
            queue.refill(batch);
        }
        if queue.next.is_empty() {
            let scored = q
                .scored
                .get_or_insert_with(|| self.walk_parts(|accounts| self.adl_scores(accounts, None)));
            let of_key = |parts: &mut Vec<Scores>| -> Vec<(u128, AccountId)> {
                let parts: Vec<_> = parts.iter_mut().filter_map(|p| p.remove(&key)).collect();
                parts.concat()
            };
            let mut scores = of_key(scored);
            if scores.is_empty() {
                scores = of_key(&mut self.walk_parts(|accounts| self.adl_scores(accounts, Some(key))));
            }
            *queue = AdlQueue::new(scores, batch);
        }
        queue
    }

    /// Every open position's ADL score, per market and side held (only
    /// `only`'s, if given): profit ratio (unrealized P&L over entry cost)
    /// × effective leverage (notional over account equity). A queue takes
    /// the highest first, then the lowest account ID. Both factors are in
    /// bps and saturate; an account at or below zero equity counts as
    /// infinitely leveraged. Run only when ADL triggers.
    fn adl_scores(&self, accounts: RangeInclusive<AccountId>, only: Option<(MarketId, bool)>) -> Scores {
        let per_lot: BTreeMap<MarketId, u128> = self
            .markets
            .iter()
            .map(|(&id, mk)| (id, mk.mark().unwrap_or(0) as u128 * mk.config.tick_size as u128))
            .collect();
        let mut out: Scores = BTreeMap::new();
        self.walk_margins(accounts, |a, m, _, slots| {
            for &(market, s) in slots {
                let key = (market, s.size > 0);
                if s.size == 0 || only.is_some_and(|k| k != key) {
                    continue;
                }
                let per_lot = per_lot[&market];
                let unrealized = s.unrealized(per_lot);
                let cost = s.cost.unsigned_abs();
                let profit = if unrealized > 0 && cost > 0 {
                    (unrealized as u128).saturating_mul(BPS) / cost
                } else {
                    0
                };
                let notional = s.size.unsigned_abs() as u128 * per_lot;
                let leverage = if m.equity <= 0 {
                    u128::MAX
                } else {
                    notional.saturating_mul(BPS) / m.equity as u128
                };
                out.entry(key).or_default().push((profit.saturating_mul(leverage), a));
            }
        });
        out
    }

    /// A flat bankrupt account's collateral other than the settlement asset
    /// passes to the insurance fund at its haircut index value, as much as
    /// its debt needs, in asset order. The fund takes on that much of the
    /// account's debt, backed by what it took, and keeps its free balance
    /// for covering deficits. So the fund may hold a free balance and a
    /// debt at once: fees and top-ups add to the free balance and never
    /// repay the debt, which waits for the collateral to be converted.
    fn seize_collateral(&mut self, account: AccountId, fx: &mut Vec<Effect>) {
        let assets: Vec<AssetId> = self.collateral.keys().copied().collect();
        for asset in assets {
            let debt = self.cash(account).unsigned_abs();
            if debt == 0 {
                return;
            }
            let CollateralPrice::Market(id) = self.collateral[&asset].price else {
                continue;
            };
            let free = self.balances.get(&(account, asset)).map_or(0, |b| b.free);
            let haircut = self.collateral[&asset].haircut_bps;
            let mk = &self.markets[&id];
            let (tick, lot) = (mk.config.tick_size, mk.config.lot_size);
            let Some(index) = mk.index() else { continue };
            let all = collateral_value(free, index, tick, lot, haircut);
            if all == 0 {
                continue;
            }
            // Only what the debt needs, rounded up (all of it if the product
            // would overflow).
            let amount = match free.checked_mul(debt) {
                Some(p) if all > debt => p.div_ceil(all).min(free),
                _ => free,
            };
            let value = collateral_value(amount, index, tick, lot, haircut);
            self.debit_free(account, asset, amount);
            self.credit(INSURANCE_ACCOUNT, asset, amount);
            self.cash_delta(account, value as i128);
            // The fund takes on the debt rather than paying from its free
            // balance, which it keeps for covering deficits. The debt is
            // carried until the collateral is converted (not built).
            if value > 0 {
                *self.cash.entry(INSURANCE_ACCOUNT).or_default() -= value as i128;
                self.dirty.insert(Leaf::Margin(INSURANCE_ACCOUNT));
            }
            fx.push(Effect::CollateralSeized {
                account,
                asset,
                amount,
                value,
            });
        }
    }
}

/// Accounts below maintenance, worst shortfall ratio first, then account ID.
fn ranked(mut below: Vec<(Margin, AccountId)>) -> Vec<AccountId> {
    below.sort_by(|(ma, a), (mb, b)| urgency(ma, mb).then(a.cmp(b)));
    below.into_iter().map(|(_, a)| a).collect()
}

/// Orders two accounts below maintenance: `Less` if `a` is the more urgent,
/// by shortfall ratio `(maintenance − equity) / maintenance`, which is the
/// same as equity / maintenance ascending. With no maintenance, equity is
/// negative (it's below), so the ratio is unbounded: those come first, most
/// negative first. Compared by cross-multiplying in 256 bits.
fn urgency(a: &Margin, b: &Margin) -> Ordering {
    match (a.maintenance, b.maintenance) {
        (0, 0) => a.equity.cmp(&b.equity),
        (0, _) => Ordering::Less,
        (_, 0) => Ordering::Greater,
        (ma, mb) => wide(a.equity, mb).cmp(&wide(b.equity, ma)),
    }
}

/// `e × m` as a signed 256-bit value, ordered like the integer.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Wide {
    Neg(std::cmp::Reverse<(u128, u128)>),
    NonNeg((u128, u128)),
}

fn wide(e: i128, m: u128) -> Wide {
    let p = mul(e.unsigned_abs(), m);
    if e < 0 && p != (0, 0) {
        Wide::Neg(std::cmp::Reverse(p))
    } else {
        Wide::NonNeg(p)
    }
}

/// `amount × BPS / den`, rounded up or down, or `cap` if that's larger.
/// The product can pass 2^128; the result can't, once capped.
fn ratio(amount: u128, den: u128, cap: u128, up: bool) -> u128 {
    let (hi, lo) = mul(amount, BPS);
    let limit = cap.saturating_mul(den);
    if hi > 0 || lo >= limit {
        return cap;
    }
    if up { lo.div_ceil(den) } else { lo / den }
}

/// The full 256-bit product, as `(high, low)`.
fn mul(a: u128, b: u128) -> (u128, u128) {
    const LO: u128 = u64::MAX as u128;
    let (a1, a0) = (a >> 64, a & LO);
    let (b1, b0) = (b >> 64, b & LO);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 & LO) + (p10 & LO);
    let low = (p00 & LO) | (mid << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (high, low)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn margin(equity: i128, maintenance: u128) -> Margin {
        Margin {
            equity,
            initial: 0,
            maintenance,
        }
    }

    #[test]
    fn wide_products_order_like_integers() {
        assert_eq!(mul(u128::MAX, u128::MAX), (u128::MAX - 1, 1));
        assert_eq!(mul(1 << 64, 1 << 64), (1, 0));
        let vals = [i128::MIN + 1, -(1 << 100), -7, 0, 3, 1 << 100, i128::MAX];
        for &x in &vals {
            for &y in &vals {
                assert_eq!(wide(x, u128::MAX).cmp(&wide(y, u128::MAX)), x.cmp(&y));
                assert_eq!(wide(x, 5).cmp(&wide(y, 5)), x.cmp(&y));
            }
        }
    }

    #[test]
    fn ratios_round_once_and_cap() {
        // 1,000 × 10,000 / 9,993 = 1,000.70...
        assert_eq!(ratio(1_000, 9_993, 1 << 41, true), 1_001);
        assert_eq!(ratio(1_000, 9_993, 1 << 41, false), 1_000);
        assert_eq!(ratio(u128::MAX, 3, 1 << 41, true), 1 << 41);
        assert_eq!(ratio(1 << 120, 1, 1 << 41, false), 1 << 41);
    }

    #[test]
    fn worst_shortfall_ratio_first() {
        // 50/100 and 10/40: the second has the larger shortfall (75% vs 50%).
        assert_eq!(urgency(&margin(10, 40), &margin(50, 100)), Ordering::Less);
        assert_eq!(urgency(&margin(-1, 100), &margin(10, 40)), Ordering::Less);
        assert_eq!(urgency(&margin(1, 2), &margin(50, 100)), Ordering::Equal);
        // Debt with nothing required comes first, most negative first.
        assert_eq!(urgency(&margin(-5, 0), &margin(-1_000, 100)), Ordering::Less);
        assert_eq!(urgency(&margin(-5, 0), &margin(-3, 0)), Ordering::Less);
        // Products past 2^128 still compare correctly.
        let big = 1u128 << 120;
        assert_eq!(
            urgency(&margin(1 << 110, big), &margin((1 << 110) + 1, big)),
            Ordering::Less
        );
    }
}
