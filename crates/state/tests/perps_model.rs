//! Gate (perps plan, P1): a naive reference model recomputes every
//! account's equity and requirements from scratch after every input, and
//! predicts every perp order's and withdrawal's margin decision before it
//! is applied. `apply` must agree exactly.
//!
//! The model is written independently of `state`: positions from fill
//! effects with their own average-entry arithmetic, requirements in the
//! `notional × rate − cumulative offset` form rather than bracket by
//! bracket, and every account recomputed in full each time. It reads only
//! primary state from `apply`: balances, cash and resting orders.
//!
//! `PERPS_MODEL_INPUTS` sets inputs per seed, over 3 seeds (default 30,000;
//! the plan's gate is millions in total, for example 1,000,000).

#[allow(dead_code)]
mod funding_ref;
mod liquidation_ref;
mod oracle_ref;

use std::collections::BTreeMap;

use detrand::Rng;
use oracle_ref::RefOracle;
use state::*;
use types::account::{AccountOp, AccountOpBody, RegisterAccount};
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig, MarketStatus,
    OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const BTC: u16 = 1;
const SPOT: u16 = 0;
const PERPS: [u16; 2] = [1, 2];
const ACCOUNTS: u32 = 12;
const HAIRCUT: u16 = 1_500;
const SPOT_LOT: u64 = 2;
/// Resting orders per account before it cancels its oldest.
const MAX_RESTING: usize = 20;

fn tiers() -> Vec<RiskTier> {
    vec![
        RiskTier {
            notional_ceiling: 5_000,
            initial_bps: 1_000,
            maintenance_bps: 500,
        },
        RiskTier {
            notional_ceiling: 20_000,
            initial_bps: 2_000,
            maintenance_bps: 1_000,
        },
        RiskTier {
            notional_ceiling: 60_000,
            initial_bps: 5_000,
            maintenance_bps: 2_500,
        },
    ]
}

/// Market 1 has tick 1 and no fees; market 2 has tick 3, a rebate and a fee.
fn perp_config(market: u16) -> MarketConfig {
    MarketConfig {
        market,
        base_asset: 10 + market,
        quote_asset: USDC,
        tick_size: if market == 1 { 1 } else { 3 },
        lot_size: 1,
        maker_fee_bps: if market == 1 { 0 } else { -2 },
        taker_fee_bps: if market == 1 { 0 } else { 7 },
        status: MarketStatus::Active,
    }
}

const SEC: u64 = 1_000_000_000;

fn spot_config() -> MarketConfig {
    MarketConfig {
        market: SPOT,
        base_asset: BTC,
        quote_asset: USDC,
        tick_size: 1,
        lot_size: SPOT_LOT,
        maker_fee_bps: 0,
        taker_fee_bps: 0,
        status: MarketStatus::Active,
    }
}

/// What the reference liquidation pass needs to know.
fn liquidation_params() -> liquidation_ref::Params {
    liquidation_ref::Params {
        settlement: USDC,
        perps: PERPS
            .iter()
            .map(|&m| {
                (
                    m,
                    (
                        perp_config(m),
                        PerpRisk {
                            tiers: tiers(),
                            liquidation_fee_bps: 100,
                        },
                    ),
                )
            })
            .collect(),
        spots: BTreeMap::from([(SPOT, spot_config())]),
        collateral: BTreeMap::from([(BTC, (SPOT, HAIRCUT))]),
        cap: DEFAULT_LIQUIDATION_CAP,
    }
}

/// Three sources, two of which must be fresh; a source may lie or go quiet.
fn oracle_config(market: u16) -> OracleConfig {
    OracleConfig {
        market,
        sources: vec![0, 1, 2],
        min_sources: 2,
        max_age_ns: 200 * SEC,
        max_lag_ns: 150 * SEC,
        future_tolerance_ns: 2 * SEC,
        max_move_bps: 300,
        ema_blocks: 8,
    }
}

/// A tick every 40 blocks.
fn funding_config(market: u16) -> FundingConfig {
    FundingConfig {
        market,
        interval_ns: 40 * SEC,
        interest_ppb: 100_000,
        cap_ppb: 20_000_000,
        impact_notional: 2_000,
    }
}

/// What margin decides for a perp order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    /// Rejected `FUNDS`.
    Funds,
    /// Adds exposure on a stale mark: rejected `CONTEXT`.
    Stale,
}

/// The model: marks and positions it derives itself.
#[derive(Default)]
struct Model {
    /// Each perp market's oracle, aggregated by the reference aggregator.
    oracles: BTreeMap<u16, RefOracle>,
    /// BTC's spot price, set directly (its market has no oracle config).
    btc_price: Option<u64>,
    /// `(size, cost)` per (account, perp market).
    positions: BTreeMap<(u32, u16), (i128, i128)>,
    /// Resting lots per account and perp market, `(bids, asks)`: rebuilt
    /// from the books once per input.
    open: BTreeMap<u32, BTreeMap<u16, (u128, u128)>>,
    /// Each perp market's funding, accrued by the reference model.
    funding: BTreeMap<u16, funding_ref::Model>,
}

#[derive(Debug, PartialEq, Eq)]
struct ModelMargin {
    equity: i128,
    initial: u128,
    maintenance: u128,
}

impl Model {
    fn mark(&self, market: u16) -> Option<u64> {
        self.oracles.get(&market).and_then(|o| o.mark)
    }

    fn tick(market: u16) -> u128 {
        perp_config(market).tick_size as u128
    }

    /// `notional × rate − cumulative offset`, for the bracket the notional
    /// falls in (the last one past every ceiling), rounded up.
    fn requirement(notional: u128, initial: bool) -> u128 {
        let t = tiers();
        let rate = |i: usize| {
            (if initial {
                t[i].initial_bps
            } else {
                t[i].maintenance_bps
            }) as u128
        };
        let k = t
            .iter()
            .position(|x| notional <= x.notional_ceiling)
            .unwrap_or(t.len() - 1);
        let offset: u128 = t[..k]
            .iter()
            .enumerate()
            .map(|(j, tier)| tier.notional_ceiling * (rate(j + 1) - rate(j)))
            .sum();
        (notional * rate(k) - offset).div_ceil(10_000)
    }

    fn refresh_open(&mut self, s: &State) {
        for a in 0..ACCOUNTS {
            self.open.insert(a, Self::open_lots(s, a));
        }
    }

    fn open_of(&self, account: u32) -> BTreeMap<u16, (u128, u128)> {
        self.open.get(&account).cloned().unwrap_or_default()
    }

    /// Open lots per (market, side) from the account's resting orders.
    fn open_lots(s: &State, account: u32) -> BTreeMap<u16, (u128, u128)> {
        let mut out: BTreeMap<u16, (u128, u128)> = BTreeMap::new();
        for (m, r, _) in s.orders_of(account) {
            if PERPS.contains(&m) {
                let e = out.entry(m).or_default();
                match r.side {
                    Side::Bid => e.0 += r.qty_lots as u128,
                    Side::Ask => e.1 += r.qty_lots as u128,
                }
            }
        }
        out
    }

    /// Everything recomputed from scratch, optionally with an extra order
    /// counted as resting and a different free balance of one asset.
    fn margin(
        &self,
        s: &State,
        account: u32,
        extra: Option<(u16, Side, u64)>,
        free_override: Option<(u16, u128)>,
    ) -> ModelMargin {
        let free = |asset: u16| match free_override {
            Some((a, f)) if a == asset => f,
            _ => s.balance(account, asset).free,
        };
        let mut equity = s.cash(account) + free(USDC) as i128;
        if let Some(p) = self.btc_price {
            let gross = free(BTC) * p as u128 / SPOT_LOT as u128;
            equity += (gross * (10_000 - HAIRCUT as u128) / 10_000) as i128;
        }
        let mut open = self.open_of(account);
        if let Some((m, side, q)) = extra {
            let e = open.entry(m).or_default();
            match side {
                Side::Bid => e.0 += q as u128,
                Side::Ask => e.1 += q as u128,
            }
        }
        let (mut initial, mut maintenance) = (0u128, 0u128);
        for m in PERPS {
            let (size, cost) = self.positions.get(&(account, m)).copied().unwrap_or((0, 0));
            let (bids, asks) = open.get(&m).copied().unwrap_or((0, 0));
            if size == 0 && bids == 0 && asks == 0 {
                continue;
            }
            let per_lot = self.mark(m).unwrap_or(0) as u128 * Self::tick(m);
            equity += size * per_lot as i128 - cost + self.funding[&m].rounded(account);
            let worse = (size + bids as i128)
                .unsigned_abs()
                .max((size - asks as i128).unsigned_abs());
            initial += Self::requirement(worse * per_lot, true);
            maintenance += Self::requirement(size.unsigned_abs() * per_lot, false);
        }
        ModelMargin {
            equity,
            initial,
            maintenance,
        }
    }

    fn meets_initial(m: &ModelMargin) -> bool {
        m.equity >= 0 && m.equity as u128 >= m.initial
    }

    fn has_perps(&self, s: &State, account: u32) -> bool {
        s.cash(account) != 0
            || PERPS
                .iter()
                .any(|m| self.positions.get(&(account, *m)).is_some_and(|p| p.0 != 0))
            || !self.open_of(account).is_empty()
    }

    /// The margin verdict for a perp order, or `None` if something else
    /// decides it (an out-of-range order, or no mark yet).
    fn perp_order(&self, s: &State, account: u32, market: u16, side: Side, price: u64, qty: u64) -> Option<Verdict> {
        if price > MAX_PERP_PRICE_TICKS || qty > MAX_PERP_LOTS {
            return None;
        }
        let oracle = self.oracles.get(&market)?;
        let mark = oracle.mark?;
        let (size, _) = self.positions.get(&(account, market)).copied().unwrap_or((0, 0));
        let (bids, asks) = self.open_of(account).get(&market).copied().unwrap_or((0, 0));
        let worse = |b: u128, a: u128| (size + b as i128).unsigned_abs().max((size - a as i128).unsigned_abs());
        let before = worse(bids, asks);
        let after = match side {
            Side::Bid => worse(bids + qty as u128, asks),
            Side::Ask => worse(bids, asks + qty as u128),
        };
        if after <= before {
            return Some(Verdict::Pass);
        }
        if oracle.stale {
            return Some(Verdict::Stale);
        }
        let last = tiers().last().unwrap().notional_ceiling;
        if after > MAX_PERP_LOTS as u128 || after * mark as u128 * Self::tick(market) > last {
            return Some(Verdict::Funds);
        }
        let m = self.margin(s, account, Some((market, side, qty)), None);
        Some(if Self::meets_initial(&m) {
            Verdict::Pass
        } else {
            Verdict::Funds
        })
    }

    /// A withdrawal's outcome: the free balance must cover it, the vault
    /// must hold that much of the token (`vault`: deposits less withdrawals,
    /// as the model has seen them), and the account must keep its initial
    /// margin.
    fn withdrawal(&self, s: &State, account: u32, asset: u16, amount: u64, vault: i128) -> Status {
        let free = s.balance(account, asset).free;
        if amount as u128 > free {
            return Status::Rejected(Code::Funds);
        }
        if (amount as i128) > vault {
            return Status::Rejected(Code::Vault);
        }
        if self.has_perps(s, account)
            && !Self::meets_initial(&self.margin(s, account, None, Some((asset, free - amount as u128))))
        {
            return Status::Rejected(Code::Funds);
        }
        Status::Accepted
    }

    /// Positions from fill effects, with the model's own arithmetic, and
    /// a check of each side's realized P&L.
    fn observe(&mut self, effects: &[Effect]) {
        let mut realized: BTreeMap<u32, i128> = BTreeMap::new();
        for e in effects {
            match *e {
                Effect::Fill {
                    market,
                    maker,
                    taker,
                    taker_side,
                    price_ticks,
                    qty_lots,
                    ..
                } if PERPS.contains(&market) => {
                    let (buyer, seller) = if taker_side == 0 {
                        (taker.account, maker.account)
                    } else {
                        (maker.account, taker.account)
                    };
                    let price = price_ticks as i128 * Self::tick(market) as i128;
                    self.fill(market, buyer, seller, qty_lots, price, &mut realized);
                }
                // Deleveraging: a fill at a price per lot, against the bankrupt
                // account's side.
                Effect::Adl {
                    market,
                    bankrupt,
                    account,
                    side,
                    qty_lots,
                    price,
                } => {
                    let long = self.positions[&(bankrupt, market)].0 > 0;
                    assert_eq!(side, u8::from(long), "the bankrupt account's side");
                    let (buyer, seller) = if long { (account, bankrupt) } else { (bankrupt, account) };
                    self.fill(market, buyer, seller, qty_lots, price as i128, &mut realized);
                }
                Effect::Position {
                    account,
                    market,
                    size,
                    realized: got,
                } => {
                    assert_eq!(realized.remove(&account), Some(got), "realized P&L, account {account}");
                    assert_eq!(self.positions[&(account, market)].0, size as i128, "size after fill");
                }
                Effect::FundingSettled {
                    market,
                    account,
                    amount,
                } => self.funding.get_mut(&market).unwrap().settle(account, amount),
                _ => {}
            }
            // Settled before it changed.
            if let Effect::Position { account, market, .. } = *e {
                self.funding.get_mut(&market).unwrap().changed(account);
            }
        }
    }

    /// One fill of `qty_lots` at `price` per lot, with the model's own
    /// average-entry arithmetic; records each side's realized P&L.
    fn fill(
        &mut self,
        market: u16,
        buyer: u32,
        seller: u32,
        qty_lots: u64,
        price: i128,
        realized: &mut BTreeMap<u32, i128>,
    ) {
        for (who, sign) in [(buyer, 1i128), (seller, -1)] {
            let (size, cost) = self.positions.entry((who, market)).or_default();
            let q = qty_lots as i128;
            let mut r = 0;
            // Closing part, at average entry, truncated toward zero.
            if *size != 0 && size.signum() != sign {
                let close = q.min(size.abs());
                let removed = *cost * close / size.abs();
                r = -sign * close * price - removed;
                *cost -= removed;
                *size -= -sign * close;
                let open = q - close;
                *size += sign * open;
                *cost += sign * open * price;
            } else {
                *size += sign * q;
                *cost += sign * q * price;
            }
            realized.insert(who, r);
        }
    }
}

struct Run {
    s: State,
    m: Model,
    h: u64,
    admin: u64,
    deposit: u64,
    nonce: Vec<u64>,
    recent: Vec<Vec<u64>>,
    supply: BTreeMap<u16, i128>,
    stats: BTreeMap<&'static str, u64>,
    /// Publish time of the next quote: each is newer than the last.
    quote_ns: u64,
}

impl Run {
    fn admin(&mut self, action: AdminAction) -> Input {
        self.admin += 1;
        Input::Admin(AdminTx {
            seq: self.admin,
            action,
            sig: [0; 64],
        })
    }

    fn deposit(&mut self, account: u32, asset: u16, amount: u64) -> Input {
        self.deposit += 1;
        Input::Deposit(Deposit {
            account,
            asset,
            amount,
            deposit_id: self.deposit,
            attestations: vec![],
        })
    }

    fn next_nonce(&mut self, account: u32) -> u64 {
        self.nonce[account as usize] += 1;
        self.nonce[account as usize]
    }

    fn new(seed: u64) -> (Self, Rng) {
        let mut r = Run {
            s: State::new(),
            m: Model::default(),
            h: 0,
            admin: 0,
            deposit: 0,
            nonce: vec![0; ACCOUNTS as usize],
            recent: vec![Vec::new(); ACCOUNTS as usize],
            supply: BTreeMap::new(),
            stats: BTreeMap::new(),
            quote_ns: 0,
        };
        let mut g: Vec<Input> = (0..ACCOUNTS)
            .map(|i| {
                Input::RegisterAccount(RegisterAccount {
                    pubkey: [i as u8; 32],
                    possession: [0; 64],
                })
            })
            .collect();
        g.push(r.admin(AdminAction::Collateral(CollateralConfig {
            asset: USDC,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        })));
        g.push(r.admin(AdminAction::MarketConfig(spot_config())));
        g.push(r.admin(AdminAction::Collateral(CollateralConfig {
            asset: BTC,
            haircut_bps: HAIRCUT,
            price: CollateralPrice::Market(SPOT),
        })));
        for m in PERPS {
            g.push(r.admin(AdminAction::PerpMarket {
                config: perp_config(m),
                risk: PerpRisk {
                    tiers: tiers(),
                    liquidation_fee_bps: 100,
                },
            }));
            g.push(r.admin(AdminAction::OracleConfig(oracle_config(m))));
            r.m.oracles.insert(m, RefOracle::new(oracle_config(m)));
            g.push(r.admin(AdminAction::FundingConfig(funding_config(m))));
            r.m.funding.insert(
                m,
                funding_ref::Model::new(funding_config(m), perp_config(m).tick_size, ACCOUNTS),
            );
        }
        let mut rng = Rng::new(seed);
        for a in 0..ACCOUNTS {
            g.push(r.deposit(a, USDC, rng.range(500, 8_000)));
            g.push(r.deposit(a, BTC, rng.range(0, 60)));
        }
        // A seeded insurance fund (topped up in `apply`).
        g.push(r.deposit(INSURANCE_ACCOUNT, USDC, 50_000));
        r.apply(g);
        (r, rng)
    }

    /// Applies one block, updates the model, and checks every account.
    fn apply(&mut self, mut inputs: Vec<Input>) -> Vec<OutcomeRecord> {
        self.h += 1;
        // The insurance fund is topped up now and then, after the block's
        // own input, so bankruptcies keep being covered as well as
        // deleveraged.
        if self.h.is_multiple_of(2_000) {
            let top_up = self.deposit(INSURANCE_ACCOUNT, USDC, 20_000);
            inputs.push(top_up);
        }
        // One second of BFT time per block.
        let now = self.h * SEC;
        let block = InputBlock {
            height: self.h,
            time_ns: now,
            inputs: inputs.clone(),
        };
        // Each stage is checked from the state it started from. The oracle
        // step reads the book as the inputs left it; the funding step, the
        // marks and the book after the triggers; the liquidation pass, what
        // the funding step left. The model catches up on the inputs' own
        // effects first, since they settle funding.
        let params = liquidation_params();
        let mut tops = BTreeMap::new();
        let mut ticks = Vec::new();
        let mut pass = None;
        let mut seen = 0;
        let m = &mut self.m;
        let out = self
            .s
            .apply_observed(&block, |stage, s, records| {
                let new = &records[std::mem::replace(&mut seen, records.len())..];
                match stage {
                    Stage::Inputs => {
                        for rec in new {
                            m.observe(&rec.effects);
                        }
                        for p in PERPS {
                            if let Some(book) = s.book(p) {
                                tops.insert(p, (book.best_bid(), book.best_ask()));
                            }
                        }
                    }
                    Stage::Triggers => {
                        for (&market, f) in &mut m.funding {
                            if let Some((rate_ppb, index)) = f.step(s, now) {
                                ticks.push(Effect::FundingTick {
                                    market,
                                    rate_ppb,
                                    index,
                                });
                            }
                        }
                    }
                    Stage::Funding => {
                        let got: Vec<Effect> = new.iter().flat_map(|r| r.effects.clone()).collect();
                        assert_eq!(got, ticks, "funding ticks, height {}", block.height);
                        pass = Some(liquidation_ref::Ledger::new(&params, s, block.height).run());
                    }
                    Stage::Liquidation => {
                        let got: Vec<Effect> = new.iter().flat_map(|r| r.effects.clone()).collect();
                        let (want, ledger) = pass.take().unwrap();
                        assert_eq!(got, want, "liquidation pass, height {}", block.height);
                        ledger.check(s);
                    }
                    _ => {}
                }
            })
            .unwrap();
        for _ in &ticks {
            self.count("funding tick");
        }
        for rec in out.outcomes.iter().filter(|o| o.index != BLOCK_LEVEL) {
            if let Input::Oracle(o) = &inputs[rec.index as usize] {
                if o.market == SPOT {
                    if rec.status == Status::Accepted {
                        self.m.btc_price = Some(o.price_ticks);
                    }
                } else {
                    let r = self.m.oracles.get_mut(&o.market).expect("perp market's oracle");
                    let ok = r.quote(o.oracle, o.price_ticks, o.publish_time_ns, now);
                    assert_eq!(ok, rec.status == Status::Accepted, "quote (height {})", self.h);
                    if !ok {
                        self.count("quote rejected");
                    }
                }
            }
            for e in &rec.effects {
                match *e {
                    Effect::Deposited { asset, amount, .. } => *self.supply.entry(asset).or_default() += amount as i128,
                    Effect::Withdrawn { asset, amount, .. } => *self.supply.entry(asset).or_default() -= amount as i128,
                    _ => {}
                }
            }
        }
        // The end-of-block oracle step, from quotes, block time and the book
        // as the block's inputs left it.
        for m in PERPS {
            let (bid, ask) = tops[&m];
            let r = self.m.oracles.get_mut(&m).expect("perp market's oracle");
            r.end_block(now, bid, ask);
            let want = (r.index, r.mark, r.stale);
            assert_eq!(
                (self.s.index(m), self.s.mark(m), self.s.is_stale(m)),
                want,
                "oracle, market {m}, height {}",
                self.h
            );
            if want.2 {
                self.count("perp market stale at a block's end");
            }
        }
        // The liquidation pass, after the oracle step: follow its fills, and
        // note which accounts it left waiting.
        let mut deferred: BTreeMap<u32, Deferral> = BTreeMap::new();
        for rec in out.outcomes.iter().filter(|o| o.index == BLOCK_LEVEL) {
            self.m.observe(&rec.effects);
            for e in &rec.effects {
                match *e {
                    Effect::Liquidation { filled_lots, fee, .. } => {
                        self.count("liquidation order");
                        if filled_lots == 0 {
                            self.count("liquidation order unfilled");
                        }
                        if fee > 0 {
                            self.count("liquidation fee charged");
                        }
                    }
                    Effect::LiquidationDeferred { account, reason } => {
                        deferred.insert(account, reason);
                        self.count(match reason {
                            Deferral::Stale => "liquidation deferred: stale",
                            Deferral::Halted => "liquidation deferred: halted",
                            Deferral::Cap => "liquidation deferred: cap",
                            Deferral::NoLiquidity => "liquidation deferred: no liquidity",
                            Deferral::Bankrupt => "liquidation deferred: bankrupt",
                        });
                    }
                    Effect::Cancelled {
                        reason: CancelReason::Liquidation,
                        ..
                    } => self.count("order cancelled by liquidation"),
                    Effect::Adl { .. } => self.count("position deleveraged"),
                    Effect::CollateralSeized { .. } => self.count("collateral seized"),
                    Effect::InsurancePayout { .. } => self.count("insurance payout"),
                    Effect::FundingSettled { .. } => self.count("funding settled in the pass"),
                    _ => {}
                }
            }
        }
        self.m.refresh_open(&self.s);
        // The full audit walks all state; the model's checks below run every input.
        if self.h.is_multiple_of(100) {
            self.s.audit(&self.supply);
        }
        for a in 0..ACCOUNTS {
            for m in PERPS {
                let (size, cost) = self.m.positions.get(&(a, m)).copied().unwrap_or((0, 0));
                let (gs, gc) = self.s.position(a, m);
                assert_eq!((gs as i128, gc), (size, cost), "position, account {a} market {m}");
            }
            if PERPS.iter().any(|m| self.m.funding[m].rounded(a) != 0) {
                self.count("account checked with funding pending");
            }
            let want = self.m.margin(&self.s, a, None, None);
            let got = self.s.margin(a);
            assert_eq!(
                (got.equity, got.initial, got.maintenance),
                (want.equity, want.initial, want.maintenance),
                "margin, account {a}, height {}",
                self.h
            );
            if got.equity < 0 {
                self.count("account with negative equity");
            }
            // No missed liquidations: after the pass, an account below
            // maintenance must have been told why it waits.
            let below = want.equity < 0 || (want.equity as u128) < want.maintenance;
            assert!(
                !below || deferred.contains_key(&a),
                "account {a} left below maintenance without a deferral, height {}: {want:?}",
                self.h
            );
            if self.s.cash(a) < 0 {
                self.count("account in debt");
            }
        }
        out.outcomes
    }

    fn count(&mut self, what: &'static str) {
        *self.stats.entry(what).or_default() += 1;
    }

    /// One random input, with the model's prediction where margin decides.
    fn step(&mut self, rng: &mut Rng) {
        let a = rng.below(ACCOUNTS as u64) as u32;
        let roll = rng.below(100);
        let mut prediction: Option<Verdict> = None;
        let mut withdrawal: Option<Status> = None;
        // An account with many resting orders cancels its oldest, as a real
        // one would; this also keeps each input's cost flat over long runs.
        let resting = self.s.orders_of(a);
        let input = if resting.len() > MAX_RESTING {
            let n = self.next_nonce(a);
            Input::Order(Order {
                account: a,
                nonce: n,
                expiry_height: u32::MAX,
                body: OrderBody::Cancel {
                    target: resting[0].1.order.id,
                },
            })
        } else if roll < 55 {
            let m = PERPS[rng.below(2) as usize];
            let side = if rng.below(2) == 0 { Side::Bid } else { Side::Ask };
            let kind = [OrderKind::Limit, OrderKind::Limit, OrderKind::Ioc, OrderKind::PostOnly][rng.below(4) as usize];
            let stp = [Stp::CancelTaker, Stp::CancelMaker, Stp::CancelBoth][rng.below(3) as usize];
            let mark = self.m.mark(m).unwrap_or(100);
            let price = match rng.below(50) {
                0 => MAX_PERP_PRICE_TICKS + 1,
                1 => 0,
                _ => (mark + rng.range(0, 10)).saturating_sub(5).max(1),
            };
            let qty = match rng.below(40) {
                0 => MAX_PERP_LOTS + 1,
                1 => rng.range(300, 2_000),
                _ => rng.range(1, 60),
            };
            prediction = self.m.perp_order(&self.s, a, m, side, price, qty);
            let n = self.next_nonce(a);
            let r = &mut self.recent[a as usize];
            r.push(n);
            if r.len() > 6 {
                r.remove(0);
            }
            Input::Order(Order {
                account: a,
                nonce: n,
                expiry_height: u32::MAX,
                body: OrderBody::Place {
                    market: m,
                    side_kind: SideKind::new(side, kind, stp),
                    price_ticks: price,
                    qty_lots: qty,
                },
            })
        } else if roll < 70 {
            let target = self.recent[a as usize].pop().unwrap_or(0);
            let n = self.next_nonce(a);
            Input::Order(Order {
                account: a,
                nonce: n,
                expiry_height: u32::MAX,
                body: OrderBody::Cancel {
                    target: OrderId::Nonce(target),
                },
            })
        } else if roll < 73 {
            let n = self.next_nonce(a);
            Input::Order(Order {
                account: a,
                nonce: n,
                expiry_height: u32::MAX,
                body: OrderBody::CancelAll {
                    market: PERPS[rng.below(2) as usize],
                },
            })
        } else if roll < 83 {
            if rng.below(3) == 0 {
                // BTC's price walks; its market sets it directly.
                let p = self.m.btc_price.unwrap_or(80);
                self.quote_ns += 1;
                Input::Oracle(OracleUpdate {
                    oracle: 0,
                    market: SPOT,
                    price_ticks: (p + rng.range(0, 16)).saturating_sub(8).clamp(10, 300),
                    publish_time_ns: self.quote_ns,
                    sig: [0; 64],
                })
            } else {
                // A perp source quotes around the index. Sometimes it lies,
                // sends an unusable price, or sends a late, very old or
                // future-dated quote.
                let m = PERPS[rng.below(2) as usize];
                let base = self.m.oracles[&m].index.unwrap_or(100);
                let price = match rng.below(30) {
                    0..=3 => base * 3,
                    4..=6 => (base / 3).max(1),
                    7 => 0,
                    8 => MAX_PERP_PRICE_TICKS + 1,
                    _ => (base + rng.range(0, 12)).saturating_sub(6).clamp(20, 400),
                };
                let now = (self.h + 1) * SEC;
                let publish = match rng.below(20) {
                    0 => now + 5 * SEC,
                    1 => now.saturating_sub(300 * SEC),
                    2 => now.saturating_sub(rng.range(0, 100) * SEC),
                    _ => now.saturating_sub(rng.range(0, 3) * SEC),
                };
                Input::Oracle(OracleUpdate {
                    oracle: rng.below(4) as u16,
                    market: m,
                    price_ticks: price,
                    publish_time_ns: publish,
                    sig: [0; 64],
                })
            }
        } else if roll < 90 {
            let asset = if rng.below(2) == 0 { USDC } else { BTC };
            let free = self.s.balance(a, asset).free as u64;
            let amount = rng.range(1, free.max(1) + 20);
            let vault = self.supply.get(&asset).copied().unwrap_or(0);
            withdrawal = Some(self.m.withdrawal(&self.s, a, asset, amount, vault));
            let n = self.next_nonce(a);
            Input::AccountOp {
                op: AccountOp {
                    account: a,
                    nonce: n,
                    body: AccountOpBody::Withdraw {
                        asset,
                        amount,
                        destination: [0; 32],
                    },
                    sig: [0; 64],
                },
                channel_key: None,
            }
        } else if roll < 93 {
            let asset = if rng.below(2) == 0 { USDC } else { BTC };
            let amount = rng.range(1, 3_000);
            self.deposit(a, asset, amount)
        } else {
            // Spot BTC trading moves collateral between assets.
            let side = if rng.below(2) == 0 { Side::Bid } else { Side::Ask };
            let p = self.m.btc_price.unwrap_or(80);
            let n = self.next_nonce(a);
            Input::Order(Order {
                account: a,
                nonce: n,
                expiry_height: u32::MAX,
                body: OrderBody::Place {
                    market: SPOT,
                    side_kind: SideKind::new(side, OrderKind::Limit, Stp::CancelTaker),
                    price_ticks: (p + rng.range(0, 6)).saturating_sub(3).max(1),
                    qty_lots: rng.range(1, 10),
                },
            })
        };
        let spot_place = matches!(
            &input,
            Input::Order(Order {
                body: OrderBody::Place { market: SPOT, .. },
                ..
            })
        );
        let had_perps = self.m.has_perps(&self.s, a);
        // The marks and funding inputs in this block are checked against.
        let during = (self.m.oracles.clone(), self.m.funding.clone());
        let outcomes = self.apply(vec![input]);
        let status = outcomes.iter().find(|o| o.index == 0).expect("one outcome").status;
        if let Some(want) = prediction {
            // Margin decides between these three; the book can still refuse
            // an order margin allows (`BOOK`), which isn't checked here.
            let got = match status {
                Status::Accepted => Some(Verdict::Pass),
                Status::Rejected(Code::Funds) => Some(Verdict::Funds),
                Status::Rejected(Code::Context) => Some(Verdict::Stale),
                _ => None,
            };
            if let Some(got) = got {
                assert_eq!(got, want, "perp order (height {})", self.h);
                self.count(match got {
                    Verdict::Pass => "perp order accepted",
                    Verdict::Funds => "perp order rejected for margin",
                    Verdict::Stale => "perp order refused on a stale mark",
                });
            }
        }
        if let Some(want) = withdrawal {
            assert_eq!(status, want, "withdrawal (height {})", self.h);
            self.count(match status {
                Status::Accepted => "withdrawal accepted",
                Status::Rejected(Code::Vault) => "withdrawal capped by the vault",
                _ => "withdrawal rejected",
            });
        }
        // A spot lock of collateral never takes a perps account below its
        // initial margin, at the marks and funding in force when it was placed. Not
        // checkable if the block's liquidation pass then changed the account.
        let liquidation_touched = outcomes.iter().filter(|o| o.index == BLOCK_LEVEL).any(|o| {
            o.effects.iter().any(|e| match *e {
                Effect::Position { account, .. } | Effect::Liquidation { account, .. } => account == a,
                Effect::LiquidationDeferred { account, .. } => account == a,
                Effect::Cancelled { order, .. } => order.account == a,
                _ => false,
            })
        });
        if spot_place && had_perps && status == Status::Accepted && liquidation_touched {
            self.count("spot lock not checked: liquidation followed");
        }
        if spot_place && had_perps && status == Status::Accepted && !liquidation_touched {
            let m = &mut self.m;
            let after_block = (
                std::mem::replace(&mut m.oracles, during.0),
                std::mem::replace(&mut m.funding, during.1),
            );
            let m = self.m.margin(&self.s, a, None, None);
            (self.m.oracles, self.m.funding) = after_block;
            assert!(
                Model::meets_initial(&m),
                "spot lock broke initial margin (height {})",
                self.h
            );
            self.count("spot order by a perps account");
        }
    }
}

#[test]
fn margin_matches_the_reference_model() {
    let per_seed: u64 = std::env::var("PERPS_MODEL_INPUTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30_000);
    let mut stats: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in 1..=3 {
        let (mut run, mut rng) = Run::new(seed);
        // Marks first, so perp orders can trade: two sources per perp market.
        let marks: Vec<Input> = PERPS
            .iter()
            .flat_map(|&m| [(m, 0, 100), (m, 1, 100)])
            .chain([(SPOT, 0, 80)])
            .map(|(market, oracle, price_ticks)| {
                Input::Oracle(OracleUpdate {
                    oracle,
                    market,
                    price_ticks,
                    publish_time_ns: 0,
                    sig: [0; 64],
                })
            })
            .collect();
        run.apply(marks);
        for i in 1..=per_seed {
            run.step(&mut rng);
            if i.is_multiple_of(100_000) {
                eprintln!("seed {seed}: {i} inputs");
            }
        }
        run.s.audit(&run.supply);
        for (k, v) in run.stats {
            *stats.entry(k).or_default() += v;
        }
    }
    for (k, v) in &stats {
        println!("{k:>40}: {v}");
    }
    // Every decision path must actually be exercised.
    for k in [
        "perp order accepted",
        "perp order rejected for margin",
        "withdrawal accepted",
        "withdrawal rejected",
        "withdrawal capped by the vault",
        "perp order refused on a stale mark",
        "quote rejected",
        "perp market stale at a block's end",
        "account in debt",
        "spot order by a perps account",
        "funding tick",
        "account checked with funding pending",
    ] {
        assert!(stats.get(k).copied().unwrap_or(0) > 100, "too few: {k}");
    }
    // A closing order is placed only if something rests within its limit,
    // so it fills nothing only when what rests there has expired.
    let (orders, unfilled) = (
        stats["liquidation order"],
        stats.get("liquidation order unfilled").copied().unwrap_or(0),
    );
    assert!(
        unfilled * 100 <= orders,
        "{unfilled} of {orders} closing orders unfilled"
    );
    // Every liquidation path too.
    for k in [
        "liquidation order",
        "liquidation fee charged",
        "order cancelled by liquidation",
        "liquidation deferred: stale",
        "liquidation deferred: no liquidity",
        "position deleveraged",
        "collateral seized",
        "insurance payout",
        "funding settled in the pass",
    ] {
        assert!(stats.get(k).copied().unwrap_or(0) > 20, "too few: {k}");
    }
}
