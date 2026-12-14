//! Liquidation measurements (perps plan, P3 step 5).
//!
//! ```sh
//! cargo run --release -p state --example liquidation_bench [section...]
//! ```
//!
//! 1. `scan`: the end-of-block pass when nobody is below maintenance, as
//!    total positions grow (3 per account), on one thread; and the scan
//!    split across threads by account range, as a read-only pre-pass would
//!    be.
//! 2. `paths`: cost per liquidation by path: a close into the book, a
//!    bankrupt account closed with the fund's backing, the same holding
//!    collateral that passes to the fund, and ADL.
//! 3. `shock`: the worst block when a 10% drop makes 1%, 5% or 20% of 1M
//!    accounts (3M positions) liquidatable, at the default cap, and blocks
//!    to clear them.
//! 4. `adl`: the worst block in which ADL triggers, at 1M accounts (3M
//!    positions).
//! 5. `stuck`: as 3, but with bids only in the shocked market, so accounts
//!    left below maintenance by their other positions can't close them.
//! 6. `funding` (P4): the funding step per block, with and without a tick,
//!    as positions grow, against a deep book (the worst case for premium
//!    sampling); and the cost of settling funding on fills.
//!
//! The example builds with the state crate's dev-dependencies, so it can
//! apply blocks without the liquidation pass (`skip_liquidation`).

use std::time::Instant;

use detrand::Rng;
use state::{Effect, INSURANCE_ACCOUNT, Input, InputBlock, State};
use types::account::RegisterAccount;
use types::order::{Order, OrderBody, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig, MarketStatus,
    OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const BTC: u16 = 1;
/// The perp market for sections 2–4; section 1 uses perps 0..3.
const PERP: u16 = 0;
const SPOT: u16 = 10;
const MID: u64 = 1_000;
const SHOCKED: u64 = 900;
const BTC_PRICE: u64 = 100;
const MAKERS: u32 = 4;
/// Lots per trader position.
const LOTS: u64 = 10;

struct Bench {
    s: State,
    h: u64,
    admin: u64,
    deposit: u64,
    quote_ns: u64,
    nonce: Vec<u64>,
}

/// One block's liquidation effects.
#[derive(Default, Debug, Clone, Copy)]
struct Counts {
    closes: u64,
    adl: u64,
    seized: u64,
    payouts: u64,
    deferred: u64,
}

impl Counts {
    fn any(&self) -> bool {
        self.closes + self.adl + self.seized + self.payouts > 0
    }
}

impl Bench {
    fn new(accounts: u32) -> Self {
        Bench {
            s: State::new(),
            h: 0,
            admin: 0,
            deposit: 0,
            quote_ns: 0,
            nonce: vec![0; accounts as usize],
        }
    }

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

    fn quote(&mut self, market: u16, price_ticks: u64) -> Input {
        self.quote_ns += 1;
        Input::Oracle(OracleUpdate {
            oracle: 0,
            market,
            price_ticks,
            publish_time_ns: self.quote_ns,
            sig: [0; 64],
        })
    }

    fn place(&mut self, account: u32, market: u16, side: Side, kind: OrderKind, price: u64, qty: u64) -> Input {
        let n = &mut self.nonce[account as usize];
        *n += 1;
        Input::Order(Order {
            account,
            nonce: *n,
            expiry_height: u32::MAX,
            body: OrderBody::Place {
                market,
                side_kind: SideKind::new(side, kind, Stp::CancelTaker),
                price_ticks: price,
                qty_lots: qty,
            },
        })
    }

    /// Applies one block: seconds in `apply` and its liquidation effects.
    fn block(&mut self, inputs: Vec<Input>) -> (f64, Counts) {
        self.h += 1;
        let block = InputBlock {
            height: self.h,
            // One second of block time per block, so funding can tick.
            time_ns: self.h * 1_000_000_000,
            inputs,
        };
        let t = Instant::now();
        let out = self.s.apply(&block).expect("next height");
        let secs = t.elapsed().as_secs_f64();
        let mut c = Counts::default();
        for o in out.outcomes.iter().filter(|o| o.index == state::BLOCK_LEVEL) {
            for e in &o.effects {
                match e {
                    Effect::Liquidation { .. } => c.closes += 1,
                    Effect::Adl { .. } => c.adl += 1,
                    Effect::CollateralSeized { .. } => c.seized += 1,
                    Effect::InsurancePayout { .. } => c.payouts += 1,
                    Effect::LiquidationDeferred { .. } => c.deferred += 1,
                    _ => {}
                }
            }
        }
        (secs, c)
    }

    /// Setup inputs in blocks of 100k.
    fn feed(&mut self, inputs: Vec<Input>) {
        let mut it = inputs.into_iter().peekable();
        while it.peek().is_some() {
            self.block(it.by_ref().take(100_000).collect());
        }
    }

    /// Mean seconds per empty block over `n`, with or without the pass.
    fn empty(&mut self, n: u32, skip: bool) -> f64 {
        self.s.skip_liquidation(skip);
        let mut secs = 0.0;
        for _ in 0..n {
            let (t, c) = self.block(Vec::new());
            assert!(!c.any(), "nothing to liquidate");
            secs += t;
        }
        self.s.skip_liquidation(false);
        secs / n as f64
    }

    /// Registers `accounts` accounts and sets up `perps` perp markets marked
    /// at `MID` (the mark is the latest quote), BTC collateral priced by a
    /// spot market, and USDC as the settlement asset.
    fn genesis(accounts: u32, perps: u16) -> Self {
        let mut t = Bench::new(accounts);
        let mut g: Vec<Input> = (0..accounts)
            .map(|_| {
                Input::RegisterAccount(RegisterAccount {
                    pubkey: [1; 32],
                    possession: [0; 64],
                })
            })
            .collect();
        g.push(t.admin(AdminAction::Collateral(CollateralConfig {
            asset: USDC,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        })));
        g.push(t.admin(AdminAction::MarketConfig(MarketConfig {
            market: SPOT,
            base_asset: BTC,
            quote_asset: USDC,
            tick_size: 1,
            lot_size: 1,
            maker_fee_bps: 0,
            taker_fee_bps: 0,
            status: MarketStatus::Active,
        })));
        g.push(t.admin(AdminAction::Collateral(CollateralConfig {
            asset: BTC,
            haircut_bps: 2_000,
            price: CollateralPrice::Market(SPOT),
        })));
        g.push(t.quote(SPOT, BTC_PRICE));
        for m in 0..perps {
            let config = MarketConfig {
                market: m,
                base_asset: 100 + m,
                quote_asset: USDC,
                tick_size: 1,
                lot_size: 1,
                maker_fee_bps: 0,
                taker_fee_bps: 4,
                status: MarketStatus::Active,
            };
            g.push(t.admin(AdminAction::PerpMarket { config, risk: risk() }));
            g.push(t.admin(AdminAction::OracleConfig(OracleConfig {
                market: m,
                sources: vec![0],
                min_sources: 1,
                max_age_ns: u64::MAX / 4,
                max_lag_ns: u64::MAX / 4,
                future_tolerance_ns: u64::MAX / 4,
                max_move_bps: 0,
                ema_blocks: u32::MAX,
            })));
            g.push(t.quote(m, MID));
        }
        t.feed(g);
        t
    }
}

/// 5% initial and 2.5% maintenance up to 2^40 notional, then 10% and 5%;
/// a 1% liquidation fee.
fn risk() -> PerpRisk {
    PerpRisk {
        tiers: vec![
            RiskTier {
                notional_ceiling: 1 << 40,
                initial_bps: 500,
                maintenance_bps: 250,
            },
            RiskTier {
                notional_ceiling: 1 << 60,
                initial_bps: 1_000,
                maintenance_bps: 500,
            },
        ],
        liquidation_fee_bps: 100,
    }
}

// ---------------------------------------------------------------------------
// 1. Scan

/// `accounts` accounts, each long one lot in each of `perps` markets against
/// account 0. Nobody is near maintenance.
fn with_positions(accounts: u32, perps: u16) -> Bench {
    let mut t = Bench::genesis(accounts, perps);
    let mut g = Vec::new();
    for a in 0..accounts {
        g.push(t.deposit(a, USDC, 1 << 40));
    }
    for m in 0..perps {
        g.push(t.place(0, m, Side::Ask, OrderKind::Limit, MID, accounts as u64));
    }
    for a in 1..accounts {
        for m in 0..perps {
            g.push(t.place(a, m, Side::Bid, OrderKind::Ioc, MID, 1));
        }
    }
    t.feed(g);
    assert_eq!(t.s.position(accounts - 1, perps - 1).0, 1, "positions opened");
    t
}

/// The liquidation scan split over `threads` contiguous ranges of account
/// IDs. Returns seconds and the number below maintenance.
fn parallel_scan(s: &State, accounts: u32, threads: u32) -> (f64, usize) {
    let t = Instant::now();
    let per = accounts.div_ceil(threads);
    let below: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|i| {
                scope.spawn(move || {
                    let lo = i * per;
                    let hi = if i + 1 == threads { u32::MAX } else { (i + 1) * per - 1 };
                    s.scan_below_maintenance(lo..=hi)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("thread")).sum()
    });
    (t.elapsed().as_secs_f64(), below)
}

fn scan() {
    let perps = 3u16;
    println!("1. Scan: {perps} positions per account, nobody below maintenance; ms per empty block");
    println!(
        "   {:<12} {:>10} {:>10} {:>10} {:>12} {:>12}   scan on 1 / 2 / 4 / 8 threads (ms)",
        "positions", "accounts", "pass on", "pass off", "pass", "ns/position"
    );
    for positions in [100_000u32, 1_000_000, 3_000_000, 10_000_000] {
        let accounts = positions / perps as u32;
        let mut t = with_positions(accounts, perps);
        let off = t.empty(10, true);
        let on = t.empty(10, false);
        let mut par = Vec::new();
        for threads in [1, 2, 4, 8] {
            let best = (0..3)
                .map(|_| parallel_scan(&t.s, accounts, threads))
                .map(|(secs, below)| {
                    assert_eq!(below, 0);
                    secs
                })
                .fold(f64::MAX, f64::min);
            par.push(format!("{:.1}", best * 1e3));
        }
        println!(
            "   {:<12} {:>10} {:>10.1} {:>10.1} {:>12.1} {:>12.1}   {}",
            positions,
            accounts,
            on * 1e3,
            off * 1e3,
            (on - off) * 1e3,
            (on - off) * 1e9 / positions as f64,
            par.join(" / ")
        );
    }
}

// ---------------------------------------------------------------------------
// 2–4. Shocks

#[derive(Clone, Copy, PartialEq)]
enum Victim {
    /// Below maintenance after the drop, still solvent: closed into the book.
    Solvent,
    /// Equity below zero after the drop.
    Bankrupt,
    /// Bankrupt, and holding BTC that passes to the fund.
    BankruptBtc,
}

/// Four makers, then traders in pairs: the even one long `LOTS` at `MID`,
/// the odd one short. `victims` of the longs, spread evenly, are funded so
/// a 10% drop leaves them below maintenance; everyone else has ample
/// collateral. Every trader also holds one lot in each of `extra` more
/// markets that don't move. With `bids`, the makers rest enough bids to
/// close every victim: at the shocked price and just below, and just below
/// the mark in the other markets. The fund holds 2^40.
fn population(accounts: u32, victims: u32, kind: Victim, bids: bool, extra: u16, extra_bids: bool) -> Bench {
    let mut t = Bench::genesis(accounts, 1 + extra);
    let mut r = Rng::new(7);
    let pairs = (accounts - MAKERS) / 2;
    assert!(victims <= pairs);
    let mut g = Vec::new();
    for mm in 0..MAKERS {
        g.push(t.deposit(mm, USDC, 1 << 50));
    }
    g.push(t.deposit(INSURANCE_ACCOUNT, USDC, 1 << 40));
    for p in 0..pairs {
        let (long, short) = (MAKERS + 2 * p, MAKERS + 2 * p + 1);
        let victim = (p as u64 * victims as u64) % pairs as u64 >= (pairs - victims) as u64;
        // After the drop the long has lost 1,000 and needs 225.
        match (victim, kind) {
            (false, _) => g.push(t.deposit(long, USDC, 100_000)),
            (true, Victim::Solvent) => g.push(t.deposit(long, USDC, r.range(1_050, 1_200))),
            (true, Victim::Bankrupt) => g.push(t.deposit(long, USDC, r.range(550, 900))),
            (true, Victim::BankruptBtc) => {
                g.push(t.deposit(long, USDC, r.range(400, 450)));
                g.push(t.deposit(long, BTC, 2));
            }
        }
        g.push(t.deposit(short, USDC, 100_000));
    }
    for p in 0..pairs {
        let (long, short) = (MAKERS + 2 * p, MAKERS + 2 * p + 1);
        g.push(t.place(short, PERP, Side::Ask, OrderKind::Limit, MID, LOTS));
        g.push(t.place(long, PERP, Side::Bid, OrderKind::Ioc, MID, LOTS));
        for m in 1..=extra {
            g.push(t.place(short, m, Side::Ask, OrderKind::Limit, MID, 1));
            g.push(t.place(long, m, Side::Bid, OrderKind::Ioc, MID, 1));
        }
    }
    if bids {
        let levels = 10u64;
        let per = (victims as u64 * LOTS).div_ceil(levels * MAKERS as u64) + 1;
        let extra_per = (victims as u64).div_ceil(levels * MAKERS as u64) + 1;
        for mm in 0..MAKERS {
            for k in 0..levels {
                g.push(t.place(mm, PERP, Side::Bid, OrderKind::Limit, SHOCKED - k, per));
                for m in (1..=extra).filter(|_| extra_bids) {
                    g.push(t.place(mm, m, Side::Bid, OrderKind::Limit, MID - 1 - k, extra_per));
                }
            }
        }
    }
    t.feed(g);
    assert_eq!(
        t.s.position(MAKERS + 2 * (pairs - 1), PERP).0,
        LOTS as i64,
        "positions opened"
    );
    t
}

/// The drop, then empty blocks until nothing is left to liquidate. Returns
/// the mean empty block before the drop and each block's seconds and counts.
fn shock_run(t: &mut Bench) -> (f64, Vec<(f64, Counts)>) {
    let base = t.empty(10, false);
    let mut blocks = Vec::new();
    let quote = t.quote(PERP, SHOCKED);
    let mut next = vec![quote];
    loop {
        let (secs, c) = t.block(std::mem::take(&mut next));
        let done = !c.any();
        blocks.push((secs, c));
        if done || blocks.len() > 1_000 {
            break;
        }
    }
    (base, blocks)
}

fn paths() {
    let accounts = 100_000u32;
    println!("\n2. Cost per liquidation by path: {accounts} accounts, a 10% drop, one block");
    println!(
        "   {:<34} {:>8} {:>12} {:>12} {:>14}   effects (closes / ADL / seized / payouts / deferred)",
        "path", "victims", "base ms", "block ms", "µs/liquidation"
    );
    for (name, victims, kind, bids) in [
        ("close into the book", 4_000u32, Victim::Solvent, true),
        ("bankrupt, fund-backed close", 4_000, Victim::Bankrupt, true),
        ("bankrupt, close + collateral", 4_000, Victim::BankruptBtc, true),
        ("bankrupt, ADL", 100, Victim::Bankrupt, false),
    ] {
        let mut t = population(accounts, victims, kind, bids, 0, true);
        let (base, blocks) = shock_run(&mut t);
        let (secs, c) = blocks[0];
        assert_eq!(blocks.len(), 2, "{name}: cleared in one block");
        println!(
            "   {:<34} {:>8} {:>12.2} {:>12.2} {:>14.1}   {} / {} / {} / {} / {}",
            name,
            victims,
            base * 1e3,
            secs * 1e3,
            (secs - base) * 1e6 / victims as f64,
            c.closes,
            c.adl,
            c.seized,
            c.payouts,
            c.deferred
        );
    }
}

fn shock() {
    let accounts = 1_000_000u32;
    println!(
        "\n3. Worst block under a 10% drop: {accounts} accounts with 3 positions each, closes into the book, cap 4,096"
    );
    println!(
        "   {:<14} {:>8} {:>10} {:>12} {:>14} {:>10}   closes per block",
        "liquidatable", "victims", "base ms", "worst ms", "blocks", "total ms"
    );
    for pct in [1u32, 5, 20] {
        let victims = accounts / 100 * pct;
        let mut t = population(accounts, victims, Victim::Solvent, true, 2, true);
        let (base, blocks) = shock_run(&mut t);
        let work = &blocks[..blocks.len() - 1];
        let worst = work.iter().map(|b| b.0).fold(0.0, f64::max);
        let total: f64 = work.iter().map(|b| b.0).sum();
        let closes: u64 = work.iter().map(|b| b.1.closes).sum();
        assert!(closes >= victims as u64, "every victim closed");
        let per: Vec<String> = work.iter().take(3).map(|b| b.1.closes.to_string()).collect();
        println!(
            "   {:<14} {:>8} {:>10.1} {:>12.1} {:>14} {:>10.1}   {}{}",
            format!("{pct}%"),
            victims,
            base * 1e3,
            worst * 1e3,
            work.len(),
            total * 1e3,
            per.join(", "),
            if work.len() > 3 { ", ..." } else { "" }
        );
    }
}

/// Step 5's stuck accounts: bids only in the shocked market, so victims
/// left below maintenance by their positions in the other two can't close
/// them. They must wait without placing orders or spending the cap.
fn stuck() {
    let accounts = 1_000_000u32;
    println!(
        "\n5. Stuck accounts: {accounts} accounts with 3 positions each, bids only in the shocked market, cap 4,096"
    );
    println!(
        "   {:<14} {:>8} {:>10} {:>12} {:>14} {:>16}",
        "liquidatable", "victims", "base ms", "worst ms", "blocks", "waiting after"
    );
    for pct in [1u32, 5] {
        let victims = accounts / 100 * pct;
        let mut t = population(accounts, victims, Victim::Solvent, true, 2, false);
        let (base, blocks) = shock_run(&mut t);
        assert!(blocks.len() < 1_000, "cleared");
        let work = &blocks[..blocks.len() - 1];
        let worst = work.iter().map(|b| b.0).fold(0.0, f64::max);
        // Waiting is all that's left: no orders, the cap unspent.
        let (_, after) = blocks[blocks.len() - 1];
        assert!(after.closes == 0);
        println!(
            "   {:<14} {:>8} {:>10.1} {:>12.1} {:>14} {:>16}",
            format!("{pct}%"),
            victims,
            base * 1e3,
            worst * 1e3,
            work.len(),
            after.deferred
        );
    }
}

fn adl() {
    let accounts = 1_000_000u32;
    println!(
        "\n4. Worst ADL block: {accounts} accounts with 3 positions each, bankrupt longs and no bids, so every one is deleveraged"
    );
    println!(
        "   {:<8} {:>10} {:>12} {:>16}   effects (ADL / payouts)",
        "victims", "base ms", "block ms", "ms per victim"
    );
    for victims in [1u32, 8, 64] {
        let mut t = population(accounts, victims, Victim::Bankrupt, false, 2, true);
        let (base, blocks) = shock_run(&mut t);
        let (secs, c) = blocks[0];
        println!(
            "   {:<8} {:>10.1} {:>12.1} {:>16.1}   {} / {}",
            victims,
            base * 1e3,
            secs * 1e3,
            (secs - base) * 1e3 / victims as f64,
            c.adl,
            c.payouts
        );
    }
}

/// Funding every 2 s on every perp, with an impact notional deep enough to
/// walk about 200 levels of each side.
fn funding_configs(t: &mut Bench, perps: u16) -> Vec<Input> {
    (0..perps)
        .map(|m| {
            t.admin(AdminAction::FundingConfig(FundingConfig {
                market: m,
                interval_ns: 2_000_000_000,
                interest_ppb: 100_000,
                cap_ppb: 3_000_000,
                impact_notional: 200 * 10 * MID as u128,
            }))
        })
        .collect()
}

/// A 300-level ladder each side of every perp, 10 lots a level, from
/// account 0.
fn deep_book(t: &mut Bench, perps: u16) -> Vec<Input> {
    let mut g = Vec::new();
    for m in 0..perps {
        for k in 1..=300u64 {
            g.push(t.place(0, m, Side::Bid, OrderKind::Limit, MID - k, 10));
            g.push(t.place(0, m, Side::Ask, OrderKind::Limit, MID + k, 10));
        }
    }
    g
}

fn funding() {
    let perps = 3u16;
    println!(
        "\n6. Funding: {perps} positions per account, every perp funded every 2 s, a 300-level book each side; ms per empty block"
    );
    println!(
        "   {:<12} {:>12} {:>16} {:>14} {:>18} {:>22}",
        "positions", "no funding", "funded, no tick", "funded, tick", "scan alone, funded", "5k orders: quiet / tick"
    );
    for positions in [100_000u32, 1_000_000, 3_000_000] {
        let accounts = positions / perps as u32;
        let mut t = with_positions(accounts, perps);
        let book = deep_book(&mut t, perps);
        t.feed(book);
        let off = t.empty(10, false);
        let configs = funding_configs(&mut t, perps);
        t.feed(configs);
        // Two ticks first, so every position has funding pending.
        t.empty(4, false);
        let (mut tick, mut quiet, mut nt, mut nq) = (0.0, 0.0, 0, 0);
        for _ in 0..10 {
            let (secs, _) = t.block(Vec::new());
            // Blocks at even seconds cross a boundary.
            if t.h.is_multiple_of(2) {
                tick += secs;
                nt += 1;
            } else {
                quiet += secs;
                nq += 1;
            }
        }
        let scan = (0..3)
            .map(|_| {
                let start = Instant::now();
                std::hint::black_box(t.s.scan_below_maintenance(0..=u32::MAX));
                start.elapsed().as_secs_f64()
            })
            .fold(f64::MAX, f64::min);
        assert!(t.s.pending_funding(accounts - 1, 0) != 0, "funding pending");
        // Ordinary flow: 5,000 one-lot crossing orders in a block without a
        // tick, then in one with.
        let mut rng = Rng::new(9);
        let mut flow = |t: &mut Bench| {
            let inputs: Vec<Input> = (0..5_000)
                .map(|i| {
                    let a = rng.range(1, accounts as u64 - 1) as u32;
                    let m = rng.below(perps as u64) as u16;
                    let (side, price) = if i % 2 == 0 {
                        (Side::Bid, MID + 300)
                    } else {
                        (Side::Ask, MID - 300)
                    };
                    t.place(a, m, side, OrderKind::Ioc, price, 1)
                })
                .collect();
            t.block(inputs).0
        };
        // The next block must be odd (no boundary), the one after even.
        if t.h % 2 == 1 {
            t.block(Vec::new());
        }
        let quiet_flow = flow(&mut t);
        let tick_flow = flow(&mut t);
        assert_eq!(t.h % 2, 0, "the second block crossed a boundary");
        println!(
            "   {:<12} {:>12.1} {:>16.1} {:>14.1} {:>18.1} {:>22}",
            positions,
            off * 1e3,
            quiet / nq as f64 * 1e3,
            tick / nt as f64 * 1e3,
            scan * 1e3,
            format!("{:.1} / {:.1}", quiet_flow * 1e3, tick_flow * 1e3)
        );
    }

    // Settling on fills: takers crossing the deep book, every fill settling
    // both sides, against the same flow without funding.
    let (accounts, fills) = (10_000u32, 100_000usize);
    println!("\n   Settlement on fills: {accounts} accounts, {fills} crossing orders of 1 lot");
    println!("   {:<26} {:>14}", "", "µs per order");
    for funded in [false, true] {
        let mut t = with_positions(accounts, 1);
        let book = deep_book(&mut t, 1);
        t.feed(book);
        if funded {
            let configs = funding_configs(&mut t, 1);
            t.feed(configs);
            t.empty(4, false);
        }
        let mut rng = Rng::new(5);
        let mut inputs = Vec::with_capacity(fills);
        for i in 0..fills {
            let a = rng.range(1, accounts as u64 - 1) as u32;
            // Alternate sides so positions churn rather than run off.
            let (side, price) = if i % 2 == 0 {
                (Side::Bid, MID + 300)
            } else {
                (Side::Ask, MID - 300)
            };
            inputs.push(t.place(a, 0, side, OrderKind::Ioc, price, 1));
        }
        let mut secs = 0.0;
        let mut settled = 0usize;
        let mut it = inputs.into_iter().peekable();
        while it.peek().is_some() {
            let chunk: Vec<Input> = it.by_ref().take(5_000).collect();
            t.h += 1;
            let block = InputBlock {
                height: t.h,
                time_ns: t.h * 1_000_000_000,
                inputs: chunk,
            };
            t.s.skip_liquidation(true);
            let start = Instant::now();
            let out = t.s.apply(&block).expect("next height");
            secs += start.elapsed().as_secs_f64();
            t.s.skip_liquidation(false);
            settled += out
                .outcomes
                .iter()
                .flat_map(|o| &o.effects)
                .filter(|e| matches!(e, Effect::FundingSettled { .. }))
                .count();
        }
        println!(
            "   {:<26} {:>14.2}   ({settled} settlements)",
            if funded { "funded, index nonzero" } else { "no funding" },
            secs * 1e6 / fills as f64
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = |s: &str| args.is_empty() || args.iter().any(|a| a == s);
    if run("scan") {
        scan();
    }
    if run("paths") {
        paths();
    }
    if run("shock") {
        shock();
    }
    if run("adl") {
        adl();
    }
    if run("stuck") {
        stuck();
    }
    if run("funding") {
        funding();
    }
}
