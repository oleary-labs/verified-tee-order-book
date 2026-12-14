//! Gates (perps plan, P3) under price shocks: after every block, no
//! account is below maintenance without a recorded deferral; balances are
//! conserved through liquidation, ADL, collateral passing to the fund and
//! payouts; every liquidation pass matches the reference; and replay from
//! scratch, restore from a snapshot and other builds all agree (a golden
//! digest of every block's outcomes and state root).
//!
//! Each scenario: 600 traders in pairs, opposite positions at 2–19×
//! leverage across two perp markets, some with BTC collateral; four market
//! makers with ladders to ±10% of the mark; a seeded insurance fund. Then
//! market 1's index drops by the shock and market 2's rises by half of it.
//! In the same block the makers pull their ladders and re-quote around the
//! new prices, thinner in proportion to the shock. The scenario runs on,
//! partly recovering.

mod liquidation_ref;

use std::collections::{BTreeMap, BTreeSet};

use detrand::Rng;
use merkle::Blinding;
use state::snapshot::{Image, restore};
use state::*;
use types::account::RegisterAccount;
use types::hash::{Domain, Hash32, hash_value};
use types::order::{Order, OrderBody, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig, MarketStatus,
    OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const BTC: u16 = 1;
const SPOT: u16 = 0;
const PERPS: [u16; 2] = [1, 2];
const TRADERS: u32 = 600;
const MAKERS: u32 = 4;
const MARK: u64 = 10_000;
const BTC_PRICE: u64 = 1_000;
const HAIRCUT: u16 = 2_000;
const SEC: u64 = 1_000_000_000;
/// Every block's outcomes root and state root, folded over all scenarios.
/// Update only when the rules change on purpose.
const GOLDEN: &str = "145af30e65c2ebfa16d50365b24ba4eaea513b6aa7e4aedb28450880cc6fd8ad";

fn spot_config() -> MarketConfig {
    MarketConfig {
        market: SPOT,
        base_asset: BTC,
        quote_asset: USDC,
        tick_size: 1,
        lot_size: 1,
        maker_fee_bps: 0,
        taker_fee_bps: 0,
        status: MarketStatus::Active,
    }
}

fn perp_config(market: u16) -> MarketConfig {
    MarketConfig {
        market,
        base_asset: 10 + market,
        quote_asset: USDC,
        tick_size: 1,
        lot_size: 1,
        maker_fee_bps: 0,
        taker_fee_bps: 5,
        status: MarketStatus::Active,
    }
}

/// 5% initial (20×) and 2.5% maintenance up to 1,000,000 notional, then
/// 10% and 5%.
fn risk() -> PerpRisk {
    PerpRisk {
        tiers: vec![
            RiskTier {
                notional_ceiling: 1_000_000,
                initial_bps: 500,
                maintenance_bps: 250,
            },
            RiskTier {
                notional_ceiling: 1 << 60,
                initial_bps: 1_000,
                maintenance_bps: 500,
            },
        ],
        liquidation_fee_bps: 50,
    }
}

/// One source that never goes stale, no clamp, no basis: the mark is the
/// latest quote.
fn oracle_config(market: u16) -> OracleConfig {
    OracleConfig {
        market,
        sources: vec![0],
        min_sources: 1,
        max_age_ns: u64::MAX / 4,
        max_lag_ns: u64::MAX / 4,
        future_tolerance_ns: u64::MAX / 4,
        max_move_bps: 0,
        ema_blocks: u32::MAX,
    }
}

fn params() -> liquidation_ref::Params {
    liquidation_ref::Params {
        settlement: USDC,
        perps: PERPS.iter().map(|&m| (m, (perp_config(m), risk()))).collect(),
        spots: BTreeMap::from([(SPOT, spot_config())]),
        collateral: BTreeMap::from([(BTC, (SPOT, HAIRCUT))]),
        cap: DEFAULT_LIQUIDATION_CAP,
    }
}

fn blinding() -> Blinding {
    Blinding::new([9; 32])
}

struct Sim {
    s: State,
    h: u64,
    admin: u64,
    deposit: u64,
    quote_ns: u64,
    nonce: BTreeMap<u32, u64>,
    supply: BTreeMap<u16, i128>,
    committer: Committer,
    log: Vec<(InputBlock, BlockOutput, [u8; 32])>,
    stats: BTreeMap<&'static str, u64>,
    liquidated: BTreeSet<u32>,
}

impl Sim {
    fn new() -> Self {
        Sim {
            s: State::new(),
            h: 0,
            admin: 0,
            deposit: 0,
            quote_ns: 0,
            nonce: BTreeMap::new(),
            supply: BTreeMap::new(),
            committer: Committer::new(blinding()),
            log: Vec::new(),
            stats: BTreeMap::new(),
            liquidated: BTreeSet::new(),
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
        let n = self.nonce.entry(account).or_insert(0);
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

    fn cancel_all(&mut self, account: u32, market: u16) -> Input {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        Input::Order(Order {
            account,
            nonce: *n,
            expiry_height: u32::MAX,
            body: OrderBody::CancelAll { market },
        })
    }

    /// A maker's ladder around `mid`, to ±10% in 0.25% steps, each level
    /// `depth` (in percent) of a random 5–40 lots.
    fn ladder(&mut self, r: &mut Rng, mm: u32, market: u16, mid: u64, depth: u64) -> Vec<Input> {
        let mut v = Vec::new();
        for k in 1..=40u64 {
            let step = mid * 25 * k / 10_000;
            let (bid, ask) = (r.range(5, 40) * depth / 100, r.range(5, 40) * depth / 100);
            v.push(self.place(mm, market, Side::Bid, OrderKind::Limit, mid - step, bid.max(1)));
            v.push(self.place(mm, market, Side::Ask, OrderKind::Limit, mid + step, ask.max(1)));
        }
        v
    }

    fn count(&mut self, k: &'static str, n: u64) {
        *self.stats.entry(k).or_default() += n;
    }

    /// Applies a block and checks every gate.
    fn block(&mut self, inputs: Vec<Input>) -> BlockOutput {
        self.h += 1;
        let block = InputBlock {
            height: self.h,
            time_ns: self.h * SEC,
            inputs,
        };
        let before = self.s.clone();
        let out = self.s.apply(&block).unwrap();
        for o in &out.outcomes {
            for e in &o.effects {
                match *e {
                    Effect::Deposited { asset, amount, .. } => *self.supply.entry(asset).or_default() += amount as i128,
                    Effect::Withdrawn { asset, amount, .. } => *self.supply.entry(asset).or_default() -= amount as i128,
                    _ => {}
                }
            }
        }
        // The liquidation pass's effects: the block-level records, less the
        // funding step's tick, which comes before the pass.
        let got: Vec<Effect> = out
            .outcomes
            .iter()
            .filter(|o| o.index == BLOCK_LEVEL)
            .flat_map(|o| o.effects.clone())
            .filter(|e| !matches!(e, Effect::FundingTick { .. }))
            .collect();
        // The reference pass, from the state the pass started from.
        let mut deferred = BTreeSet::new();
        if !got.is_empty() {
            let mut before_pass = before;
            before_pass.skip_liquidation(true);
            before_pass.apply(&block).unwrap();
            let p = params();
            let (want, ledger) = liquidation_ref::Ledger::new(&p, &before_pass, self.h).run();
            assert_eq!(got, want, "liquidation pass, height {}", self.h);
            ledger.check(&self.s);
            for e in &got {
                match *e {
                    Effect::Liquidation {
                        account, filled_lots, ..
                    } => {
                        self.liquidated.insert(account);
                        self.count("closing orders", 1);
                        self.count("lots closed into the book", filled_lots);
                    }
                    Effect::Adl { bankrupt, qty_lots, .. } => {
                        self.liquidated.insert(bankrupt);
                        self.count("deleveragings", 1);
                        self.count("lots deleveraged", qty_lots);
                    }
                    Effect::CollateralSeized { .. } => self.count("collateral takeovers", 1),
                    Effect::FundingSettled { .. } => self.count("funding settled in the pass", 1),
                    Effect::InsurancePayout { amount, .. } => {
                        self.count("payouts", 1);
                        self.count("paid out", amount as u64);
                    }
                    Effect::LiquidationDeferred { account, reason } => {
                        deferred.insert(account);
                        self.count(
                            match reason {
                                Deferral::Stale => "deferred: stale",
                                Deferral::Halted => "deferred: halted",
                                Deferral::Cap => "deferred: cap",
                                Deferral::NoLiquidity => "deferred: no liquidity",
                                Deferral::Bankrupt => "deferred: bad debt",
                            },
                            1,
                        );
                    }
                    _ => {}
                }
            }
        }
        // No missed liquidations.
        for a in 0..self.s.account_count() as u32 {
            let m = self.s.margin(a);
            assert!(
                m.meets_maintenance() || deferred.contains(&a),
                "account {a} below maintenance without a deferral, height {}: {m:?}",
                self.h
            );
        }
        self.s.audit(&self.supply);
        let root = self.committer.commit(self.h, &out.changes).state_root;
        self.log.push((block, out.clone(), root));
        out
    }

    /// Replays the log from scratch, and from a snapshot restored at
    /// `restore_at`: the same outputs and roots. Returns the digest.
    fn replay(&self, restore_at: u64) -> Hash32 {
        let mut fresh = State::new();
        let mut committer: Committer = Committer::new(blinding());
        let mut image = Image::new();
        let mut digest = [0u8; 32];
        for (i, (block, out, root)) in self.log.iter().enumerate() {
            assert_eq!(&fresh.apply(block).unwrap(), out, "replay, height {}", block.height);
            assert_eq!(committer.commit(block.height, &out.changes).state_root, *root);
            image.apply(block.height, &out.changes);
            digest = hash_value(Domain::Agreement, &(digest, outcomes_root(&out.outcomes), *root));
            if block.height == restore_at {
                let r = restore(blinding(), &image.to_state_image(), root, 2).unwrap();
                let (mut state, mut c) = (r.state, r.committer);
                for (block, out, root) in &self.log[i + 1..] {
                    assert_eq!(
                        &state.apply(block).unwrap(),
                        out,
                        "after restore, height {}",
                        block.height
                    );
                    assert_eq!(c.commit(block.height, &out.changes).state_root, *root);
                }
            }
        }
        digest
    }
}

/// Runs one scenario with market 1 shocked by `-shock_bps` and market 2 by
/// `+shock_bps / 2`. Returns its stats, the share of traders liquidated
/// (bps), and its digest.
fn scenario(seed: u64, shock_bps: u64) -> (BTreeMap<&'static str, u64>, u64, Hash32) {
    let mut t = Sim::new();
    let mut r = Rng::new(seed);
    let mut g: Vec<Input> = (0..TRADERS + MAKERS)
        .map(|i| {
            Input::RegisterAccount(RegisterAccount {
                pubkey: [(i % 251) as u8; 32],
                possession: [0; 64],
            })
        })
        .collect();
    g.push(t.admin(AdminAction::Collateral(CollateralConfig {
        asset: USDC,
        haircut_bps: 0,
        price: CollateralPrice::Settlement,
    })));
    g.push(t.admin(AdminAction::MarketConfig(spot_config())));
    g.push(t.admin(AdminAction::Collateral(CollateralConfig {
        asset: BTC,
        haircut_bps: HAIRCUT,
        price: CollateralPrice::Market(SPOT),
    })));
    for m in PERPS {
        g.push(t.admin(AdminAction::PerpMarket {
            config: perp_config(m),
            risk: risk(),
        }));
        g.push(t.admin(AdminAction::OracleConfig(oracle_config(m))));
        // Funding every 2 s, capped at 0.5%: enough to matter against
        // traders' equity through the shock.
        g.push(t.admin(AdminAction::FundingConfig(FundingConfig {
            market: m,
            interval_ns: 2 * SEC,
            interest_ppb: 100_000,
            cap_ppb: 5_000_000,
            impact_notional: 20 * MARK as u128,
        })));
        g.push(t.quote(m, MARK));
    }
    g.push(t.quote(SPOT, BTC_PRICE));
    let mut usdc = Vec::new();
    for a in 0..TRADERS {
        let u = r.range(2_000, 50_000);
        usdc.push(u);
        g.push(t.deposit(a, USDC, u));
        if r.below(3) == 0 {
            g.push(t.deposit(a, BTC, r.range(1, 30)));
        }
    }
    for a in TRADERS..TRADERS + MAKERS {
        g.push(t.deposit(a, USDC, 10_000_000_000));
    }
    g.push(t.deposit(INSURANCE_ACCOUNT, USDC, 200_000));
    let out = t.block(g);
    assert!(out.outcomes.iter().all(|o| o.status == Status::Accepted));

    // Traders pair up: one rests at the mark, the other takes it.
    for chunk in (0..TRADERS / 2).collect::<Vec<_>>().chunks(50) {
        let mut inputs = Vec::new();
        for &pair in chunk {
            let (a, b) = (2 * pair, 2 * pair + 1);
            let market = PERPS[r.below(2) as usize];
            let leverage = r.range(20, 190); // tenths
            let equity = usdc[a as usize].min(usdc[b as usize]);
            let qty = (equity * leverage / 10 / MARK).max(1);
            let side = if r.below(2) == 0 { Side::Bid } else { Side::Ask };
            let opposite = if side == Side::Bid { Side::Ask } else { Side::Bid };
            inputs.push(t.place(a, market, side, OrderKind::Limit, MARK, qty));
            inputs.push(t.place(b, market, opposite, OrderKind::Ioc, MARK, qty));
        }
        t.block(inputs);
    }
    // Market makers ladder both sides.
    let mut inputs = Vec::new();
    for mm in TRADERS..TRADERS + MAKERS {
        for m in PERPS {
            inputs.extend(t.ladder(&mut r, mm, m, MARK, 100));
        }
    }
    t.block(inputs);
    for m in PERPS {
        assert_eq!(t.s.mark(m), Some(MARK));
    }
    let before_shock = t.h;

    // The shock. The makers pull their ladders and re-quote around the new
    // prices, thinner the larger the shock (a 40% shock leaves a fifth).
    let down = MARK - MARK * shock_bps / 10_000;
    let up = MARK + MARK * shock_bps / 20_000;
    let depth = 100 - shock_bps / 50;
    let mut shock = Vec::new();
    for mm in TRADERS..TRADERS + MAKERS {
        for (m, mid) in [(1, down), (2, up)] {
            shock.push(t.cancel_all(mm, m));
            shock.extend(t.ladder(&mut r, mm, m, mid, depth));
        }
    }
    shock.extend([t.quote(1, down), t.quote(2, up)]);
    t.block(shock);
    for _ in 0..5 {
        t.block(vec![]);
    }
    // Half of it comes back.
    let back = vec![t.quote(1, (down + MARK) / 2), t.quote(2, (up + MARK) / 2)];
    t.block(back);
    for _ in 0..3 {
        t.block(vec![]);
    }
    let digest = t.replay(before_shock);
    let share = t.liquidated.iter().filter(|&&a| a < TRADERS).count() as u64 * 10_000 / TRADERS as u64;
    (t.stats, share, digest)
}

#[test]
fn price_shocks_liquidate_correctly() {
    let mut digest = [0u8; 32];
    let mut all: BTreeMap<u64, BTreeMap<&'static str, u64>> = BTreeMap::new();
    for (seed, shock) in [(1, 500), (2, 1_000), (3, 2_000), (4, 4_000)] {
        let (stats, share, d) = scenario(seed, shock);
        println!(
            "shock {:>4} bps: {:>5.1}% of traders liquidated, {stats:?}",
            shock,
            share as f64 / 100.0
        );
        digest = hash_value(Domain::Agreement, &(digest, d));
        all.insert(shock, stats);
    }
    let get = |shock: u64, k: &str| all[&shock].get(k).copied().unwrap_or(0);
    // Every path is exercised somewhere.
    assert!(get(500, "closing orders") > 0);
    assert!(
        get(4_000, "deleveragings") > 0,
        "a 40% gap past the ladders deleverages"
    );
    assert!(get(4_000, "payouts") > 0);
    // Larger shocks leave the thinned book less to absorb, the fund less
    // to cover, and deleveraging more to do.
    assert!(get(2_000, "lots deleveraged") > get(1_000, "lots deleveraged"));
    assert!(get(1_000, "paid out") > 0 && get(500, "deleveragings") == 0);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    println!("digest {hex}");
    assert_eq!(hex, GOLDEN, "liquidation outcomes changed across builds or rules");
}
