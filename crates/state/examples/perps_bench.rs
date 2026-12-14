//! A quick synthetic benchmark of `apply` with perps (perps plan, P1): not
//! the P6 workload, just an early read on the margin check's cost.
//!
//! ```sh
//! cargo run --release -p state --example perps_bench
//! ```
//!
//! 1. Mixed flow, perps against spot: same accounts, markets and order mix.
//! 2. Place-and-cancel cost as positions per account grow.
//! 3. The same with many more accounts.
//! 4. Oracle quotes and the end-of-block oracle step, as sources and open
//!    positions grow.

use std::time::Instant;

use detrand::Rng;
use state::{Effect, Input, InputBlock, State, Status};
use types::account::RegisterAccount;
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, MarketConfig, MarketStatus, OracleConfig,
    OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const MID: u64 = 1_000;

struct Setup {
    s: State,
    h: u64,
    admin: u64,
    deposit: u64,
    nonce: Vec<u64>,
}

impl Setup {
    fn new() -> Self {
        Setup {
            s: State::new(),
            h: 0,
            admin: 0,
            deposit: 0,
            nonce: Vec::new(),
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

    fn order(&mut self, account: u32, body: OrderBody) -> (Input, u64) {
        let n = &mut self.nonce[account as usize];
        *n += 1;
        (
            Input::Order(Order {
                account,
                nonce: *n,
                expiry_height: u32::MAX,
                body,
            }),
            *n,
        )
    }

    fn place(&mut self, account: u32, market: u16, side: Side, kind: OrderKind, price: u64, qty: u64) -> (Input, u64) {
        self.order(
            account,
            OrderBody::Place {
                market,
                side_kind: SideKind::new(side, kind, Stp::CancelTaker),
                price_ticks: price,
                qty_lots: qty,
            },
        )
    }

    /// Applies blocks of at most `per` inputs; returns the seconds spent in
    /// `apply`, the leaf changes, and accepted inputs and fills.
    fn run(&mut self, inputs: Vec<Input>, per: usize) -> (f64, usize, usize, usize) {
        let mut secs = 0.0;
        let (mut leaves, mut accepted, mut fills) = (0, 0, 0);
        let mut it = inputs.into_iter().peekable();
        while it.peek().is_some() {
            self.h += 1;
            let block = InputBlock {
                height: self.h,
                time_ns: 0,
                inputs: it.by_ref().take(per).collect(),
            };
            let t = Instant::now();
            let out = self.s.apply(&block).expect("next height");
            secs += t.elapsed().as_secs_f64();
            leaves += out.changes.len();
            for o in &out.outcomes {
                accepted += usize::from(o.status == Status::Accepted);
                fills += o.effects.iter().filter(|e| matches!(e, Effect::Fill { .. })).count();
            }
        }
        (secs, leaves, accepted, fills)
    }

    /// Applies `blocks` empty blocks: only the end-of-block work. Returns
    /// the seconds spent in `apply` and the leaf changes.
    fn run_empty(&mut self, blocks: u64) -> (f64, usize) {
        let (mut secs, mut leaves) = (0.0, 0);
        for _ in 0..blocks {
            self.h += 1;
            let block = InputBlock {
                height: self.h,
                time_ns: 0,
                inputs: Vec::new(),
            };
            let t = Instant::now();
            let out = self.s.apply(&block).expect("next height");
            secs += t.elapsed().as_secs_f64();
            leaves += out.changes.len();
        }
        (secs, leaves)
    }

    /// `accounts` accounts with ample USDC (and base for spot asks), and
    /// `markets` markets of the given kind, each marked at `MID`.
    fn genesis(accounts: u32, markets: u16, perp: bool) -> Self {
        let mut t = Setup::new();
        t.nonce = vec![0; accounts as usize];
        let mut g = Vec::new();
        for _ in 0..accounts {
            g.push(Input::RegisterAccount(RegisterAccount {
                pubkey: [1; 32],
                possession: [0; 64],
            }));
        }
        g.push(t.admin(AdminAction::Collateral(CollateralConfig {
            asset: USDC,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        })));
        for m in 0..markets {
            let config = MarketConfig {
                market: m,
                base_asset: 1 + m,
                quote_asset: USDC,
                tick_size: 1,
                lot_size: 1,
                maker_fee_bps: -1,
                taker_fee_bps: 4,
                status: MarketStatus::Active,
            };
            g.push(t.admin(if perp {
                AdminAction::PerpMarket { config, risk: risk() }
            } else {
                AdminAction::MarketConfig(config)
            }));
            if perp {
                g.push(t.admin(AdminAction::OracleConfig(OracleConfig {
                    market: m,
                    sources: vec![0],
                    min_sources: 1,
                    max_age_ns: u64::MAX / 4,
                    max_lag_ns: u64::MAX / 4,
                    future_tolerance_ns: u64::MAX / 4,
                    max_move_bps: 0,
                    ema_blocks: 30,
                })));
            }
            g.push(Input::Oracle(OracleUpdate {
                oracle: 0,
                market: m,
                price_ticks: MID,
                publish_time_ns: 0,
                sig: [0; 64],
            }));
        }
        for a in 0..accounts {
            g.push(t.deposit(a, USDC, 1 << 40));
            if !perp {
                for m in 0..markets {
                    g.push(t.deposit(a, 1 + m, 1 << 30));
                }
            }
        }
        t.run(g, 100_000);
        t
    }
}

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

/// Makers quoting around the mid, takers crossing, and cancels of each
/// account's recent orders: 60% / 15% / 25%.
fn mixed(t: &mut Setup, rng: &mut Rng, accounts: u32, markets: u16, n: usize) -> Vec<Input> {
    let mut recent: Vec<Vec<u64>> = vec![Vec::new(); accounts as usize];
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let a = rng.below(accounts as u64) as u32;
        let m = rng.below(markets as u64) as u16;
        let side = if rng.below(2) == 0 { Side::Bid } else { Side::Ask };
        let roll = rng.below(100);
        let (input, nonce) = if roll < 60 {
            let off = rng.range(1, 10);
            let price = if side == Side::Bid { MID - off } else { MID + off };
            t.place(a, m, side, OrderKind::Limit, price, rng.range(1, 10))
        } else if roll < 75 {
            let price = if side == Side::Bid { MID + 10 } else { MID - 10 };
            t.place(a, m, side, OrderKind::Ioc, price, rng.range(1, 10))
        } else {
            let r = &mut recent[a as usize];
            let target = r.pop().unwrap_or(0);
            let (i, _) = t.order(
                a,
                OrderBody::Cancel {
                    target: OrderId::Nonce(target),
                },
            );
            out.push(i);
            continue;
        };
        let r = &mut recent[a as usize];
        r.push(nonce);
        if r.len() > 8 {
            r.remove(0);
        }
        out.push(input);
    }
    out
}

fn mixed_flow() {
    let (accounts, markets, n, per) = (1_000u32, 8u16, 1_000_000usize, 10_000usize);
    println!("1. Mixed flow: {accounts} accounts, {markets} markets, {n} inputs in blocks of {per}, apply only");
    println!(
        "   {:<6} {:>12} {:>12} {:>14} {:>10} {:>10}",
        "kind", "inputs/s", "µs/input", "leaves/input", "accepted", "fills"
    );
    for perp in [false, true] {
        let mut t = Setup::genesis(accounts, markets, perp);
        let mut rng = Rng::new(1);
        // Warm up: books fill and (for perps) positions build.
        let warm = mixed(&mut t, &mut rng, accounts, markets, 200_000);
        t.run(warm, per);
        let inputs = mixed(&mut t, &mut rng, accounts, markets, n);
        let (secs, leaves, accepted, fills) = t.run(inputs, per);
        println!(
            "   {:<6} {:>12.0} {:>12.2} {:>14.2} {:>9.0}% {:>10}",
            if perp { "perps" } else { "spot" },
            n as f64 / secs,
            secs * 1e6 / n as f64,
            leaves as f64 / n as f64,
            accepted as f64 * 100.0 / n as f64,
            fills
        );
    }
}

/// Every account opens a 1-lot long in each of `positions` markets against
/// a well-funded seller (account 0).
fn with_positions(accounts: u32, positions: u16) -> Setup {
    let mut t = Setup::genesis(accounts, positions, true);
    let mut g = Vec::new();
    for m in 0..positions {
        let (ask, _) = t.place(0, m, Side::Ask, OrderKind::Limit, MID, accounts as u64);
        g.push(ask);
    }
    for a in 1..accounts {
        for m in 0..positions {
            let (bid, _) = t.place(a, m, Side::Bid, OrderKind::Ioc, MID, 1);
            g.push(bid);
        }
    }
    t.run(g, 100_000);
    assert_eq!(t.s.position(accounts - 1, positions - 1).0, 1, "positions opened");
    t
}

/// Place a resting bid and cancel it, by random accounts: µs per input.
/// Also the direct cost of one margin evaluation.
fn place_cancel(t: &mut Setup, accounts: u32, markets: u16, pairs: usize) -> (f64, f64) {
    let mut rng = Rng::new(2);
    let mut inputs = Vec::with_capacity(pairs * 2);
    for _ in 0..pairs {
        let a = rng.range(1, accounts as u64 - 1) as u32;
        let m = rng.below(markets as u64) as u16;
        let (place, nonce) = t.place(a, m, Side::Bid, OrderKind::Limit, MID / 2, 1);
        let (cancel, _) = t.order(
            a,
            OrderBody::Cancel {
                target: OrderId::Nonce(nonce),
            },
        );
        inputs.push(place);
        inputs.push(cancel);
    }
    let (secs, _, accepted, _) = t.run(inputs, 10_000);
    assert_eq!(accepted, pairs * 2, "every place and cancel accepted");
    let per_input = secs * 1e6 / (pairs * 2) as f64;
    let evals = 200_000;
    let start = Instant::now();
    let mut sink = 0i128;
    for i in 0..evals {
        sink = sink.wrapping_add(t.s.margin(1 + (i % (accounts - 1))).equity);
    }
    std::hint::black_box(sink);
    let per_margin = start.elapsed().as_secs_f64() * 1e9 / evals as f64;
    (per_input, per_margin)
}

fn positions_sweep() {
    let accounts = 2_000u32;
    println!("\n2. Positions per account: {accounts} accounts, place + cancel pairs");
    println!("   {:<10} {:>16} {:>18}", "positions", "µs/input", "ns/margin eval");
    for positions in [1u16, 10, 50, 200] {
        let mut t = with_positions(accounts, positions);
        let (per_input, per_margin) = place_cancel(&mut t, accounts, positions, 100_000);
        println!("   {positions:<10} {per_input:>16.2} {per_margin:>18.0}");
    }
}

fn accounts_sweep() {
    println!("\n3. Accounts, 1 position each: place + cancel pairs");
    println!("   {:<10} {:>16} {:>18}", "accounts", "µs/input", "ns/margin eval");
    for accounts in [10_000u32, 1_000_000] {
        let mut t = with_positions(accounts, 1);
        let (per_input, per_margin) = place_cancel(&mut t, accounts, 1, 100_000);
        println!("   {accounts:<10} {per_input:>16.2} {per_margin:>18.0}");
    }
}

/// Every account holds a position in each of `markets` markets; each
/// market's oracle has `sources` sources. Blocks carry one quote per source
/// per market. Returns µs per quote block, µs per quote, µs per empty block
/// (the end-of-block step alone) and leaves changed per quote block.
fn oracle_cost(accounts: u32, markets: u16, sources: u16, blocks: u64) -> (f64, f64, f64, f64) {
    let mut t = with_positions(accounts, markets);
    let configs: Vec<Input> = (0..markets)
        .map(|m| {
            t.admin(AdminAction::OracleConfig(OracleConfig {
                market: m,
                sources: (0..sources).collect(),
                min_sources: (sources / 2 + 1) as u8,
                max_age_ns: u64::MAX / 4,
                max_lag_ns: u64::MAX / 4,
                future_tolerance_ns: u64::MAX / 4,
                max_move_bps: 300,
                ema_blocks: 30,
            }))
        })
        .collect();
    t.run(configs, 100_000);
    let mut rng = Rng::new(3);
    let per_block = markets as usize * sources as usize;
    let mut quotes = Vec::with_capacity(blocks as usize * per_block);
    for b in 1..=blocks {
        for m in 0..markets {
            for src in 0..sources {
                quotes.push(Input::Oracle(OracleUpdate {
                    oracle: src,
                    market: m,
                    price_ticks: MID + rng.range(0, 10) - 5,
                    publish_time_ns: b,
                    sig: [0; 64],
                }));
            }
        }
    }
    let (secs, leaves, accepted, _) = t.run(quotes, per_block);
    assert_eq!(accepted, blocks as usize * per_block, "every quote accepted");
    let (empty_secs, _) = t.run_empty(blocks);
    let block_us = secs * 1e6 / blocks as f64;
    let empty_us = empty_secs * 1e6 / blocks as f64;
    (
        block_us,
        (block_us - empty_us) / per_block as f64,
        empty_us,
        leaves as f64 / blocks as f64,
    )
}

fn oracle_sweep() {
    let markets = 8u16;
    println!(
        "\n4. Oracle: {markets} markets, every account holding a position in each; one quote per source per market per block"
    );
    println!(
        "   {:<10} {:<8} {:>16} {:>12} {:>18} {:>14}",
        "accounts", "sources", "µs/quote block", "µs/quote", "µs/empty block", "leaves/block"
    );
    for (accounts, sources) in [(1_000u32, 3u16), (1_000, 9), (100_000, 3), (100_000, 9)] {
        let (block, quote, empty, leaves) = oracle_cost(accounts, markets, sources, 2_000);
        println!("   {accounts:<10} {sources:<8} {block:>16.2} {quote:>12.3} {empty:>18.2} {leaves:>14.1}");
    }
}

fn main() {
    mixed_flow();
    positions_sweep();
    accounts_sweep();
    oracle_sweep();
}
