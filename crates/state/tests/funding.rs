//! Funding gates (perps plan, P4), on a generated workload: makers quote a
//! perp around a drifting skew from the index, so the premium moves and
//! the rate sometimes caps; takers cross; the oracle goes quiet now and
//! then, so the mark goes stale. Collateral is ample, so nothing is
//! liquidated, and the book after each block is the book funding sampled.
//!
//! An independent model, written from the rules, samples the premium,
//! computes each interval's rate, and accrues every position at every tick
//! in exact units of 10^-9: the model that "settles every interval". After
//! every block:
//! - every tick's rate and index match the model's;
//! - every position's pending funding is the model's accrual, rounded
//!   down; and every settlement is too (a position that changes with less
//!   than a unit owed settles nothing, and drops the fraction);
//! - conservation: the protocol account's pool is exactly what was settled
//!   into it, and with what's still pending, it keeps between 0 and one
//!   unit per settlement or open position: the rounding residue.
//!
//! Then the log replays from scratch and from a restored snapshot.

#[allow(dead_code)]
mod funding_ref;

use std::collections::BTreeMap;

use detrand::Rng;
use funding_ref::Model;
use merkle::Blinding;
use state::snapshot::{Image, restore};
use state::*;
use types::account::RegisterAccount;
use types::order::{Order, OrderBody, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig, MarketStatus,
    OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const PERP: u16 = 1;
const MAKERS: u32 = 4;
const TAKERS: u32 = 36;
const SEC: u64 = 1_000_000_000;
const INTERVAL: u64 = 3 * SEC;
const INTEREST: i64 = 100_000;
const CAP: u64 = 2_000_000;
const IMPACT: u128 = 30_000;

fn funding_config() -> FundingConfig {
    FundingConfig {
        market: PERP,
        interval_ns: INTERVAL,
        interest_ppb: INTEREST,
        cap_ppb: CAP,
        impact_notional: IMPACT,
    }
}

struct Sim {
    s: State,
    h: u64,
    admin: u64,
    deposit: u64,
    quote_ns: u64,
    nonce: BTreeMap<u32, u64>,
    supply: BTreeMap<u16, i128>,
    log: Vec<(InputBlock, BlockOutput, [u8; 32])>,
    committer: Committer,
}

impl Sim {
    fn admin(&mut self, action: AdminAction) -> Input {
        self.admin += 1;
        Input::Admin(AdminTx {
            seq: self.admin,
            action,
            sig: [0; 64],
        })
    }

    fn order(&mut self, account: u32, body: OrderBody) -> Input {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        Input::Order(Order {
            account,
            nonce: *n,
            expiry_height: u32::MAX,
            body,
        })
    }

    fn place(&mut self, account: u32, side: Side, kind: OrderKind, price: u64, qty: u64) -> Input {
        self.order(
            account,
            OrderBody::Place {
                market: PERP,
                side_kind: SideKind::new(side, kind, Stp::CancelTaker),
                price_ticks: price,
                qty_lots: qty,
            },
        )
    }

    /// A quote published at the time of the block it goes in.
    fn quote(&mut self, price: u64) -> Input {
        self.quote_ns = (self.h + 1) * SEC;
        Input::Oracle(OracleUpdate {
            oracle: 0,
            market: PERP,
            price_ticks: price,
            publish_time_ns: self.quote_ns,
            sig: [0; 64],
        })
    }

    fn block(&mut self, inputs: Vec<Input>) -> BlockOutput {
        self.h += 1;
        let block = InputBlock {
            height: self.h,
            time_ns: self.h * SEC,
            inputs,
        };
        let out = self.s.apply(&block).unwrap();
        let root = self.committer.commit(self.h, &out.changes).state_root;
        self.log.push((block, out.clone(), root));
        out
    }
}

fn blinding() -> Blinding {
    Blinding::new([3; 32])
}

#[test]
fn lazy_funding_matches_settling_every_interval_and_conserves() {
    let mut t = Sim {
        s: State::new(),
        h: 0,
        admin: 0,
        deposit: 0,
        quote_ns: 0,
        nonce: BTreeMap::new(),
        supply: BTreeMap::new(),
        log: Vec::new(),
        committer: Committer::new(blinding()),
    };
    let mut g: Vec<Input> = (0..MAKERS + TAKERS)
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
    g.push(t.admin(AdminAction::PerpMarket {
        config: MarketConfig {
            market: PERP,
            base_asset: 9,
            quote_asset: USDC,
            tick_size: 1,
            lot_size: 1,
            maker_fee_bps: 0,
            taker_fee_bps: 0,
            status: MarketStatus::Active,
        },
        risk: PerpRisk {
            tiers: vec![RiskTier {
                notional_ceiling: 1 << 100,
                initial_bps: 500,
                maintenance_bps: 250,
            }],
            liquidation_fee_bps: 100,
        },
    }));
    // The mark is the latest quote, stale after 4 s without one.
    g.push(t.admin(AdminAction::OracleConfig(OracleConfig {
        market: PERP,
        sources: vec![0],
        min_sources: 1,
        max_age_ns: 4 * SEC,
        max_lag_ns: u64::MAX / 4,
        future_tolerance_ns: u64::MAX / 4,
        max_move_bps: 0,
        ema_blocks: u32::MAX,
    })));
    g.push(t.admin(AdminAction::FundingConfig(funding_config())));
    for a in 0..MAKERS + TAKERS {
        t.deposit += 1;
        *t.supply.entry(USDC).or_default() += 1 << 40;
        g.push(Input::Deposit(Deposit {
            account: a,
            asset: USDC,
            amount: 1 << 40,
            deposit_id: t.deposit,
            attestations: vec![],
        }));
    }
    g.push(t.quote(1_000));
    t.block(g);
    let mut m = Model::new(funding_config(), 1, MAKERS + TAKERS);
    m.step(&t.s, t.h * SEC);

    let mut r = Rng::new(11);
    let (mut index, mut skew_bps) = (1_000.0f64, 0i64);
    let mut quiet = 0;
    for _ in 0..3_000 {
        let mut inputs = Vec::new();
        // The index drifts; now and then the oracle goes quiet for a while.
        index *= 1.0 + (r.below(41) as f64 - 20.0) / 10_000.0;
        if quiet > 0 {
            quiet -= 1;
        } else if r.below(150) == 0 {
            quiet = 4 + r.below(8);
        } else {
            inputs.push(t.quote(index.round() as u64));
        }
        // Makers re-quote around the index plus a drifting skew.
        skew_bps = (skew_bps + r.below(9) as i64 - 4).clamp(-60, 60);
        let center = index * (1.0 + skew_bps as f64 / 10_000.0);
        for mm in 0..MAKERS {
            if r.below(3) == 0 {
                inputs.push(t.order(mm, OrderBody::CancelAll { market: PERP }));
                for k in 1..=5u64 {
                    let off = k as f64 * (1.0 + r.below(3) as f64);
                    let bid = (center - off).round() as u64;
                    let ask = (center + off).round() as u64;
                    inputs.push(t.place(mm, Side::Bid, OrderKind::Limit, bid, 1 + r.below(15)));
                    inputs.push(t.place(mm, Side::Ask, OrderKind::Limit, ask, 1 + r.below(15)));
                }
            }
        }
        for _ in 0..r.below(8) {
            let a = MAKERS + r.below(TAKERS as u64) as u32;
            let buy = r.below(2) == 0;
            let price = if buy { center * 1.01 } else { center * 0.99 };
            let side = if buy { Side::Bid } else { Side::Ask };
            inputs.push(t.place(a, side, OrderKind::Ioc, price.round() as u64, 1 + r.below(12)));
        }
        let out = t.block(inputs);

        // Settlements, in order, against the model's accrual.
        let mut ticks = Vec::new();
        for o in &out.outcomes {
            for e in &o.effects {
                match *e {
                    Effect::FundingSettled { account, amount, .. } => m.settle(account, amount),
                    Effect::Position { account, .. } => m.changed(account),
                    Effect::FundingTick { rate_ppb, index, .. } => ticks.push((rate_ppb, index)),
                    Effect::Liquidation { .. } | Effect::LiquidationDeferred { .. } | Effect::Adl { .. } => {
                        panic!("nothing should be liquidated: {e:?}")
                    }
                    _ => {}
                }
            }
        }
        let want: Vec<(i64, i128)> = m.step(&t.s, t.h * SEC).into_iter().collect();
        assert_eq!(ticks, want, "funding tick, height {}", t.h);

        // Every position's pending funding is the model's, rounded down.
        let mut pending = 0;
        let mut open = 0;
        for a in 0..MAKERS + TAKERS {
            let p = t.s.pending_funding(a, PERP);
            assert_eq!(p, m.rounded(a), "pending, account {a}, height {}", t.h);
            pending += p;
            open += u64::from(t.s.position(a, PERP).0 != 0);
        }
        // Conservation: the pool holds exactly what was settled into it
        // (no fees here), and with what's pending, a non-negative residue
        // of at most a unit per settlement or open position.
        let pool = t.s.balance(PROTOCOL_ACCOUNT, USDC).free as i128 + t.s.cash(PROTOCOL_ACCOUNT);
        assert_eq!(pool, -m.settled, "pool, height {}", t.h);
        let residue = pool - pending;
        assert!(
            (0..=(m.settlements + open) as i128).contains(&residue),
            "residue {residue}, height {}",
            t.h
        );
        t.s.audit(&t.supply);
    }
    *m.stats.entry("settlements").or_default() = m.settlements;
    println!("{:?}", m.stats);
    for k in ["tick", "tick at the cap", "settlements", "interval rolled over stale"] {
        assert!(m.stats.get(k).copied().unwrap_or(0) > 5, "too few: {k}");
    }

    // Replay from scratch, and from a snapshot restored halfway.
    let mid = t.h / 2;
    let mut fresh = State::new();
    let mut committer: Committer = Committer::new(blinding());
    let mut image = Image::new();
    for (i, (block, out, root)) in t.log.iter().enumerate() {
        assert_eq!(&fresh.apply(block).unwrap(), out, "replay, height {}", block.height);
        assert_eq!(committer.commit(block.height, &out.changes).state_root, *root);
        image.apply(block.height, &out.changes);
        if block.height == mid {
            let r = restore(blinding(), &image.to_state_image(), root, 2).unwrap();
            let (mut state, mut c) = (r.state, r.committer);
            for (block, out, root) in &t.log[i + 1..] {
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
}
