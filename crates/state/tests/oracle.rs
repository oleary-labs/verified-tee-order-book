//! Gate (perps plan, P2): sources that lie, freeze or send future-dated
//! quotes never move the index outside the honest sources' range while
//! honest sources are the fresh majority; with too few fresh sources the
//! market is stale and holds its last index.

use std::collections::BTreeMap;

use detrand::Rng;
use state::*;
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, MarketConfig, MarketStatus, OracleConfig, OracleUpdate,
    PerpRisk, RiskTier,
};

const SEC: u64 = 1_000_000_000;
const M: u16 = 1;
const HONEST: [u16; 3] = [0, 1, 2];
const ADVERSARIES: [u16; 2] = [3, 4];

fn admin(seq: u64, action: AdminAction) -> Input {
    Input::Admin(AdminTx {
        seq,
        action,
        sig: [0; 64],
    })
}

fn quote(source: u16, price_ticks: u64, publish_time_ns: u64) -> Input {
    Input::Oracle(OracleUpdate {
        oracle: source,
        market: M,
        price_ticks,
        publish_time_ns,
        sig: [0; 64],
    })
}

fn genesis() -> State {
    let mut s = State::new();
    let inputs = vec![
        admin(
            1,
            AdminAction::Collateral(CollateralConfig {
                asset: 0,
                haircut_bps: 0,
                price: CollateralPrice::Settlement,
            }),
        ),
        admin(
            2,
            AdminAction::PerpMarket {
                config: MarketConfig {
                    market: M,
                    base_asset: 1,
                    quote_asset: 0,
                    tick_size: 1,
                    lot_size: 1,
                    maker_fee_bps: 0,
                    taker_fee_bps: 0,
                    status: MarketStatus::Active,
                },
                risk: PerpRisk {
                    tiers: vec![RiskTier {
                        notional_ceiling: 1 << 60,
                        initial_bps: 1_000,
                        maintenance_bps: 500,
                    }],
                    liquidation_fee_bps: 100,
                },
            },
        ),
        admin(
            3,
            AdminAction::OracleConfig(OracleConfig {
                market: M,
                sources: vec![0, 1, 2, 3, 4],
                min_sources: 3,
                max_age_ns: 10 * SEC,
                max_lag_ns: 5 * SEC,
                future_tolerance_ns: SEC,
                max_move_bps: 0,
                ema_blocks: 4,
            }),
        ),
    ];
    let out = s
        .apply(&InputBlock {
            height: 1,
            time_ns: SEC,
            inputs,
        })
        .unwrap();
    assert!(out.outcomes.iter().all(|o| o.status == Status::Accepted));
    s
}

#[test]
fn adversarial_sources_stay_outside_the_index() {
    let mut s = genesis();
    let mut r = Rng::new(7);
    let mut truth = 1_000u64;
    let (mut held, mut stale_blocks, mut rejected) = (0, 0, 0);
    // Latest accepted quote per source: (price, publish time).
    let mut latest: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    for h in 2..=20_000u64 {
        let now = h * SEC;
        truth = (truth + r.range(0, 10)).saturating_sub(5).clamp(500, 2_000);
        let mut inputs = Vec::new();
        // Honest sources quote near the truth, usually every block.
        let quiet = h % 500 >= 480; // and every 500 blocks they go quiet for 20
        for &src in &HONEST {
            if !quiet && r.below(10) != 0 {
                let p = (truth + r.range(0, 4)).saturating_sub(2);
                inputs.push(quote(src, p, now - r.below(SEC)));
            }
        }
        // Adversaries: wild prices, frozen timestamps, or future-dated quotes.
        for &src in &ADVERSARIES {
            let input = match r.below(4) {
                0 => quote(src, truth * 50, now),
                1 => quote(src, 1, now - r.below(SEC)),
                2 => quote(src, truth * 2, now + 5 * SEC),
                _ => continue, // silent, so its last quote ages out
            };
            inputs.push(input);
        }
        let before = s.index(M);
        let out = s
            .apply(&InputBlock {
                height: h,
                time_ns: now,
                inputs: inputs.clone(),
            })
            .unwrap();
        for o in out.outcomes.iter().filter(|o| o.index != BLOCK_LEVEL) {
            match (&inputs[o.index as usize], o.status) {
                (Input::Oracle(q), Status::Accepted) => {
                    latest.insert(q.oracle, (q.price_ticks, q.publish_time_ns));
                }
                (_, Status::Rejected(Code::Invalid)) => rejected += 1,
                _ => {}
            }
        }
        // Which quotes are fresh now, by the config's age and lag limits.
        let newest = latest.values().map(|q| q.1).max().unwrap_or(0);
        let fresh = |src: &u16| {
            latest
                .get(src)
                .filter(|q| now.saturating_sub(q.1) <= 10 * SEC && newest - q.1 <= 5 * SEC)
                .map(|q| q.0)
        };
        let honest: Vec<u64> = HONEST.iter().filter_map(fresh).collect();
        let adversaries = ADVERSARIES.iter().filter_map(fresh).count();
        let index = s.index(M);
        if s.is_stale(M) {
            stale_blocks += 1;
            assert!(
                honest.len() + adversaries < 3,
                "stale with enough fresh sources (height {h})"
            );
            assert_eq!(index, before, "a stale market holds its index (height {h})");
        } else if honest.len() > adversaries {
            let index = index.unwrap();
            let (lo, hi) = (*honest.iter().min().unwrap(), *honest.iter().max().unwrap());
            assert!(
                (lo..=hi).contains(&index),
                "index {index} outside the fresh honest range {lo}..={hi} (height {h})"
            );
            held += 1;
        }
    }
    println!("{held} blocks checked against the honest range, {stale_blocks} stale, {rejected} quotes rejected");
    assert!(held > 5_000 && stale_blocks > 100 && rejected > 1_000);
}
