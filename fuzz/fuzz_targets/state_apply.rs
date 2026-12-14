//! Arbitrary blocks of well-formed inputs never panic `apply`, and the
//! accounting invariants hold after every block.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use state::{Effect, Input, InputBlock, State, Status};
use types::account::RegisterAccount;
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, MarketConfig, MarketStatus, OracleConfig,
    OracleUpdate, PerpRisk, RiskTier,
};

/// Markets 0 and 1 are spot; 2 and 3 are perps settling in asset 0, which
/// is the settlement asset, with asset 1 as collateral priced by market 0.
fn config(m: u16) -> MarketConfig {
    MarketConfig {
        market: m,
        base_asset: m + 1,
        quote_asset: 0,
        tick_size: 1 + m as u64,
        lot_size: 1,
        maker_fee_bps: -1,
        taker_fee_bps: 3,
        status: MarketStatus::Active,
    }
}

/// Sources 0 and 1, either enough; a few seconds of freshness, so fuzzed
/// quotes and block times can make a market stale.
fn oracle(market: u16) -> OracleConfig {
    OracleConfig {
        market,
        sources: vec![0, 1],
        min_sources: 1,
        max_age_ns: 5_000_000_000,
        max_lag_ns: 5_000_000_000,
        future_tolerance_ns: 1_000_000_000,
        max_move_bps: 500,
        ema_blocks: 8,
    }
}

fn genesis() -> (State, BTreeMap<u16, i128>) {
    let mut s = State::new();
    let mut inputs = vec![];
    for i in 0..4u8 {
        inputs.push(Input::RegisterAccount(RegisterAccount { pubkey: [i; 32], possession: [0; 64] }));
    }
    let tiers = vec![
        RiskTier { notional_ceiling: 1 << 40, initial_bps: 500, maintenance_bps: 250 },
        RiskTier { notional_ceiling: 1 << 50, initial_bps: 1_000, maintenance_bps: 500 },
    ];
    let actions = [
        AdminAction::Collateral(CollateralConfig { asset: 0, haircut_bps: 0, price: CollateralPrice::Settlement }),
        AdminAction::MarketConfig(config(0)),
        AdminAction::MarketConfig(config(1)),
        AdminAction::Collateral(CollateralConfig { asset: 1, haircut_bps: 1_000, price: CollateralPrice::Market(0) }),
        AdminAction::PerpMarket { config: config(2), risk: PerpRisk { tiers: tiers.clone(), liquidation_fee_bps: 100 } },
        AdminAction::PerpMarket { config: config(3), risk: PerpRisk { tiers, liquidation_fee_bps: 100 } },
        AdminAction::OracleConfig(oracle(2)),
        AdminAction::OracleConfig(oracle(3)),
        // Small enough that a few triggers or TWAPs reach them.
        AdminAction::ScheduledCap(2),
        AdminAction::SpeedBump { market: 3, blocks: 2 },
    ];
    for (i, action) in actions.into_iter().enumerate() {
        inputs.push(Input::Admin(AdminTx { seq: i as u64 + 1, action, sig: [0; 64] }));
    }
    for market in 0..4u16 {
        inputs.push(Input::Oracle(OracleUpdate { oracle: 0, market, price_ticks: 100, publish_time_ns: 0, sig: [0; 64] }));
    }
    let mut supply = BTreeMap::new();
    let mut id = 0;
    for a in 0..4u32 {
        for asset in 0..3u16 {
            id += 1;
            inputs.push(Input::Deposit(Deposit { account: a, asset, amount: 1 << 40, deposit_id: id, attestations: vec![] }));
            *supply.entry(asset).or_default() += 1i128 << 40;
        }
    }
    s.apply(&InputBlock { height: 1, time_ns: 0, inputs }).unwrap();
    (s, supply)
}

fuzz_target!(|data: &[u8]| {
    let Ok(blocks) = borsh::from_slice::<Vec<Vec<Input>>>(data) else { return };
    let (mut s, mut supply) = genesis();
    for (i, inputs) in blocks.into_iter().take(64).enumerate() {
        // One second per block, so markets go stale unless fuzzed quotes keep them fresh.
        let h = i as u64 + 2;
        let out = s.apply(&InputBlock { height: h, time_ns: h * 1_000_000_000, inputs }).unwrap();
        for r in out.outcomes.iter().filter(|r| r.status == Status::Accepted) {
            for e in &r.effects {
                match *e {
                    Effect::Deposited { asset, amount, .. } => *supply.entry(asset).or_default() += amount as i128,
                    Effect::Withdrawn { asset, amount, .. } => *supply.entry(asset).or_default() -= amount as i128,
                    _ => {}
                }
            }
        }
        s.audit(&supply);
    }
});
