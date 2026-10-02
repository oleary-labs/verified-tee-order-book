//! Arbitrary blocks of well-formed inputs never panic `apply`, and the
//! accounting invariants hold after every block.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use state::{Effect, Input, InputBlock, State, Status};
use types::account::RegisterAccount;
use types::system::{AdminAction, AdminTx, Deposit, MarketConfig, MarketStatus};

fn genesis() -> (State, BTreeMap<u16, u128>) {
    let mut s = State::new();
    let mut inputs = vec![];
    for i in 0..4u8 {
        inputs.push(Input::RegisterAccount(RegisterAccount { pubkey: [i; 32], possession: [0; 64] }));
    }
    for m in 0..2u16 {
        inputs.push(Input::Admin(AdminTx {
            seq: m as u64 + 1,
            action: AdminAction::MarketConfig(MarketConfig {
                market: m,
                base_asset: m + 1,
                quote_asset: 0,
                tick_size: 1 + m as u64,
                lot_size: 1,
                maker_fee_bps: -1,
                taker_fee_bps: 3,
                status: MarketStatus::Active,
            }),
            sig: [0; 64],
        }));
    }
    let mut supply = BTreeMap::new();
    let mut id = 0;
    for a in 0..4u32 {
        for asset in 0..3u16 {
            id += 1;
            inputs.push(Input::Deposit(Deposit { account: a, asset, amount: 1 << 40, deposit_id: id, attestations: vec![] }));
            *supply.entry(asset).or_default() += 1u128 << 40;
        }
    }
    s.apply(&InputBlock { height: 1, time_ns: 0, inputs }).unwrap();
    (s, supply)
}

fuzz_target!(|data: &[u8]| {
    let Ok(blocks) = borsh::from_slice::<Vec<Vec<Input>>>(data) else { return };
    let (mut s, mut supply) = genesis();
    for (i, inputs) in blocks.into_iter().take(64).enumerate() {
        let out = s.apply(&InputBlock { height: i as u64 + 2, time_ns: 0, inputs }).unwrap();
        for r in out.outcomes.iter().filter(|r| r.status == Status::Accepted) {
            for e in &r.effects {
                match *e {
                    Effect::Deposited { asset, amount, .. } => *supply.entry(asset).or_default() += amount as u128,
                    Effect::Withdrawn { asset, amount, .. } => *supply.entry(asset).or_default() -= amount as u128,
                    _ => {}
                }
            }
        }
        s.audit(&supply);
    }
});
