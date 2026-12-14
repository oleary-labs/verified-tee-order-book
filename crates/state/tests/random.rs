//! Gate (chunk 3): arbitrary well-formed blocks never panic `apply`, and the
//! accounting invariants hold after every block.

mod common;

use std::collections::BTreeMap;

use common::input;
use detrand::Rng;
use state::{Input, InputBlock, State, Status};

#[test]
fn random_blocks_never_panic_and_conserve() {
    let mut r = Rng::new(17);
    let mut s = State::new();
    let mut supply: BTreeMap<u16, i128> = BTreeMap::new();
    let mut admin_seq = 0u64;
    let mut accounts = 0u32;
    let mut accepted = 0usize;
    let mut total = 0usize;
    let mut perp_fills = 0usize;
    let mut liquidation = BTreeMap::<&str, usize>::new();
    for h in 1..=1_500u64 {
        let n = r.below(60) as usize;
        let inputs: Vec<Input> = (0..n)
            .map(|_| input(&mut r, h, &mut admin_seq, &mut accounts))
            .collect();
        let out = s
            .apply(&InputBlock {
                height: h,
                time_ns: 0,
                inputs: inputs.clone(),
            })
            .unwrap();
        accounts = s.account_count() as u32;
        for rec in out.outcomes.iter().filter(|o| o.index == state::BLOCK_LEVEL) {
            for e in &rec.effects {
                let k = match e {
                    state::Effect::Liquidation { .. } => "closing orders",
                    state::Effect::LiquidationDeferred { .. } => "deferrals",
                    state::Effect::Adl { .. } => "deleveragings",
                    state::Effect::CollateralSeized { .. } => "collateral takeovers",
                    state::Effect::InsurancePayout { .. } => "payouts",
                    _ => continue,
                };
                *liquidation.entry(k).or_default() += 1;
            }
        }
        // Track supply and admin sequence from what was actually accepted.
        for rec in out.outcomes.iter().filter(|o| o.index != state::BLOCK_LEVEL) {
            total += 1;
            if rec.status != Status::Accepted {
                continue;
            }
            accepted += 1;
            for e in &rec.effects {
                match *e {
                    state::Effect::Deposited { asset, amount, .. } => {
                        *supply.entry(asset).or_default() += amount as i128
                    }
                    state::Effect::Withdrawn { asset, amount, .. } => {
                        *supply.entry(asset).or_default() -= amount as i128
                    }
                    state::Effect::Position { .. } => perp_fills += 1,
                    _ => {}
                }
            }
            if let Input::Admin(a) = &inputs[rec.index as usize] {
                admin_seq = a.seq;
            }
        }
        s.audit(&supply);
    }
    println!(
        "{total} random inputs, {accepted} accepted, {} resting orders, {} channels, {perp_fills} perp fill sides, \
         liquidation {liquidation:?}",
        s.resting_orders(),
        s.open_channels()
    );
    assert!(accepted > total / 10, "too few accepted inputs to be meaningful");
    assert!(perp_fills > 100, "too few perp fills to be meaningful");
    // The liquidation pass meets these random states too (mostly deferring:
    // garbage prices leave markets stale or books empty). The model and
    // shock tests check its decisions.
    assert!(
        !liquidation.is_empty(),
        "the liquidation pass never ran into an account"
    );
}
