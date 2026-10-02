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
    let mut supply: BTreeMap<u16, u128> = BTreeMap::new();
    let mut admin_seq = 0u64;
    let mut accounts = 0u32;
    let mut accepted = 0usize;
    let mut total = 0usize;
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
                        *supply.entry(asset).or_default() += amount as u128
                    }
                    state::Effect::Withdrawn { asset, amount, .. } => {
                        *supply.entry(asset).or_default() -= amount as u128
                    }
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
        "{total} random inputs, {accepted} accepted, {} resting orders, {} channels",
        s.resting_orders(),
        s.open_channels()
    );
    assert!(accepted > total / 10, "too few accepted inputs to be meaningful");
}
