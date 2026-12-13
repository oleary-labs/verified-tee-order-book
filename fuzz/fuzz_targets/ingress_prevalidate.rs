//! Arbitrary transactions never panic pre-validation, and every transaction
//! gets exactly one input, whatever the thread count.
#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crypto::envelope::EpochSecret;
use crypto::sig::Keypair;
use ingress::{KeyContext, Pinned, prevalidate};
use libfuzzer_sys::fuzz_target;
use state::{Input, InputBlock, State};
use types::account::RegisterAccount;
use types::tx::Tx;

struct Fixture {
    state: State,
    epochs: BTreeMap<u16, EpochSecret>,
    pinned: Pinned,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut state = State::new();
        let inputs = (0..4u8).map(|i| Input::RegisterAccount(RegisterAccount { pubkey: Keypair::from_seed([i + 1; 32]).public(), possession: [0; 64] })).collect();
        state.apply(&InputBlock { height: 1, time_ns: 0, inputs }).unwrap();
        let epochs = [(1u16, EpochSecret::derive(1, &[5; 32]))].into_iter().collect();
        let k = Keypair::from_seed([9; 32]).public();
        let pinned = Pinned { admin: Some(k), attestors: vec![k, k], quorum: 1, oracles: vec![k] };
        Fixture { state, epochs, pinned }
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(txs) = borsh::from_slice::<Vec<Tx>>(data) else { return };
    let f = fixture();
    let ctx = KeyContext { chain: [1; 32], height: 2, time_ns: 0, epochs: &f.epochs, custody: None, pinned: &f.pinned, keys: &f.state };
    let one = prevalidate(&ctx, &txs, 1);
    assert_eq!(one.len(), txs.len());
    assert_eq!(prevalidate(&ctx, &txs, 3), one);
});
