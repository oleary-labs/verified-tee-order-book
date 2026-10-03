//! Feed decoding and client application never panic: arbitrary bytes as a
//! frame, through verification, and as a market-data message applied to a
//! client at consecutive heights.
#![no_main]

use std::collections::BTreeMap;

use feed::{Frame, L2Client, Verifier};
use libfuzzer_sys::fuzz_target;
use types::market_data::MarketData;

fuzz_target!(|data: &[u8]| {
    if let Ok(f) = borsh::from_slice::<Frame>(data) {
        let v = Verifier::new([0; 32], BTreeMap::from([(f.replica, [1; 32])]));
        let _ = v.verify(&f);
    }
    // Split the input into up to three messages for heights 1..=3.
    let mut c = L2Client::new();
    for (i, chunk) in data.chunks(data.len() / 3 + 1).enumerate() {
        if let Ok(md) = types::decode::<MarketData>(chunk) {
            let _ = c.apply(i as u64 + 1, &md);
            let _ = md.hash();
        }
    }
});
