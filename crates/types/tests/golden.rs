//! Gate (chunk 1): golden vectors for every type. For each sample value the
//! file records its encoding and its domain hash under the active protocol
//! hash. One file per hash function, so switching the protocol hash doesn't
//! invalidate the other's vectors.
//!
//! Regenerate after an intentional format change with
//! `UPDATE_GOLDEN=1 cargo test -p types --test golden` (and again with
//! `--features blake3`).

use std::fmt::Write;

use types::hash::{Domain, HashFunction, ProtocolHash, hash_value};
use types::{encode, samples};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn vectors() -> String {
    let mut out = String::new();
    let mut add = |name: &str, bytes: Vec<u8>, domain: Domain| {
        let h = hash_value(domain, &bytes.as_slice());
        writeln!(out, "{name} {} {} {}", bytes.len(), hex(&h), hex(&bytes)).unwrap();
    };
    add("signed_order", encode(&samples::signed_order()), Domain::Order);
    add("channel_order", encode(&samples::channel_order()), Domain::ChannelOrder);
    add(
        "channel_cancel",
        encode(&samples::cancel_channel_order()),
        Domain::ChannelOrder,
    );
    add(
        "account_op_rotate",
        encode(&samples::account_op_rotate()),
        Domain::AccountOp,
    );
    add(
        "account_op_open",
        encode(&samples::account_op_open()),
        Domain::AccountOp,
    );
    for (i, tx) in samples::txs().iter().enumerate() {
        add(&format!("tx_{i}"), encode(tx), Domain::DataLeaf);
    }
    add("batch", encode(&samples::batch()), Domain::BatchHeader);
    add("finalized_block", encode(&samples::finalized_block()), Domain::Block);
    add(
        "signed_commitment",
        encode(&samples::signed_commitment()),
        Domain::Commitment,
    );
    // Derived hashes that consensus depends on.
    let b = samples::batch();
    writeln!(out, "batch_id {}", hex(&b.header.body.id())).unwrap();
    writeln!(out, "data_root {}", hex(&b.header.body.data_root)).unwrap();
    writeln!(out, "block_hash {}", hex(&samples::block().hash())).unwrap();
    writeln!(out, "commitment_hash {}", hex(&samples::commitment().hash())).unwrap();
    writeln!(out, "notary_set_hash {}", hex(&samples::notary_set().set_hash())).unwrap();
    let msg = samples::order().signing_message(&samples::CHAIN);
    writeln!(out, "order_signing_message {}", hex(&msg)).unwrap();
    out
}

#[test]
fn golden_vectors() {
    let path = format!("{}/tests/golden/{}.txt", env!("CARGO_MANIFEST_DIR"), ProtocolHash::NAME);
    let got = vectors();
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing {path}; run with UPDATE_GOLDEN=1"));
    for (g, w) in got.lines().zip(want.lines()) {
        assert_eq!(g, w, "golden mismatch in {path}");
    }
    assert_eq!(got.lines().count(), want.lines().count(), "golden file length differs");
}
