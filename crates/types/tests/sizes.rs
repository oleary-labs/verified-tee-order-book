//! Gate (chunk 1): wire sizes match the design doc. If a change grows the
//! wire format, this fails instead of the doc going stale.

use types::envelope::*;
use types::order::{OrderBody, OrderId};
use types::tx::Tx;
use types::{encode, samples};

#[test]
fn envelope_sizes_match_the_design() {
    // A 65-byte P-256 encapsulated key (chunk 13: threshold epoch keys).
    assert_eq!(encode(&samples::envelope()).len(), 183);
    assert_eq!(
        encode(&Tx::Order(samples::envelope())).len(),
        184,
        "per-order HPKE, in a block"
    );
    assert_eq!(encode(&samples::channel_envelope()).len(), 112);
    assert_eq!(
        encode(&Tx::ChannelOrder(samples::channel_envelope())).len(),
        113,
        "order channel, in a block"
    );
    assert_eq!(encode(&samples::account_op_envelope()).len(), 259);
}

#[test]
fn plaintexts_fit_their_padded_sizes() {
    // The largest order exactly fills its slot.
    assert_eq!(encode(&samples::signed_order()).len(), SIGNED_ORDER_SIZE);
    assert_eq!(encode(&samples::channel_order()).len(), CHANNEL_ORDER_SIZE);
    assert!(encode(&samples::account_op_rotate()).len() <= ACCOUNT_OP_SIZE);
    assert_eq!(
        encode(&samples::account_op_rotate()).len(),
        173,
        "RotateKey is the largest account op"
    );
    assert!(encode(&samples::account_op_open()).len() <= ACCOUNT_OP_SIZE);
}

#[test]
fn order_bodies_and_ids() {
    assert_eq!(
        borsh::to_vec(&samples::place()).unwrap().len(),
        20,
        "Place is the largest body"
    );
    let cancel = OrderBody::Cancel {
        target: OrderId::Channel { channel: 1, seq: 2 },
    };
    assert_eq!(borsh::to_vec(&cancel).unwrap().len(), 10);
    assert_eq!(borsh::to_vec(&samples::order()).unwrap().len(), 36);
}

#[test]
fn batch_header_size() {
    assert_eq!(encode(&samples::batch().header).len(), 142);
    let block = samples::block();
    let per_batch = (encode(&block).len()
        - encode(&types::block::Block {
            batches: vec![],
            ..block.clone()
        })
        .len())
        / block.batches.len();
    assert_eq!(per_batch, 42, "a block carries 42 bytes per referenced batch");
}
