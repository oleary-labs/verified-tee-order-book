//! Arbitrary bytes never panic any decoder, and anything accepted re-encodes
//! to exactly the input (including padded plaintexts).
#![no_main]

use libfuzzer_sys::fuzz_target;
use types::envelope::*;
use types::{Canonical, decode, encode};

fn roundtrip<T: Canonical>(data: &[u8]) {
    if let Ok(v) = decode::<T>(data) {
        assert_eq!(encode(&v), data);
    }
}

fuzz_target!(|data: &[u8]| {
    roundtrip::<types::tx::Tx>(data);
    roundtrip::<types::batch::Batch>(data);
    roundtrip::<types::batch::Receipt>(data);
    roundtrip::<types::block::FinalizedBlock>(data);
    roundtrip::<types::commitment::SignedCommitment>(data);
    roundtrip::<types::order::SignedOrder>(data);
    roundtrip::<types::account::AccountOp>(data);
    if let Ok(b) = <&[u8; SIGNED_ORDER_SIZE]>::try_from(data) {
        if let Ok(o) = unpad_signed_order(b) {
            assert_eq!(&pad_signed_order(&o).unwrap(), b);
        }
    }
    if let Ok(b) = <&[u8; CHANNEL_ORDER_SIZE]>::try_from(data) {
        if let Ok(o) = unpad_channel_order(b) {
            assert_eq!(&pad_channel_order(&o).unwrap(), b);
        }
    }
    if let Ok(b) = <&[u8; ACCOUNT_OP_SIZE]>::try_from(data) {
        if let Ok(o) = unpad_account_op(b) {
            assert_eq!(&pad_account_op(&o).unwrap(), b);
        }
    }
});
