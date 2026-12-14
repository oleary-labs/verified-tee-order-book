//! Gate (chunk 1): round trips and canonical decoding, over randomly
//! generated values and mutated encodings.

use detrand::Rng;
use types::account::{AccountOp, AccountOpBody, RegisterAccount};
use types::batch::{Batch, BatchBody, BatchHeader, Receipt, data_root};
use types::block::{Block, CommitCertificate, FinalizedBlock};
use types::canonical::{Canonical, Error, decode, encode, pad, unpad};
use types::commitment::{BlockCommitment, SignedCommitment};
use types::envelope::*;
use types::order::*;
use types::samples;
use types::system::*;
use types::tx::Tx;

fn arr<const N: usize>(r: &mut Rng) -> [u8; N] {
    std::array::from_fn(|_| r.next_u64() as u8)
}

fn side_kind(r: &mut Rng) -> SideKind {
    loop {
        if let Some(sk) = SideKind::from_byte(r.below(64) as u8) {
            return sk;
        }
    }
}

fn body(r: &mut Rng) -> OrderBody {
    match r.below(3) {
        0 => OrderBody::Place {
            market: r.next_u64() as u16,
            side_kind: side_kind(r),
            price_ticks: r.next_u64(),
            qty_lots: r.next_u64(),
        },
        1 => OrderBody::Cancel {
            target: if r.below(2) == 0 {
                OrderId::Nonce(r.next_u64())
            } else {
                OrderId::Channel {
                    channel: r.next_u64() as u32,
                    seq: r.next_u64() as u32,
                }
            },
        },
        _ => OrderBody::CancelAll {
            market: r.next_u64() as u16,
        },
    }
}

fn signed_order(r: &mut Rng) -> SignedOrder {
    let order = Order {
        account: r.next_u64() as u32,
        nonce: r.next_u64(),
        expiry_height: r.next_u64() as u32,
        body: body(r),
    };
    SignedOrder { order, sig: arr(r) }
}

fn channel_order(r: &mut Rng) -> ChannelOrder {
    ChannelOrder {
        expiry_height: r.next_u64() as u32,
        body: body(r),
        sig: arr(r),
    }
}

fn account_op(r: &mut Rng) -> AccountOp {
    let body = match r.below(8) {
        0 => AccountOpBody::OpenChannel {
            ingress_pk: arr(r),
            expires_at: r.next_u64() as u32,
        },
        1 => AccountOpBody::CloseChannel {
            channel: r.next_u64() as u32,
        },
        2 => AccountOpBody::RotateKey {
            new_pubkey: arr(r),
            possession: arr(r),
        },
        3 => AccountOpBody::Withdraw {
            asset: r.next_u64() as u16,
            amount: r.next_u64(),
            destination: arr(r),
        },
        4 => AccountOpBody::PlaceTrigger(types::account::TriggerOrder {
            market: r.next_u64() as u16,
            direction: if r.below(2) == 0 {
                types::account::TriggerDirection::Above
            } else {
                types::account::TriggerDirection::Below
            },
            trigger_ticks: r.next_u64(),
            side_kind: side_kind(r),
            limit_ticks: r.next_u64(),
            qty_lots: r.next_u64(),
        }),
        5 => AccountOpBody::CancelTrigger { trigger: r.next_u64() },
        6 => AccountOpBody::PlaceTwap(types::account::TwapOrder {
            market: r.next_u64() as u16,
            side_kind: side_kind(r),
            limit_ticks: r.next_u64(),
            total_lots: r.next_u64(),
            slices: r.next_u64() as u16,
            interval_blocks: r.next_u64() as u16,
        }),
        _ => AccountOpBody::CancelTwap { twap: r.next_u64() },
    };
    AccountOp {
        account: r.next_u64() as u32,
        nonce: r.next_u64(),
        body,
        sig: arr(r),
    }
}

fn sorted_indices(r: &mut Rng, max: u64) -> Vec<u16> {
    let mut v: Vec<u16> = (0..r.below(max)).map(|_| r.below(1000) as u16).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn tx(r: &mut Rng) -> Tx {
    match r.below(8) {
        0 => Tx::Order(Envelope {
            key_epoch: r.next_u64() as u16,
            enc: arr(r),
            ciphertext: arr(r),
        }),
        1 => Tx::ChannelOrder(ChannelEnvelope {
            channel: r.next_u64() as u32,
            seq: r.next_u64() as u32,
            ciphertext: arr(r),
        }),
        2 => Tx::AccountOp(AccountOpEnvelope {
            key_epoch: r.next_u64() as u16,
            enc: arr(r),
            ciphertext: arr(r),
        }),
        3 => Tx::RegisterAccount(RegisterAccount {
            pubkey: arr(r),
            possession: arr(r),
        }),
        4 => Tx::Deposit(Deposit {
            account: r.next_u64() as u32,
            asset: r.next_u64() as u16,
            amount: r.next_u64(),
            deposit_id: r.next_u64(),
            attestations: sorted_indices(r, 5)
                .into_iter()
                .map(|attestor| Attestation { attestor, sig: arr(r) })
                .collect(),
        }),
        5 => Tx::Admin(if r.below(2) == 0 {
            samples::admin_market()
        } else {
            samples::admin_channel_policy()
        }),
        6 => Tx::OracleUpdate(OracleUpdate {
            oracle: r.next_u64() as u16,
            market: r.next_u64() as u16,
            price_ticks: r.next_u64(),
            publish_time_ns: r.next_u64(),
            sig: arr(r),
        }),
        _ => Tx::NotarySetChange(NotarySetChange {
            notaries: (0..r.range(1, 6))
                .map(|_| NotaryInfo {
                    pubkey: arr(r),
                    power: r.range(1, u64::MAX),
                })
                .collect(),
        }),
    }
}

fn batch(r: &mut Rng) -> Batch {
    let txs: Vec<Tx> = (0..r.below(20)).map(|_| tx(r)).collect();
    let body = BatchBody {
        producer: r.next_u64() as u16,
        seq: r.next_u64(),
        prev: arr(r),
        data_root: data_root(&txs),
        count: txs.len() as u32,
    };
    Batch {
        header: BatchHeader { body, sig: arr(r) },
        txs,
    }
}

fn finalized(r: &mut Rng) -> FinalizedBlock {
    let block = Block {
        height: r.next_u64(),
        prev_hash: arr(r),
        time_ns: r.next_u64(),
        notary_set_hash: arr(r),
        batches: (0..r.below(5))
            .map(|_| types::block::BatchRef::of(&batch(r).header))
            .collect(),
    };
    let sigs = sorted_indices(r, 8).into_iter().map(|i| (i, arr(r))).collect();
    let cert = CommitCertificate {
        height: block.height,
        round: r.next_u64() as u32,
        block_hash: block.hash(),
        sigs,
    };
    FinalizedBlock { block, cert }
}

/// `decode(encode(x)) == x`, and mutated encodings either fail or re-encode
/// to exactly the mutated bytes.
fn check<T: Canonical + PartialEq + std::fmt::Debug>(r: &mut Rng, v: T) {
    let bytes = encode(&v);
    assert_eq!(decode::<T>(&bytes).unwrap(), v);
    for _ in 0..4 {
        let mut m = bytes.clone();
        match r.below(3) {
            0 if !m.is_empty() => {
                let bit = r.below(m.len() as u64 * 8);
                m[(bit / 8) as usize] ^= 1 << (bit % 8);
            }
            1 => m.truncate(r.below(m.len() as u64 + 1) as usize),
            _ => m.push(r.next_u64() as u8),
        }
        if let Ok(d) = decode::<T>(&m) {
            assert_eq!(encode(&d), m, "accepted a non-canonical encoding");
        }
    }
}

#[test]
fn random_values_round_trip_canonically() {
    let mut r = Rng::new(11);
    for _ in 0..3_000 {
        let v = signed_order(&mut r);
        check(&mut r, v);
        let v = channel_order(&mut r);
        check(&mut r, v);
        let v = account_op(&mut r);
        check(&mut r, v);
        let v = tx(&mut r);
        check(&mut r, v);
    }
    for _ in 0..300 {
        let v = batch(&mut r);
        v.check_data().unwrap();
        check(&mut r, v);
        let v = finalized(&mut r);
        check(&mut r, v);
    }
    let c = samples::signed_commitment();
    check::<SignedCommitment>(&mut r, c);
    check::<BlockCommitment>(&mut r, c.commitment);
}

#[test]
fn padded_plaintexts_round_trip_and_reject_bad_padding() {
    let mut r = Rng::new(12);
    for _ in 0..3_000 {
        let o = signed_order(&mut r);
        let p = pad_signed_order(&o).unwrap();
        assert_eq!(unpad_signed_order(&p).unwrap(), o);
        let len = encode(&o).len();
        if len < SIGNED_ORDER_SIZE {
            let mut bad = p;
            bad[r.range(len as u64, SIGNED_ORDER_SIZE as u64 - 1) as usize] = 1;
            assert_eq!(unpad_signed_order(&bad), Err(Error::NonCanonical("non-zero padding")));
        }
        let c = channel_order(&mut r);
        assert_eq!(unpad_channel_order(&pad_channel_order(&c).unwrap()).unwrap(), c);
        let a = account_op(&mut r);
        assert_eq!(unpad_account_op(&pad_account_op(&a).unwrap()).unwrap(), a);
    }
    let too_big: Result<[u8; 10], _> = pad(&samples::signed_order());
    assert!(matches!(too_big, Err(Error::TooLarge { .. })));
    let _ = unpad::<SignedOrder>(&[0u8; 3]).unwrap_err();
}

#[test]
fn side_kind_rejects_reserved_bits() {
    for b in 0..=255u8 {
        let ok = SideKind::from_byte(b).is_some();
        // Bit 5 is reduce-only; bits 6 and 7 are reserved.
        assert_eq!(ok, b < 64 && (b >> 3) & 3 != 3, "byte {b:#04x}");
        if let Some(sk) = SideKind::from_byte(b) {
            let plain = SideKind::new(sk.side(), sk.kind(), sk.stp());
            assert_eq!(if b & 0x20 != 0 { plain.reduce_only() } else { plain }, sk);
            assert_eq!(sk.is_reduce_only(), b & 0x20 != 0);
        }
    }
    let mut bytes = encode(&samples::signed_order());
    // Place body: account(4) nonce(8) expiry(4) tag(1) market(2), then side_kind.
    bytes[19] = 0x40;
    assert!(decode::<SignedOrder>(&bytes).is_err());
}

#[test]
fn canonical_ordering_rules() {
    let mut fb = samples::finalized_block();
    fb.cert.sigs.swap(0, 1);
    assert!(matches!(
        decode::<FinalizedBlock>(&encode(&fb)),
        Err(Error::NonCanonical(_))
    ));
    let mut fb = samples::finalized_block();
    fb.cert.sigs[1].0 = fb.cert.sigs[0].0;
    assert!(decode::<FinalizedBlock>(&encode(&fb)).is_err());
    let mut fb = samples::finalized_block();
    fb.cert.block_hash[0] ^= 1;
    assert!(
        decode::<FinalizedBlock>(&encode(&fb)).is_err(),
        "certificate for a different block"
    );

    let mut d = samples::deposit();
    d.attestations.reverse();
    assert!(decode::<Tx>(&encode(&Tx::Deposit(d))).is_err());

    let mut n = samples::notary_set();
    n.notaries[1].pubkey = n.notaries[0].pubkey;
    assert!(decode::<Tx>(&encode(&Tx::NotarySetChange(n))).is_err());
    let n = NotarySetChange { notaries: vec![] };
    assert!(decode::<Tx>(&encode(&Tx::NotarySetChange(n))).is_err());
}

#[test]
fn receipts_prove_inclusion() {
    let b = samples::batch();
    for (i, t) in b.txs.iter().enumerate() {
        let receipt: Receipt = b.receipt(i as u32);
        assert!(receipt.proves(t));
        let other = &b.txs[(i + 1) % b.txs.len()];
        assert!(!receipt.proves(other));
        assert_eq!(decode::<Receipt>(&encode(&receipt)).unwrap(), receipt);
    }
    let mut bad = samples::batch();
    bad.txs.pop();
    assert!(bad.check_data().is_err());
}

#[test]
fn signing_messages_are_domain_separated() {
    let chain = samples::CHAIN;
    let o = samples::order();
    let m1 = o.signing_message(&chain);
    let c = samples::channel_order();
    let m2 = c.signing_message(&chain, 1, 2);
    assert_ne!(m1[..20], m2[..20]);
    assert_ne!(o.signing_message(&[0u8; 32]), m1, "chain ID is bound");
    assert_ne!(c.signing_message(&chain, 1, 3), m2, "channel header is bound");
    let a = samples::account_op_open();
    assert_ne!(
        a.signing_message(&chain, 3, &[1; 65]),
        a.signing_message(&chain, 3, &[2; 65]),
        "enc is bound"
    );
    assert!(samples::account_op_rotate().rotate_possession_message(&chain).is_some());
}
