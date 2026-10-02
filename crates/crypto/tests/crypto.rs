//! Gates (chunk 5): published test vectors, ZIP-215 edge cases with batch
//! and single verification agreeing, and envelope round trips.

use crypto::channel;
use crypto::client::{Account, OrderChannel};
use crypto::envelope::{EpochSecret, OpenError, open_account_op, open_order};
use crypto::rng::{FixedRng, TestRng};
use crypto::sig::{Batch, Keypair, verify};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use types::account::AccountOpBody;
use types::order::{OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::tx::Tx;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// RFC 9180, Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
/// ChaCha20Poly1305, base mode. The exact suite envelopes use.
#[test]
fn rfc9180_a21_vector() {
    let info = h("4f6465206f6e2061204772656369616e2055726e");
    let (sk_r, pk_r) =
        X25519HkdfSha256::derive_keypair(&h("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df"));
    assert_eq!(
        pk_r.to_bytes().to_vec(),
        h("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
    );
    assert_eq!(
        sk_r.to_bytes().to_vec(),
        h("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
    );

    // Sender, with the vector's ephemeral keying material.
    let mut rng = FixedRng(h("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b"));
    let (enc, mut sender) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk_r,
        &info,
        &mut rng,
    )
    .unwrap();
    assert_eq!(
        enc.to_bytes().to_vec(),
        h("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
    );
    let pt = h("4265617574792069732074727574682c20747275746820626561757479");
    let cts = [
        (
            "436f756e742d30",
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        ),
        (
            "436f756e742d31",
            "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
        ),
        (
            "436f756e742d32",
            "71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b",
        ),
    ];
    for (aad, ct) in cts {
        assert_eq!(sender.seal(&pt, &h(aad)).unwrap(), h(ct));
    }
    // Sequence number 3 isn't published; 4 is.
    sender.seal(&pt, b"skip").unwrap();
    assert_eq!(
        sender.seal(&pt, &h("436f756e742d34")).unwrap(),
        h("63357a2aa291f5a4e5f27db6baa2af8cf77427c7c1a909e0b37214dd47db122bb153495ff0b02e9e54a50dbe16")
    );

    // Receiver.
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&h(
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    ))
    .unwrap();
    let mut receiver =
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(&OpModeR::Base, &sk_r, &enc, &info)
            .unwrap();
    assert_eq!(receiver.open(&h(cts[0].1), &h(cts[0].0)).unwrap(), pt);
    for (ctx, want) in [
        ("", "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e"),
        ("00", "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69"),
        (
            "54657374436f6e74657874",
            "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53",
        ),
    ] {
        let mut out = [0u8; 32];
        receiver.export(&h(ctx), &mut out).unwrap();
        assert_eq!(out.to_vec(), h(want), "export {ctx:?}");
    }
}

/// ZIP-215 edge cases. Every check runs through single and batch
/// verification, which must agree.
#[test]
fn zip215_edge_cases_and_batch_agreement() {
    let identity = h("0100000000000000000000000000000000000000000000000000000000000000");
    // y = p + 1: a non-canonical encoding of the identity. ZIP-215 accepts
    // it (a strict verifier would not), so every replica must as well.
    let noncanonical_identity = h("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    let zero_s = [0u8; 32];
    // s = the group order l: non-canonical, must be rejected.
    let l = h("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let sig = |r: &[u8], s: &[u8]| -> [u8; 64] { [r, s].concat().try_into().unwrap() };
    let pk = |b: &[u8]| -> [u8; 32] { b.try_into().unwrap() };
    let cases: Vec<([u8; 32], [u8; 64], bool, &str)> = vec![
        (
            pk(&identity),
            sig(&identity, &zero_s),
            true,
            "small-order key, identity R, s = 0",
        ),
        (
            pk(&noncanonical_identity),
            sig(&identity, &zero_s),
            true,
            "non-canonical key encoding",
        ),
        (
            pk(&identity),
            sig(&noncanonical_identity, &zero_s),
            true,
            "non-canonical R encoding",
        ),
        (pk(&identity), sig(&identity, &l), false, "non-canonical s"),
    ];
    for msg in [&b""[..], b"vtob", &[0xffu8; 100]] {
        let mut batch = Batch::new();
        for (k, s, want, what) in &cases {
            assert_eq!(verify(k, msg, s), *want, "single: {what}");
            batch.push(k, msg, s);
        }
        assert_eq!(batch.verify(), cases.iter().map(|c| c.2).collect::<Vec<_>>(), "batch");
    }
}

#[test]
fn batch_matches_single_on_mixed_signatures() {
    let mut r = TestRng::new(b"batch");
    use hpke::rand_core::Rng;
    let keys: Vec<Keypair> = (0..20).map(|i| Keypair::from_seed([i as u8 + 1; 32])).collect();
    for round in 0..50 {
        let mut batch = Batch::new();
        let mut want = vec![];
        for i in 0..64 {
            let k = &keys[(r.next_u32() % 20) as usize];
            let msg = format!("{round}/{i}").into_bytes();
            let mut s = k.sign(&msg);
            let mut p = k.public();
            match r.next_u32() % 10 {
                0 => s[(r.next_u32() % 64) as usize] ^= 1 << (r.next_u32() % 8),
                1 => p[(r.next_u32() % 32) as usize] ^= 1 << (r.next_u32() % 8),
                _ => {}
            }
            want.push(verify(&p, &msg, &s));
            batch.push(&p, &msg, &s);
        }
        assert_eq!(batch.verify(), want, "round {round}");
    }
}

fn place() -> OrderBody {
    OrderBody::Place {
        market: 3,
        side_kind: SideKind::new(Side::Bid, OrderKind::Limit, Stp::CancelTaker),
        price_ticks: 100,
        qty_lots: 7,
    }
}

#[test]
fn order_envelope_round_trip_and_tampering() {
    let chain = [1u8; 32];
    let epoch = EpochSecret::derive(4, &[9; 32]);
    let mut acct = Account::new(12, Keypair::from_seed([5; 32]));
    let mut rng = TestRng::new(b"orders");
    let Tx::Order(env) = acct.order(&chain, &epoch.public(), 99, place(), &mut rng) else {
        panic!()
    };
    let so = open_order(&chain, &epoch, &env).unwrap();
    assert_eq!((so.order.account, so.order.nonce, so.order.body), (12, 1, place()));
    assert!(verify(&acct.key.public(), &so.order.signing_message(&chain), &so.sig));

    let other_epoch = EpochSecret::derive(4, &[8; 32]);
    assert_eq!(open_order(&chain, &other_epoch, &env), Err(OpenError::Decrypt));
    assert_eq!(
        open_order(&[2; 32], &epoch, &env),
        Err(OpenError::Decrypt),
        "chain ID is bound"
    );
    let mut bad = env;
    bad.ciphertext[17] ^= 1;
    assert_eq!(open_order(&chain, &epoch, &bad), Err(OpenError::Decrypt));
    let mut bad = env;
    bad.key_epoch = 5;
    assert_eq!(
        open_order(&chain, &epoch, &bad),
        Err(OpenError::Decrypt),
        "header is authenticated"
    );
    let mut bad = env;
    bad.enc[0] ^= 1;
    assert_eq!(open_order(&chain, &epoch, &bad), Err(OpenError::Decrypt));
    // Reproducible with the same seed; fresh otherwise.
    let mut a2 = Account::new(12, Keypair::from_seed([5; 32]));
    let Tx::Order(again) = a2.order(&chain, &epoch.public(), 99, place(), &mut TestRng::new(b"orders")) else {
        panic!()
    };
    assert_eq!(again, env);
    let Tx::Order(fresh) = a2.order(&chain, &epoch.public(), 99, place(), &mut TestRng::new(b"other")) else {
        panic!()
    };
    assert_ne!(fresh.enc, env.enc);
}

#[test]
fn account_op_and_order_channel() {
    let chain = [1u8; 32];
    let epoch = EpochSecret::derive(1, &[3; 32]);
    let mut acct = Account::new(7, Keypair::from_seed([6; 32]));
    let mut rng = TestRng::new(b"ops");
    let body = AccountOpBody::OpenChannel {
        ingress_pk: [4; 32],
        expires_at: 1_000,
    };
    let (tx, client_key) = acct.account_op(&chain, &epoch.public(), body, None, &mut rng);
    let Tx::AccountOp(env) = tx else { panic!() };
    let (op, td_key) = open_account_op(&chain, &epoch, &env).unwrap();
    assert_eq!(td_key, client_key, "client and TD derive the same channel key");
    assert_eq!(op.body, body);
    assert!(verify(
        &acct.key.public(),
        &op.signing_message(&chain, env.key_epoch, &env.enc),
        &op.sig
    ));

    // Rotation: the new key proves possession.
    let new_key = Keypair::from_seed([7; 32]);
    let rot = AccountOpBody::RotateKey {
        new_pubkey: new_key.public(),
        possession: [0; 64],
    };
    let (tx, _) = acct.account_op(&chain, &epoch.public(), rot, Some(&new_key), &mut rng);
    let Tx::AccountOp(env) = tx else { panic!() };
    let (op, _) = open_account_op(&chain, &epoch, &env).unwrap();
    let AccountOpBody::RotateKey { possession, .. } = op.body else {
        panic!()
    };
    assert!(verify(
        &new_key.public(),
        &op.rotate_possession_message(&chain).unwrap(),
        &possession
    ));

    let mut ch = OrderChannel::new(42, client_key);
    let cancel = OrderBody::Cancel {
        target: OrderId::Channel { channel: 42, seq: 1 },
    };
    let Tx::ChannelOrder(e1) = ch.order(&chain, &acct.key, 50, place()) else {
        panic!()
    };
    let Tx::ChannelOrder(e2) = ch.order(&chain, &acct.key, 50, cancel) else {
        panic!()
    };
    assert_eq!((e1.seq, e2.seq), (1, 2));
    let o1 = channel::open(&td_key, &chain, &e1).unwrap();
    assert!(verify(&acct.key.public(), &o1.signing_message(&chain, 42, 1), &o1.sig));
    assert_eq!(channel::open(&td_key, &chain, &e2).unwrap().body, cancel);
    // A ciphertext can't be moved to another position or channel.
    let mut moved = e1;
    moved.seq = 3;
    assert_eq!(channel::open(&td_key, &chain, &moved), Err(OpenError::Decrypt));
    let mut moved = e1;
    moved.channel = 43;
    assert_eq!(channel::open(&td_key, &chain, &moved), Err(OpenError::Decrypt));
    assert_eq!(channel::open(&[0; 32], &chain, &e1), Err(OpenError::Decrypt));
}
