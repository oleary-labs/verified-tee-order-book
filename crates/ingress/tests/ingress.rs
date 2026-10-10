//! Gates (chunk 5): real crypto end to end, parallel equals serial, and
//! every crypto rejection path.

use std::collections::BTreeMap;

use adapter::inputs::{StateStage, TEST_BLINDING_KEY, genesis_inputs};
use adapter::{TEST_CHAIN, TEST_QUORUM, account_keypair, admin_keypair, attestor_keypairs, epoch_secret};
use crypto::client::{Account, OrderChannel};
use crypto::envelope::EpochSecret;
use crypto::rng::TestRng;
use crypto::sig::Keypair;
use ingress::{KeyContext, Pinned, prevalidate};
use merkle::Blinding;
use replay::blocks::{BlockRule, LogBlocks};
use state::{Code, Committer, Effect, Input, InputBlock, State, Status};
use types::account::AccountOpBody;
use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};
use types::system::{AdminAction, OracleUpdate};
use types::tx::Tx;
use workload::log::{LogReader, encode_log};
use workload::{Profile, WorkloadConfig, generate};

fn pinned() -> Pinned {
    Pinned {
        admin: Some(admin_keypair().public()),
        attestors: attestor_keypairs().iter().map(Keypair::public).collect(),
        quorum: TEST_QUORUM,
        oracles: vec![Keypair::from_seed([0x0a; 32]).public()],
    }
}

fn epochs() -> BTreeMap<u16, EpochSecret> {
    [(1, epoch_secret())].into_iter().collect()
}

fn ctx<'a>(s: &'a State, height: u64, e: &'a BTreeMap<u16, EpochSecret>, p: &'a Pinned) -> KeyContext<'a, State> {
    KeyContext {
        chain: TEST_CHAIN,
        height,
        time_ns: 0,
        epochs: e,
        custody: None,
        pinned: p,
        keys: s,
    }
}

/// Gate: with real HPKE and Ed25519, the adversarial workload produces
/// exactly the inputs the mock pre-validator produced, at every position,
/// and therefore the same state roots at every height.
#[test]
fn real_crypto_matches_the_mock_pipeline() {
    let cfg = WorkloadConfig {
        profile: Profile::Adversarial,
        seed: 3,
        duration_ns: 6_000_000_000,
        rate_per_sec: 3_000,
        markets: 4,
        accounts: 200,
    };
    let w = generate(&cfg).unwrap();
    let adapted = adapter::adapt(&w).unwrap();
    let txs = adapter::envelopes::build(&w, &adapted);
    let (e, p) = (epochs(), pinned());

    let mut mock = StateStage::new(&w).unwrap();
    let mut real = State::new();
    let mut committer: Committer = Committer::new(Blinding::new(TEST_BLINDING_KEY));
    let genesis = prevalidate(&ctx(&real, 1, &e, &p), &adapter::genesis(&w), 4);
    assert_eq!(genesis, genesis_inputs(&w), "genesis");
    let out = real
        .apply(&InputBlock {
            height: 1,
            time_ns: 0,
            inputs: genesis,
        })
        .unwrap();
    committer.commit(1, &out.changes);

    let (bytes, _) = encode_log(&w);
    let rule = BlockRule {
        interval_ns: 500_000_000,
        max_entries: 60_000,
    };
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for item in LogBlocks::new(LogReader::open(bytes.as_slice()).unwrap(), rule) {
        let (h, block) = item.unwrap();
        let block_txs: Vec<Tx> = block.entries.iter().map(|x| txs[x.index as usize].clone()).collect();
        let threads = 1 + (h as usize % 8);
        let got = prevalidate(&ctx(&real, h + 1, &e, &p), &block_txs, threads);
        let want = mock.input_block(h, &block);
        for (i, (g, wnt)) in got.iter().zip(&want.inputs).enumerate() {
            assert_eq!(
                g, wnt,
                "height {h}, entry {} (fault {:?})",
                block.entries[i].index, w.entries[block.entries[i].index as usize].fault
            );
            if let Input::Rejected(c) = g {
                *tally.entry(format!("{c:?}")).or_default() += 1;
            }
        }
        let real_out = real
            .apply(&InputBlock {
                height: h + 1,
                time_ns: block.time_ns,
                inputs: got,
            })
            .unwrap();
        let real_roots = committer.commit(h + 1, &real_out.changes);
        let mock_out = mock.state.apply(&want).unwrap();
        let mock_roots = mock.committer.commit(h + 1, &mock_out.changes);
        assert_eq!(real_roots, mock_roots, "height {h}");
    }
    println!("pre-validation rejections: {tally:?}");
    for code in ["Sig", "Decrypt", "Context"] {
        assert!(
            tally.get(code).copied().unwrap_or(0) > 50,
            "too few {code} rejections: {tally:?}"
        );
    }
}

/// Gate: the result doesn't depend on how many threads pre-validate.
#[test]
fn parallel_equals_serial() {
    let cfg = WorkloadConfig {
        profile: Profile::Adversarial,
        seed: 8,
        duration_ns: 2_000_000_000,
        rate_per_sec: 2_000,
        markets: 4,
        accounts: 100,
    };
    let w = generate(&cfg).unwrap();
    let txs = adapter::envelopes::build(&w, &adapter::adapt(&w).unwrap());
    let (e, p) = (epochs(), pinned());
    let mut s = State::new();
    s.apply(&InputBlock {
        height: 1,
        time_ns: 0,
        inputs: genesis_inputs(&w),
    })
    .unwrap();
    let c = ctx(&s, 2, &e, &p);
    let serial = prevalidate(&c, &txs, 1);
    assert_eq!(serial.len(), txs.len());
    for threads in [2, 8, 32] {
        assert_eq!(prevalidate(&c, &txs, threads), serial, "{threads} threads");
    }
}

/// Every crypto rejection path outside the order workload: channels,
/// account operations, registrations, deposits, admin and oracle txs.
#[test]
fn channel_and_system_paths() {
    let (e, p) = (epochs(), pinned());
    let epoch = epoch_secret().public();
    let mut rng = TestRng::new(b"paths");
    let w = generate(&WorkloadConfig {
        profile: Profile::Mixed,
        seed: 1,
        duration_ns: 1_000_000_000,
        rate_per_sec: 10,
        markets: 2,
        accounts: 10,
    })
    .unwrap();
    let mut s = State::new();
    let mut h = 1;
    let run = |s: &mut State, h: &mut u64, txs: Vec<Tx>| -> (Vec<Input>, Vec<Status>, Vec<Vec<Effect>>) {
        let inputs = prevalidate(&ctx(s, *h, &e, &p), &txs, 2);
        let out = s
            .apply(&InputBlock {
                height: *h,
                time_ns: 0,
                inputs: inputs.clone(),
            })
            .unwrap();
        *h += 1;
        let recs: Vec<_> = out
            .outcomes
            .into_iter()
            .filter(|o| o.index != state::BLOCK_LEVEL)
            .collect();
        (
            inputs,
            recs.iter().map(|r| r.status).collect(),
            recs.into_iter().map(|r| r.effects).collect(),
        )
    };
    let (_, st, _) = run(&mut s, &mut h, adapter::genesis(&w));
    assert!(st.iter().all(|x| *x == Status::Accepted));

    // Open a channel; the TD derives the same key the client did.
    let mut alice = Account::new(0, account_keypair(0));
    let (open, client_key) = alice.account_op(
        &TEST_CHAIN,
        &epoch,
        AccountOpBody::OpenChannel {
            ingress_pk: [1; 32],
            expires_at: 1_000,
        },
        None,
        &mut rng,
    );
    let (inputs, st, fx) = run(&mut s, &mut h, vec![open]);
    assert_eq!(st, [Status::Accepted]);
    let Input::AccountOp {
        channel_key: Some(td_key),
        ..
    } = inputs[0]
    else {
        panic!("{:?}", inputs[0])
    };
    assert_eq!(td_key, client_key);
    let Effect::ChannelOpened { channel, .. } = fx[0][0] else {
        panic!()
    };

    let place = OrderBody::Place {
        market: 0,
        side_kind: SideKind::new(Side::Bid, OrderKind::Limit, Stp::CancelTaker),
        price_ticks: 100,
        qty_lots: 1,
    };
    let mut ch = OrderChannel::new(channel, client_key);
    let good = ch.order(&TEST_CHAIN, &alice.key, u32::MAX, place);
    let Tx::ChannelOrder(mut corrupt) = ch.order(&TEST_CHAIN, &alice.key, u32::MAX, place) else {
        panic!()
    };
    corrupt.ciphertext[3] ^= 1;
    let wrong_signer = ch.order(&TEST_CHAIN, &account_keypair(5), u32::MAX, place);
    let mut stranger = OrderChannel::new(channel + 100, client_key);
    let unknown = stranger.order(&TEST_CHAIN, &alice.key, u32::MAX, place);
    let (_, st, _) = run(
        &mut s,
        &mut h,
        vec![good.clone(), Tx::ChannelOrder(corrupt), wrong_signer, unknown, good],
    );
    assert_eq!(
        st,
        [
            Status::Accepted,
            Status::Rejected(Code::Decrypt),
            Status::Rejected(Code::Sig),
            Status::Rejected(Code::Channel),
            Status::Rejected(Code::Nonce)
        ]
    );

    // Rotation: the new key must prove possession.
    let new_key = Keypair::from_seed([0x33; 32]);
    let liar = Keypair::from_seed([0x44; 32]);
    let (bad_rot, _) = alice.account_op(
        &TEST_CHAIN,
        &epoch,
        AccountOpBody::RotateKey {
            new_pubkey: new_key.public(),
            possession: [0; 64],
        },
        Some(&liar),
        &mut rng,
    );
    let (rot, _) = alice.account_op(
        &TEST_CHAIN,
        &epoch,
        AccountOpBody::RotateKey {
            new_pubkey: new_key.public(),
            possession: [0; 64],
        },
        Some(&new_key),
        &mut rng,
    );
    let (_, st, _) = run(&mut s, &mut h, vec![bad_rot, rot]);
    assert_eq!(st, [Status::Rejected(Code::Sig), Status::Accepted]);
    assert_eq!(s.account_key(0), Some(new_key.public()));

    // System transactions.
    let attestors = attestor_keypairs();
    let one = crypto::client::deposit(&TEST_CHAIN, &[(0, &attestors[0])], 1, 0, 5, 9_001);
    let forged = crypto::client::deposit(&TEST_CHAIN, &[(0, &attestors[0]), (1, &liar)], 1, 0, 5, 9_002);
    let good_dep = crypto::client::deposit(&TEST_CHAIN, &[(1, &attestors[1]), (2, &attestors[2])], 1, 0, 5, 9_003);
    let bad_admin = crypto::client::admin(
        &TEST_CHAIN,
        &liar,
        99,
        AdminAction::ChannelPolicy(adapter::DEFAULT_CHANNEL_POLICY),
    );
    let Tx::RegisterAccount(mut bad_reg) = crypto::client::register(&TEST_CHAIN, &liar) else {
        panic!()
    };
    bad_reg.pubkey = new_key.public();
    let oracle = Tx::OracleUpdate(OracleUpdate {
        oracle: 7,
        market: 0,
        price_ticks: 1,
        publish_time_ns: 0,
        sig: [0; 64],
    });
    let (_, st, _) = run(
        &mut s,
        &mut h,
        vec![one, forged, good_dep, bad_admin, Tx::RegisterAccount(bad_reg), oracle],
    );
    assert_eq!(
        st,
        [
            Status::Rejected(Code::Sig),
            Status::Rejected(Code::Sig),
            Status::Accepted,
            Status::Rejected(Code::Sig),
            Status::Rejected(Code::Sig),
            Status::Rejected(Code::Context)
        ]
    );
}
