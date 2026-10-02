use std::collections::{BTreeMap, BTreeSet};

use crypto::sig::Keypair;
use lightclient::*;
use sequencer::{Config, MemLog, Producer, RateLimit};
use types::batch::Batch;
use types::block::{BatchRef, Block, CommitCertificate, FinalizedBlock, Vote};
use types::system::{NotaryInfo, NotarySetChange};
use types::tx::Tx;

const CHAIN: [u8; 32] = adapter::TEST_CHAIN;

fn notaries(n: u8, seed: u8) -> (Vec<Keypair>, Vec<NotaryInfo>) {
    let keys: Vec<Keypair> = (0..n).map(|i| Keypair::from_seed([seed + i; 32])).collect();
    let infos = keys
        .iter()
        .map(|k| NotaryInfo {
            pubkey: k.public(),
            power: 10,
        })
        .collect();
    (keys, infos)
}

fn finalize(block: Block, keys: &[Keypair], signers: &[u16]) -> FinalizedBlock {
    let vote = Vote {
        height: block.height,
        round: 0,
        block_hash: block.hash(),
    };
    let msg = vote.signing_message(&CHAIN);
    let sigs = signers.iter().map(|i| (*i, keys[*i as usize].sign(&msg))).collect();
    FinalizedBlock {
        cert: CommitCertificate {
            height: block.height,
            round: 0,
            block_hash: block.hash(),
            sigs,
        },
        block,
    }
}

fn some<'a>(bs: &[&'a Batch]) -> Vec<Option<&'a Batch>> {
    bs.iter().map(|b| Some(*b)).collect()
}

fn block(lc: &LightClient, prev: [u8; 32], height: u64, refs: Vec<BatchRef>) -> Block {
    Block {
        height,
        prev_hash: prev,
        time_ns: height * 1_000,
        notary_set_hash: lc.notary_set_hash(),
        batches: refs,
    }
}

#[test]
fn rejects_invalid_blocks_and_keeps_waiting() {
    let (keys, infos) = notaries(4, 10);
    let mut lc = LightClient::new(CHAIN, &infos, BTreeMap::new());
    let b1 = block(&lc, [0; 32], 1, vec![]);
    let good = finalize(b1.clone(), &keys, &[0, 1, 2]);
    // Each bad variant is rejected without moving the client.
    let cases: Vec<(FinalizedBlock, Rejection)> = vec![
        (finalize(b1.clone(), &keys, &[0, 1]), Rejection::InsufficientPower),
        (
            finalize(
                Block {
                    height: 2,
                    ..b1.clone()
                },
                &keys,
                &[0, 1, 2],
            ),
            Rejection::WrongHeight { expected: 1, got: 2 },
        ),
        (
            finalize(
                Block {
                    prev_hash: [9; 32],
                    ..b1.clone()
                },
                &keys,
                &[0, 1, 2],
            ),
            Rejection::WrongPrev,
        ),
        (
            finalize(
                Block {
                    notary_set_hash: [9; 32],
                    ..b1.clone()
                },
                &keys,
                &[0, 1, 2],
            ),
            Rejection::WrongNotarySet,
        ),
        (
            {
                let mut f = good.clone();
                f.cert.sigs[1].1[5] ^= 1;
                f
            },
            Rejection::BadVoteSignature,
        ),
        (
            {
                let mut f = good.clone();
                f.cert.block_hash[0] ^= 1;
                f
            },
            Rejection::CertificateMismatch,
        ),
        (
            {
                let mut f = good.clone();
                f.cert.sigs.swap(0, 1);
                f
            },
            Rejection::CertificateMismatch,
        ),
        (
            finalize(b1.clone(), &notaries(4, 50).0, &[0, 1, 2]),
            Rejection::BadVoteSignature,
        ),
    ];
    for (fb, want) in cases {
        assert_eq!(lc.verify(&fb), Verdict::Reject(want));
        assert_eq!(lc.height(), 0);
    }
    assert_eq!(lc.verify(&good), Verdict::Accept);
    lc.advance(&good.block, None);
    let b2 = block(&lc, b1.hash(), 2, vec![]);
    let mut back = b2.clone();
    back.time_ns = 0;
    assert_eq!(
        lc.verify(&finalize(back, &keys, &[0, 1, 2])),
        Verdict::Reject(Rejection::TimeWentBackwards)
    );
    assert_eq!(lc.verify(&finalize(b2, &keys, &[1, 2, 3])), Verdict::Accept);
}

#[test]
fn a_second_valid_certificate_for_a_height_halts() {
    let (keys, infos) = notaries(4, 10);
    let mut lc = LightClient::new(CHAIN, &infos, BTreeMap::new());
    let b1 = block(&lc, [0; 32], 1, vec![]);
    let f1 = finalize(b1.clone(), &keys, &[0, 1, 2]);
    lc.advance(&f1.block, None);
    let other = Block {
        time_ns: 7,
        ..b1.clone()
    };
    let f1b = finalize(other.clone(), &keys, &[1, 2, 3]);
    assert_eq!(
        lc.verify(&f1b),
        Verdict::Halt {
            height: 1,
            a: b1.hash(),
            b: other.hash()
        }
    );
    // An invalid conflicting certificate is not proof of anything.
    assert!(matches!(
        lc.verify(&finalize(other, &keys, &[1, 2])),
        Verdict::Reject(_)
    ));
    assert!(
        matches!(lc.verify(&f1), Verdict::Reject(_)),
        "a replay of the same block is just stale"
    );
}

#[test]
fn notary_set_change_takes_effect_two_blocks_later() {
    let (old_keys, old) = notaries(4, 10);
    let (new_keys, new) = notaries(4, 30);
    let mut lc = LightClient::new(CHAIN, &old, BTreeMap::new());
    let change = NotarySetChange { notaries: new.clone() };
    let mut prev = [0; 32];
    for h in 1..=4u64 {
        let b = block(&lc, prev, h, vec![]);
        let signers = if h <= 2 { &old_keys } else { &new_keys };
        let fb = finalize(b.clone(), signers, &[0, 1, 2]);
        if h == 3 {
            // The old set can no longer sign height 3.
            let stale = finalize(
                Block {
                    notary_set_hash: NotarySetChange { notaries: old.clone() }.set_hash(),
                    ..b.clone()
                },
                &old_keys,
                &[0, 1, 2],
            );
            assert!(matches!(lc.verify(&stale), Verdict::Reject(Rejection::WrongNotarySet)));
        }
        assert_eq!(lc.verify(&fb), Verdict::Accept, "height {h}");
        lc.advance(&b, (h == 1).then_some(&change));
        prev = b.hash();
    }
}

#[test]
fn verifies_batch_data_and_producer_chains() {
    let (keys, infos) = notaries(1, 10);
    let pk = Keypair::from_seed([77; 32]);
    let cfg = Config {
        producer: 0,
        chain: CHAIN,
        interval_ns: 1,
        max_txs: 10,
        epochs: BTreeSet::from([1]),
        per_source: RateLimit {
            capacity: 100,
            per_sec: 100,
        },
    };
    let mut p = Producer::recover(cfg, pk.clone(), MemLog::default()).unwrap();
    let mut batches: Vec<Batch> = vec![];
    for i in 0..3u64 {
        p.submit(
            Tx::RegisterAccount(types::account::RegisterAccount {
                pubkey: [i as u8; 32],
                possession: [0; 64],
            }),
            1,
            i * 10,
        )
        .unwrap();
        batches.push(p.poll(i * 10 + 1).unwrap().unwrap().batch);
    }
    let mut lc = LightClient::new(CHAIN, &infos, BTreeMap::from([(0, pk.public())]));
    let refs = |bs: &[&Batch]| bs.iter().map(|b| BatchRef::of(&b.header)).collect::<Vec<_>>();
    let b1 = block(&lc, [0; 32], 1, refs(&[&batches[0], &batches[1]]));
    assert_eq!(lc.verify_batches(&b1, &some(&[&batches[0], &batches[1]])), Ok(()));
    assert_eq!(
        lc.verify_batches(&b1, &[Some(&batches[0]), None]),
        Err(Rejection::MissingBatch(1))
    );
    assert_eq!(
        lc.verify_batches(&b1, &some(&[&batches[1], &batches[0]])),
        Err(Rejection::BatchMismatch(0))
    );
    let mut tampered = batches[1].clone();
    tampered.txs.pop();
    assert_eq!(
        lc.verify_batches(&b1, &some(&[&batches[0], &tampered])),
        Err(Rejection::BadBatchData(1)),
        "same header, different data"
    );
    let skip = block(&lc, [0; 32], 1, refs(&[&batches[1]]));
    assert_eq!(
        lc.verify_batches(&skip, &some(&[&batches[1]])),
        Err(Rejection::BrokenProducerChain(0)),
        "starts at seq 2"
    );
    let f1 = finalize(b1.clone(), &keys, &[0]);
    assert_eq!(lc.verify(&f1), Verdict::Accept);
    lc.advance(&b1, None);
    let b2 = block(&lc, b1.hash(), 2, refs(&[&batches[2]]));
    assert_eq!(
        lc.verify_batches(&b2, &some(&[&batches[2]])),
        Ok(()),
        "continues from seq 2"
    );
}
