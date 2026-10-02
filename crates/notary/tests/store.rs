use std::collections::{BTreeMap, BTreeSet};

use crypto::client::Account;
use crypto::rng::TestRng;
use crypto::sig::Keypair;
use notary::*;
use sequencer::{Config, MemLog, Producer, RateLimit};
use types::batch::Batch;
use types::block::BatchRef;
use types::order::OrderBody;

const MS: u64 = 1_000_000;

fn producer(id: u16, seed: u8) -> Producer<MemLog> {
    let cfg = Config {
        producer: id,
        chain: adapter::TEST_CHAIN,
        interval_ns: MS,
        max_txs: 100,
        epochs: BTreeSet::from([1]),
        per_source: RateLimit {
            capacity: 1_000_000,
            per_sec: 1_000_000,
        },
    };
    Producer::recover(cfg, Keypair::from_seed([seed; 32]), MemLog::default()).unwrap()
}

fn batch(p: &mut Producer<MemLog>, n: u64, t: u64) -> Batch {
    let mut a = Account::new(0, adapter::account_keypair(0));
    for i in 0..n {
        a.next_nonce = t * 100 + i + 1;
        let tx = a.order(
            &adapter::TEST_CHAIN,
            &adapter::epoch_secret().public(),
            u32::MAX,
            OrderBody::CancelAll { market: 0 },
            &mut TestRng::new(&[i as u8, t as u8]),
        );
        p.submit(tx, 1, t * 10 * MS).unwrap();
    }
    p.poll(t * 10 * MS + MS).unwrap().unwrap().batch
}

fn store(producers: &[&Producer<MemLog>], cap: usize) -> Store {
    let keys: BTreeMap<u16, _> = producers
        .iter()
        .map(|p| (p.config().producer, p.public_key()))
        .collect();
    Store::new(adapter::TEST_CHAIN, keys, cap)
}

#[test]
fn insert_verifies_and_detects_equivocation() {
    let mut seq = producer(0, 1);
    let mut s = store(&[&seq], 4);
    let b1 = batch(&mut seq, 3, 1);
    assert_eq!(s.insert(b1.clone()), Ok(true));
    assert_eq!(s.insert(b1.clone()), Ok(false), "duplicate");

    let mut forged = batch(&mut seq, 2, 2);
    forged.header.sig[0] ^= 1;
    assert_eq!(s.insert(forged), Err(Rejected::BadSignature));
    let mut bad_data = batch(&mut seq, 2, 3);
    bad_data.txs.pop();
    assert_eq!(s.insert(bad_data), Err(Rejected::BadData));
    let mut stranger = producer(5, 9);
    assert_eq!(s.insert(batch(&mut stranger, 1, 1)), Err(Rejected::UnknownProducer));

    // A second producer instance with the same key and log position: equivocation.
    let mut twin = producer(0, 1);
    let other = batch(&mut twin, 1, 9);
    let Err(Rejected::Equivocation(ev)) = s.insert(other) else {
        panic!("expected equivocation")
    };
    assert!(ev.verify(&adapter::TEST_CHAIN, &seq.public_key()));
    assert!(s.is_faulty(0));
    assert_eq!(
        s.insert(batch(&mut seq, 1, 4)),
        Err(Rejected::Faulty),
        "no more batches from it"
    );

    // Evidence gossiped to another notary convinces it too; junk doesn't.
    let mut t = store(&[&seq], 4);
    assert!(t.accept_evidence(*ev.clone()));
    assert!(t.is_faulty(0));
    let mut u = store(&[&seq], 4);
    let mut junk = *ev;
    junk.b = junk.a;
    assert!(!u.accept_evidence(junk));
}

#[test]
fn proposals_follow_chain_order_and_checks_enforce_it() {
    let (mut sq, mut n1, mut n2) = (producer(0, 1), producer(1, 2), producer(2, 3));
    let mut s = store(&[&sq, &n1, &n2], 1);
    let a1 = batch(&mut sq, 2, 1);
    let a2 = batch(&mut sq, 2, 2);
    let a3 = batch(&mut sq, 2, 3);
    let b1 = batch(&mut n1, 1, 1);
    let b2 = batch(&mut n1, 1, 2);
    let c1 = batch(&mut n2, 1, 1);
    // Out-of-order arrival: a3 before a2. The proposal stops at the gap.
    for b in [&a1, &a3, &b2, &c1, &b1] {
        s.insert(b.clone()).unwrap();
    }
    let p = s.proposal();
    let r = |b: &Batch| BatchRef::of(&b.header);
    // Sequencer first, then each notary producer, capped at 1 batch each per block.
    assert_eq!(p, vec![r(&a1), r(&b1), r(&c1)]);
    assert_eq!(s.check(&p), Verdict::Valid);
    s.insert(a2.clone()).unwrap();
    assert_eq!(s.proposal(), vec![r(&a1), r(&a2), r(&a3), r(&b1), r(&c1)]);

    // Invalid proposals.
    assert_eq!(
        s.check(&[r(&a2)]),
        Verdict::Invalid("reference doesn't continue the producer's chain"),
        "gap"
    );
    assert_eq!(
        s.check(&[r(&b1), r(&a1)]),
        Verdict::Invalid("batches out of producer order")
    );
    assert_eq!(
        s.check(&[r(&a1), r(&b1), r(&b2), r(&c1)]),
        Verdict::Invalid("too many batches from one notary")
    );
    assert_eq!(
        s.check(&[r(&a1), r(&a1)]),
        Verdict::Invalid("reference doesn't continue the producer's chain"),
        "repeat"
    );
    let mut t = store(&[&sq, &n1, &n2], 1);
    t.insert(a1.clone()).unwrap();
    assert_eq!(t.check(&[r(&a1), r(&a2)]), Verdict::Missing(vec![a2.header.body.id()]));

    // After finalizing, the next proposal continues from there.
    s.finalize(1, &[r(&a1), r(&a2)]);
    assert_eq!(s.proposal()[0], r(&a3));
    assert_eq!(
        s.check(&[r(&a1)]),
        Verdict::Invalid("reference doesn't continue the producer's chain"),
        "already included"
    );

    // Retention: batches included long enough ago are archived.
    s.finalize(2, &[r(&a3), r(&b1), r(&c1)]);
    let archived = s.prune(10, 8);
    assert_eq!(archived.len(), 2, "only height-1 batches are older than the window");
    assert!(s.get(&a1.header.body.id()).is_none());
    assert!(s.get(&a3.header.body.id()).is_some());
}
