use std::collections::BTreeSet;

use crypto::client::Account;
use crypto::rng::TestRng;
use crypto::sig::Keypair;
use sequencer::*;
use types::order::OrderBody;
use types::tx::Tx;

const MS: u64 = 1_000_000;

fn cfg() -> Config {
    Config {
        producer: 0,
        chain: adapter::TEST_CHAIN,
        interval_ns: 20 * MS,
        max_txs: 5,
        epochs: BTreeSet::from([1]),
        per_source: RateLimit {
            capacity: 100,
            per_sec: 1_000,
        },
    }
}

fn tx(i: u64) -> Tx {
    let mut a = Account::new(0, adapter::account_keypair(0));
    a.next_nonce = i + 1;
    a.order(
        &adapter::TEST_CHAIN,
        &adapter::epoch_secret().public(),
        u32::MAX,
        OrderBody::CancelAll { market: 0 },
        &mut TestRng::new(&i.to_le_bytes()),
    )
}

fn key() -> Keypair {
    Keypair::from_seed([3; 32])
}

#[test]
fn cuts_on_interval_or_cap_and_receipts_prove_inclusion() {
    let mut p = Producer::recover(cfg(), key(), MemLog::default()).unwrap();
    p.submit(tx(1), 7, 0).unwrap();
    p.submit(tx(2), 8, 5 * MS).unwrap();
    assert!(
        p.poll(19 * MS).unwrap().is_none(),
        "interval runs from the first transaction"
    );
    assert_eq!(p.deadline(), Some(20 * MS));
    let cut = p.poll(20 * MS).unwrap().unwrap();
    assert_eq!(cut.batch.txs.len(), 2);
    assert_eq!(p.log().0.len(), 1, "logged before receipts are returned");
    for (i, (source, receipt)) in cut.receipts.iter().enumerate() {
        assert_eq!(*source, [7, 8][i]);
        assert!(receipt.proves(&cut.batch.txs[i]));
        let h = receipt.header.body;
        assert!(crypto::sig::verify(
            &p.public_key(),
            &h.signing_message(&adapter::TEST_CHAIN),
            &receipt.header.sig
        ));
    }
    // Cap: six transactions cut five now and keep one open.
    for i in 0..6 {
        p.submit(tx(10 + i), 1, 30 * MS).unwrap();
    }
    let cut = p.poll(30 * MS).unwrap().unwrap();
    assert_eq!(cut.batch.txs.len(), 5);
    assert_eq!(cut.batch.header.body.seq, 2);
    assert_eq!(cut.batch.header.body.prev, p.log().0[0].header.body.id(), "chained");
    assert!(p.poll(30 * MS).unwrap().is_none());
    assert_eq!(p.poll(50 * MS).unwrap().unwrap().batch.txs.len(), 1);
}

#[test]
fn recovers_sequence_and_chain_from_the_log() {
    let mut p = Producer::recover(cfg(), key(), MemLog::default()).unwrap();
    for i in 0..3 {
        p.submit(tx(i), 1, i * 100 * MS).unwrap();
        p.poll(i * 100 * MS + 20 * MS).unwrap().unwrap();
    }
    let log = p.log().clone();
    let last = log.0.last().unwrap().header.body;
    // Crash: the open batch is lost, the log isn't.
    p.submit(tx(9), 1, 400 * MS).unwrap();
    drop(p);
    let mut p = Producer::recover(cfg(), key(), log).unwrap();
    assert_eq!(p.last_seq(), 3);
    p.submit(tx(10), 1, 500 * MS).unwrap();
    let b = p.poll(520 * MS).unwrap().unwrap().batch.header.body;
    assert_eq!(
        (b.seq, b.prev),
        (4, last.id()),
        "no reused sequence number, chain intact"
    );
}

#[test]
fn file_log_survives_a_torn_write() {
    let dir = std::env::temp_dir().join(format!("vtob-filelog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("batches.log");
    let _ = std::fs::remove_file(&path);
    let mut p = Producer::recover(cfg(), key(), FileLog::open(&path).unwrap()).unwrap();
    for i in 0..3 {
        p.submit(tx(i), 1, i * 100 * MS).unwrap();
        p.poll(i * 100 * MS + 20 * MS).unwrap().unwrap();
    }
    // Simulate a crash mid-append: chop the last record in half.
    let len = std::fs::metadata(&path).unwrap().len();
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_len(len - 50).unwrap();
    let log = FileLog::open(&path).unwrap();
    assert_eq!(log.load().unwrap().len(), 2, "the torn batch was never acknowledged");
    let p = Producer::recover(cfg(), key(), log).unwrap();
    assert_eq!(p.last_seq(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn admission_checks() {
    let mut p = Producer::recover(
        Config {
            per_source: RateLimit {
                capacity: 2,
                per_sec: 10,
            },
            ..cfg()
        },
        key(),
        MemLog::default(),
    )
    .unwrap();
    // Unknown epoch.
    let mut a = Account::new(0, adapter::account_keypair(0));
    let wrong = a.order(
        &adapter::TEST_CHAIN,
        &adapter::wrong_epoch_public(),
        u32::MAX,
        OrderBody::CancelAll { market: 0 },
        &mut TestRng::new(b"x"),
    );
    assert_eq!(p.submit(wrong, 1, 0), Err(Reject::UnknownEpoch));
    // Rate limit: a burst of 2, then 10 per second.
    assert!(p.submit(tx(1), 5, 0).is_ok());
    assert!(p.submit(tx(2), 5, 0).is_ok());
    assert_eq!(p.submit(tx(3), 5, 0), Err(Reject::RateLimited));
    assert!(p.submit(tx(3), 6, 0).is_ok(), "limits are per source");
    assert!(p.submit(tx(4), 5, 100 * MS).is_ok(), "refilled after 100 ms");
    // Channel envelopes only from the authenticated connection.
    let mut ch = crypto::client::OrderChannel::new(9, [1; 32]);
    let c = ch.order(&adapter::TEST_CHAIN, &key(), 1, OrderBody::CancelAll { market: 0 });
    assert_eq!(p.submit(c.clone(), 5, 200 * MS), Err(Reject::NotAuthenticated));
    p.authorize_channel(9, 5);
    assert!(p.submit(c.clone(), 5, 300 * MS).is_ok());
    assert_eq!(p.submit(c, 6, 300 * MS), Err(Reject::NotAuthenticated));
}

#[test]
fn equivocation_evidence_verifies() {
    let k = key();
    let mut a = Producer::recover(cfg(), k.clone(), MemLog::default()).unwrap();
    let mut b = Producer::recover(cfg(), k.clone(), MemLog::default()).unwrap();
    a.submit(tx(1), 1, 0).unwrap();
    b.submit(tx(2), 1, 0).unwrap();
    let ha = a.poll(20 * MS).unwrap().unwrap().batch.header;
    let hb = b.poll(20 * MS).unwrap().unwrap().batch.header;
    let ev = Equivocation { a: ha, b: hb };
    assert!(ev.verify(&adapter::TEST_CHAIN, &k.public()));
    assert!(!ev.verify(&adapter::TEST_CHAIN, &key_other()), "wrong key");
    assert!(
        !Equivocation { a: ha, b: ha }.verify(&adapter::TEST_CHAIN, &k.public()),
        "same batch twice is not evidence"
    );
}

fn key_other() -> types::PublicKey {
    Keypair::from_seed([4; 32]).public()
}
