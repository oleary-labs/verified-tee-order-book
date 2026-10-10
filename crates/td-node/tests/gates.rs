//! Gates (chunk 7): replicas agree, survive crashes at every named point,
//! recover from stale or corrupt snapshots, detect divergence at the first
//! divergent height, and refuse clients until caught up.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use adapter::TEST_CHAIN;
use adapter::inputs::TEST_BLINDING_KEY;
use faults::{Action, FaultPlan, Injector, Trigger};
use ingress::Pinned;
use state::{Code, Input, State};
use td_node::divergence::Checker;
use td_node::snapshot::{self, OpenError};
use td_node::store::{FileStore, MemStore, SnapshotStore};
use td_node::testkit::{Chain, config, keys};
use td_node::{Config, Crypto, Halt, Prevalidate, RecoverError, Replica, StepError};
use types::commitment::{BlockCommitment, SignedCommitment};
use types::tx::Tx;
use workload::{Profile, WorkloadConfig, generate};

const NOTARIES: u8 = 4;

struct Fixture {
    genesis: Vec<Input>,
    chain: Chain,
    /// Commitments of an uninterrupted run, by height (index 0 is genesis).
    reference: Vec<BlockCommitment>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        // Injected crashes are expected; keep their panics out of the output.
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info.payload().downcast_ref::<faults::Crashed>().is_none() {
                default(info);
            }
        }));
        let w = generate(&WorkloadConfig {
            profile: Profile::Adversarial,
            seed: 41,
            duration_ns: 3_000_000_000,
            rate_per_sec: 1_000,
            markets: 3,
            accounts: 60,
        })
        .unwrap();
        let adapted = adapter::adapt(&w).unwrap();
        let mut txs: Vec<Tx> = adapter::envelopes::build(&w, &adapted);
        let genesis = adapter::inputs::genesis_inputs(&w);
        let filler = txs.last().cloned().expect("workload");
        txs.extend(channel_phase(txs.len(), &filler));
        let chain = Chain::build(TEST_CHAIN, NOTARIES, &txs, PER_BLOCK / 2, 2);
        let mut r = replica(0, genesis.clone());
        let mut reference = vec![*r.last_commitment()];
        for fb in &chain.blocks {
            let a = r.apply_block(fb, &chain.batches_for(fb)).unwrap();
            reference.push(a.commitment.commitment);
        }
        Fixture {
            genesis,
            chain,
            reference,
        }
    })
}

const PER_BLOCK: usize = 50;
const CHANNELS: u32 = 20;

/// Pads `txs` to a block boundary with replays (rejected as `NONCE`).
fn pad(txs: &mut Vec<Tx>, start: usize, filler: &Tx) {
    while !(start + txs.len()).is_multiple_of(PER_BLOCK) {
        txs.push(filler.clone());
    }
}

/// After the workload: open order channels in one block, trade on them in
/// the following blocks, then close a few. Channel IDs are assigned in
/// order from 1, since the workload opens none.
fn channel_phase(start: usize, filler: &Tx) -> Vec<Tx> {
    use crypto::client::{Account, OrderChannel};
    use crypto::rng::TestRng;
    use types::account::AccountOpBody;
    use types::order::{OrderBody, SideKind};
    let chain = TEST_CHAIN;
    let epoch = adapter::epoch_secret().public();
    let mut rng = TestRng::new(b"td-node channels");
    let mut clients: Vec<Account> = (0..CHANNELS)
        .map(|a| {
            let mut c = Account::new(a, adapter::account_keypair(a));
            c.next_nonce = 1 << 40;
            c
        })
        .collect();
    let mut txs = Vec::new();
    pad(&mut txs, start, filler);
    let mut channels = Vec::new();
    for (i, c) in clients.iter_mut().enumerate() {
        let body = AccountOpBody::OpenChannel {
            ingress_pk: [0; 32],
            expires_at: 1_000_000,
        };
        let (tx, key) = c.account_op(&chain, &epoch, body, None, &mut rng);
        txs.push(tx);
        channels.push(OrderChannel::new(i as u32 + 1, key));
    }
    pad(&mut txs, start, filler);
    for i in 0..400u64 {
        let a = (i % CHANNELS as u64) as usize;
        let side = if i % 2 == 0 { 0 } else { 1 };
        let body = OrderBody::Place {
            market: (i % 3) as u16,
            side_kind: SideKind::from_byte(side).expect("limit"),
            price_ticks: 95 + i % 10,
            qty_lots: 1 + i % 5,
        };
        txs.push(channels[a].order(&chain, &clients[a].key, u32::MAX, body));
    }
    for (i, c) in clients.iter_mut().enumerate().take(5) {
        let body = AccountOpBody::CloseChannel { channel: i as u32 + 1 };
        txs.push(c.account_op(&chain, &epoch, body, None, &mut rng).0);
    }
    pad(&mut txs, start, filler);
    txs
}

fn crypto() -> Crypto {
    Crypto {
        chain: TEST_CHAIN,
        epochs: BTreeMap::from([(1, adapter::epoch_secret())]),
        pinned: Pinned::default(),
        threads: 2,
        custody: None,
    }
}

fn cfg() -> Config {
    config(TEST_CHAIN, NOTARIES, 2)
}

fn replica(i: u16, genesis: Vec<Input>) -> Replica<Crypto> {
    Replica::genesis(cfg(), keys(i, TEST_BLINDING_KEY), crypto(), genesis)
}

fn recover(i: u16, store: &dyn SnapshotStore) -> (Replica<Crypto>, Vec<(u64, RecoverError)>) {
    let f = fixture();
    Replica::recover(cfg(), keys(i, TEST_BLINDING_KEY), crypto(), store, || f.genesis.clone())
}

/// Applies blocks from the replica's next height to the end, checking each
/// commitment against the reference.
fn finish<P: Prevalidate>(r: &mut Replica<P>) {
    let f = fixture();
    assert_eq!(
        r.last_commitment(),
        &f.reference[r.height() as usize],
        "resumed off the reference"
    );
    for fb in &f.chain.blocks[r.height() as usize..] {
        let a = r.apply_block(fb, &f.chain.batches_for(fb)).unwrap();
        assert_eq!(
            a.commitment.commitment, f.reference[fb.block.height as usize],
            "commitment differs at height {}",
            fb.block.height
        );
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vtob-td-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn replicas_agree_and_commitments_chain() {
    let f = fixture();
    assert!(f.chain.blocks.len() > 40, "{} blocks", f.chain.blocks.len());
    let mut b = replica(1, f.genesis.clone());
    let mut checker = Checker::new(TEST_CHAIN, BTreeMap::from([(1, b.output_key())]));
    for fb in &f.chain.blocks {
        let a = b.apply_block(fb, &f.chain.batches_for(fb)).unwrap();
        let c = a.commitment.commitment;
        assert_eq!(c, f.reference[c.height as usize]);
        assert_eq!(c.prev_commitment, f.reference[c.height as usize - 1].hash());
        assert!(checker.observe(1, &a.commitment).unwrap().is_none());
    }
    let snap = b.snapshot([0; 16]);
    println!(
        "{} blocks, {} resting orders, {} channels, snapshot {} bytes",
        f.chain.blocks.len(),
        b.state().resting_orders(),
        b.state().open_channels(),
        snap.len()
    );
}

/// Runs a replica that snapshots every 4 blocks into `store`, until the
/// injector crashes it (or the chain ends). Returns whether it crashed.
fn run_until_crash(store: &mut dyn SnapshotStore, faults: Arc<Injector>) -> bool {
    let f = fixture();
    let (mut r, _) = recover(0, store);
    r = r.with_faults(faults);
    catch_unwind(AssertUnwindSafe(|| {
        for fb in &f.chain.blocks[r.height() as usize..] {
            let a = r.apply_block(fb, &f.chain.batches_for(fb)).unwrap();
            let h = a.commitment.commitment.height;
            if h % 4 == 0 {
                let mut nonce = [0u8; 16];
                nonce[..8].copy_from_slice(&h.to_le_bytes());
                store.put(h, &r.snapshot(nonce)).unwrap();
                store.prune(3).unwrap();
            }
        }
    }))
    .is_err()
}

#[test]
fn kill_at_every_crash_point_then_recover() {
    let points = [
        // Late hits land in the channel phase.
        ("td.apply", vec![1, 7, 23, 93]),
        ("td.commit", vec![2, 11, 30, 95]),
        ("snapshot.write", vec![1, 3, 9, 23]),
        ("snapshot.sync", vec![1, 4, 22]),
        ("snapshot.rename", vec![1, 5, 24]),
    ];
    let mut kills = 0;
    for (point, hits) in points {
        for nth in hits {
            let dir = temp_dir(&format!("kill-{point}-{nth}"));
            let faults = Arc::new(Injector::new(FaultPlan::default().rule(
                point,
                Trigger::Nth(nth),
                Action::Crash,
            )));
            let mut store = FileStore::open(&dir, faults.clone()).unwrap();
            assert!(run_until_crash(&mut store, faults), "{point} #{nth} never fired");
            kills += 1;
            // Restart with no faults: newest good snapshot, then replay.
            let store = FileStore::open(&dir, Arc::new(Injector::disabled())).unwrap();
            let (mut r, skipped) = recover(0, &store);
            assert!(skipped.is_empty(), "{point} #{nth}: skipped {skipped:?}");
            finish(&mut r);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
    println!("{kills} kills, every restart reproduced the reference commitments");
}

#[test]
fn silently_corrupted_snapshot_writes_are_skipped() {
    let f = fixture();
    let dir = temp_dir("corrupt");
    let mut store = FileStore::open(&dir, Arc::new(Injector::disabled())).unwrap();
    assert!(!run_until_crash(&mut store, Arc::new(Injector::disabled())));
    let newest_good = store.heights().unwrap()[0];
    // The disk silently flips a bit in the newest snapshot.
    let (r, _) = recover(0, &store);
    let corrupting = Arc::new(Injector::new(FaultPlan::default().rule(
        "snapshot.write",
        Trigger::Always,
        Action::Corrupt,
    )));
    let mut bad_disk = FileStore::open(&dir, corrupting).unwrap();
    let top = f.chain.blocks.len() as u64 + 1;
    bad_disk.put(top, &r.snapshot([9; 16])).unwrap();
    let (mut r, skipped) = recover(0, &store);
    assert_eq!(r.height(), newest_good);
    assert_eq!(skipped.len(), 1);
    assert!(
        matches!(skipped[0], (h, RecoverError::Open(OpenError::Decrypt(_)) | RecoverError::Open(OpenError::Framing(_))) if h == top)
    );
    finish(&mut r);
    std::fs::remove_dir_all(&dir).unwrap();
}

fn snapshots_at(heights: &[u64]) -> MemStore {
    let f = fixture();
    let mut r = replica(0, f.genesis.clone());
    let mut store = MemStore::default();
    for fb in &f.chain.blocks {
        let a = r.apply_block(fb, &f.chain.batches_for(fb)).unwrap();
        let h = a.commitment.commitment.height;
        if heights.contains(&h) {
            store.put(h, &r.snapshot([h as u8; 16])).unwrap();
        }
    }
    store
}

#[test]
fn stale_and_corrupt_snapshots() {
    let f = fixture();
    // Near the end, so snapshots carry open channels and their keys.
    let n = f.chain.blocks.len() as u64;
    let (old, mid, new) = (n - 9, n - 5, n - 1);
    let store = snapshots_at(&[old, mid, new]);

    // Stale: the oldest snapshot restores and replays forward.
    let (mut r, _) = recover(
        0,
        &MemStore(store.0.range(..=old).map(|(h, b)| (*h, b.clone())).collect()),
    );
    assert_eq!(r.height(), old);
    assert!(r.state().open_channels() > 0);
    finish(&mut r);

    // Damage to the newest makes recovery fall back to the next.
    let newest = store.get(new).unwrap();
    let damaged: Vec<(&str, Vec<u8>)> = vec![
        ("bit flip in a segment", {
            let mut b = newest.clone();
            let n = b.len();
            b[n - 40] ^= 1;
            b
        }),
        ("truncated", newest[..newest.len() - 7].to_vec()),
        ("empty", Vec::new()),
        ("header from another snapshot", {
            let (_, start) = snapshot::header(&store.get(mid).unwrap()).unwrap();
            let (_, start35) = snapshot::header(&newest).unwrap();
            let mut b = store.get(mid).unwrap()[..start].to_vec();
            b.extend_from_slice(&newest[start35..]);
            b
        }),
        ("tampered commitment in header", {
            let (mut h, start) = snapshot::header(&newest).unwrap();
            h.commitment.state_root[0] ^= 1;
            let hdr = borsh::to_vec(&h).unwrap();
            let mut b = newest[..8].to_vec();
            b.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
            b.extend_from_slice(&hdr);
            b.extend_from_slice(&newest[start..]);
            b
        }),
    ];
    for (what, bytes) in damaged {
        let mut s = store.clone();
        s.put(new, &bytes).unwrap();
        let (mut r, skipped) = recover(0, &s);
        assert_eq!(r.height(), mid, "{what}");
        assert_eq!(skipped.len(), 1, "{what}: {skipped:?}");
        finish(&mut r);
    }

    // A snapshot sealed under another key, or for another chain, is refused.
    let mut other = keys(0, TEST_BLINDING_KEY);
    other.snapshot = [0x11; 32];
    assert!(matches!(
        Replica::from_snapshot(cfg(), other, crypto(), &newest, None),
        Err(RecoverError::Open(OpenError::Decrypt(0)))
    ));
    let mut wrong_chain = cfg();
    wrong_chain.chain = [9; 32];
    assert!(matches!(
        Replica::from_snapshot(wrong_chain, keys(0, TEST_BLINDING_KEY), crypto(), &newest, None),
        Err(RecoverError::WrongChain)
    ));
    // A snapshot that doesn't match the commitment the caller trusts.
    assert!(matches!(
        Replica::from_snapshot(
            cfg(),
            keys(0, TEST_BLINDING_KEY),
            crypto(),
            &newest,
            Some(&f.reference[new as usize - 1])
        ),
        Err(RecoverError::Untrusted)
    ));
    // A different blinding key gives a different root: refused.
    assert!(matches!(
        Replica::from_snapshot(cfg(), keys(0, [3; 32]), crypto(), &newest, None),
        Err(RecoverError::Restore(_))
    ));

    // With every snapshot damaged, recovery starts from genesis.
    let mut all_bad = MemStore::default();
    for (h, b) in &store.0 {
        let mut b = b.clone();
        let n = b.len();
        b[n - 1] ^= 0x80;
        all_bad.put(*h, &b).unwrap();
    }
    let (mut r, skipped) = recover(0, &all_bad);
    assert_eq!((r.height(), skipped.len()), (0, 3));
    finish(&mut r);
}

/// A replica with a nondeterminism bug: at one height it rejects an input
/// every other replica accepts.
struct Buggy {
    inner: Crypto,
    at: u64,
}

impl Prevalidate for Buggy {
    fn prevalidate(&self, state: &State, height: u64, time_ns: u64, txs: &[Tx]) -> Result<Vec<Input>, u16> {
        let mut v = self.inner.prevalidate(state, height, time_ns, txs)?;
        if height == self.at + 1
            && let Some(i) = v.iter().position(|x| !matches!(x, Input::Rejected(_)))
        {
            v[i] = Input::Rejected(Code::Sig);
        }
        Ok(v)
    }
}

#[test]
fn divergence_is_detected_at_the_first_divergent_height_and_stops_signing() {
    let f = fixture();
    let bug_at = 17;
    let mut good = replica(0, f.genesis.clone());
    let mut bad = Replica::genesis(
        cfg(),
        keys(1, TEST_BLINDING_KEY),
        Buggy {
            inner: crypto(),
            at: bug_at,
        },
        f.genesis.clone(),
    );
    let mut checker = Checker::new(
        TEST_CHAIN,
        BTreeMap::from([(0, good.output_key()), (1, bad.output_key())]),
    );
    let mut signed: Vec<(u16, SignedCommitment)> = Vec::new();
    for fb in &f.chain.blocks {
        let batches = f.chain.batches_for(fb);
        let results = [good.apply_block(fb, &batches), bad.apply_block(fb, &batches)];
        for (i, r) in results.into_iter().enumerate() {
            match r {
                Ok(a) => {
                    signed.push((i as u16, a.commitment));
                    if let Some(d) = checker.observe(i as u16, &a.commitment).unwrap() {
                        let halt = Halt::Divergence { height: d.height };
                        good.halt(halt.clone());
                        bad.halt(halt);
                    }
                }
                Err(StepError::Halted(Halt::Divergence { height })) => assert_eq!(height, bug_at),
                Err(e) => panic!("{e:?}"),
            }
        }
    }
    let d = checker.divergence().expect("detected");
    assert_eq!(d.height, bug_at);
    assert_eq!(d.results.len(), 2);
    // Nothing signed past the divergent height.
    assert!(signed.iter().all(|(_, s)| s.commitment.height <= bug_at));
    assert!(signed.iter().any(|(_, s)| s.commitment.height == bug_at));
    // A tampered signature is refused by the checker.
    let (i, mut s) = signed[0];
    s.sig[0] ^= 1;
    assert!(checker.observe(i, &s).is_err());
}

#[test]
fn restored_replica_refuses_clients_until_caught_up() {
    let f = fixture();
    let store = snapshots_at(&[10]);
    let (mut r, _) = recover(0, &store);
    let latest = f.chain.blocks.len() as u64;
    assert!(!r.can_serve(latest), "stale replica would serve");
    for fb in &f.chain.blocks[r.height() as usize..] {
        assert!(!r.can_serve(latest));
        r.apply_block(fb, &f.chain.batches_for(fb)).unwrap();
    }
    assert!(r.can_serve(latest));
    r.halt(Halt::Divergence { height: latest });
    assert!(!r.can_serve(latest), "halted replica would serve");
}

#[test]
fn snapshot_segments_cannot_be_reordered_or_dropped() {
    use lightclient::LightClient;
    use state::snapshot::{ImageLeaf, StateImage};
    // A body large enough for several segments.
    let leaves: Vec<ImageLeaf> = (0..40_000u32)
        .map(|i| ImageLeaf {
            ns: 3,
            id: i.to_be_bytes().to_vec(),
            value: vec![i as u8; 64],
            version: 1,
        })
        .collect();
    let lc = LightClient::new(TEST_CHAIN, &cfg().genesis_notaries, cfg().producer_keys);
    let body = snapshot::Body {
        checkpoint: lc.checkpoint(),
        state: StateImage {
            height: 1,
            leaves,
            channel_keys: vec![],
            notary_set: None,
            key_schedule: None,
        },
    };
    let c = fixture().reference[0];
    let key = [5u8; 32];
    let sealed = snapshot::seal(&key, TEST_CHAIN, c, &body, [1; 16], 3);
    let (h, start) = snapshot::header(&sealed).unwrap();
    assert!(h.segments >= 3, "{} segments", h.segments);
    let (_, opened) = snapshot::open(&key, &sealed, 4).unwrap();
    assert_eq!(opened, body);
    let seg = snapshot::SEGMENT + 16;
    // Swap the first two segments.
    let mut swapped = sealed.clone();
    let (a, b) = swapped[start..].split_at_mut(seg);
    a.swap_with_slice(&mut b[..seg]);
    assert!(matches!(snapshot::open(&key, &swapped, 2), Err(OpenError::Decrypt(_))));
    // Drop the last segment: the size no longer matches the header.
    let short = &sealed[..sealed.len() - 100];
    assert!(matches!(snapshot::open(&key, short, 2), Err(OpenError::Framing(_))));
}
