//! Gates (chunk 8): feed consistency, tamper detection, gap handling and
//! privacy, against real replicas applying a certified chain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use adapter::TEST_CHAIN;
use adapter::inputs::TEST_BLINDING_KEY;
use feed::{FeedError, Frame, L2Client, Need, Relay, Subscriber, Verifier};
use ingress::Pinned;
use state::{Effect, OrderKey, State};
use td_node::testkit::{Chain, config, keys};
use td_node::{Crypto, Replica};
use types::MarketId;
use types::market_data::{IMAGE_EVERY, MarketData};
use types::order::Side;
use types::tx::Tx;
use workload::{Profile, WorkloadConfig, generate};

type Depth = (Vec<(u64, u128, u32)>, Vec<(u64, u128, u32)>);

struct Fixture {
    /// Frames from replica 0, by height (index h - 1).
    frames: Vec<Frame>,
    /// Replica 1's market-data hash at every height.
    other_hashes: Vec<[u8; 32]>,
    /// The TD's own depth per market after every height.
    depth: Vec<BTreeMap<MarketId, Depth>>,
    /// Resting orders the run created, every account key, and every
    /// transaction (to scan for its hash and envelope bytes).
    orders: BTreeSet<OrderKey>,
    pubkeys: Vec<[u8; 32]>,
    txs: Vec<Tx>,
    verifier_keys: BTreeMap<u16, [u8; 32]>,
}

fn crypto() -> Crypto {
    Crypto {
        chain: TEST_CHAIN,
        epochs: BTreeMap::from([(1, adapter::epoch_secret())]),
        pinned: Pinned::default(),
        threads: 4,
        custody: None,
    }
}

fn depth_of(s: &State) -> BTreeMap<MarketId, Depth> {
    (0..8u16)
        .filter_map(|m| {
            s.book(m)
                .map(|b| (m, (b.depth(Side::Bid, usize::MAX), b.depth(Side::Ask, usize::MAX))))
        })
        .collect()
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let w = generate(&WorkloadConfig {
            profile: Profile::Mixed,
            seed: 8,
            duration_ns: 12_000_000_000,
            rate_per_sec: 1_500,
            markets: 3,
            accounts: 80,
        })
        .unwrap();
        let adapted = adapter::adapt(&w).unwrap();
        let txs: Vec<Tx> = adapter::envelopes::build(&w, &adapted);
        let genesis = adapter::inputs::genesis_inputs(&w);
        let chain = Chain::build(TEST_CHAIN, 4, &txs, 40, 2);
        let cfg = config(TEST_CHAIN, 4, 2);
        let mut a = Replica::genesis(cfg.clone(), keys(0, TEST_BLINDING_KEY), crypto(), genesis.clone());
        let mut b = Replica::genesis(cfg, keys(1, TEST_BLINDING_KEY), crypto(), genesis);
        let mut f = Fixture {
            frames: Vec::new(),
            other_hashes: Vec::new(),
            depth: Vec::new(),
            orders: BTreeSet::new(),
            pubkeys: (0..80).map(|i| adapter::account_keypair(i).public()).collect(),
            verifier_keys: BTreeMap::from([(0, a.output_key()), (1, b.output_key())]),
            txs: txs.clone(),
        };
        for fb in &chain.blocks {
            let batches = chain.batches_for(fb);
            let x = a.apply_block(fb, &batches).unwrap();
            let y = b.apply_block(fb, &batches).unwrap();
            f.other_hashes.push(y.commitment.commitment.market_data_hash);
            for e in x.output.outcomes.iter().flat_map(|o| &o.effects) {
                if let Effect::Rested { order, .. } = e {
                    f.orders.insert(*order);
                }
            }
            f.frames.push(Frame::new(0, x.commitment, &x.output.market_data));
            f.depth.push(depth_of(a.state()));
        }
        f
    })
}

fn verifier() -> Verifier {
    Verifier::new(TEST_CHAIN, fixture().verifier_keys.clone())
}

fn assert_matches_td(client: &L2Client, height: u64, label: &str) {
    let td = &fixture().depth[height as usize - 1];
    for (m, d) in td {
        let mine = client.book(*m).map(|b| b.depth()).unwrap_or_default();
        assert_eq!(&mine, d, "{label}: market {m} differs at height {height}");
    }
}

/// Chain heights whose state height is an image height.
fn image_heights() -> Vec<u64> {
    (1..=fixture().frames.len() as u64)
        .filter(|h| (h + 1).is_multiple_of(IMAGE_EVERY))
        .collect()
}

#[test]
fn feed_hashes_match_across_replicas() {
    let f = fixture();
    assert!(f.frames.len() > 2 * IMAGE_EVERY as usize, "{} blocks", f.frames.len());
    for (fr, other) in f.frames.iter().zip(&f.other_hashes) {
        assert_eq!(
            &fr.commitment.commitment.market_data_hash,
            other,
            "height {}",
            fr.height()
        );
        assert_ne!(*other, [0; 32]);
    }
}

#[test]
fn client_rebuilds_the_tds_depth_exactly() {
    let f = fixture();
    let v = verifier();
    let images = image_heights();
    assert!(images.len() >= 2);
    // From the first image, and as a late joiner from the second.
    for start in [images[0], images[1]] {
        let mut c = L2Client::new();
        let mut trades = 0;
        for fr in &f.frames[start as usize - 1..] {
            let md = v.verify(fr).unwrap();
            assert!(c.apply(fr.height(), &md).unwrap());
            assert_matches_td(&c, fr.height(), "rebuild");
            trades = c.trades;
        }
        assert!(trades > 0, "no trades in the feed");
    }
    // Before any image, deltas alone aren't enough: the client waits.
    let mut c = L2Client::new();
    let first = &f.frames[0];
    assert!(!c.apply(1, &v.verify(first).unwrap()).unwrap());
    assert_eq!(c.height(), None);
}

#[test]
fn tampering_is_detected() {
    let f = fixture();
    let v = verifier();
    let genuine = &f.frames[images_after(1)];
    let md: MarketData = v.verify(genuine).unwrap();
    assert!(md.markets.iter().any(|m| !m.levels.is_empty()));

    // An altered quantity.
    let mut bad = genuine.clone();
    let mut altered = md.clone();
    let m = altered.markets.iter_mut().find(|m| !m.levels.is_empty()).unwrap();
    m.levels[0].qty_lots += 1;
    bad.data = borsh::to_vec(&altered).unwrap();
    assert_eq!(v.verify(&bad), Err(FeedError::HashMismatch));
    // ... with the commitment's hash changed to match: the signature breaks.
    bad.commitment.commitment.market_data_hash = altered.hash();
    assert_eq!(v.verify(&bad), Err(FeedError::BadSignature));
    // A frame claiming a replica nobody attested.
    let mut stranger = genuine.clone();
    stranger.replica = 9;
    assert_eq!(v.verify(&stranger), Err(FeedError::UnknownReplica(9)));
    // A genuine frame from another height is caught by the client's sequence.
    let mut s = Subscriber::new(verifier());
    let start = image_heights()[0] as usize;
    for fr in &f.frames[start - 1..start + 5] {
        assert_eq!(s.offer(fr), Need::Nothing);
    }
    assert!(matches!(s.offer(&f.frames[start + 20]), Need::Range { .. }));

    // A tampering relay: the subscriber refuses its frames and refetches
    // them from an honest one, ending exactly at the TD's state.
    let mut honest = Relay::new(10_000);
    for fr in &f.frames {
        honest
            .ingest(fr.clone(), L2Client::is_image(&v.verify(fr).unwrap()))
            .unwrap();
    }
    let mut s = Subscriber::new(verifier());
    let mut refetched = 0;
    for fr in &f.frames {
        let mut sent = fr.clone();
        if fr.height() % 7 == 0 && !sent.data.is_empty() {
            let n = sent.data.len();
            sent.data[n / 2] ^= 1;
        }
        match s.offer(&sent) {
            Need::Refetch(h) => {
                refetched += 1;
                let good = honest.range(h, h);
                assert_eq!(s.offer(&good[0]), Need::Nothing);
            }
            Need::Nothing => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(refetched > 10 && s.rejected == refetched);
    let last = f.frames.len() as u64;
    assert_eq!(s.client.height(), Some(last));
    assert_matches_td(&s.client, last, "after tampering");
}

fn images_after(i: usize) -> usize {
    image_heights()[0] as usize + i
}

#[test]
fn subscriber_recovers_from_gaps() {
    let f = fixture();
    let v = verifier();
    let mut relay = Relay::new(40);
    let mut s = Subscriber::new(verifier());
    let mut fills = 0;
    let mut rng = 12345u64;
    for (i, fr) in f.frames.iter().enumerate() {
        relay
            .ingest(fr.clone(), L2Client::is_image(&v.verify(fr).unwrap()))
            .unwrap();
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        // Lose 20% of frames, plus a long outage that outlasts the relay's history.
        let outage = (120..175).contains(&i);
        if outage || (rng >> 33).is_multiple_of(5) {
            continue;
        }
        let need = s.offer(fr);
        if let Need::Range { .. } = need {
            fills += 1;
        }
        assert_eq!(s.repair(&relay, need), Need::Nothing);
        if s.client.height().is_some() {
            assert_eq!(s.client.height(), Some(fr.height()));
            assert_matches_td(&s.client, fr.height(), "gaps");
        }
    }
    assert!(fills > 20, "{fills} gap fills");
    println!("{fills} gap fills, {} restarts, {} gaps seen", s.restarts, s.gaps);
    assert!(s.restarts >= 1);
    // The outage outlasted the relay's 40 frames: the subscriber restarted
    // from an image instead.
    let last = f.frames.len() as u64;
    assert_eq!(s.client.height(), Some(last));
}

#[test]
fn feed_carries_no_account_or_order_identifiers() {
    let f = fixture();
    // High-entropy identifiers only: small integers (account IDs, nonces)
    // collide with prices and quantities by chance. That the message can't
    // carry them follows from its schema: market, side, price, quantity,
    // count, and nothing else.
    let mut needles: Vec<Vec<u8>> = f.pubkeys.iter().map(|k| k.to_vec()).collect();
    for tx in &f.txs {
        needles.push(tx.leaf_hash().to_vec());
        let bytes = borsh::to_vec(tx).unwrap();
        needles.push(bytes[bytes.len() - 24..].to_vec());
    }
    assert!(f.orders.len() > 100);
    // Every needle is at least 24 bytes: index their first 24.
    let index: std::collections::HashSet<&[u8]> = needles.iter().map(|n| &n[..24]).collect();
    let mut scanned = 0usize;
    for fr in &f.frames {
        scanned += fr.data.len();
        for (i, w) in fr.data.windows(24).enumerate() {
            if index.contains(w) {
                let hit = needles.iter().any(|n| fr.data[i..].starts_with(n));
                assert!(!hit, "identifier found in the feed at height {}", fr.height());
            }
        }
    }
    println!(
        "scanned {scanned} feed bytes for {} identifiers ({} account keys, {} transactions)",
        needles.len(),
        f.pubkeys.len(),
        f.txs.len()
    );
}
