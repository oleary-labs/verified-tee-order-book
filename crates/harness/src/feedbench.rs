//! Chunk 8 measurements: feed size per block, relay fan-out over TCP, frame
//! verification cost, session latency, and the thin-market leakage study.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use adapter::inputs::StateStage;
use book::OrderRef;
use replay::blocks::{BlockRule, LogBlocks};
use types::market_data::MarketData;
use types::order::Side;
use workload::log::{LogReader, encode_log};
use workload::{Profile, WorkloadConfig, generate};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn pct(v: &mut [f64], q: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    if v.is_empty() {
        return 0.0;
    }
    v[((v.len() - 1) as f64 * q).round() as usize]
}

/// Replays a workload through the state machine, calling `each` with the
/// stage after every block and that block's feed message.
fn replay(cfg: &WorkloadConfig, block_ms: u64, mut each: impl FnMut(&StateStage, u64, &MarketData)) -> Result<()> {
    let w = generate(cfg)?;
    let (bytes, _) = encode_log(&w);
    let mut stage = StateStage::new(&w)?;
    let rule = BlockRule {
        interval_ns: block_ms * 1_000_000,
        max_entries: 1_000_000,
    };
    for item in LogBlocks::new(LogReader::open(bytes.as_slice())?, rule) {
        let (h, block) = item.map_err(|e| e.to_string())?;
        let input = stage.input_block(h, &block);
        let out = stage.state.apply(&input).map_err(|e| format!("{e:?}"))?;
        each(&stage, input.height, &out.market_data);
    }
    Ok(())
}

pub fn sizes(rate: u64, secs: u64) -> Result<()> {
    println!("== feed size per 200 ms block, {rate} orders/s, 8 markets, {secs} s per profile");
    println!(
        "{:<16} {:>8} {:>8} {:>8} {:>10} {:>9}",
        "profile", "p50 B", "p99 B", "max B", "image B", "kB/s"
    );
    for profile in Profile::ALL {
        let cfg = WorkloadConfig {
            profile,
            seed: 1,
            duration_ns: secs * 1_000_000_000,
            rate_per_sec: rate,
            markets: 8,
            accounts: 1_000,
        };
        let (mut sizes, mut images, mut total) = (Vec::new(), Vec::new(), 0u64);
        replay(&cfg, 200, |_, _, md| {
            let n = borsh::object_length(md).expect("encodable");
            total += n as u64;
            if md.markets.iter().any(|m| m.image.is_some()) {
                images.push(n as f64);
            } else {
                sizes.push(n as f64);
            }
        })?;
        println!(
            "{:<16} {:>8.0} {:>8.0} {:>8.0} {:>10.0} {:>9.1}",
            profile.name(),
            pct(&mut sizes, 0.5),
            pct(&mut sizes, 0.99),
            pct(&mut sizes, 1.0),
            pct(&mut images, 0.5),
            total as f64 / secs as f64 / 1e3
        );
    }
    Ok(())
}

/// Frames to fan out: a Mixed workload's feed, framed as the relay sends it.
fn frames(rate: u64) -> Result<Vec<Vec<u8>>> {
    let cfg = WorkloadConfig {
        profile: Profile::Mixed,
        seed: 2,
        duration_ns: 20_000_000_000,
        rate_per_sec: rate,
        markets: 8,
        accounts: 1_000,
    };
    let mut out = Vec::new();
    replay(&cfg, 200, |_, _, md| out.push(borsh::to_vec(md).expect("encodable")))?;
    Ok(out)
}

/// A frame on the wire: length, send time (ns since the bench started), payload.
fn send_frame(w: &mut impl Write, sent_ns: u64, payload: &[u8]) -> std::io::Result<()> {
    w.write_all(&((payload.len() + 8) as u32).to_le_bytes())?;
    w.write_all(&sent_ns.to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

/// Fans `frames` out to `subs` TCP subscribers on loopback, one writer
/// thread per subscriber. `interval` paces frames (None: as fast as
/// possible). Returns per-frame delivery latencies (ms) and the elapsed time.
fn fan_out(frames: &[Vec<u8>], subs: usize, interval: Option<Duration>) -> Result<(Vec<f64>, f64)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let start = Instant::now();
    let n = frames.len();
    // Subscribers: read every frame, record latency.
    let (lat_tx, lat_rx) = mpsc::channel::<Vec<f64>>();
    let mut readers = Vec::new();
    let mut accepted = Vec::new();
    for _ in 0..subs {
        let lat_tx = lat_tx.clone();
        let s = TcpStream::connect(addr)?;
        // Accept as we go, so the listen backlog never fills.
        accepted.push(listener.accept()?.0);
        readers.push(std::thread::spawn(move || {
            let mut r = BufReader::with_capacity(1 << 16, s);
            let mut lat = Vec::with_capacity(n);
            let mut buf = Vec::new();
            for _ in 0..n {
                let mut len = [0u8; 4];
                if r.read_exact(&mut len).is_err() {
                    break;
                }
                buf.resize(u32::from_le_bytes(len) as usize, 0);
                if r.read_exact(&mut buf).is_err() {
                    break;
                }
                let sent = u64::from_le_bytes(buf[..8].try_into().expect("8 bytes"));
                lat.push((start.elapsed().as_nanos() as u64 - sent) as f64 / 1e6);
            }
            let _ = lat_tx.send(lat);
        }));
    }
    drop(lat_tx);
    // Relay: a writer thread per subscriber, fed through a bounded queue.
    let mut queues = Vec::new();
    let mut writers = Vec::new();
    for s in accepted {
        s.set_nodelay(true)?;
        let (tx, rx) = mpsc::sync_channel::<(u64, Arc<Vec<u8>>)>(4_096);
        queues.push(tx);
        writers.push(std::thread::spawn(move || {
            let mut w = BufWriter::with_capacity(1 << 16, s);
            for (sent, f) in rx {
                if send_frame(&mut w, sent, &f).is_err() {
                    break;
                }
            }
        }));
    }
    let t0 = Instant::now();
    for (i, f) in frames.iter().enumerate() {
        if let Some(iv) = interval {
            let due = t0 + iv * i as u32;
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(d);
            }
        }
        let f = Arc::new(f.clone());
        let sent = start.elapsed().as_nanos() as u64;
        for q in &queues {
            q.send((sent, f.clone())).map_err(|_| "subscriber gone")?;
        }
    }
    drop(queues);
    for w in writers {
        w.join().map_err(|_| "writer panicked")?;
    }
    let mut all = Vec::new();
    for l in lat_rx {
        all.extend(l);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    for r in readers {
        r.join().map_err(|_| "reader panicked")?;
    }
    if all.len() != subs * n {
        return Err(format!("delivered {} of {}", all.len(), subs * n).into());
    }
    Ok((all, elapsed))
}

pub fn fanout(rate: u64, subscriber_counts: &[usize]) -> Result<()> {
    let fr = frames(rate)?;
    let bytes: usize = fr.iter().map(|f| f.len()).sum();
    println!(
        "\n== relay fan-out over TCP loopback: {} frames, mean {:.0} B ({} orders/s Mixed, 200 ms blocks)",
        fr.len(),
        bytes as f64 / fr.len() as f64,
        rate
    );
    for &subs in subscriber_counts {
        let (mut lat, _) = fan_out(&fr, subs, Some(Duration::from_millis(200)))?;
        let (_, blast) = fan_out(&fr, subs, None)?;
        println!(
            "{subs:>5} subscribers: at 5 frames/s latency p50 {:.2} ms, p99 {:.2} ms, max {:.2} ms; flat out {:.0} frames/s ({:.0} MB/s delivered)",
            pct(&mut lat, 0.5),
            pct(&mut lat, 0.99),
            pct(&mut lat, 1.0),
            fr.len() as f64 / blast,
            (bytes * subs) as f64 / blast / 1e6
        );
    }
    Ok(())
}

pub fn verify_cost() -> Result<()> {
    use crypto::sig::Keypair;
    use types::commitment::{BlockCommitment, SignedCommitment};
    let fr = frames(20_000)?;
    let key = Keypair::from_seed([3; 32]);
    let chain = [0u8; 32];
    let signed: Vec<feed::Frame> = fr
        .iter()
        .enumerate()
        .map(|(i, data)| {
            let commitment = BlockCommitment {
                height: i as u64 + 1,
                block_hash: [0; 32],
                prev_commitment: [0; 32],
                outcomes_root: [0; 32],
                state_root: [0; 32],
                market_data_hash: types::hash::hash_parts(types::hash::Domain::MarketData, &[data]),
                code_measurement: [0; 48],
            };
            feed::Frame {
                replica: 0,
                commitment: SignedCommitment {
                    commitment,
                    sig: key.sign(&commitment.signing_message(&chain)),
                },
                data: data.clone(),
            }
        })
        .collect();
    let v = feed::Verifier::new(chain, BTreeMap::from([(0, key.public())]));
    let t = Instant::now();
    let mut client = feed::L2Client::new();
    for f in &signed {
        let md = v.verify(f).map_err(|e| format!("{e:?}"))?;
        client.apply(f.height(), &md).map_err(|e| format!("{e:?}"))?;
    }
    let per = t.elapsed().as_secs_f64() / signed.len() as f64;
    println!(
        "\n== subscriber: verify + decode + apply a frame (20k orders/s Mixed): {:.1} us per frame",
        per * 1e6
    );
    Ok(())
}

// ------------------------------------------------------------- leakage study

#[derive(Clone, Copy, Debug)]
pub struct Mitigation {
    pub name: &'static str,
    /// Publish only the best `top` levels per side.
    pub top: Option<usize>,
    /// Round quantities down to a multiple of this, and drop counts.
    pub bucket: Option<u128>,
    /// Publish every `every` blocks.
    pub every: u64,
    pub counts: bool,
}

pub const MITIGATIONS: [Mitigation; 7] = [
    Mitigation {
        name: "full L2, every block",
        top: None,
        bucket: None,
        every: 1,
        counts: true,
    },
    Mitigation {
        name: "no order counts",
        top: None,
        bucket: None,
        every: 1,
        counts: false,
    },
    Mitigation {
        name: "top 5 levels",
        top: Some(5),
        bucket: None,
        every: 1,
        counts: true,
    },
    Mitigation {
        name: "bucket 10 lots",
        top: None,
        bucket: Some(10),
        every: 1,
        counts: false,
    },
    Mitigation {
        name: "every 5 blocks (1 s)",
        top: None,
        bucket: None,
        every: 5,
        counts: true,
    },
    Mitigation {
        name: "every 25 blocks (5 s)",
        top: None,
        bucket: None,
        every: 25,
        counts: true,
    },
    Mitigation {
        name: "top 5 + bucket 10 + every 5",
        top: Some(5),
        bucket: Some(10),
        every: 5,
        counts: false,
    },
];

/// A market's resting orders at one moment: order to (side, price, qty).
type L3 = BTreeMap<OrderRef, (Side, u64, u64)>;

/// Per level, each change between two publications: `Some((order, qty))`
/// for a newly resting order, `None` for anything else.
type Changes = BTreeMap<(Side, u64), Vec<Option<(OrderRef, u64)>>>;

fn l3(stage: &StateStage, markets: u16) -> BTreeMap<u16, L3> {
    (0..markets)
        .filter_map(|m| {
            let b = stage.state.book(m)?;
            Some((
                m,
                b.orders()
                    .into_iter()
                    .map(|r| (r.order, (r.side, r.price_ticks, r.qty_lots)))
                    .collect(),
            ))
        })
        .collect()
}

/// Published depth per level under a mitigation: (side, price) to (qty, count).
fn published(book: &L3, m: &Mitigation) -> BTreeMap<(Side, u64), (u128, u32)> {
    let mut levels: BTreeMap<(Side, u64), (u128, u32)> = BTreeMap::new();
    for (side, price, qty) in book.values() {
        let e = levels.entry((*side, *price)).or_default();
        e.0 += *qty as u128;
        e.1 += 1;
    }
    if let Some(top) = m.top {
        let bids: BTreeSet<u64> = levels
            .keys()
            .filter(|k| k.0 == Side::Bid)
            .map(|k| k.1)
            .rev()
            .take(top)
            .collect();
        let asks: BTreeSet<u64> = levels
            .keys()
            .filter(|k| k.0 == Side::Ask)
            .map(|k| k.1)
            .take(top)
            .collect();
        levels.retain(|(s, p), _| {
            if *s == Side::Bid {
                bids.contains(p)
            } else {
                asks.contains(p)
            }
        });
    }
    for v in levels.values_mut() {
        if let Some(b) = m.bucket {
            v.0 = v.0 / b * b;
        }
        if !m.counts {
            v.1 = 0;
        }
    }
    levels
}

#[derive(Default)]
struct Tally {
    /// Orders that rested and survived to a publication.
    visible_candidates: u64,
    /// ... of which the feed reveals exactly (sole change at a published
    /// level, published quantity change equal to the order's size).
    exposed: u64,
    /// ... and of those, ones a count change proves were a single order.
    certain: u64,
}

pub fn leakage(rate: u64, secs: u64, markets: u16) -> Result<()> {
    let cfg = WorkloadConfig {
        profile: Profile::Mixed,
        seed: 6,
        duration_ns: secs * 1_000_000_000,
        rate_per_sec: rate,
        markets,
        accounts: 40,
    };
    // Record each market's L3 book after every block.
    let mut books: Vec<BTreeMap<u16, L3>> = Vec::new();
    replay(&cfg, 200, |stage, _, _| books.push(l3(stage, markets)))?;
    println!(
        "\n== leakage: {rate} orders/s over {markets} markets ({:.1} orders per market per block), {} blocks",
        rate as f64 / markets as f64 / 5.0,
        books.len()
    );
    println!(
        "{:<30} {:>10} {:>10} {:>10}",
        "mitigation", "survive", "exposed", "certain"
    );
    // Every order that rested and was seen by a per-block publication: the
    // common base, so slower publication gets credit for orders it hides.
    let mut base = 0;
    for m in MITIGATIONS {
        let mut t = Tally::default();
        let pubs: Vec<usize> = (0..books.len())
            .filter(|i| (*i as u64 + 1).is_multiple_of(m.every))
            .collect();
        for w in pubs.windows(2) {
            let (a, b) = (&books[w[0]], &books[w[1]]);
            for (mk, now) in b {
                let empty = L3::new();
                let before = a.get(mk).unwrap_or(&empty);
                // Every change per level between the two publications.
                let mut changes: Changes = BTreeMap::new();
                for (r, (s, p, q)) in now {
                    match before.get(r) {
                        None => changes.entry((*s, *p)).or_default().push(Some((*r, *q))),
                        Some(old) if old.2 != *q => changes.entry((*s, *p)).or_default().push(None),
                        Some(_) => {}
                    }
                }
                for (r, (s, p, _)) in before {
                    if !now.contains_key(r) {
                        changes.entry((*s, *p)).or_default().push(None);
                    }
                }
                let (pa, pb) = (published(before, &m), published(now, &m));
                for (level, cs) in &changes {
                    t.visible_candidates += cs.iter().flatten().count() as u64;
                    let [Some((_, qty))] = cs.as_slice() else { continue };
                    let Some(after) = pb.get(level) else { continue };
                    let prior = pa.get(level).copied().unwrap_or((0, 0));
                    if after.0.checked_sub(prior.0) == Some(*qty as u128) {
                        t.exposed += 1;
                        if m.counts && after.1 == prior.1 + 1 {
                            t.certain += 1;
                        }
                    }
                }
            }
        }
        if m.every == 1 && base == 0 {
            base = t.visible_candidates;
        }
        let pc = |x: u64| 100.0 * x as f64 / base.max(1) as f64;
        println!(
            "{:<30} {:>9.1}% {:>9.1}% {:>9.1}%",
            m.name,
            pc(t.visible_candidates),
            pc(t.exposed),
            pc(t.certain)
        );
    }
    Ok(())
}

// ------------------------------------------------------------- sessions

pub fn sessions(clients: &[usize]) -> Result<()> {
    use adapter::TEST_CHAIN;
    use adapter::inputs::TEST_BLINDING_KEY;
    use session::proto::{Request, Response};
    use session::view::NodeView;
    use session::{Client, Identity, Policy, Server};
    use td_node::testkit::{Chain, config, keys};
    use td_node::{Crypto, Replica};

    let accounts = 1_000u32;
    let w = generate(&WorkloadConfig {
        profile: Profile::Mixed,
        seed: 9,
        duration_ns: 5_000_000_000,
        rate_per_sec: 10_000,
        markets: 8,
        accounts,
    })?;
    let adapted = adapter::adapt(&w)?;
    let txs = adapter::envelopes::build(&w, &adapted);
    let chain = Chain::build(TEST_CHAIN, 4, &txs, 1_000, 2);
    let crypto = Crypto {
        chain: TEST_CHAIN,
        epochs: BTreeMap::from([(1, adapter::epoch_secret())]),
        pinned: ingress::Pinned::default(),
        threads: 8,
        custody: None,
    };
    let replica = Replica::genesis(
        config(TEST_CHAIN, 4, 4),
        keys(0, TEST_BLINDING_KEY),
        crypto,
        adapter::inputs::genesis_inputs(&w),
    );
    let view = Arc::new(NodeView::new(replica, 1_000));
    for fb in &chain.blocks {
        let b = chain.batches_for(fb);
        view.with_replica(|r| {
            let a = r.apply_block(fb, &b).expect("valid chain");
            ((), Some(a))
        });
    }
    let attestor = attest::MockQuoter {
        key: crypto::sig::Keypair::from_seed([0xa7; 32]),
        measurement: attest::Measurement {
            mrtd: [0x4d; 48],
            rtmr: [[0; 48]; 4],
        },
    };
    let identity = Identity::attested(&attestor, keys(0, TEST_BLINDING_KEY).output, [0; 32], Vec::new())?;
    let server = Server::start("127.0.0.1:0", TEST_CHAIN, identity, view.clone())?;
    let policy = Policy {
        chain: TEST_CHAIN,
        roots: [0; 32],
        attestation: attest::Policy {
            measurements: vec![attestor.measurement],
            tcb_statuses: vec![],
            mock_attestor: Some(attestor.key.public()),
            ..attest::Policy::default()
        },
        registration: None,
    };
    println!(
        "\n== sessions: {} accounts, {} resting orders, TLS 1.3 + mock attestation over loopback",
        accounts,
        view.with_replica(|r| (r.state().resting_orders(), None))
    );

    // Handshake: TCP, TLS, quote check, account authentication.
    let mut hs = Vec::new();
    for i in 0..200u32 {
        let t = Instant::now();
        let c = Client::connect(
            server.addr,
            &policy,
            i % accounts,
            &adapter::account_keypair(i % accounts),
        )
        .map_err(|e| format!("{e:?}"))?;
        hs.push(t.elapsed().as_secs_f64() * 1e3);
        drop(c);
    }
    println!(
        "connect + attest + authenticate: p50 {:.2} ms, p99 {:.2} ms",
        pct(&mut hs, 0.5),
        pct(&mut hs, 0.99)
    );

    let mut c = Client::connect(server.addr, &policy, 7, &adapter::account_keypair(7)).map_err(|e| format!("{e:?}"))?;
    for (name, req) in [
        ("balances", Request::Balances),
        ("open orders", Request::OpenOrders),
        ("fills", Request::Fills { after: 0 }),
    ] {
        let mut lat = Vec::new();
        for _ in 0..2_000 {
            let t = Instant::now();
            let r = c.request(&req)?;
            lat.push(t.elapsed().as_secs_f64() * 1e6);
            if matches!(r, Response::Denied(_) | Response::NotCaughtUp { .. }) {
                return Err(format!("{r:?}").into());
            }
        }
        println!(
            "{name:<12} p50 {:.0} us, p99 {:.0} us",
            pct(&mut lat, 0.5),
            pct(&mut lat, 0.99)
        );
    }

    // Many clients at once, idle and while blocks are applied: the node
    // holds the state's write lock 40 ms out of every 200 ms.
    for applying in [false, true] {
        for &k in clients {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let writer = applying.then(|| {
                let (view, stop) = (view.clone(), stop.clone());
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        view.with_replica(|_| {
                            std::thread::sleep(Duration::from_millis(40));
                            ((), None)
                        });
                        std::thread::sleep(Duration::from_millis(160));
                    }
                })
            });
            let handles: Vec<_> = (0..k)
                .map(|i| {
                    let policy = policy.clone();
                    let addr = server.addr;
                    std::thread::spawn(move || -> Vec<f64> {
                        let a = i as u32 % accounts;
                        let mut c = Client::connect(addr, &policy, a, &adapter::account_keypair(a)).expect("connect");
                        let mut lat = Vec::new();
                        let end = Instant::now() + Duration::from_secs(2);
                        while Instant::now() < end {
                            let t = Instant::now();
                            c.request(&Request::OpenOrders).expect("query");
                            lat.push(t.elapsed().as_secs_f64() * 1e3);
                        }
                        lat
                    })
                })
                .collect();
            let mut all: Vec<f64> = handles.into_iter().flat_map(|h| h.join().expect("client")).collect();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(w) = writer {
                w.join().map_err(|_| "writer panicked")?;
            }
            println!(
                "{k:>3} clients{}: {:.0} queries/s, p50 {:.2} ms, p99 {:.2} ms, max {:.1} ms",
                if applying { ", blocks applying" } else { "" },
                all.len() as f64 / 2.0,
                pct(&mut all, 0.5),
                pct(&mut all, 0.99),
                pct(&mut all, 1.0)
            );
        }
    }
    Ok(())
}
