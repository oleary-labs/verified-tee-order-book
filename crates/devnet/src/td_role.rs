//! A TD replica process (outside TDX): restores from its newest snapshot,
//! follows finalized blocks from the notaries, applies them, exchanges
//! commitments with the other replicas, publishes feed frames to the relay,
//! snapshots to disk, and serves client sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypto::envelope::EpochSecret;
use faults::Injector;
use ingress::Pinned;
use session::proto::Hello;
use session::view::NodeView;
use session::{Identity, Server, TlsKey};
use td_node::divergence::{Checker, agreement};
use td_node::store::{FileStore, SnapshotStore};
use td_node::{Crypto, Halt, Keys, Replica, StepError};
use types::Height;
use types::batch::Batch;
use types::block::FinalizedBlock;
use types::hash::Hash32;

use crate::config::{Devnet, Node, random32};
use crate::net::{Event, KeyRequest, Msg, Net, NodeStatus, RELEASE_INFO, ReleasedKeys, next_event};

const RETRY: Duration = Duration::from_millis(250);
/// How many blocks ahead a catching-up TD fetches batches for.
const FETCH_AHEAD: u64 = 64;

struct Td {
    d: Devnet,
    j: u16,
    net: Net,
    view: Arc<NodeView<Crypto>>,
    registration: attest::Registration,
    kms_public: [u8; 32],
    snapshots: FileStore,
    checker: Checker,
    blocks: BTreeMap<Height, FinalizedBlock>,
    batches: BTreeMap<Hash32, Batch>,
    /// Batches asked for: when, and how many times. Each retry asks the
    /// next notary, so one that is down (or never answers) can't stall us.
    requested: BTreeMap<Hash32, (Instant, u64)>,
    latest_seen: Height,
    /// When catch-up progress was last logged.
    last_report: Instant,
    last_progress: Instant,
    last_agreement: Option<Hash32>,
    started: Instant,
    subscribed: BTreeSet<u16>,
    /// Boot phases and their durations, reported once the TD first serves.
    boot_timings: Option<Vec<(&'static str, u128)>>,
}

impl Td {
    fn height(&self) -> Height {
        self.view.height()
    }

    /// Which notary to ask: among those we're connected to (a notary that
    /// is down isn't asked at all), spread by `k`.
    fn notary_for(&self, k: u64) -> Node {
        let live: Vec<u16> = self.subscribed.iter().copied().collect();
        if live.is_empty() {
            return Node::Notary(((self.j as u64 + k) % self.d.notaries as u64) as u16);
        }
        Node::Notary(live[((self.j as u64 + k) % live.len() as u64) as usize])
    }

    /// Asks for the batches of blocks `from..from + FETCH_AHEAD` we hold
    /// but lack batches for, so catch-up isn't one round trip per block.
    /// Each retry of a batch goes to the next notary.
    fn fetch_ahead(&mut self, from: Height) {
        let now = Instant::now();
        let mut asks = Vec::new();
        for (&h, fb) in self.blocks.range(from..from + FETCH_AHEAD) {
            for (k, r) in fb.block.batches.iter().enumerate() {
                if self.batches.contains_key(&r.id) {
                    continue;
                }
                let tries = match self.requested.get(&r.id) {
                    Some((t, _)) if now < *t + RETRY => continue,
                    Some((_, n)) => n + 1,
                    None => 0,
                };
                asks.push((r.id, k as u64 + h + tries, tries));
            }
        }
        for (id, k, tries) in asks {
            self.requested.insert(id, (now, tries));
            let to = self.notary_for(k);
            self.net.send(to, &Msg::FetchBatch(id));
        }
    }

    fn subscribe(&mut self) {
        let from = self.height() + 1;
        for i in 0..self.d.notaries {
            if self.net.send(Node::Notary(i), &Msg::Subscribe { from }) {
                self.subscribed.insert(i);
            }
        }
    }

    fn progress(&mut self) {
        loop {
            let h = self.height() + 1;
            let Some(fb) = self.blocks.get(&h).cloned() else { return };
            match self.view.with_replica(|r| (r.precheck(&fb), None)) {
                Ok(()) => {}
                Err(StepError::Rejected(why)) => {
                    eprintln!("td-{}: rejected block {h}: {why:?}", self.j);
                    self.blocks.remove(&h);
                    return;
                }
                Err(StepError::Halted(_)) => return,
            }
            if fb.block.batches.iter().any(|r| !self.batches.contains_key(&r.id)) {
                self.fetch_ahead(h);
                return;
            }
            let batches: Vec<Option<&Batch>> = fb.block.batches.iter().map(|r| self.batches.get(&r.id)).collect();
            let result = self.view.with_replica(|r| match r.apply_block(&fb, &batches) {
                Ok(a) => (Ok(a.clone()), Some(a)),
                Err(e) => (Err(e), None),
            });
            let applied = match result {
                Ok(a) => a,
                Err(StepError::Rejected(why)) => {
                    eprintln!("td-{}: rejected batches of {h}: {why:?}", self.j);
                    self.blocks.remove(&h);
                    return;
                }
                Err(StepError::Halted(_)) => return,
            };
            self.blocks.remove(&h);
            for r in &fb.block.batches {
                self.batches.remove(&r.id);
                self.requested.remove(&r.id);
            }
            self.last_progress = Instant::now();
            let sc = applied.commitment;
            self.last_agreement = Some(agreement(&sc.commitment));
            let reg = self.registration;
            self.observe(self.j, &reg, &sc);
            let msg = Msg::Commitment {
                replica: self.j,
                registration: Box::new(reg),
                sc,
            };
            for k in 0..self.d.tds {
                if k != self.j {
                    self.net.send(Node::Td(k), &msg);
                }
            }
            let frame = feed::Frame::new(self.j, sc, &applied.output.market_data);
            self.net.send(Node::Relay, &Msg::Frame(frame));
            if h.is_multiple_of(self.d.snapshot_every) {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&random32()[..16]);
                let bytes = self.view.with_replica(|r| (r.snapshot(nonce), None));
                if let Err(e) = self.snapshots.put(h, &bytes).and_then(|_| self.snapshots.prune(3)) {
                    eprintln!("td-{}: snapshot at {h} failed: {e}", self.j);
                }
            }
        }
    }

    fn observe(&mut self, from: u16, reg: &attest::Registration, sc: &types::commitment::SignedCommitment) {
        // Only output keys the KMS registered after attesting their TD.
        if !reg.verify(&self.kms_public) {
            eprintln!(
                "td-{}: commitment from td-{from} with an unregistered key; ignored",
                self.j
            );
            return;
        }
        self.checker.set_key(from, reg.output_key);
        if let Ok(Some(d)) = self.checker.observe(from, sc) {
            let height = d.height;
            eprintln!("td-{}: DIVERGENCE at height {height}: {:?}", self.j, d.results);
            self.view.with_replica(|r| {
                r.halt(Halt::Divergence { height });
                ((), None)
            });
        }
    }

    fn tick(&mut self) {
        if self.boot_timings.is_some() && self.view.height() >= self.latest_seen && self.latest_seen > 0 {
            let t = self.boot_timings.take().expect("checked");
            let parts: Vec<String> = t.iter().map(|(k, ms)| format!("{k} {ms} ms")).collect();
            eprintln!(
                "td-{}: serving {} ms after start ({}; then catch-up)",
                self.j,
                self.started.elapsed().as_millis(),
                parts.join(", ")
            );
        }
        if self.subscribed.len() < self.d.notaries as usize {
            self.subscribe();
        }
        let next = self.height() + 1;
        // Behind: say how catch-up is going every few seconds.
        if self.height() + 2 < self.latest_seen && self.last_report.elapsed() >= Duration::from_secs(5) {
            self.last_report = Instant::now();
            let waiting = self.blocks.get(&next).map(|fb| {
                fb.block
                    .batches
                    .iter()
                    .filter(|r| !self.batches.contains_key(&r.id))
                    .count()
            });
            eprintln!(
                "td-{}: catching up: at {} of {}, {} blocks and {} batches held, next block {}, {} batch requests open, subscribed to {:?}",
                self.j,
                self.height(),
                self.latest_seen,
                self.blocks.len(),
                self.batches.len(),
                match waiting {
                    Some(n) => format!("waits for {n} batches"),
                    None => "not received".into(),
                },
                self.requested.len(),
                self.subscribed,
            );
        }
        let stalled = self.last_progress.elapsed() > RETRY;
        if stalled && !self.blocks.contains_key(&next) {
            let to = self.notary_for(next + self.last_progress.elapsed().as_millis() as u64 / 250);
            self.net.send(to, &Msg::FetchBlock(next));
            self.net.send(to, &Msg::Status);
        }
        self.progress();
    }

    fn handle(&mut self, from: Node, msg: Msg) {
        match msg {
            Msg::Finalized(fb) => {
                let h = fb.block.height;
                if h > self.latest_seen {
                    self.latest_seen = h;
                    self.view.saw_certified(h);
                }
                if h > self.height() {
                    self.blocks.entry(h).or_insert(fb);
                }
                self.progress();
            }
            Msg::Batch(b) => {
                self.batches.entry(b.header.body.id()).or_insert(b);
                self.progress();
            }
            Msg::NodeStatus(st) => {
                // A notary's finalized height: the latest certified height.
                if matches!(from, Node::Notary(_)) {
                    self.latest_seen = self.latest_seen.max(st.height);
                    self.view.saw_certified(st.height);
                }
            }
            Msg::Commitment {
                replica,
                registration,
                sc,
            } => self.observe(replica, &registration, &sc),
            Msg::Status => {
                let latest = self.latest_seen;
                let (height, halted, serving) = self.view.with_replica(|r| {
                    (
                        (r.height(), r.halted().map(|h| format!("{h:?}")), r.can_serve(latest)),
                        None,
                    )
                });
                let st = NodeStatus {
                    height,
                    halted,
                    serving,
                    snapshot: self.snapshots.heights().ok().and_then(|h| h.first().copied()),
                    agreement: self.last_agreement,
                    items: self.blocks.len() as u64,
                    uptime_ms: self.started.elapsed().as_millis() as u64,
                    pid: std::process::id(),
                };
                self.net.send(from, &Msg::NodeStatus(st));
            }
            _ => {}
        }
    }
}

/// What a TD boot obtained from the KMS.
struct Booted {
    output: crypto::sig::Keypair,
    tls: TlsKey,
    hello: Hello,
    registration: attest::Registration,
    keys: ReleasedKeys,
}

/// Attests to the KMS and receives the keys. Retries until it succeeds: a
/// refusal means the policy doesn't (yet) approve this TD.
fn boot(
    d: &Devnet,
    j: u16,
    net: &Net,
    rx: &std::sync::mpsc::Receiver<Event>,
    timings: &mut Vec<(&'static str, u128)>,
) -> io::Result<Booted> {
    let t = Instant::now();
    let quoter: Box<dyn attest::Quoter> = if attest::TsmQuoter::available() {
        let tsm = attest::TsmQuoter::intel(Some(d.dir(Node::Td(j)).join("attest-cache")));
        if d.measured_image {
            // The image's boot chain measured us; RTMR3 must be untouched.
            let m = attest::Quoter::measurement(&tsm)?;
            eprintln!(
                "td-{j}: TDX guest on the measured image: MRTD {}, RTMR1 {}, RTMR2 {}, RTMR3 {}",
                attest::hex(&m.mrtd[..8]),
                attest::hex(&m.rtmr[1][..8]),
                attest::hex(&m.rtmr[2][..8]),
                if m.rtmr[3] == [0; 48] { "zero" } else { "NOT ZERO" },
            );
        } else {
            let h = attest::measure_binary(&tsm)?;
            eprintln!("td-{j}: TDX guest; binary {} measured into RTMR3", attest::hex(&h[..8]));
        }
        Box::new(tsm)
    } else {
        eprintln!("td-{j}: no TDX; using the devnet's mock quoter");
        Box::new(d.mock_quoter())
    };
    timings.push(("measure", t.elapsed().as_millis()));
    let output = crypto::sig::Keypair::from_seed(random32());
    let tls = TlsKey::generate();
    let wrap = crypto::wrap::WrapKey::from_seed(&random32());
    loop {
        let t = Instant::now();
        net.send(Node::Kms, &Msg::KmsChallenge);
        let nonce = match wait_for(rx, Duration::from_secs(2), |m| match m {
            Msg::KmsNonce(n) => Some(*n),
            _ => None,
        }) {
            Some(n) => n,
            None => continue,
        };
        timings.push(("nonce", t.elapsed().as_millis()));
        let t = Instant::now();
        let rd = attest::td_report_data(&output.public(), &tls.cert, &wrap.public(), &nonce);
        let evidence = match quoter.evidence(rd) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("td-{j}: quoting failed: {e}; retrying");
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        timings.push(("quote and collateral", t.elapsed().as_millis()));
        let t = Instant::now();
        let req = KeyRequest {
            evidence: evidence.clone(),
            output_key: output.public(),
            tls_cert: tls.cert.to_vec(),
            wrap_key: wrap.public(),
            nonce,
        };
        net.send(Node::Kms, &Msg::KmsRequest(Box::new(req)));
        let answer = wait_for(rx, Duration::from_secs(10), |m| match m {
            Msg::KmsRelease(r) => Some(Ok((**r).clone())),
            Msg::KmsRefused(why) => Some(Err(why.clone())),
            _ => None,
        });
        match answer {
            Some(Ok(rel)) => {
                let pt = wrap
                    .open(RELEASE_INFO, &nonce, &rel.enc, &rel.sealed)
                    .map_err(|_| io::Error::other("KMS release didn't open"))?;
                let keys: ReleasedKeys = borsh::from_slice(&pt)?;
                timings.push(("kms verify and release", t.elapsed().as_millis()));
                let hello = Hello {
                    evidence,
                    output_key: output.public(),
                    wrap_key: wrap.public(),
                    nonce,
                };
                return Ok(Booted {
                    output,
                    tls,
                    hello,
                    registration: rel.registration,
                    keys,
                });
            }
            Some(Err(why)) => {
                eprintln!("td-{j}: KMS refused: {why}; retrying in 10 s");
                std::thread::sleep(Duration::from_secs(10));
            }
            None => eprintln!("td-{j}: no answer from the KMS; retrying"),
        }
    }
}

/// Waits for a message matching `f`, dropping others (nothing else matters
/// before boot completes).
fn wait_for<T>(rx: &std::sync::mpsc::Receiver<Event>, timeout: Duration, f: impl Fn(&Msg) -> Option<T>) -> Option<T> {
    let end = Instant::now() + timeout;
    while let Some(ev) = next_event(rx, Some(end)) {
        if let Event::Msg(_, m) = ev
            && let Some(v) = f(&m)
        {
            return Some(v);
        }
        if Instant::now() >= end {
            break;
        }
    }
    None
}

pub fn run(d: &Devnet, j: u16) -> io::Result<()> {
    let started = Instant::now();
    let me = Node::Td(j);
    let dir = d.dir(me);
    std::fs::create_dir_all(&dir)?;
    let snapshots = FileStore::open(&dir.join("snapshots"), Arc::new(Injector::disabled()))?;
    let kms_public = d.kms_public()?;
    let mut addrs = BTreeMap::new();
    for n in d.nodes() {
        if matches!(n, Node::Notary(_) | Node::Td(_) | Node::Relay | Node::Kms) && n != me {
            addrs.insert(n, d.addr(n).expect("addr"));
        }
    }
    let (net, rx) = Net::start(me, d.listen_addr(me), addrs)?;
    let mut timings = Vec::new();
    let b = boot(d, j, &net, &rx, &mut timings)?;
    let keys = Keys {
        output: b.output,
        blinding: b.keys.blinding,
        snapshot: b.keys.snapshot,
        measurement: attest::measurement_digest(&b.registration.measurement),
    };
    let crypto = Crypto {
        chain: d.chain(),
        epochs: BTreeMap::from([(b.keys.epoch, EpochSecret::derive(b.keys.epoch, &b.keys.epoch_ikm))]),
        pinned: Pinned::default(),
        threads: 4,
    };
    let t = Instant::now();
    let (replica, skipped) = Replica::recover(d.td_config(), keys, crypto, &snapshots, || d.genesis());
    timings.push(("restore", t.elapsed().as_millis()));
    eprintln!(
        "td-{j}: restored at height {} ({} snapshots skipped)",
        replica.height(),
        skipped.len()
    );
    let latest_seen = replica.height();
    let view = Arc::new(NodeView::new(replica, 10_000));
    let identity = Identity::new(b.tls, b.hello);
    let _server = Server::start(&d.session_listen(j).to_string(), d.chain(), identity, view.clone())?;
    let mut td = Td {
        d: d.clone(),
        j,
        net,
        view,
        registration: b.registration,
        kms_public,
        snapshots,
        checker: Checker::new(d.chain(), BTreeMap::new()),
        blocks: BTreeMap::new(),
        batches: BTreeMap::new(),
        requested: BTreeMap::new(),
        latest_seen,
        last_report: Instant::now(),
        last_progress: Instant::now(),
        last_agreement: None,
        started,
        subscribed: BTreeSet::new(),
        boot_timings: Some(timings),
    };
    td.subscribe();
    // Learn the latest decided height before serving anyone.
    for i in 0..d.notaries {
        td.net.send(Node::Notary(i), &Msg::Status);
    }
    let mut next_tick = Instant::now() + Duration::from_millis(100);
    loop {
        match next_event(&rx, Some(next_tick)) {
            Some(Event::Msg(from, msg)) => td.handle(from, *msg),
            Some(Event::Disconnected(Node::Notary(i))) => {
                td.subscribed.remove(&i);
            }
            _ => {}
        }
        if Instant::now() >= next_tick {
            td.tick();
            next_tick = Instant::now() + Duration::from_millis(100);
        }
    }
}
