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
use crate::net::{Event, KeyRequest, Msg, Net, NodeStatus, RELEASE_INFO, ReleasedKeys, TdReg, next_event};

const RETRY: Duration = Duration::from_millis(250);
/// How many blocks ahead a catching-up TD fetches batches for.
const FETCH_AHEAD: u64 = 64;

struct Td {
    d: Devnet,
    j: u16,
    /// The trust roots this TD booted with, bound into every quote.
    roots: [u8; 32],
    net: Net,
    view: Arc<NodeView<Crypto>>,
    registration: TdReg,
    /// The single KMS's key, or the custody set's announcement chain:
    /// what peers' registrations are checked against.
    kms_public: Option<[u8; 32]>,
    custody: Option<kms_node::chain::Chain>,
    last_links: Instant,
    /// Custody mode: what a key fetch needs, and the fetch under way.
    quoter: Box<dyn attest::Quoter>,
    output_key: [u8; 32],
    tls_cert: Vec<u8>,
    /// Epochs a block stalled on.
    want: BTreeSet<u16>,
    fetch: Option<Fetch>,
    last_fetch: Instant,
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
    /// The next block, once its certificate has checked out: it waits for
    /// its batches without being checked again for every message.
    prechecked: Option<(Height, Hash32)>,
    last_agreement: Option<Hash32>,
    started: Instant,
    subscribed: BTreeSet<u16>,
    /// Boot phases and their durations, reported once the TD first serves.
    boot_timings: Option<Vec<(&'static str, u128)>>,
}

/// A key fetch from the custodians, in flight.
struct Fetch {
    epochs: Vec<u64>,
    wrap: crypto::wrap::WrapKey,
    nonces: Vec<(u32, [u8; 32])>,
    started: Instant,
    /// When the request went out, and how many custodians it went to.
    sent: Option<(Instant, usize)>,
    answers: Vec<Result<Vec<kms_node::release::Release>, String>>,
}

impl Td {
    /// Key epochs this replica holds.
    fn held(&self) -> BTreeSet<u16> {
        self.view
            .with_replica(|r| (r.prevalidator_mut().epochs.keys().copied().collect(), None))
    }

    /// Custody mode: fetches keys for epochs the schedule in state names
    /// (or a block stalled on) that this replica doesn't hold, from the
    /// custodians, as at boot: nonces, one quote, one request, shares
    /// checked and combined.
    fn fetch_keys(&mut self) {
        if self.custody.is_none() {
            return;
        }
        let Ok(origin) = self.d.custody_origin() else { return };
        let current = kms_node::node::epoch_of(&[], self.d.epoch_ms, self.d.custody_now(origin));
        let scheduled: Vec<u16> = self.view.with_replica(|r| {
            (
                r.state()
                    .key_schedule()
                    .map(|s| s.epochs.iter().map(|(e, _)| *e).collect())
                    .unwrap_or_default(),
                None,
            )
        });
        let held = self.held();
        // Custodians release the previous, current and next epochs only.
        let mut want: BTreeSet<u64> = scheduled
            .iter()
            .chain(self.want.iter())
            .filter(|e| !held.contains(e))
            .map(|e| u64::from(*e))
            .filter(|e| e + 1 >= current && *e <= current + 1)
            .collect();
        self.want.retain(|e| !held.contains(e));
        match self.fetch.take() {
            None => {
                if want.is_empty() || self.last_fetch.elapsed() < Duration::from_secs(2) {
                    return;
                }
                self.last_fetch = Instant::now();
                for i in 0..self.d.custodians {
                    self.net.send(Node::Custodian(i), &Msg::ReleaseNonce);
                }
                self.fetch = Some(Fetch {
                    epochs: std::mem::take(&mut want).into_iter().collect(),
                    wrap: crypto::wrap::WrapKey::from_seed(&random32()),
                    nonces: Vec::new(),
                    started: Instant::now(),
                    sent: None,
                    answers: Vec::new(),
                });
            }
            Some(mut f) if f.sent.is_none() => {
                let all = f.nonces.len() == self.d.custodians as usize;
                if !all && f.started.elapsed() < Duration::from_secs(1) {
                    self.fetch = Some(f);
                    return;
                }
                if f.nonces.is_empty() {
                    return;
                }
                f.nonces.sort();
                let ctx = self.d.custody_ctx();
                let mut req = kms_node::release::ReleaseRequest {
                    epochs: f.epochs.clone(),
                    evidence: match self.quoter.evidence([0; 64]) {
                        Ok(e) => e,
                        Err(_) => return,
                    },
                    output_key: self.output_key,
                    tls_cert: self.tls_cert.clone(),
                    wrap_key: f.wrap.public(),
                    nonces: f.nonces.clone(),
                    ticket: kms_node::release::TdTicket::issue(&self.d.td_operator(), 0, &ctx, &self.output_key),
                    roots: self.roots,
                };
                match self.quoter.evidence(kms_node::release::report_data(&req)) {
                    Ok(e) => req.evidence = e,
                    Err(e) => {
                        eprintln!("td-{}: quoting failed: {e}", self.j);
                        return;
                    }
                }
                let bytes = borsh::to_vec(&req).expect("encodable");
                for (node, _) in &f.nonces {
                    self.net
                        .send(Node::Custodian(*node as u16), &Msg::ReleaseRequest(bytes.clone()));
                }
                f.sent = Some((Instant::now(), f.nonces.len()));
                self.fetch = Some(f);
            }
            Some(f) => {
                let (at, n) = f.sent.expect("checked");
                if f.answers.len() < n && at.elapsed() < Duration::from_secs(3) {
                    self.fetch = Some(f);
                    return;
                }
                self.finish_fetch(f);
            }
        }
    }

    fn finish_fetch(&mut self, f: Fetch) {
        use kms_node::release::{RELEASE_INFO, reconstruct, seal_aad};
        let mut shares: BTreeMap<u64, Vec<(u32, [u8; 32])>> = BTreeMap::new();
        for a in f.answers {
            match a {
                Ok(rels) => {
                    for r in rels {
                        let Ok(pt) = f.wrap.open(RELEASE_INFO, &seal_aad(r.epoch, r.node), &r.enc, &r.sealed) else {
                            continue;
                        };
                        if let Ok(s) = <[u8; 32]>::try_from(pt.as_slice()) {
                            shares.entry(r.epoch).or_default().push((r.node, s));
                        }
                    }
                }
                Err(why) => eprintln!("td-{}: key fetch refused: {why}", self.j),
            }
        }
        for (e, s) in shares {
            let Some(a) = self.custody.as_ref().and_then(|c| c.best(e)) else {
                // Not in our chain yet: get links, and try again.
                for i in 0..self.d.custodians {
                    self.net.send(Node::Custodian(i), &Msg::GetLinks);
                }
                continue;
            };
            let secret = reconstruct(a, &s).and_then(|x| {
                EpochSecret::from_scalar(e as u16, &x)
                    .filter(|x| Some(x.public().pk) == kms_node::release::group_key_uncompressed(a))
                    .ok_or_else(|| "the secret doesn't match the announced key".to_string())
            });
            match secret {
                Ok(x) => {
                    self.view.with_replica(|r| {
                        r.prevalidator_mut().epochs.insert(e as u16, x);
                        ((), None)
                    });
                    eprintln!("td-{}: key for epoch {e} from {} custodians", self.j, s.len());
                }
                Err(why) => eprintln!("td-{}: epoch {e}: {why}", self.j),
            }
        }
    }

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
    /// Each retry of a batch goes to the next notary, after a backoff.
    fn fetch_ahead(&mut self, from: Height) {
        let now = Instant::now();
        let mut asks = Vec::new();
        for (&h, fb) in self.blocks.range(from..from + FETCH_AHEAD) {
            for (k, r) in fb.block.batches.iter().enumerate() {
                if self.batches.contains_key(&r.id) {
                    continue;
                }
                let tries = match self.requested.get(&r.id) {
                    // Each retry waits twice as long as the last, to 8 s:
                    // replies still queued behind others aren't lost, and
                    // asking again only lengthens the queue.
                    Some((t, n)) if now < *t + RETRY * (1 << (*n).min(5)) => continue,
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
            let id = (h, fb.block.hash());
            match self.prechecked {
                Some(p) if p == id => {}
                _ => match self.view.with_replica(|r| (r.precheck(&fb), None)) {
                    Ok(()) => self.prechecked = Some(id),
                Err(StepError::Rejected(why)) => {
                    eprintln!("td-{}: rejected block {h}: {why:?}", self.j);
                    self.blocks.remove(&h);
                    return;
                }
                Err(StepError::Halted(_) | StepError::MissingKey(_)) => return,
                },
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
                Err(StepError::MissingKey(e)) => {
                    // Wait for the key rather than reject what other
                    // replicas would accept.
                    if self.want.insert(e) {
                        eprintln!("td-{}: block {h} needs key epoch {e}; fetching it", self.j);
                    }
                    return;
                }
            };
            self.blocks.remove(&h);
            for r in &fb.block.batches {
                self.batches.remove(&r.id);
                self.requested.remove(&r.id);
            }
            self.last_progress = Instant::now();
            let sc = applied.commitment;
            self.last_agreement = Some(agreement(&sc.commitment));
            let reg = self.registration.clone();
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

    /// Whether `reg` registers its output key: signed by the KMS, or by t
    /// custodians of its epoch (checked against the announcement chain).
    fn registered(&self, reg: &TdReg) -> bool {
        match reg {
            TdReg::Kms(r) => self.kms_public.is_some_and(|k| r.verify(&k)),
            TdReg::Custody(r) => self
                .custody
                .as_ref()
                .and_then(|c| c.best(r.epoch))
                .is_some_and(|a| r.verify(&self.d.custody_ctx(), a)),
        }
    }

    fn observe(&mut self, from: u16, reg: &TdReg, sc: &types::commitment::SignedCommitment) {
        // Only output keys registered after attesting their TD.
        if !self.registered(reg) {
            eprintln!(
                "td-{}: commitment from td-{from} with an unregistered key; ignored",
                self.j
            );
            return;
        }
        self.checker.set_key(from, reg.output_key());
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
        self.fetch_keys();
        // Keep the announcement chain current, to check peers' registrations.
        if self.custody.is_some() && self.last_links.elapsed() >= Duration::from_secs(5) {
            self.last_links = Instant::now();
            for i in 0..self.d.custodians {
                self.net.send(Node::Custodian(i), &Msg::GetLinks);
            }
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
            Msg::Links(links) => {
                if let Some(c) = self.custody.as_mut() {
                    add_links(c, &links);
                }
            }
            Msg::ReleaseNonceIs { node, nonce } => {
                if let Some(f) = self.fetch.as_mut()
                    && f.sent.is_none()
                    && !f.nonces.iter().any(|(n, _)| *n == u32::from(node))
                {
                    f.nonces.push((u32::from(node), nonce));
                }
            }
            Msg::Released(b) => {
                if let Some(f) = self.fetch.as_mut()
                    && f.sent.is_some()
                {
                    f.answers.push(borsh::from_slice(&b).map_err(|e| e.to_string()));
                }
            }
            Msg::ReleaseRefused { node, reason } => {
                if let Some(f) = self.fetch.as_mut()
                    && f.sent.is_some()
                {
                    f.answers.push(Err(format!("custodian-{node}: {reason}")));
                }
            }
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

/// What a TD boot obtained from the KMS or the custody set.
struct Booted {
    output: crypto::sig::Keypair,
    tls: TlsKey,
    hello: Hello,
    registration: TdReg,
    epochs: BTreeMap<u16, EpochSecret>,
    blinding: [u8; 32],
    snapshot: [u8; 32],
    custody: Option<kms_node::chain::Chain>,
    quoter: Box<dyn attest::Quoter>,
    roots: [u8; 32],
}

/// Adds sequenced links to a chain, oldest first; ones that don't verify
/// are ignored.
fn add_links(c: &mut kms_node::chain::Chain, links: &[Vec<u8>]) {
    let mut ls: Vec<kms_node::chain::ChainLink> = links.iter().filter_map(|b| borsh::from_slice(b).ok()).collect();
    ls.sort_by_key(|l| (l.announcement.epoch, l.announcement.generation));
    for l in &ls {
        let _ = c.add(l);
    }
}

/// Collects messages matching `f` until `done` says enough or the timeout.
fn collect<T>(
    rx: &std::sync::mpsc::Receiver<Event>,
    timeout: Duration,
    f: impl Fn(&Msg) -> Option<T>,
    done: impl Fn(&[T]) -> bool,
) -> Vec<T> {
    let end = Instant::now() + timeout;
    let mut out = Vec::new();
    while !done(&out) {
        match next_event(rx, Some(end)) {
            Some(Event::Msg(_, m)) => {
                if let Some(v) = f(&m) {
                    out.push(v);
                }
            }
            Some(_) => {}
            None => break,
        }
        if Instant::now() >= end {
            break;
        }
    }
    out
}

/// Boots from the custody set: learns the current epoch from the
/// announcement chain, collects a nonce from every custodian, quotes once
/// over all of them, and combines the shares t custodians release.
fn boot_custody(
    d: &Devnet,
    j: u16,
    net: &Net,
    rx: &std::sync::mpsc::Receiver<Event>,
    quoter: Box<dyn attest::Quoter>,
    timings: &mut Vec<(&'static str, u128)>,
) -> io::Result<Booted> {
    use kms_node::release::{
        RELEASE_INFO, Release, ReleaseRequest, TdRegistration, TdTicket, reconstruct, report_data, seal_aad,
    };
    let ctx = d.custody_ctx();
    let roots = d.trust_roots(None);
    let origin = d.custody_origin()?;
    let output = crypto::sig::Keypair::from_seed(random32());
    let tls = TlsKey::generate();
    let wrap = crypto::wrap::WrapKey::from_seed(&random32());
    let mut chain = kms_node::chain::Chain::new(ctx, d.custody_genesis());
    let custodians: Vec<Node> = (0..d.custodians).map(Node::Custodian).collect();
    loop {
        let t = Instant::now();
        for c in &custodians {
            net.send(*c, &Msg::GetLinks);
        }
        let got = collect(
            rx,
            Duration::from_secs(1),
            |m| match m {
                Msg::Links(ls) => Some(ls.clone()),
                _ => None,
            },
            |v| v.len() == custodians.len(),
        );
        for ls in &got {
            add_links(&mut chain, ls);
        }
        let current = kms_node::node::epoch_of(&[], d.epoch_ms, d.custody_now(origin));
        // Genesis (epoch 0) has no key: the first is epoch 1's.
        let Some(ann) = chain.best(current).filter(|a| !a.group_key.is_empty()).cloned() else {
            eprintln!("td-{j}: no key for epoch {current} yet; waiting");
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        timings.push(("announcement chain", t.elapsed().as_millis()));
        let t = Instant::now();
        for c in &custodians {
            net.send(*c, &Msg::ReleaseNonce);
        }
        let mut nonces = collect(
            rx,
            Duration::from_secs(2),
            |m| match m {
                Msg::ReleaseNonceIs { node, nonce } => Some((u32::from(*node), *nonce)),
                _ => None,
            },
            |v| v.len() == custodians.len(),
        );
        nonces.sort();
        if nonces.len() < ann.threshold as usize {
            eprintln!(
                "td-{j}: {} custodians answered, need {}; retrying",
                nonces.len(),
                ann.threshold
            );
            continue;
        }
        timings.push(("nonces", t.elapsed().as_millis()));
        let t = Instant::now();
        let mut req = ReleaseRequest {
            // The previous epoch too, for blocks still sealed to it.
            epochs: (current.saturating_sub(1).max(1)..=current + 1).collect(),
            evidence: quoter.evidence([0; 64])?,
            output_key: output.public(),
            tls_cert: tls.cert.to_vec(),
            wrap_key: wrap.public(),
            nonces: nonces.clone(),
            ticket: TdTicket::issue(&d.td_operator(), 0, &ctx, &output.public()),
            roots,
        };
        let evidence = match quoter.evidence(report_data(&req)) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("td-{j}: quoting failed: {e}; retrying");
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        req.evidence = evidence.clone();
        timings.push(("quote and collateral", t.elapsed().as_millis()));
        let t = Instant::now();
        let bytes = borsh::to_vec(&req)?;
        for (node, _) in &nonces {
            net.send(Node::Custodian(*node as u16), &Msg::ReleaseRequest(bytes.clone()));
        }
        let answers = collect(
            rx,
            Duration::from_secs(5),
            |m| match m {
                Msg::Released(b) => Some(borsh::from_slice::<Vec<Release>>(b).map_err(|e| e.to_string())),
                Msg::ReleaseRefused { node, reason } => Some(Err(format!("custodian-{node}: {reason}"))),
                _ => None,
            },
            |v| v.len() == nonces.len(),
        );
        let mut shares: BTreeMap<u64, Vec<(u32, [u8; 32])>> = BTreeMap::new();
        let mut sigs: BTreeMap<u64, Vec<(u32, types::Signature)>> = BTreeMap::new();
        let mut appraised = None;
        for a in answers {
            match a {
                Ok(rels) => {
                    for r in rels {
                        let Ok(pt) = wrap.open(RELEASE_INFO, &seal_aad(r.epoch, r.node), &r.enc, &r.sealed) else {
                            continue;
                        };
                        let Ok(s) = <[u8; 32]>::try_from(pt.as_slice()) else {
                            continue;
                        };
                        shares.entry(r.epoch).or_default().push((r.node, s));
                        sigs.entry(r.epoch).or_default().push((r.node, r.reg_sig));
                        appraised = Some((r.measurement, r.mock));
                    }
                }
                Err(why) => eprintln!("td-{j}: refused: {why}"),
            }
        }
        let mut epochs = BTreeMap::new();
        let mut registration = None;
        for (e, s) in &shares {
            let Some(a) = chain.best(*e) else { continue };
            let scalar = match reconstruct(a, s) {
                Ok(x) => x,
                Err(why) => {
                    eprintln!("td-{j}: epoch {e}: {why}");
                    continue;
                }
            };
            let Some(secret) = EpochSecret::from_scalar(*e as u16, &scalar) else {
                continue;
            };
            if Some(secret.public().pk) != kms_node::release::group_key_uncompressed(a) {
                eprintln!("td-{j}: epoch {e}: the secret doesn't match the announced key");
                continue;
            }
            epochs.insert(*e as u16, secret);
            if *e == current {
                let (measurement, mock) = appraised.expect("a release");
                registration = Some(TdRegistration {
                    epoch: *e,
                    output_key: output.public(),
                    measurement,
                    mock,
                    sigs: sigs[e].clone(),
                });
            }
        }
        let Some(registration) = registration.filter(|r| r.verify(&ctx, &ann)) else {
            eprintln!("td-{j}: no key for epoch {current} from the custodians; retrying in 2 s");
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };
        timings.push(("custodians verify and release", t.elapsed().as_millis()));
        eprintln!(
            "td-{j}: keys for epochs {:?} from {} custodians",
            epochs.keys().collect::<Vec<_>>(),
            shares.get(&current).map_or(0, Vec::len)
        );
        let (blinding, snapshot) = d.state_keys();
        let hello = Hello {
            evidence,
            output_key: output.public(),
            wrap_key: wrap.public(),
            nonce: kms_node::release::nonce_digest(&nonces),
            roots,
            registration: borsh::to_vec(&TdReg::Custody(registration.clone()))?,
            possession: [0; 64],
        };
        return Ok(Booted {
            output,
            tls,
            hello,
            registration: TdReg::Custody(registration),
            epochs,
            blinding,
            snapshot,
            custody: Some(chain),
            quoter,
            roots,
        });
    }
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
    if d.custodians > 0 {
        return boot_custody(d, j, net, rx, quoter, timings);
    }
    let output = crypto::sig::Keypair::from_seed(random32());
    let tls = TlsKey::generate();
    let wrap = crypto::wrap::WrapKey::from_seed(&random32());
    let roots = d.trust_roots(Some(&d.kms_public()?));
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
        let rd = attest::td_report_data(&output.public(), &tls.cert, &wrap.public(), &nonce, &roots);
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
            roots,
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
                    roots,
                    registration: borsh::to_vec(&TdReg::Kms(rel.registration))?,
                    possession: [0; 64],
                };
                return Ok(Booted {
                    output,
                    tls,
                    hello,
                    registration: TdReg::Kms(rel.registration),
                    epochs: BTreeMap::from([(keys.epoch, EpochSecret::derive(keys.epoch, &keys.epoch_ikm))]),
                    blinding: keys.blinding,
                    snapshot: keys.snapshot,
                    custody: None,
                    quoter,
                    roots,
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
    let kms_public = if d.custodians == 0 { Some(d.kms_public()?) } else { None };
    let mut addrs = BTreeMap::new();
    for n in d.nodes() {
        if matches!(
            n,
            Node::Notary(_) | Node::Td(_) | Node::Relay | Node::Kms | Node::Custodian(_)
        ) && n != me
        {
            addrs.insert(n, d.addr(n).expect("addr"));
        }
    }
    let (net, rx) = Net::start(me, d.listen_addr(me), addrs)?;
    let mut timings = Vec::new();
    let b = boot(d, j, &net, &rx, &mut timings)?;
    let output_key = b.output.public();
    let tls_cert = b.tls.cert.to_vec();
    // Sessions prove, per connection, that this TD holds its output key.
    let session_key = b.output.clone();
    let keys = Keys {
        output: b.output,
        blinding: b.blinding,
        snapshot: b.snapshot,
        measurement: attest::measurement_digest(b.registration.measurement()),
    };
    let custody = if d.custodians > 0 {
        Some(d.custody_ingress()?)
    } else {
        None
    };
    let crypto = Crypto {
        chain: d.chain(),
        custody,
        epochs: b.epochs,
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
    let identity = Identity::new(b.tls, b.hello, session_key);
    let _server = Server::start(&d.session_listen(j).to_string(), d.chain(), identity, view.clone())?;
    let mut td = Td {
        d: d.clone(),
        j,
        roots: b.roots,
        net,
        view,
        registration: b.registration,
        kms_public,
        custody: b.custody,
        last_links: Instant::now(),
        quoter: b.quoter,
        output_key,
        tls_cert,
        want: BTreeSet::new(),
        fetch: None,
        last_fetch: Instant::now() - Duration::from_secs(10),
        snapshots,
        checker: Checker::new(d.chain(), BTreeMap::new()),
        blocks: BTreeMap::new(),
        batches: BTreeMap::new(),
        requested: BTreeMap::new(),
        latest_seen,
        last_report: Instant::now(),
        last_progress: Instant::now(),
        prechecked: None,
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
