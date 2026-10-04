//! A TD replica process (outside TDX): restores from its newest snapshot,
//! follows finalized blocks from the notaries, applies them, exchanges
//! commitments with the other replicas, publishes feed frames to the relay,
//! snapshots to disk, and serves client sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use faults::Injector;
use ingress::Pinned;
use session::view::NodeView;
use session::{Identity, Server};
use td_node::divergence::{Checker, agreement};
use td_node::store::{FileStore, SnapshotStore};
use td_node::{Crypto, Halt, Keys, Replica, StepError};
use types::Height;
use types::batch::Batch;
use types::block::FinalizedBlock;
use types::hash::Hash32;

use crate::config::{Devnet, Node, random32};
use crate::net::{Event, Msg, Net, NodeStatus, next_event};

const RETRY: Duration = Duration::from_millis(250);

struct Td {
    d: Devnet,
    j: u16,
    net: Net,
    view: Arc<NodeView<Crypto>>,
    output_key: [u8; 32],
    snapshots: FileStore,
    checker: Checker,
    blocks: BTreeMap<Height, FinalizedBlock>,
    batches: BTreeMap<Hash32, Batch>,
    requested: BTreeMap<Hash32, Instant>,
    latest_seen: Height,
    last_progress: Instant,
    last_agreement: Option<Hash32>,
    started: Instant,
    subscribed: BTreeSet<u16>,
}

impl Td {
    fn height(&self) -> Height {
        self.view.height()
    }

    fn notary_for(&self, k: u64) -> Node {
        Node::Notary(((self.j as u64 + k) % self.d.notaries as u64) as u16)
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
            let missing: Vec<Hash32> = fb
                .block
                .batches
                .iter()
                .map(|r| r.id)
                .filter(|id| !self.batches.contains_key(id))
                .collect();
            if !missing.is_empty() {
                let now = Instant::now();
                for (k, id) in missing.into_iter().enumerate() {
                    if self.requested.get(&id).is_none_or(|t| now >= *t + RETRY) {
                        self.requested.insert(id, now);
                        let to = self.notary_for(k as u64 + h);
                        self.net.send(to, &Msg::FetchBatch(id));
                    }
                }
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
            self.observe(self.j, self.output_key, &sc);
            let msg = Msg::Commitment {
                replica: self.j,
                key: self.output_key,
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

    fn observe(&mut self, from: u16, key: [u8; 32], sc: &types::commitment::SignedCommitment) {
        // Devnet: a replica's key is taken from its first commitment after
        // each boot; chunk 9 registers keys through attestation instead.
        self.checker.set_key(from, key);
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
        if self.subscribed.len() < self.d.notaries as usize {
            self.subscribe();
        }
        let next = self.height() + 1;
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
            Msg::Commitment { replica, key, sc } => self.observe(replica, key, &sc),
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

pub fn run(d: &Devnet, j: u16) -> io::Result<()> {
    let started = Instant::now();
    let me = Node::Td(j);
    let dir = d.dir(me);
    std::fs::create_dir_all(&dir)?;
    let snapshots = FileStore::open(&dir.join("snapshots"), Arc::new(Injector::disabled()))?;
    // A fresh output key every boot, as a TD would generate inside TDX.
    let output = crypto::sig::Keypair::from_seed(random32());
    let output_key = output.public();
    let keys = Keys {
        output,
        blinding: d.blinding_key(),
        snapshot: d.snapshot_key(),
        measurement: d.measurement(),
    };
    let crypto = Crypto {
        chain: d.chain(),
        epochs: BTreeMap::from([(1, d.epoch_secret())]),
        pinned: Pinned::default(),
        threads: 4,
    };
    let t = Instant::now();
    let (replica, skipped) = Replica::recover(d.td_config(), keys, crypto, &snapshots, || d.genesis());
    eprintln!(
        "td-{j}: restored at height {} in {} ms ({} snapshots skipped)",
        replica.height(),
        t.elapsed().as_millis(),
        skipped.len()
    );
    let latest_seen = replica.height();
    let view = Arc::new(NodeView::new(replica, 10_000));
    let identity = Identity::generate(&d.attestor(), d.measurement(), output_key);
    let _server = Server::start(&d.session_listen(j).to_string(), d.chain(), identity, view.clone())?;
    let mut addrs = BTreeMap::new();
    for n in d.nodes() {
        if matches!(n, Node::Notary(_) | Node::Td(_) | Node::Relay) && n != me {
            addrs.insert(n, d.addr(n).expect("addr"));
        }
    }
    let (net, rx) = Net::start(me, d.listen_addr(me), addrs)?;
    let mut td = Td {
        d: d.clone(),
        j,
        net,
        view,
        output_key,
        snapshots,
        checker: Checker::new(d.chain(), BTreeMap::new()),
        blocks: BTreeMap::new(),
        batches: BTreeMap::new(),
        requested: BTreeMap::new(),
        latest_seen,
        last_progress: Instant::now(),
        last_agreement: None,
        started,
        subscribed: BTreeSet::new(),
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
