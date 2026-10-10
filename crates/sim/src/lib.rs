//! Deterministic simulation (implementation plan, chunk 6).
//!
//! A discrete-event simulation of the ingress, ordering and data
//! availability design, with real batches, signatures and certificates:
//!
//! - the **sequencer** (a [`Producer`] with a durable log) pushes batches to
//!   notaries and serves recent ones by hash;
//! - **notaries** keep a verified [`Store`], vote only on proposals whose
//!   batches they hold (fetching missing ones), produce batches for direct
//!   submissions, archive old batches, and forward finalized blocks;
//! - **TD replicas** ([`td_node::Replica`]) verify blocks and batch data
//!   with the light client, fetch what they're missing from notaries or the
//!   archive, apply the state machine and sign commitments; they exchange
//!   commitments to detect divergence, write encrypted snapshots to shared
//!   storage, and restart from the newest snapshot that verifies;
//! - a **router** sends client queries to one serving replica, and fails
//!   over to another caught-up replica when it stops answering;
//! - **clients** submit to the sequencer and fall back to notaries when a
//!   receipt or finality doesn't arrive in time.
//!
//! Consensus is modeled, not implemented: each round the proposer builds a
//! block from its store, notaries vote after the availability check, and the
//! block is decided once more than two-thirds have voted. An offline
//! proposer costs a propose timeout. Malachite's own safety under
//! asynchrony is out of scope here (implementation plan, chunk 12); the
//! simulation tests our rules and our TD under network faults.
//!
//! Everything is driven by a seeded RNG and a virtual clock, so a run is a
//! pure function of its [`Config`].

pub mod corpus;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crypto::sig::Keypair;
use detrand::Rng;
use notary::{Rejected, SEQUENCER, Store, Verdict};
use sequencer::{Config as ProducerConfig, Equivocation, MemLog, Producer, RateLimit};
use state::{Code, Input, State};
use td_node::divergence::{Checker, agreement};
use td_node::store::{MemStore, SnapshotStore};
use td_node::{Halt, Prevalidate, Replica, StepError};
use types::batch::{Batch, BatchBody, BatchHeader, Receipt, data_root};
use types::block::{Block, CommitCertificate, FinalizedBlock, Vote};
use types::commitment::SignedCommitment;
use types::hash::Hash32;
use types::system::NotaryInfo;
use types::tx::Tx;
use types::{AccountId, Height, ProducerId, PublicKey, Signature};

pub const MS: u64 = 1_000_000;

/// A proposal held for a future height: its round key, proposer and block.
type HeldProposal = ((Height, u32), (Node, Rc<Block>));

/// How long a TD waits for a requested batch before asking another source.
const TD_RETRY_NS: u64 = 100 * MS;

#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Parts per million of droppable messages lost: batch pushes, fetches
    /// and replies, submissions, receipts, and finalized blocks to TDs.
    /// Consensus messages are reliable (Malachite retransmits) but delayed.
    pub drop_ppm: u32,
    /// Windows `(from, to)` when the sequencer is crashed.
    pub sequencer_down: Vec<(u64, u64)>,
    /// `(notary, from, to)` crash windows.
    pub notary_down: Vec<(u16, u64, u64)>,
    /// `(td, from, to)`: the replica loses all volatile state and restarts
    /// from genesis, using only data from notaries and the archive.
    pub td_down: Vec<(u16, u64, u64)>,
    /// Accounts whose submissions the sequencer silently drops.
    pub censored: BTreeSet<AccountId>,
    /// The sequencer signs two different batches with this sequence number.
    pub equivocate_at: Option<u64>,
    /// How many notaries (from notary 0) get the real batch; the rest get
    /// the conflicting one. Defaults to half.
    pub equivocate_split: Option<u16>,
    /// Notaries that, as proposer, omit every notary-produced batch.
    pub faulty_proposers: BTreeSet<u16>,
    /// Parts per million of snapshot writes silently corrupted in storage.
    pub corrupt_snapshot_ppm: u32,
    /// `(td, height)`: a nondeterminism bug makes this replica reject one
    /// input at this height that every other replica accepts.
    pub diverge: Option<(u16, Height)>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub seed: u64,
    pub notaries: u16,
    pub tds: u16,
    pub one_way_ns: u64,
    pub jitter_ns: u64,
    pub batch_interval_ns: u64,
    pub block_target_ns: u64,
    pub propose_timeout_ns: u64,
    pub vote_timeout_ns: u64,
    pub fetch_timeout_ns: u64,
    pub receipt_timeout_ns: u64,
    pub finality_timeout_ns: u64,
    /// Notaries keep batches this many blocks after inclusion, then archive them.
    pub retention_blocks: u64,
    /// Recent batches the sequencer can serve by hash.
    pub sequencer_buffer: usize,
    /// How long after the last arrival the run continues.
    pub settle_ns: u64,
    /// TDs snapshot every this many blocks.
    pub snapshot_every: Height,
    /// How often the probe client queries the serving replica.
    pub probe_interval_ns: u64,
    /// How long a client waits on an unresponsive replica before failing over.
    pub query_timeout_ns: u64,
    /// Reconnecting to another replica: RA-TLS handshake and quote check.
    pub reconnect_ns: u64,
    pub faults: Faults,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            seed: 1,
            notaries: 4,
            tds: 3,
            one_way_ns: MS,
            jitter_ns: MS,
            batch_interval_ns: 20 * MS,
            block_target_ns: 200 * MS,
            propose_timeout_ns: 400 * MS,
            vote_timeout_ns: 300 * MS,
            fetch_timeout_ns: 100 * MS,
            receipt_timeout_ns: 150 * MS,
            finality_timeout_ns: 1_500 * MS,
            retention_blocks: 20,
            sequencer_buffer: 25,
            settle_ns: 6_000 * MS,
            snapshot_every: 5,
            probe_interval_ns: 20 * MS,
            query_timeout_ns: 100 * MS,
            reconnect_ns: 10 * MS,
            faults: Faults::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Node {
    Sequencer,
    Notary(u16),
    Td(u16),
    Archive,
    Oracle,
    Client(u32),
}

#[derive(Clone)]
enum Msg {
    Submit {
        tx: u32,
    },
    Receipt {
        tx: u32,
        receipt: Box<Receipt>,
    },
    Batch(Rc<Batch>),
    FetchBatch(Hash32),
    /// Fetch by producer and sequence number, to repair a chain gap.
    FetchSlot(ProducerId, u64),
    Evidence(Box<Equivocation>),
    Proposal {
        h: Height,
        r: u32,
        block: Rc<Block>,
    },
    Vote {
        h: Height,
        r: u32,
        notary: u16,
        sig: Signature,
    },
    Decided(Rc<FinalizedBlock>),
    Finalized(Rc<FinalizedBlock>),
    FetchBlock(Height),
    /// A replica's signed commitment, to the other replicas.
    Commitment(u16, Box<SignedCommitment>),
    /// A restarted replica asks a notary for the latest decided height.
    Status,
    Head(Height),
}

impl Msg {
    /// Consensus traffic is reliable; everything else can be lost.
    fn droppable(&self) -> bool {
        !matches!(
            self,
            Msg::Proposal { .. } | Msg::Vote { .. } | Msg::Decided(_) | Msg::Evidence(_) | Msg::Commitment(..)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    SeqPoll,
    NotaryPoll(u16),
    FetchDeadline(u16, Height, u32),
    StartRound(Height, u32),
    RoundTimeout(Height, u32),
    TdTick(u16),
    NotarySync(u16),
    ClientCheck(u32),
    Probe,
}

enum Ev {
    Deliver { from: Node, to: Node, msg: Msg },
    Timer(Timer),
    Arrive(u32),
    Down(Node),
    Up(Node),
}

/// What happened to one transaction.
#[derive(Clone, Debug, Default)]
pub struct TxReport {
    pub submitted_at: u64,
    pub receipt_at: Option<u64>,
    /// The receipt's batch header and position.
    pub receipt: Option<(BatchHeader, u32)>,
    pub finalized_at: Option<u64>,
    pub finalized_height: Option<Height>,
    /// The batch it was finalized in.
    pub finalized_in: Option<(Hash32, u32)>,
    /// Resubmitted to a notary.
    pub via_notary: bool,
    /// Height in progress when a notary batched it, for the inclusion bound.
    pub notary_batched_height: Option<Height>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub heights: Height,
    pub failed_rounds: u64,
    /// Per TD: the agreement digest of every height it signed. A height
    /// signed again after a restart overwrites the earlier entry.
    pub td_commitments: Vec<BTreeMap<Height, Hash32>>,
    /// Per TD: the last applied height at the end of the run.
    pub td_heads: Vec<Height>,
    /// Per TD: why it halted, if it did.
    pub td_halts: Vec<Option<Halt>>,
    /// `(td, height restored from, snapshots skipped)` for each TD restart.
    pub restores: Vec<(u16, Height, usize)>,
    pub snapshots_written: u64,
    pub snapshots_corrupted: u64,
    /// Probe queries answered and not.
    pub queries_ok: u64,
    pub queries_failed: u64,
    /// The worst lag in an answer: decided height minus the answering
    /// replica's height. A replica can only know of blocks that reached it,
    /// so under message loss this can exceed one.
    pub max_served_lag: Height,
    /// The most blocks decided over a second earlier that the answering
    /// replica hadn't applied. A replica that answers while this is nonzero
    /// is serving a stale state it should have known was stale.
    pub max_served_stale: Height,
    /// Gaps between answered queries longer than two probe intervals.
    pub serve_gaps: Vec<u64>,
    pub txs: Vec<TxReport>,
    /// Notaries that detected or accepted proof of sequencer equivocation.
    pub equivocation_known_to: BTreeSet<u16>,
    /// Receipts contradicted by a finalized batch, with valid evidence.
    pub receipt_evidence: usize,
    /// Decision times, by height.
    pub decided_at: Vec<u64>,
    /// The round each height was decided in.
    pub decided_round: Vec<u32>,
    /// Diagnostics: why TDs discarded blocks or batches.
    pub td_rejections: Vec<String>,
    /// References finalized while no up notary held the batch. Must be zero.
    pub unavailable_refs: usize,
    pub sequencer_seqs: BTreeMap<u64, BTreeSet<Hash32>>,
    /// For each notary up at the end: batches referenced by blocks inside
    /// the retention window that it doesn't hold. Must be zero.
    pub notary_missing_recent: Vec<(u16, usize)>,
    /// Events processed, by kind.
    pub events: BTreeMap<String, u64>,
    /// Finalized blocks: references per height.
    pub refs: Vec<Vec<types::block::BatchRef>>,
    pub end_ns: u64,
}

struct SeqNode {
    prod: Producer<MemLog>,
    key: Keypair,
    up: bool,
    equivocated: bool,
}

struct NotaryNode {
    store: Store,
    prod: Producer<MemLog>,
    key: Keypair,
    up: bool,
    finalized: Vec<Rc<FinalizedBlock>>,
    pending: BTreeMap<(Height, u32), Rc<Block>>,
    /// Who proposed each pending block, to re-fetch from.
    pending_from: BTreeMap<(Height, u32), Node>,
    /// Proposals for heights past the next one, held until this notary has
    /// finalized the height before.
    future: BTreeMap<(Height, u32), (Node, Rc<Block>)>,
}

/// Pre-validation from the corpus memo (chunk 5 checked real crypto against
/// it), optionally with an injected nondeterminism bug.
struct Memo {
    diverge_at: Option<Height>,
}

impl Prevalidate for Memo {
    fn prevalidate(&self, _: &State, height: Height, _: u64, txs: &[Tx]) -> Result<Vec<Input>, types::KeyEpoch> {
        let c = corpus::corpus();
        let mut v: Vec<Input> = txs.iter().map(|t| c.memo[&t.leaf_hash()].clone()).collect();
        // State height `h + 1` applies chain block `h`.
        if self.diverge_at == Some(height - 1)
            && let Some(i) = v.iter().position(|x| !matches!(x, Input::Rejected(_)))
        {
            v[i] = Input::Rejected(Code::Sig);
        }
        Ok(v)
    }
}

struct TdNode {
    up: bool,
    replica: Replica<Memo>,
    checker: Checker,
    /// Whether it has learned the latest decided height since (re)starting;
    /// it serves no client before then.
    synced: bool,
    /// The highest certified height it knows of.
    latest_seen: Height,
    boots: u16,
    blocks: BTreeMap<Height, Rc<FinalizedBlock>>,
    batches: BTreeMap<Hash32, Rc<Batch>>,
    /// Batches requested and when. A batch is re-requested only after
    /// `TD_RETRY_NS`, so replies arriving during catch-up don't trigger a
    /// fresh request for every other missing batch.
    requested: BTreeMap<Hash32, u64>,
    stuck_since: u64,
    attempt: u64,
}

struct Oracle {
    h: Height,
    r: u32,
    prev_hash: Hash32,
    prev_time: u64,
    height_started: u64,
    block: Option<Rc<Block>>,
    votes: BTreeMap<u16, Signature>,
}

pub struct World {
    cfg: Config,
    now: u64,
    next_id: u64,
    rng: Rng,
    queue: BTreeMap<(u64, u64), Ev>,
    notary_infos: Vec<NotaryInfo>,
    producer_keys: BTreeMap<ProducerId, PublicKey>,
    seq: SeqNode,
    notaries: Vec<NotaryNode>,
    tds: Vec<TdNode>,
    archive: BTreeMap<Hash32, Rc<Batch>>,
    oracle: Oracle,
    decided: Vec<Rc<FinalizedBlock>>,
    /// Shared object storage for TD snapshots.
    snapshots: MemStore,
    /// Each TD's current output key, as registered through attestation.
    td_keys: BTreeMap<u16, PublicKey>,
    /// The replica the router sends client queries to, and when it becomes
    /// usable (after a client timeout and reconnect).
    server: Option<u16>,
    server_ready_at: u64,
    last_answer: u64,
    /// Which submission sits at each position of each cut batch.
    placements: BTreeMap<Hash32, Vec<(u32, u32)>>,
    report: Report,
    end_ns: u64,
}

fn producer_cfg(cfg: &Config, producer: ProducerId) -> ProducerConfig {
    ProducerConfig {
        producer,
        chain: adapter::TEST_CHAIN,
        interval_ns: cfg.batch_interval_ns,
        max_txs: 5_000,
        epochs: BTreeSet::from([1]),
        per_source: RateLimit {
            capacity: 10_000,
            per_sec: 100_000,
        },
    }
}

fn sequencer_key() -> Keypair {
    Keypair::from_seed([0xa0; 32])
}

fn notary_key(i: u16) -> Keypair {
    Keypair::from_seed([0xb0 + i as u8; 32])
}

fn td_config(notaries: &[NotaryInfo], producers: &BTreeMap<ProducerId, PublicKey>) -> td_node::Config {
    td_node::Config {
        chain: adapter::TEST_CHAIN,
        genesis_notaries: notaries.to_vec(),
        producer_keys: producers.clone(),
        threads: 1,
    }
}

/// Keys for replica `j`'s `boot`th boot: a fresh output key each time.
fn td_keys(j: u16, boot: u16) -> td_node::Keys {
    td_node::testkit::keys(j | boot << 8, adapter::inputs::TEST_BLINDING_KEY)
}

fn memo(cfg: &Config, j: u16) -> Memo {
    Memo {
        diverge_at: cfg.faults.diverge.filter(|(t, _)| *t == j).map(|(_, h)| h),
    }
}

impl World {
    pub fn new(cfg: Config) -> Self {
        let c = corpus::corpus();
        let notary_keys: Vec<Keypair> = (0..cfg.notaries).map(notary_key).collect();
        let notary_infos: Vec<NotaryInfo> = notary_keys
            .iter()
            .map(|k| NotaryInfo {
                pubkey: k.public(),
                power: 1,
            })
            .collect();
        let mut producer_keys = BTreeMap::from([(SEQUENCER, sequencer_key().public())]);
        for (i, k) in notary_keys.iter().enumerate() {
            producer_keys.insert(i as u16 + 1, k.public());
        }
        let notaries = (0..cfg.notaries)
            .map(|i| NotaryNode {
                store: Store::new(adapter::TEST_CHAIN, producer_keys.clone(), 16),
                prod: Producer::recover(producer_cfg(&cfg, i + 1), notary_key(i), MemLog::default()).expect("fresh"),
                key: notary_key(i),
                up: true,
                finalized: Vec::new(),
                pending: BTreeMap::new(),
                pending_from: BTreeMap::new(),
                future: BTreeMap::new(),
            })
            .collect();
        let td_keys_now: BTreeMap<u16, PublicKey> = (0..cfg.tds).map(|j| (j, td_keys(j, 0).output.public())).collect();
        let tds = (0..cfg.tds)
            .map(|j| TdNode {
                up: true,
                replica: Replica::genesis(
                    td_config(&notary_infos, &producer_keys),
                    td_keys(j, 0),
                    memo(&cfg, j),
                    c.genesis.clone(),
                ),
                checker: Checker::new(adapter::TEST_CHAIN, td_keys_now.clone()),
                synced: true,
                latest_seen: 0,
                boots: 0,
                blocks: BTreeMap::new(),
                batches: BTreeMap::new(),
                requested: BTreeMap::new(),
                stuck_since: 0,
                attempt: 0,
            })
            .collect();
        let end_ns = c.arrivals.last().copied().unwrap_or(0) + cfg.settle_ns;
        let mut w = World {
            rng: Rng::new(cfg.seed),
            seq: SeqNode {
                prod: Producer::recover(producer_cfg(&cfg, SEQUENCER), sequencer_key(), MemLog::default())
                    .expect("fresh"),
                key: sequencer_key(),
                up: true,
                equivocated: false,
            },
            notaries,
            tds,
            notary_infos,
            producer_keys,
            archive: BTreeMap::new(),
            oracle: Oracle {
                h: 1,
                r: 0,
                prev_hash: [0; 32],
                prev_time: 0,
                height_started: 0,
                block: None,
                votes: BTreeMap::new(),
            },
            decided: Vec::new(),
            snapshots: MemStore::default(),
            td_keys: td_keys_now,
            server: Some(0),
            server_ready_at: 0,
            last_answer: 0,
            placements: BTreeMap::new(),
            report: Report {
                txs: vec![TxReport::default(); c.txs.len()],
                ..Report::default()
            },
            now: 0,
            next_id: 0,
            queue: BTreeMap::new(),
            end_ns,
            cfg,
        };
        for (i, t) in c.arrivals.iter().enumerate() {
            w.at(t + 50 * MS, Ev::Arrive(i as u32));
        }
        w.at(0, Ev::Timer(Timer::StartRound(1, 0)));
        w.at(w.cfg.probe_interval_ns, Ev::Timer(Timer::Probe));
        for j in 0..w.cfg.tds {
            w.at(50 * MS, Ev::Timer(Timer::TdTick(j)));
        }
        for i in 0..w.cfg.notaries {
            w.at(100 * MS + i as u64 * MS, Ev::Timer(Timer::NotarySync(i)));
        }
        let f = w.cfg.faults.clone();
        for (a, b) in f.sequencer_down {
            w.at(a, Ev::Down(Node::Sequencer));
            w.at(b, Ev::Up(Node::Sequencer));
        }
        for (n, a, b) in f.notary_down {
            w.at(a, Ev::Down(Node::Notary(n)));
            w.at(b, Ev::Up(Node::Notary(n)));
        }
        for (t, a, b) in f.td_down {
            w.at(a, Ev::Down(Node::Td(t)));
            w.at(b, Ev::Up(Node::Td(t)));
        }
        w
    }

    fn at(&mut self, t: u64, ev: Ev) {
        self.next_id += 1;
        self.queue.insert((t, self.next_id), ev);
    }

    fn up(&self, n: Node) -> bool {
        match n {
            Node::Sequencer => self.seq.up,
            Node::Notary(i) => self.notaries[i as usize].up,
            Node::Td(j) => self.tds[j as usize].up,
            _ => true,
        }
    }

    fn send(&mut self, from: Node, to: Node, msg: Msg) {
        if msg.droppable() && self.cfg.faults.drop_ppm > 0 && self.rng.chance_ppm(self.cfg.faults.drop_ppm) {
            return;
        }
        let delay = self.cfg.one_way_ns + self.rng.below(self.cfg.jitter_ns.max(1));
        self.at(self.now + delay, Ev::Deliver { from, to, msg });
    }

    fn timer(&mut self, t: u64, timer: Timer) {
        self.at(t, Ev::Timer(timer));
    }

    /// Runs to completion and returns what happened.
    pub fn run(mut self) -> Report {
        while let Some(((t, _), ev)) = self.queue.pop_first() {
            if t > self.end_ns {
                break;
            }
            self.now = t;
            let kind = match &ev {
                Ev::Deliver { msg, .. } => match msg {
                    Msg::Submit { .. } => "submit",
                    Msg::Receipt { .. } => "receipt",
                    Msg::Batch(_) => "batch",
                    Msg::FetchBatch(_) => "fetch-batch",
                    Msg::FetchSlot(..) => "fetch-slot",
                    Msg::Evidence(_) => "evidence",
                    Msg::Proposal { .. } => "proposal",
                    Msg::Vote { .. } => "vote",
                    Msg::Decided(_) => "decided",
                    Msg::Finalized(_) => "finalized",
                    Msg::FetchBlock(_) => "fetch-block",
                    Msg::Commitment(..) => "commitment",
                    Msg::Status => "status",
                    Msg::Head(_) => "head",
                },
                Ev::Timer(t) => match t {
                    Timer::SeqPoll => "t-seq-poll",
                    Timer::NotaryPoll(_) => "t-notary-poll",
                    Timer::FetchDeadline(..) => "t-fetch-deadline",
                    Timer::StartRound(..) => "t-start-round",
                    Timer::RoundTimeout(..) => "t-round-timeout",
                    Timer::TdTick(_) => "t-td-tick",
                    Timer::NotarySync(_) => "t-notary-sync",
                    Timer::ClientCheck(_) => "t-client-check",
                    Timer::Probe => "t-probe",
                },
                Ev::Arrive(_) => "arrive",
                Ev::Down(_) | Ev::Up(_) => "up-down",
            };
            *self.report.events.entry(kind.to_string()).or_default() += 1;
            match ev {
                Ev::Deliver { from, to, msg } => {
                    if self.up(to) {
                        self.deliver(from, to, msg);
                    }
                }
                Ev::Timer(timer) => self.on_timer(timer),
                Ev::Arrive(tx) => self.client_submit(tx, Node::Sequencer),
                Ev::Down(n) => self.set_down(n),
                Ev::Up(n) => self.set_up(n),
            }
        }
        self.report.heights = self.decided.len() as Height;
        // Still retained (not yet pruned to the archive) and settled at least a second before the end.
        let recent = self.decided.len().saturating_sub(self.cfg.retention_blocks as usize);
        let settled = self
            .report
            .decided_at
            .iter()
            .filter(|t| **t + 1_000 * MS <= self.end_ns)
            .count()
            .max(recent);
        for (i, n) in self.notaries.iter().enumerate() {
            if n.up {
                let missing = self.decided[recent..settled]
                    .iter()
                    .flat_map(|fb| &fb.block.batches)
                    .filter(|x| n.store.get(&x.id).is_none())
                    .count();
                self.report.notary_missing_recent.push((i as u16, missing));
            }
        }
        self.report.refs = self.decided.iter().map(|fb| fb.block.batches.clone()).collect();
        self.report.td_heads = self.tds.iter().map(|t| t.replica.height()).collect();
        self.report.td_halts = self.tds.iter().map(|t| t.replica.halted().cloned()).collect();
        self.report.end_ns = self.end_ns;
        self.report
    }

    fn set_down(&mut self, n: Node) {
        match n {
            Node::Sequencer => self.seq.up = false,
            Node::Notary(i) => self.notaries[i as usize].up = false,
            Node::Td(j) => self.tds[j as usize].up = false,
            _ => {}
        }
    }

    fn set_up(&mut self, n: Node) {
        match n {
            Node::Sequencer => {
                // Restart from the durable log; re-push recent batches in case
                // a crash came between logging and pushing.
                let log = self.seq.prod.log().clone();
                self.seq.prod =
                    Producer::recover(producer_cfg(&self.cfg, SEQUENCER), self.seq.key.clone(), log).expect("log");
                self.seq.up = true;
                let recent: Vec<Batch> = self.seq.prod.log().0.iter().rev().take(5).cloned().collect();
                for b in recent.into_iter().rev() {
                    let b = Rc::new(b);
                    for i in 0..self.cfg.notaries {
                        self.send(Node::Sequencer, Node::Notary(i), Msg::Batch(b.clone()));
                    }
                }
            }
            Node::Notary(i) => {
                // Durable: the store and the producer log. Volatile: pending votes.
                let n = &mut self.notaries[i as usize];
                n.up = true;
                n.pending.clear();
                n.pending_from.clear();
                n.future.clear();
                let log = n.prod.log().clone();
                n.prod = Producer::recover(producer_cfg(&self.cfg, i + 1), n.key.clone(), log).expect("log");
                // Catch up on decisions missed while down, then fetch their batches from peers.
                let have = n.finalized.len();
                let missed: Vec<Rc<FinalizedBlock>> = self.decided[have..].to_vec();
                for fb in missed {
                    self.notary_finalize(i, fb.clone(), false);
                    for r in &fb.block.batches {
                        if self.notaries[i as usize].store.get(&r.id).is_none() {
                            let peer = (i + 1 + (r.seq % (self.cfg.notaries as u64 - 1)) as u16) % self.cfg.notaries;
                            self.send(Node::Notary(i), Node::Notary(peer), Msg::FetchBatch(r.id));
                        }
                    }
                }
            }
            Node::Td(j) => {
                // Volatile state is lost. Restore from the newest snapshot
                // that verifies (or genesis), then replay from notaries.
                let c = corpus::corpus();
                let boots = self.tds[j as usize].boots + 1;
                let (replica, skipped) = Replica::recover(
                    td_config(&self.notary_infos, &self.producer_keys),
                    td_keys(j, boots),
                    memo(&self.cfg, j),
                    &self.snapshots,
                    || c.genesis.clone(),
                );
                self.report.restores.push((j, replica.height(), skipped.len()));
                // A new boot has a new output key, registered via attestation.
                let key = replica.output_key();
                self.td_keys.insert(j, key);
                for t in &mut self.tds {
                    t.checker.set_key(j, key);
                }
                let latest_seen = replica.height();
                self.tds[j as usize] = TdNode {
                    up: true,
                    replica,
                    checker: Checker::new(adapter::TEST_CHAIN, self.td_keys.clone()),
                    synced: false,
                    latest_seen,
                    boots,
                    blocks: BTreeMap::new(),
                    batches: BTreeMap::new(),
                    requested: BTreeMap::new(),
                    stuck_since: self.now,
                    attempt: 0,
                };
                let n = self.rng.below(self.cfg.notaries as u64) as u16;
                self.send(Node::Td(j), Node::Notary(n), Msg::Status);
                self.timer(self.now + 10 * MS, Timer::TdTick(j));
            }
            _ => {}
        }
    }

    fn deliver(&mut self, from: Node, to: Node, msg: Msg) {
        match (to, msg) {
            (Node::Sequencer, Msg::Submit { tx }) => self.sequencer_submit(tx),
            (Node::Sequencer, Msg::FetchBatch(id)) => {
                let found = self
                    .seq
                    .prod
                    .log()
                    .0
                    .iter()
                    .rev()
                    .take(self.cfg.sequencer_buffer)
                    .find(|b| b.header.body.id() == id)
                    .cloned();
                if let Some(b) = found {
                    self.send(Node::Sequencer, from, Msg::Batch(Rc::new(b)));
                }
            }
            (Node::Sequencer, Msg::FetchSlot(_, seq)) => {
                let found = self
                    .seq
                    .prod
                    .log()
                    .0
                    .iter()
                    .rev()
                    .take(self.cfg.sequencer_buffer)
                    .find(|b| b.header.body.seq == seq)
                    .cloned();
                if let Some(b) = found {
                    self.send(Node::Sequencer, from, Msg::Batch(Rc::new(b)));
                }
            }
            (Node::Notary(i), msg) => self.notary_deliver(i, from, msg),
            (Node::Td(j), msg) => self.td_deliver(j, msg),
            (Node::Archive, Msg::FetchBatch(id)) => {
                if let Some(b) = self.archive.get(&id).cloned() {
                    self.send(Node::Archive, from, Msg::Batch(b));
                }
            }
            (Node::Oracle, Msg::Vote { h, r, notary, sig }) => self.oracle_vote(h, r, notary, sig),
            (Node::Client(_), Msg::Receipt { tx, receipt }) => self.client_receipt(tx, *receipt),
            _ => {}
        }
    }

    // ---------------------------------------------------------------- clients

    fn client_submit(&mut self, tx: u32, to: Node) {
        let c = corpus::corpus();
        let r = &mut self.report.txs[tx as usize];
        if r.submitted_at == 0 {
            r.submitted_at = self.now;
        }
        let account = c.accounts[tx as usize];
        self.send(Node::Client(account), to, Msg::Submit { tx });
        self.timer(self.now + self.cfg.receipt_timeout_ns, Timer::ClientCheck(tx));
    }

    fn client_receipt(&mut self, tx: u32, receipt: Receipt) {
        let c = corpus::corpus();
        let key = self.producer_keys[&receipt.header.body.producer];
        let ok = receipt.proves(&c.txs[tx as usize])
            && crypto::sig::verify(
                &key,
                &receipt.header.body.signing_message(&adapter::TEST_CHAIN),
                &receipt.header.sig,
            );
        let r = &mut self.report.txs[tx as usize];
        if ok && r.receipt.is_none() && r.submitted_at > 0 {
            r.receipt_at = Some(self.now);
            r.receipt = Some((receipt.header, receipt.index));
        }
    }

    fn client_check(&mut self, tx: u32) {
        let r = &self.report.txs[tx as usize];
        if r.finalized_at.is_some() {
            return;
        }
        let waited_for_receipt = r.receipt_at.is_none();
        let waited_for_finality = r
            .receipt_at
            .is_some_and(|t| self.now >= t + self.cfg.finality_timeout_ns);
        if waited_for_receipt || waited_for_finality {
            // Fall back to a notary's direct-submission endpoint, rotating.
            let c = corpus::corpus();
            let attempt = self.rng.below(self.cfg.notaries as u64) as u16;
            let account = c.accounts[tx as usize];
            let n = ((account as u64 + attempt as u64) % self.cfg.notaries as u64) as u16;
            self.report.txs[tx as usize].via_notary = true;
            self.client_submit(tx, Node::Notary(n));
        } else {
            self.timer(self.now + self.cfg.receipt_timeout_ns, Timer::ClientCheck(tx));
        }
    }

    // -------------------------------------------------------------- sequencer

    fn sequencer_submit(&mut self, tx: u32) {
        let c = corpus::corpus();
        if self.cfg.faults.censored.contains(&c.accounts[tx as usize]) {
            return;
        }
        if self
            .seq
            .prod
            .submit(c.txs[tx as usize].clone(), tx as u64, self.now)
            .is_ok()
            && let Some(d) = self.seq.prod.deadline()
        {
            self.timer(d, Timer::SeqPoll);
        }
    }

    fn sequencer_poll(&mut self) {
        if !self.seq.up {
            return;
        }
        let Some(cut) = self.seq.prod.poll(self.now).expect("memory log") else {
            return;
        };
        let c = corpus::corpus();
        let batch = Rc::new(cut.batch);
        let body = batch.header.body;
        self.report
            .sequencer_seqs
            .entry(body.seq)
            .or_default()
            .insert(body.id());
        let alt = (self.cfg.faults.equivocate_at == Some(body.seq) && !self.seq.equivocated).then(|| {
            // Same sequence number, different contents, signed with the same key.
            self.seq.equivocated = true;
            let mut txs = batch.txs.clone();
            if txs.len() > 1 {
                txs.pop()
            } else {
                txs.push(txs[0].clone());
                None
            };
            let alt_body = BatchBody {
                data_root: data_root(&txs),
                count: txs.len() as u32,
                ..body
            };
            let sig = self.seq.key.sign(&alt_body.signing_message(&adapter::TEST_CHAIN));
            Rc::new(Batch {
                header: BatchHeader { body: alt_body, sig },
                txs,
            })
        });
        if let Some(a) = &alt {
            self.report
                .sequencer_seqs
                .entry(body.seq)
                .or_default()
                .insert(a.header.body.id());
        }
        for i in 0..self.cfg.notaries {
            let b = match &alt {
                Some(a) if i >= self.cfg.faults.equivocate_split.unwrap_or(self.cfg.notaries / 2) => a.clone(),
                _ => batch.clone(),
            };
            self.send(Node::Sequencer, Node::Notary(i), Msg::Batch(b));
        }
        for (source, receipt) in cut.receipts {
            let tx = source as u32;
            self.placements
                .entry(batch.header.body.id())
                .or_default()
                .push((receipt.index, tx));
            if let Some(a) = &alt
                && (receipt.index as usize) < a.txs.len()
            {
                self.placements
                    .entry(a.header.body.id())
                    .or_default()
                    .push((receipt.index, tx));
            }
            self.send(
                Node::Sequencer,
                Node::Client(c.accounts[tx as usize]),
                Msg::Receipt {
                    tx,
                    receipt: Box::new(receipt),
                },
            );
        }
        if let Some(d) = self.seq.prod.deadline() {
            self.timer(d, Timer::SeqPoll);
        }
    }

    // ---------------------------------------------------------------- notaries

    fn notary_deliver(&mut self, i: u16, from: Node, msg: Msg) {
        match msg {
            Msg::Batch(b) => self.notary_insert(i, (*b).clone()),
            Msg::Evidence(ev) => {
                if self.notaries[i as usize].store.accept_evidence(*ev) {
                    self.report.equivocation_known_to.insert(i);
                }
            }
            Msg::Submit { tx } => {
                let c = corpus::corpus();
                let n = &mut self.notaries[i as usize];
                if n.prod.submit(c.txs[tx as usize].clone(), tx as u64, self.now).is_ok()
                    && let Some(d) = n.prod.deadline()
                {
                    self.timer(d, Timer::NotaryPoll(i));
                }
            }
            Msg::Proposal { h, r, block } => self.notary_proposal(i, from, h, r, block),
            Msg::Decided(fb) => self.notary_finalize(i, fb, true),
            Msg::FetchBatch(id) => {
                if let Some(b) = self.notaries[i as usize].store.get(&id).cloned() {
                    self.send(Node::Notary(i), from, Msg::Batch(Rc::new(b)));
                }
            }
            Msg::FetchSlot(p, seq) => {
                if let Some(b) = self.notaries[i as usize].store.get_slot(p, seq).cloned() {
                    self.send(Node::Notary(i), from, Msg::Batch(Rc::new(b)));
                }
            }
            Msg::FetchBlock(h) => {
                if let Some(fb) = self.notaries[i as usize].finalized.get(h as usize - 1).cloned() {
                    self.send(Node::Notary(i), from, Msg::Finalized(fb));
                }
            }
            Msg::Status => {
                let head = self.notaries[i as usize].finalized.len() as Height;
                self.send(Node::Notary(i), from, Msg::Head(head));
            }
            _ => {}
        }
    }

    fn notary_insert(&mut self, i: u16, batch: Batch) {
        match self.notaries[i as usize].store.insert(batch) {
            Ok(_) => self.notary_recheck(i),
            Err(Rejected::Equivocation(ev)) => {
                self.report.equivocation_known_to.insert(i);
                for k in 0..self.cfg.notaries {
                    if k != i {
                        self.send(Node::Notary(i), Node::Notary(k), Msg::Evidence(ev.clone()));
                    }
                }
            }
            Err(_) => {}
        }
    }

    fn notary_poll(&mut self, i: u16) {
        if !self.notaries[i as usize].up {
            return;
        }
        let Some(cut) = self.notaries[i as usize].prod.poll(self.now).expect("memory log") else {
            return;
        };
        let c = corpus::corpus();
        let batch = Rc::new(cut.batch);
        for (source, _) in &cut.receipts {
            let r = &mut self.report.txs[*source as usize];
            if r.notary_batched_height.is_none() {
                r.notary_batched_height = Some(self.oracle.h);
            }
        }
        self.notary_insert(i, (*batch).clone());
        for k in 0..self.cfg.notaries {
            if k != i {
                self.send(Node::Notary(i), Node::Notary(k), Msg::Batch(batch.clone()));
            }
        }
        for (source, receipt) in cut.receipts {
            let tx = source as u32;
            self.placements
                .entry(batch.header.body.id())
                .or_default()
                .push((receipt.index, tx));
            self.send(
                Node::Notary(i),
                Node::Client(c.accounts[tx as usize]),
                Msg::Receipt {
                    tx,
                    receipt: Box::new(receipt),
                },
            );
        }
        if let Some(d) = self.notaries[i as usize].prod.deadline() {
            self.timer(d, Timer::NotaryPoll(i));
        }
    }

    fn notary_proposal(&mut self, i: u16, proposer: Node, h: Height, r: u32, block: Rc<Block>) {
        // As in Malachite, a proposal for height h is checked only after this
        // notary has committed h - 1; the availability and chain checks depend on it.
        let done = self.notaries[i as usize].finalized.len() as Height;
        if h <= done {
            return;
        }
        if h > done + 1 {
            self.notaries[i as usize].future.insert((h, r), (proposer, block));
            return;
        }
        match self.notaries[i as usize].store.check(&block.batches) {
            Verdict::Valid => self.notary_vote(i, h, r, &block),
            Verdict::Missing(ids) => {
                // The proposer holds everything it referenced; ask it, and one other source.
                for (k, id) in ids.into_iter().enumerate() {
                    if proposer != Node::Notary(i) {
                        self.send(Node::Notary(i), proposer, Msg::FetchBatch(id));
                    }
                    let peer = (i + 1 + k as u16 % (self.cfg.notaries - 1)) % self.cfg.notaries;
                    let backup = if k % 2 == 0 {
                        Node::Sequencer
                    } else {
                        Node::Notary(peer)
                    };
                    self.send(Node::Notary(i), backup, Msg::FetchBatch(id));
                }
                self.notaries[i as usize].pending.insert((h, r), block);
                self.notaries[i as usize].pending_from.insert((h, r), proposer);
                self.timer(self.now + self.cfg.fetch_timeout_ns, Timer::FetchDeadline(i, h, r));
            }
            Verdict::Invalid(_) => {}
        }
    }

    /// A pending proposal's fetches are retried until the round can no
    /// longer decide, so one lost request or reply doesn't cost the vote.
    fn fetch_deadline(&mut self, i: u16, h: Height, r: u32) {
        if !self.notaries[i as usize].up {
            return;
        }
        self.notary_recheck(i);
        let still_pending = self.notaries[i as usize].pending.get(&(h, r)).cloned();
        let round_live = (h, r) == (self.oracle.h, self.oracle.r);
        match still_pending {
            Some(block) if round_live => {
                let from = self.notaries[i as usize]
                    .pending_from
                    .get(&(h, r))
                    .copied()
                    .unwrap_or(Node::Sequencer);
                if let Verdict::Missing(ids) = self.notaries[i as usize].store.check(&block.batches) {
                    for id in ids {
                        let peer = Node::Notary(
                            ((i as u64 + 1 + self.rng.below(self.cfg.notaries as u64 - 1)) % self.cfg.notaries as u64)
                                as u16,
                        );
                        if from != Node::Notary(i) {
                            self.send(Node::Notary(i), from, Msg::FetchBatch(id));
                        }
                        self.send(Node::Notary(i), peer, Msg::FetchBatch(id));
                    }
                }
                self.timer(self.now + self.cfg.fetch_timeout_ns / 2, Timer::FetchDeadline(i, h, r));
            }
            _ => {
                self.notaries[i as usize].pending.remove(&(h, r));
                self.notaries[i as usize].pending_from.remove(&(h, r));
            }
        }
    }

    /// Votes on pending proposals whose batches have now arrived.
    fn notary_recheck(&mut self, i: u16) {
        let pending: Vec<((Height, u32), Rc<Block>)> = self.notaries[i as usize]
            .pending
            .iter()
            .map(|(k, b)| (*k, b.clone()))
            .collect();
        for ((h, r), block) in pending {
            match self.notaries[i as usize].store.check(&block.batches) {
                Verdict::Valid => {
                    self.notaries[i as usize].pending.remove(&(h, r));
                    self.notary_vote(i, h, r, &block);
                }
                Verdict::Invalid(_) => {
                    self.notaries[i as usize].pending.remove(&(h, r));
                }
                Verdict::Missing(_) => {}
            }
        }
    }

    fn notary_vote(&mut self, i: u16, h: Height, r: u32, block: &Block) {
        let vote = Vote {
            height: h,
            round: r,
            block_hash: block.hash(),
        };
        let sig = self.notaries[i as usize]
            .key
            .sign(&vote.signing_message(&adapter::TEST_CHAIN));
        self.send(Node::Notary(i), Node::Oracle, Msg::Vote { h, r, notary: i, sig });
    }

    fn notary_finalize(&mut self, i: u16, fb: Rc<FinalizedBlock>, forward: bool) {
        let n = &mut self.notaries[i as usize];
        let h = fb.block.height;
        if h != n.finalized.len() as Height + 1 {
            return;
        }
        n.store.finalize(h, &fb.block.batches);
        n.finalized.push(fb.clone());
        n.pending.retain(|(ph, _), _| *ph > h);
        let archived = n.store.prune(h, self.cfg.retention_blocks);
        for b in archived {
            self.archive.entry(b.header.body.id()).or_insert_with(|| Rc::new(b));
        }
        if forward {
            for j in 0..self.cfg.tds {
                self.send(Node::Notary(i), Node::Td(j), Msg::Finalized(fb.clone()));
            }
        }
        let ready: Vec<HeldProposal> = {
            let n = &mut self.notaries[i as usize];
            let next = n.finalized.len() as Height + 1;
            let keys: Vec<(Height, u32)> = n.future.keys().filter(|(fh, _)| *fh <= next).copied().collect();
            keys.into_iter()
                .map(|k| (k, n.future.remove(&k).expect("present")))
                .collect()
        };
        for ((fh, fr), (from, block)) in ready {
            self.notary_proposal(i, from, fh, fr, block);
        }
    }

    /// Durability: fetch any batch referenced by a recent finalized block
    /// that this notary doesn't hold, rotating through peers.
    fn notary_sync(&mut self, i: u16) {
        if self.notaries[i as usize].up {
            let n = &self.notaries[i as usize];
            let from = n.finalized.len().saturating_sub(self.cfg.retention_blocks as usize);
            let missing: Vec<Hash32> = n.finalized[from..]
                .iter()
                .flat_map(|fb| fb.block.batches.iter().map(|x| x.id))
                .filter(|id| n.store.get(id).is_none())
                .collect();
            for (k, id) in missing.into_iter().enumerate() {
                // Peers may already have archived it, so the archive is a source too.
                let pick = self.rng.below(self.cfg.notaries as u64) + k as u64;
                let to = if pick % self.cfg.notaries as u64 == i as u64 {
                    Node::Archive
                } else {
                    Node::Notary((pick % self.cfg.notaries as u64) as u16)
                };
                self.send(Node::Notary(i), to, Msg::FetchBatch(id));
            }
            // Repair chain gaps from the producer itself, or a peer.
            let gaps = self.notaries[i as usize].store.gaps(64);
            for (p, seq) in gaps {
                let to = if self.rng.below(2) == 0 {
                    if p == SEQUENCER {
                        Node::Sequencer
                    } else {
                        Node::Notary(p - 1)
                    }
                } else {
                    Node::Notary(
                        ((i as u64 + 1 + self.rng.below(self.cfg.notaries as u64 - 1)) % self.cfg.notaries as u64)
                            as u16,
                    )
                };
                if to != Node::Notary(i) {
                    self.send(Node::Notary(i), to, Msg::FetchSlot(p, seq));
                }
            }
        }
        self.timer(self.now + 100 * MS, Timer::NotarySync(i));
    }

    // ---------------------------------------------------------------- consensus

    fn start_round(&mut self, h: Height, r: u32) {
        if (h, r) != (self.oracle.h, self.oracle.r) {
            return;
        }
        let n = self.cfg.notaries;
        let proposer = ((h + r as u64) % n as u64) as u16;
        self.oracle.votes.clear();
        self.oracle.block = None;
        if r == 0 {
            self.oracle.height_started = self.now;
        }
        if !self.notaries[proposer as usize].up {
            self.timer(self.now + self.cfg.propose_timeout_ns, Timer::RoundTimeout(h, r));
            return;
        }
        // The proposer builds on height h - 1 only once it has committed it.
        if (self.notaries[proposer as usize].finalized.len() as Height) < h - 1 {
            self.timer(self.now + MS / 2, Timer::StartRound(h, r));
            return;
        }
        let mut refs = self.notaries[proposer as usize].store.proposal();
        if self.cfg.faults.faulty_proposers.contains(&proposer) {
            refs.retain(|x| x.producer == SEQUENCER);
        }
        let block = Rc::new(Block {
            height: h,
            prev_hash: self.oracle.prev_hash,
            time_ns: self.now.max(self.oracle.prev_time + 1),
            notary_set_hash: types::system::NotarySetChange {
                notaries: self.notary_infos.clone(),
            }
            .set_hash(),
            batches: refs,
        });
        self.oracle.block = Some(block.clone());
        for k in 0..n {
            self.send(
                Node::Notary(proposer),
                Node::Notary(k),
                Msg::Proposal {
                    h,
                    r,
                    block: block.clone(),
                },
            );
        }
        self.timer(
            self.now + self.cfg.propose_timeout_ns + self.cfg.vote_timeout_ns,
            Timer::RoundTimeout(h, r),
        );
    }

    fn oracle_vote(&mut self, h: Height, r: u32, notary: u16, sig: Signature) {
        if (h, r) != (self.oracle.h, self.oracle.r) || self.oracle.block.is_none() {
            return;
        }
        self.oracle.votes.insert(notary, sig);
        if self.oracle.votes.len() * 3 <= self.cfg.notaries as usize * 2 {
            return;
        }
        let block = self.oracle.block.take().expect("checked");
        // Every referenced batch must be held by some up notary: the availability guarantee.
        for x in &block.batches {
            if !self.notaries.iter().any(|n| n.up && n.store.get(&x.id).is_some()) {
                self.report.unavailable_refs += 1;
            }
        }
        let cert = CommitCertificate {
            height: h,
            round: r,
            block_hash: block.hash(),
            sigs: self.oracle.votes.iter().map(|(k, s)| (*k, *s)).collect(),
        };
        let fb = Rc::new(FinalizedBlock {
            block: (*block).clone(),
            cert,
        });
        self.decided.push(fb.clone());
        self.report.decided_at.push(self.now);
        self.report.decided_round.push(r);
        self.record_finalized(&fb);
        for k in 0..self.cfg.notaries {
            self.send(Node::Oracle, Node::Notary(k), Msg::Decided(fb.clone()));
        }
        self.oracle.h += 1;
        self.oracle.r = 0;
        self.oracle.prev_hash = block.hash();
        self.oracle.prev_time = block.time_ns;
        let next = self.now.max(self.oracle.height_started + self.cfg.block_target_ns);
        self.timer(next, Timer::StartRound(h + 1, 0));
    }

    fn round_timeout(&mut self, h: Height, r: u32) {
        if (h, r) != (self.oracle.h, self.oracle.r) {
            return;
        }
        self.report.failed_rounds += 1;
        self.oracle.r += 1;
        self.start_round(h, r + 1);
    }

    /// Records which transactions a decided block finalized, and checks
    /// receipts against what was finalized at their position.
    fn record_finalized(&mut self, fb: &FinalizedBlock) {
        let h = fb.block.height;
        for x in &fb.block.batches {
            for (pos, tx) in self.placements.get(&x.id).cloned().unwrap_or_default() {
                let r = &mut self.report.txs[tx as usize];
                if r.finalized_at.is_none() {
                    r.finalized_at = Some(self.now);
                    r.finalized_height = Some(h);
                    r.finalized_in = Some((x.id, pos));
                }
            }
            let batch = self
                .notaries
                .iter()
                .find_map(|n| n.store.get(&x.id))
                .cloned()
                .or_else(|| self.archive.get(&x.id).map(|b| (**b).clone()));
            let Some(batch) = batch else { continue };
            // A receipt naming this (producer, seq) with a different batch is evidence.
            let header = batch.header;
            let key = self.producer_keys[&x.producer];
            let contradicted = self
                .report
                .txs
                .iter()
                .filter_map(|t| t.receipt.as_ref())
                .filter(|(rh, _)| rh.body.producer == x.producer && rh.body.seq == x.seq && rh.body.id() != x.id)
                .filter(|(rh, _)| Equivocation { a: *rh, b: header }.verify(&adapter::TEST_CHAIN, &key))
                .count();
            self.report.receipt_evidence += contradicted;
        }
    }

    // ---------------------------------------------------------------- TD replicas

    fn td_deliver(&mut self, j: u16, msg: Msg) {
        match msg {
            Msg::Finalized(fb) => {
                let td = &mut self.tds[j as usize];
                td.latest_seen = td.latest_seen.max(fb.block.height);
                if fb.block.height > td.replica.height() {
                    td.blocks.entry(fb.block.height).or_insert(fb);
                }
            }
            Msg::Batch(b) => {
                let id = b.header.body.id();
                let td = &mut self.tds[j as usize];
                td.requested.remove(&id);
                td.batches.entry(id).or_insert(b);
            }
            Msg::Head(h) => {
                let td = &mut self.tds[j as usize];
                td.latest_seen = td.latest_seen.max(h);
                td.synced = true;
                return;
            }
            Msg::Commitment(from, sc) => {
                self.td_observe(j, from, &sc);
                return;
            }
            _ => return,
        }
        self.td_progress(j);
    }

    /// Compares another replica's commitment with this one's; halts signing
    /// on the first disagreement.
    fn td_observe(&mut self, j: u16, from: u16, sc: &SignedCommitment) {
        let td = &mut self.tds[j as usize];
        // Commitments signed by a key from an earlier boot are stale.
        if let Ok(Some(d)) = td.checker.observe(from, sc) {
            let height = d.height;
            td.replica.halt(Halt::Divergence { height });
        }
    }

    fn td_progress(&mut self, j: u16) {
        loop {
            let td = &mut self.tds[j as usize];
            if td.replica.halted().is_some() {
                return;
            }
            let h = td.replica.height() + 1;
            let Some(fb) = td.blocks.get(&h).cloned() else { return };
            match td.replica.precheck(&fb) {
                Ok(()) => {}
                Err(StepError::Rejected(why)) => {
                    td.blocks.remove(&h);
                    self.report.td_rejections.push(format!("td {j} height {h}: {why:?}"));
                    return;
                }
                Err(StepError::Halted(_) | StepError::MissingKey(_)) => return,
            }
            let now = self.now;
            let missing: Vec<Hash32> = fb
                .block
                .batches
                .iter()
                .map(|x| x.id)
                .filter(|id| !td.batches.contains_key(id))
                .collect();
            if !missing.is_empty() {
                let attempt = td.attempt;
                let due: Vec<Hash32> = missing
                    .into_iter()
                    .filter(|id| td.requested.get(id).is_none_or(|t| now >= t + TD_RETRY_NS))
                    .collect();
                for id in due {
                    self.tds[j as usize].requested.insert(id, now);
                    self.td_fetch(j, id, attempt);
                }
                return;
            }
            let batches: Vec<Option<&Batch>> = fb
                .block
                .batches
                .iter()
                .map(|x| td.batches.get(&x.id).map(|b| &**b))
                .collect();
            let applied = match td.replica.apply_block(&fb, &batches) {
                Ok(a) => a,
                Err(StepError::Rejected(why)) => {
                    td.blocks.remove(&h);
                    self.report.td_rejections.push(format!("td {j} height {h}: {why:?}"));
                    return;
                }
                Err(StepError::Halted(_) | StepError::MissingKey(_)) => return,
            };
            td.blocks.remove(&h);
            // Applied batches are never needed again.
            for x in &fb.block.batches {
                td.batches.remove(&x.id);
            }
            td.stuck_since = self.now;
            td.attempt = 0;
            let sc = applied.commitment;
            while self.report.td_commitments.len() <= j as usize {
                self.report.td_commitments.push(BTreeMap::new());
            }
            self.report.td_commitments[j as usize].insert(h, agreement(&sc.commitment));
            self.td_observe(j, j, &sc);
            for k in 0..self.cfg.tds {
                if k != j {
                    self.send(Node::Td(j), Node::Td(k), Msg::Commitment(j, Box::new(sc)));
                }
            }
            if h.is_multiple_of(self.cfg.snapshot_every) && !self.snapshots.0.contains_key(&h) {
                self.td_snapshot(j, h);
            }
        }
    }

    /// Seals a snapshot into shared storage, which may corrupt it.
    fn td_snapshot(&mut self, j: u16, h: Height) {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&self.rng.next_u64().to_le_bytes());
        let mut bytes = self.tds[j as usize].replica.snapshot(nonce);
        let ppm = self.cfg.faults.corrupt_snapshot_ppm;
        if ppm > 0 && self.rng.chance_ppm(ppm) {
            let bit = self.rng.below(bytes.len() as u64 * 8);
            bytes[(bit / 8) as usize] ^= 1 << (bit % 8);
            self.report.snapshots_corrupted += 1;
        }
        self.snapshots.put(h, &bytes).expect("in memory");
        self.snapshots.prune(4).expect("in memory");
        self.report.snapshots_written += 1;
    }

    /// Whether replica `j` would answer a client query now.
    fn td_serving(&self, j: u16) -> bool {
        let td = &self.tds[j as usize];
        td.up && td.synced && td.replica.can_serve(td.latest_seen)
    }

    /// The probe client queries the serving replica. When it stops
    /// answering, the client times out, the router picks another replica
    /// that can serve, and the client reconnects.
    fn probe(&mut self) {
        let answered = self
            .server
            .is_some_and(|j| self.now >= self.server_ready_at && self.td_serving(j));
        if answered {
            let j = self.server.expect("checked");
            let height = self.tds[j as usize].replica.height();
            let lag = (self.decided.len() as Height).saturating_sub(height);
            self.report.max_served_lag = self.report.max_served_lag.max(lag);
            let cutoff = self.now.saturating_sub(1_000 * MS);
            let old = self.report.decided_at.iter().filter(|t| **t <= cutoff).count() as Height;
            self.report.max_served_stale = self.report.max_served_stale.max(old.saturating_sub(height));
            self.report.queries_ok += 1;
            let gap = self.now - self.last_answer;
            if self.last_answer > 0 && gap > 2 * self.cfg.probe_interval_ns {
                self.report.serve_gaps.push(gap);
            }
            self.last_answer = self.now;
        } else {
            self.report.queries_failed += 1;
            let current_ok = self.server.is_some_and(|j| self.td_serving(j));
            if !current_ok {
                let next = (0..self.cfg.tds).find(|k| self.td_serving(*k));
                if next != self.server || next.is_none() {
                    self.server = next;
                    self.server_ready_at = self.now + self.cfg.query_timeout_ns + self.cfg.reconnect_ns;
                }
            }
        }
        self.timer(self.now + self.cfg.probe_interval_ns, Timer::Probe);
    }

    /// Fetches a batch, rotating through notaries and then the archive.
    fn td_fetch(&mut self, j: u16, id: Hash32, attempt: u64) {
        let n = self.cfg.notaries as u64;
        let pick = (j as u64 + attempt) % (n + 1);
        let to = if pick == n {
            Node::Archive
        } else {
            Node::Notary(pick as u16)
        };
        self.send(Node::Td(j), to, Msg::FetchBatch(id));
    }

    fn td_tick(&mut self, j: u16) {
        if !self.tds[j as usize].up {
            return;
        }
        if !self.tds[j as usize].synced {
            let n = self.rng.below(self.cfg.notaries as u64) as u16;
            self.send(Node::Td(j), Node::Notary(n), Msg::Status);
        }
        let stuck = self.now.saturating_sub(self.tds[j as usize].stuck_since) > 100 * MS;
        if stuck && self.tds[j as usize].replica.halted().is_none() {
            let td = &mut self.tds[j as usize];
            td.attempt += 1;
            let attempt = td.attempt;
            let h = td.replica.height() + 1;
            let missing: Vec<Hash32> = td
                .blocks
                .get(&h)
                .map(|fb| {
                    fb.block
                        .batches
                        .iter()
                        .map(|x| x.id)
                        .filter(|id| !td.batches.contains_key(id))
                        .collect()
                })
                .unwrap_or_default();
            let has_block = td.blocks.contains_key(&h);
            if !has_block {
                let n = ((j as u64 + attempt) % self.cfg.notaries as u64) as u16;
                self.send(Node::Td(j), Node::Notary(n), Msg::FetchBlock(h));
            }
            let now = self.now;
            for id in missing {
                self.tds[j as usize].requested.insert(id, now);
                self.td_fetch(j, id, attempt);
            }
        }
        self.timer(self.now + 50 * MS, Timer::TdTick(j));
    }

    fn on_timer(&mut self, t: Timer) {
        match t {
            Timer::SeqPoll => self.sequencer_poll(),
            Timer::NotaryPoll(i) => self.notary_poll(i),
            Timer::FetchDeadline(i, h, r) => self.fetch_deadline(i, h, r),
            Timer::StartRound(h, r) => self.start_round(h, r),
            Timer::RoundTimeout(h, r) => self.round_timeout(h, r),
            Timer::TdTick(j) => self.td_tick(j),
            Timer::NotarySync(i) => self.notary_sync(i),
            Timer::ClientCheck(tx) => self.client_check(tx),
            Timer::Probe => self.probe(),
        }
    }
}

/// Convenience: build and run.
pub fn run(cfg: Config) -> Report {
    World::new(cfg).run()
}
