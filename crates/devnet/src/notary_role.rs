//! A notary process: stores batches, runs the devnet's consensus with the
//! other notaries, and streams finalized blocks to subscribers.
//!
//! **Devnet consensus is not BFT-safe under asynchrony.** It is the
//! simulator's round protocol over real sockets: the proposer for
//! `(height, round)` is `(height + round) mod n`; a notary votes at most once
//! per round, only for a proposal from that round's proposer whose batches
//! it holds and which continues every producer's chain; a block is decided
//! with votes from more than two-thirds of notaries in one round; a round
//! with no decision times out into the next. Without locking, two blocks
//! could in principle be decided at one height if a round times out while
//! its votes are in flight; TDs would detect that as equivocation and halt.
//! Malachite replaces this in chunk 12.
//!
//! Durability: every batch and finalized block is appended to a log before
//! it is used, so a killed notary restarts with everything it had.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crypto::sig::Keypair;
use lightclient::{LightClient, Verdict as LcVerdict};
use notary::{Rejected, Store, Verdict};
use sequencer::{FileLog, Producer};
use types::batch::Batch;
use types::block::{Block, CommitCertificate, FinalizedBlock, Vote};
use types::hash::Hash32;
use types::{Height, Signature};

use crate::config::{Devnet, Node, now_ns};
use crate::net::{Event, Msg, Net, NodeStatus, next_event};
use crate::sequencer_role::{instant_at, producer_config};

/// Batches stay in memory this many blocks after inclusion; older ones are
/// read back from the log when someone asks.
const IN_MEMORY_BLOCKS: u64 = 1_500;

/// Records read back from a log, with their offsets.
type Records = Vec<(u64, Vec<u8>)>;

/// An append-only log of borsh records, with an in-memory index of offsets.
struct RecordLog {
    file: File,
    len: u64,
}

impl RecordLog {
    fn open(path: &Path) -> io::Result<(RecordLog, Records)> {
        let mut file = OpenOptions::new().create(true).read(true).append(true).open(path)?;
        let mut records = Vec::new();
        let mut r = BufReader::new(file.try_clone()?);
        r.seek(SeekFrom::Start(0))?;
        let mut off = 0u64;
        loop {
            let mut len = [0u8; 4];
            if r.read_exact(&mut len).is_err() {
                break;
            }
            let n = u32::from_le_bytes(len) as usize;
            let mut buf = vec![0u8; n];
            if r.read_exact(&mut buf).is_err() {
                break; // a torn final record
            }
            records.push((off, buf));
            off += 4 + n as u64;
        }
        // Drop a torn tail so appends stay aligned.
        file.set_len(off)?;
        file.seek(SeekFrom::End(0))?;
        Ok((RecordLog { file, len: off }, records))
    }

    /// Appends a record. The kernel has it once this returns, so it
    /// survives the process being killed (not a power loss: no fsync).
    fn append(&mut self, bytes: &[u8]) -> io::Result<u64> {
        let off = self.len;
        let mut rec = Vec::with_capacity(4 + bytes.len());
        rec.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        rec.extend_from_slice(bytes);
        self.file.write_all(&rec)?;
        self.len += rec.len() as u64;
        Ok(off)
    }

    fn read(&self, off: u64) -> io::Result<Vec<u8>> {
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(off))?;
        let mut len = [0u8; 4];
        f.read_exact(&mut len)?;
        let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Propose(Height, u32),
    RoundTimeout(Height, u32),
    Sync,
}

struct Notary {
    d: Devnet,
    i: u16,
    key: Keypair,
    net: Net,
    store: Store,
    batch_log: RecordLog,
    /// Where each batch is in the log.
    offsets: BTreeMap<Hash32, u64>,
    block_log: RecordLog,
    prod: Producer<FileLog>,
    lc: LightClient,
    finalized: Vec<FinalizedBlock>,
    // Consensus state for height `finalized.len() + 1`.
    round: u32,
    proposals: BTreeMap<u32, Block>,
    voted: BTreeSet<u32>,
    votes: BTreeMap<(u32, Hash32), BTreeMap<u16, Signature>>,
    pending: BTreeMap<u32, (Node, Block)>,
    /// Proposals and votes for later heights, replayed when we get there.
    future: BTreeMap<Height, Vec<(Node, Msg)>>,
    /// Highest height another notary has decided, as far as we know.
    seen: Height,
    last_decided: Instant,
    subscribers: BTreeSet<Node>,
    waiting: BTreeMap<u64, (Node, u64)>,
    next_source: u64,
    timers: BTreeSet<(Instant, Timer)>,
    started: Instant,
}

impl Notary {
    fn height(&self) -> Height {
        self.finalized.len() as Height + 1
    }

    fn proposer(&self, h: Height, r: u32) -> u16 {
        ((h + r as u64) % self.d.notaries as u64) as u16
    }

    fn peers(&self) -> impl Iterator<Item = Node> + '_ {
        (0..self.d.notaries).filter(move |k| *k != self.i).map(Node::Notary)
    }

    fn broadcast(&self, msg: &Msg) {
        let bytes = std::sync::Arc::new(borsh::to_vec(msg).expect("encodable"));
        for p in self.peers() {
            self.net.send_bytes(p, bytes.clone());
        }
    }

    fn timer(&mut self, at: Instant, t: Timer) {
        self.timers.insert((at, t));
    }

    fn enter_round(&mut self, r: u32) {
        self.round = r;
        let h = self.height();
        let now = Instant::now();
        let block = Duration::from_millis(self.d.block_ms);
        let timeout = Duration::from_millis(self.d.propose_timeout_ms);
        if self.proposer(h, r) == self.i {
            let at = if r == 0 {
                (self.last_decided + block).max(now)
            } else {
                now
            };
            self.timer(at, Timer::Propose(h, r));
        }
        // Round 0 waits out the block target first; later rounds back off.
        let wait = if r == 0 {
            block + timeout
        } else {
            timeout * (r + 1).min(8)
        };
        self.timer(now + wait, Timer::RoundTimeout(h, r));
        // A proposal for this round may already be here.
        if let Some(b) = self.proposals.get(&r).cloned() {
            match self.store.check(&b.batches) {
                Verdict::Valid => self.vote(r, &b),
                Verdict::Missing(_) => {
                    let from = Node::Notary(self.proposer(h, r));
                    self.pending.insert(r, (from, b));
                }
                Verdict::Invalid(_) => {}
            }
        }
    }

    fn insert_batch(&mut self, b: Batch) {
        let id = b.header.body.id();
        if self.store.get(&id).is_some() || self.offsets.contains_key(&id) {
            return;
        }
        match self.store.insert(b.clone()) {
            Ok(_) => {
                let off = self
                    .batch_log
                    .append(&borsh::to_vec(&b).expect("encodable"))
                    .expect("batch log");
                self.offsets.insert(id, off);
                self.recheck();
            }
            Err(Rejected::Equivocation(ev)) => self.broadcast(&Msg::Evidence(*ev)),
            Err(_) => {}
        }
    }

    fn batch(&self, id: &Hash32) -> Option<Batch> {
        if let Some(b) = self.store.get(id) {
            return Some(b.clone());
        }
        let off = self.offsets.get(id)?;
        borsh::from_slice(&self.batch_log.read(*off).ok()?).ok()
    }

    fn on_proposal(&mut self, from: Node, r: u32, block: Block) {
        let h = self.height();
        if block.height > h {
            self.future
                .entry(block.height)
                .or_default()
                .push((from, Msg::Proposal { round: r, block }));
            return;
        }
        if block.height < h || from != Node::Notary(self.proposer(h, r)) {
            return;
        }
        self.proposals.insert(r, block.clone());
        // Round timers drift between notaries: a valid proposal for a later
        // round means its proposer has moved on, so follow it.
        if r > self.round {
            self.enter_round(r);
        }
        match self.store.check(&block.batches) {
            Verdict::Valid => self.vote(r, &block),
            Verdict::Missing(ids) => {
                for id in ids {
                    if from != Node::Notary(self.i) {
                        self.net.send(from, &Msg::FetchBatch(id));
                    }
                    self.net.send(Node::Sequencer, &Msg::FetchBatch(id));
                }
                self.pending.insert(r, (from, block));
            }
            Verdict::Invalid(_) => {}
        }
        self.try_decide();
    }

    fn recheck(&mut self) {
        let pending: Vec<(u32, Block)> = self.pending.iter().map(|(r, (_, b))| (*r, b.clone())).collect();
        for (r, b) in pending {
            match self.store.check(&b.batches) {
                Verdict::Valid => {
                    self.pending.remove(&r);
                    self.vote(r, &b);
                }
                Verdict::Invalid(_) => {
                    self.pending.remove(&r);
                }
                Verdict::Missing(_) => {}
            }
        }
    }

    fn vote(&mut self, r: u32, block: &Block) {
        if r != self.round || !self.voted.insert(r) {
            return;
        }
        let vote = Vote {
            height: block.height,
            round: r,
            block_hash: block.hash(),
        };
        let sig = self.key.sign(&vote.signing_message(&self.d.chain()));
        let msg = Msg::Vote {
            height: block.height,
            round: r,
            block_hash: block.hash(),
            notary: self.i,
            sig,
        };
        self.broadcast(&msg);
        self.on_vote(block.height, r, self.i, sig, block.hash());
    }

    fn on_vote(&mut self, height: Height, r: u32, notary: u16, sig: Signature, block_hash: Hash32) {
        if height != self.height() || notary >= self.d.notaries {
            return;
        }
        let vote = Vote {
            height,
            round: r,
            block_hash,
        };
        let key = self.d.notary_key(notary).public();
        if !crypto::sig::verify(&key, &vote.signing_message(&self.d.chain()), &sig) {
            return;
        }
        self.votes.entry((r, block_hash)).or_default().insert(notary, sig);
        self.try_decide();
    }

    fn try_decide(&mut self) {
        let n = self.d.notaries as usize;
        let decided = self
            .votes
            .iter()
            .find(|((r, hash), sigs)| {
                sigs.len() * 3 > 2 * n && self.proposals.get(r).is_some_and(|b| b.hash() == *hash)
            })
            .map(|((r, _), sigs)| (*r, sigs.clone()));
        let Some((r, sigs)) = decided else { return };
        let block = self.proposals[&r].clone();
        let fb = FinalizedBlock {
            cert: CommitCertificate {
                height: block.height,
                round: r,
                block_hash: block.hash(),
                sigs: sigs.into_iter().collect(),
            },
            block,
        };
        self.commit(fb, true);
    }

    fn commit(&mut self, fb: FinalizedBlock, announce: bool) {
        if fb.block.height != self.height() {
            return;
        }
        if !matches!(self.lc.verify(&fb), LcVerdict::Accept) {
            return;
        }
        self.block_log
            .append(&borsh::to_vec(&fb).expect("encodable"))
            .expect("block log");
        self.apply_finalized(&fb);
        let msg = Msg::Finalized(fb.clone());
        for s in &self.subscribers {
            self.net.send(*s, &msg);
        }
        if announce {
            self.broadcast(&Msg::Decided(fb));
        }
        self.proposals.clear();
        self.voted.clear();
        self.votes.clear();
        self.pending.clear();
        self.last_decided = Instant::now();
        self.enter_round(0);
        let h = self.height();
        self.future.retain(|fh, _| *fh >= h);
        if let Some(msgs) = self.future.remove(&h) {
            for (from, m) in msgs {
                self.handle(from, m);
            }
        }
    }

    /// Updates the store and light client for a finalized block (also used
    /// when replaying the log at start).
    fn apply_finalized(&mut self, fb: &FinalizedBlock) {
        let h = fb.block.height;
        self.store.finalize(h, &fb.block.batches);
        self.lc.advance(&fb.block, None);
        self.finalized.push(fb.clone());
        self.seen = self.seen.max(h);
        // Drop old batches from memory; the log still has them.
        drop(self.store.prune(h, IN_MEMORY_BLOCKS));
    }

    fn propose(&mut self, h: Height, r: u32) {
        if (h, r) != (self.height(), self.round) {
            return;
        }
        let prev = self.finalized.last().map(|fb| &fb.block);
        let block = Block {
            height: h,
            prev_hash: prev.map_or([0; 32], |b| b.hash()),
            time_ns: now_ns().max(prev.map_or(0, |b| b.time_ns)),
            notary_set_hash: self.lc.notary_set_hash(),
            batches: self.store.proposal(),
        };
        self.broadcast(&Msg::Proposal {
            round: r,
            block: block.clone(),
        });
        self.on_proposal(Node::Notary(self.i), r, block);
    }

    fn sync(&mut self) {
        let h = self.height();
        if self.seen >= h {
            let peer = Node::Notary((self.i + 1 + (h % (self.d.notaries as u64 - 1)) as u16) % self.d.notaries);
            self.net.send(peer, &Msg::FetchBlock(h));
        }
        // Batches referenced by recent finalized blocks that we don't hold.
        let from = self.finalized.len().saturating_sub(50);
        let missing: Vec<Hash32> = self.finalized[from..]
            .iter()
            .flat_map(|fb| fb.block.batches.iter().map(|r| r.id))
            .filter(|id| self.batch(id).is_none())
            .take(64)
            .collect();
        for (k, id) in missing.into_iter().enumerate() {
            let peer = Node::Notary((self.i + 1 + (k as u16 % (self.d.notaries - 1))) % self.d.notaries);
            self.net.send(peer, &Msg::FetchBatch(id));
        }
        for (p, seq) in self.store.gaps(32) {
            let to = if p == 0 { Node::Sequencer } else { Node::Notary(p - 1) };
            self.net.send(to, &Msg::FetchSlot(p, seq));
        }
        self.timer(Instant::now() + Duration::from_millis(250), Timer::Sync);
    }

    fn handle(&mut self, from: Node, msg: Msg) {
        match msg {
            Msg::Batch(b) => self.insert_batch(b),
            Msg::Evidence(ev) => {
                self.store.accept_evidence(ev);
            }
            Msg::Proposal { round, block } => self.on_proposal(from, round, block),
            Msg::Vote {
                height,
                round,
                block_hash,
                notary,
                sig,
            } => {
                if height > self.height() {
                    let m = Msg::Vote {
                        height,
                        round,
                        block_hash,
                        notary,
                        sig,
                    };
                    self.future.entry(height).or_default().push((from, m));
                } else {
                    self.on_vote(height, round, notary, sig, block_hash);
                }
            }
            Msg::Decided(fb) => {
                let h = fb.block.height;
                self.seen = self.seen.max(h);
                if h == self.height() {
                    self.commit(fb, false);
                }
                // Behind: keep pulling the next block from whoever is ahead.
                if self.seen >= self.height() && from != Node::Notary(self.i) {
                    self.net.send(from, &Msg::FetchBlock(self.height()));
                }
            }
            Msg::Finalized(fb) => self.handle(from, Msg::Decided(fb)),
            Msg::Subscribe { from: start } => {
                self.subscribers.insert(from);
                for fb in self.finalized.iter().skip(start.saturating_sub(1) as usize) {
                    self.net.send(from, &Msg::Finalized(fb.clone()));
                }
            }
            Msg::FetchBlock(h) => {
                if let Some(fb) = h.checked_sub(1).and_then(|i| self.finalized.get(i as usize)) {
                    self.net.send(from, &Msg::Finalized(fb.clone()));
                }
            }
            Msg::FetchBatch(id) => {
                if let Some(b) = self.batch(&id) {
                    self.net.send(from, &Msg::Batch(b));
                }
            }
            Msg::FetchSlot(p, seq) => {
                if let Some(b) = self.store.get_slot(p, seq).cloned() {
                    self.net.send(from, &Msg::Batch(b));
                }
            }
            Msg::Submit { tag, tx } => {
                self.next_source += 1;
                match self.prod.submit(tx, self.next_source, now_ns()) {
                    Ok(()) => {
                        self.waiting.insert(self.next_source, (from, tag));
                    }
                    Err(e) => {
                        self.net.send(
                            from,
                            &Msg::Refused {
                                tag,
                                reason: format!("{e:?}"),
                            },
                        );
                    }
                }
            }
            Msg::Status => {
                let st = NodeStatus {
                    height: self.finalized.len() as Height,
                    items: self.offsets.len() as u64,
                    uptime_ms: self.started.elapsed().as_millis() as u64,
                    pid: std::process::id(),
                    ..NodeStatus::default()
                };
                self.net.send(from, &Msg::NodeStatus(st));
            }
            _ => {}
        }
    }

    fn poll_producer(&mut self) {
        while let Ok(Some(cut)) = self.prod.poll(now_ns()) {
            let batch = cut.batch;
            self.insert_batch(batch.clone());
            self.broadcast(&Msg::Batch(batch));
            for (source, receipt) in cut.receipts {
                if let Some((node, tag)) = self.waiting.remove(&source) {
                    self.net.send(node, &Msg::Receipt { tag, receipt });
                }
            }
        }
    }

    fn on_timer(&mut self, t: Timer) {
        match t {
            Timer::Propose(h, r) => self.propose(h, r),
            Timer::RoundTimeout(h, r) => {
                if (h, r) == (self.height(), self.round) {
                    self.enter_round(r + 1);
                }
            }
            Timer::Sync => self.sync(),
        }
    }
}

pub fn run(d: &Devnet, i: u16) -> io::Result<()> {
    let started = Instant::now();
    let me = Node::Notary(i);
    let dir = d.dir(me);
    std::fs::create_dir_all(&dir)?;
    let mut addrs: BTreeMap<Node, std::net::SocketAddr> = BTreeMap::new();
    for n in d.nodes() {
        if matches!(n, Node::Sequencer | Node::Notary(_)) && n != me {
            addrs.insert(n, d.addr(n).expect("addr"));
        }
    }
    let (net, rx) = Net::start(me, d.listen_addr(me), addrs)?;
    let (batch_log, batches) = RecordLog::open(&dir.join("store.log"))?;
    let (block_log, blocks) = RecordLog::open(&dir.join("blocks.log"))?;
    let prod = Producer::recover(
        producer_config(d, i + 1),
        d.notary_key(i),
        FileLog::open(&dir.join("produced.log"))?,
    )?;
    let mut n = Notary {
        d: d.clone(),
        i,
        key: d.notary_key(i),
        net,
        store: Store::new(d.chain(), d.producer_keys(), 16),
        batch_log,
        offsets: BTreeMap::new(),
        block_log,
        prod,
        lc: LightClient::new(d.chain(), &d.notary_infos(), d.producer_keys()),
        finalized: Vec::new(),
        round: 0,
        proposals: BTreeMap::new(),
        voted: BTreeSet::new(),
        votes: BTreeMap::new(),
        pending: BTreeMap::new(),
        future: BTreeMap::new(),
        seen: 0,
        last_decided: Instant::now(),
        subscribers: BTreeSet::new(),
        waiting: BTreeMap::new(),
        next_source: 0,
        timers: BTreeSet::new(),
        started,
    };
    // Replay the logs: batches into the store, then finalized blocks.
    for (off, bytes) in batches {
        if let Ok(b) = borsh::from_slice::<Batch>(&bytes) {
            let id = b.header.body.id();
            if n.store.insert(b).is_ok() || n.store.get(&id).is_some() {
                n.offsets.insert(id, off);
            }
        }
    }
    for (_, bytes) in blocks {
        if let Ok(fb) = borsh::from_slice::<FinalizedBlock>(&bytes)
            && fb.block.height == n.height()
        {
            n.apply_finalized(&fb);
        }
    }
    eprintln!(
        "notary-{i}: restored {} batches, {} blocks",
        n.offsets.len(),
        n.finalized.len()
    );
    n.enter_round(0);
    n.timer(Instant::now() + Duration::from_millis(250), Timer::Sync);
    // Ask peers where they are, in case we've been down.
    let h = n.height();
    for p in n.peers().collect::<Vec<_>>() {
        n.net.send(p, &Msg::FetchBlock(h));
    }
    loop {
        let producer_deadline = n.prod.deadline().map(instant_at);
        let timer_deadline = n.timers.first().map(|(t, _)| *t);
        let deadline = match (producer_deadline, timer_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match next_event(&rx, deadline) {
            Some(Event::Msg(from, msg)) => n.handle(from, *msg),
            Some(Event::Disconnected(node)) => {
                n.subscribers.remove(&node);
            }
            None => {}
        }
        let now = Instant::now();
        while let Some(&(at, t)) = n.timers.first() {
            if at > now {
                break;
            }
            n.timers.remove(&(at, t));
            n.on_timer(t);
        }
        n.poll_producer();
    }
}
