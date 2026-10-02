//! Light client (implementation plan, chunk 6).
//!
//! What the TD checks before applying a block: the commit certificate
//! carries more than two-thirds of the pinned notary set's voting power, the
//! block extends the verified chain, and its batch data matches its
//! references and continues each producer's chain. Invalid blocks are
//! discarded, and the TD keeps waiting for a valid one; only proof of
//! equivocation (two valid certificates for one height) halts it.

use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use crypto::sig::Batch as SigBatch;
use types::batch::Batch;
use types::block::{Block, FinalizedBlock};
use types::hash::Hash32;
use types::system::{NotaryInfo, NotarySetChange};
use types::{ChainId, Height, ProducerId, PublicKey};

/// A notary-set change takes effect this many blocks after the block that
/// carries it, so every replica switches at the same height.
pub const SET_CHANGE_DELAY: Height = 2;

/// How many recent heights' block hashes are kept for equivocation checks.
/// A second certificate for an older height is rejected as stale instead.
pub const ACCEPTED_WINDOW: Height = 1_024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    WrongHeight { expected: Height, got: Height },
    WrongPrev,
    TimeWentBackwards,
    WrongNotarySet,
    CertificateMismatch,
    InsufficientPower,
    BadVoteSignature,
    MissingBatch(usize),
    BatchMismatch(usize),
    BadBatchSignature(usize),
    BadBatchData(usize),
    BrokenProducerChain(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Verified; apply it.
    Accept,
    /// Discard it and keep waiting for a valid block at this height.
    Reject(Rejection),
    /// Two valid certificates for one height: halt with this evidence.
    Halt { height: Height, a: Hash32, b: Hash32 },
}

#[derive(Clone, Debug)]
struct NotarySet {
    change: NotarySetChange,
    keys: Vec<PublicKey>,
    power: Vec<u64>,
    total: u128,
    hash: Hash32,
}

impl NotarySet {
    fn from(change: &NotarySetChange) -> Self {
        NotarySet {
            change: change.clone(),
            keys: change.notaries.iter().map(|n| n.pubkey).collect(),
            power: change.notaries.iter().map(|n| n.power).collect(),
            total: change.notaries.iter().map(|n| n.power as u128).sum(),
            hash: change.set_hash(),
        }
    }
}

/// Everything a light client knows, for snapshots. Restoring one resumes
/// verification at the next height without replaying from genesis.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: Height,
    pub last_hash: Hash32,
    pub last_time: u64,
    pub set: NotarySetChange,
    pub pending: Option<(Height, NotarySetChange)>,
    pub accepted: Vec<(Height, Hash32)>,
    pub producers: Vec<(ProducerId, u64, Hash32)>,
}

pub struct LightClient {
    chain: ChainId,
    height: Height,
    last_hash: Hash32,
    last_time: u64,
    set: NotarySet,
    pending: Option<(Height, NotarySet)>,
    accepted: BTreeMap<Height, Hash32>,
    /// Per producer: last sequence number and batch ID seen in a verified block.
    producers: BTreeMap<ProducerId, (u64, Hash32)>,
    producer_keys: BTreeMap<ProducerId, PublicKey>,
}

impl LightClient {
    /// Starts from genesis, trusting `notaries` and `producer_keys`.
    pub fn new(chain: ChainId, notaries: &[NotaryInfo], producer_keys: BTreeMap<ProducerId, PublicKey>) -> Self {
        LightClient {
            chain,
            height: 0,
            last_hash: [0; 32],
            last_time: 0,
            set: NotarySet::from(&NotarySetChange {
                notaries: notaries.to_vec(),
            }),
            pending: None,
            accepted: BTreeMap::new(),
            producers: producer_keys.keys().map(|p| (*p, (0, [0; 32]))).collect(),
            producer_keys,
        }
    }

    pub fn height(&self) -> Height {
        self.height
    }

    /// The hash of the last verified block.
    pub fn last_hash(&self) -> Hash32 {
        self.last_hash
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            height: self.height,
            last_hash: self.last_hash,
            last_time: self.last_time,
            set: self.set.change.clone(),
            pending: self.pending.as_ref().map(|(h, s)| (*h, s.change.clone())),
            accepted: self.accepted.iter().map(|(h, x)| (*h, *x)).collect(),
            producers: self.producers.iter().map(|(p, (s, id))| (*p, *s, *id)).collect(),
        }
    }

    /// Resumes from a checkpoint. Producer keys come from configuration, as
    /// in [`LightClient::new`].
    pub fn from_checkpoint(chain: ChainId, cp: &Checkpoint, producer_keys: BTreeMap<ProducerId, PublicKey>) -> Self {
        LightClient {
            chain,
            height: cp.height,
            last_hash: cp.last_hash,
            last_time: cp.last_time,
            set: NotarySet::from(&cp.set),
            pending: cp.pending.as_ref().map(|(h, s)| (*h, NotarySet::from(s))),
            accepted: cp.accepted.iter().copied().collect(),
            producers: cp.producers.iter().map(|(p, s, id)| (*p, (*s, *id))).collect(),
            producer_keys,
        }
    }

    pub fn notary_set_hash(&self) -> Hash32 {
        self.set.hash
    }

    /// Whether the certificate carries more than two-thirds of the current
    /// set's power over this block, with valid signatures.
    fn certificate(&self, fb: &FinalizedBlock) -> Result<(), Rejection> {
        let cert = &fb.cert;
        if cert.height != fb.block.height || cert.block_hash != fb.block.hash() {
            return Err(Rejection::CertificateMismatch);
        }
        let msg = cert.vote().signing_message(&self.chain);
        let mut batch = SigBatch::new();
        let mut power: u128 = 0;
        let mut last = None;
        for (i, sig) in &cert.sigs {
            if last.is_some_and(|l| l >= *i) {
                return Err(Rejection::CertificateMismatch);
            }
            last = Some(*i);
            let Some(key) = self.set.keys.get(*i as usize) else {
                return Err(Rejection::CertificateMismatch);
            };
            batch.push(key, &msg, sig);
            power += self.set.power[*i as usize] as u128;
        }
        if power * 3 <= self.set.total * 2 {
            return Err(Rejection::InsufficientPower);
        }
        if !batch.verify().iter().all(|v| *v) {
            return Err(Rejection::BadVoteSignature);
        }
        Ok(())
    }

    /// Checks a block's header and certificate against the verified chain.
    pub fn verify(&self, fb: &FinalizedBlock) -> Verdict {
        let b = &fb.block;
        if b.height <= self.height {
            // A second valid certificate for a height already accepted is equivocation.
            return match self.accepted.get(&b.height) {
                Some(h) if *h != b.hash() && self.certificate(fb).is_ok() => Verdict::Halt {
                    height: b.height,
                    a: *h,
                    b: b.hash(),
                },
                _ => Verdict::Reject(Rejection::WrongHeight {
                    expected: self.height + 1,
                    got: b.height,
                }),
            };
        }
        if b.height != self.height + 1 {
            return Verdict::Reject(Rejection::WrongHeight {
                expected: self.height + 1,
                got: b.height,
            });
        }
        if b.prev_hash != self.last_hash {
            return Verdict::Reject(Rejection::WrongPrev);
        }
        if b.time_ns < self.last_time {
            return Verdict::Reject(Rejection::TimeWentBackwards);
        }
        if b.notary_set_hash != self.set.hash {
            return Verdict::Reject(Rejection::WrongNotarySet);
        }
        match self.certificate(fb) {
            Ok(()) => Verdict::Accept,
            Err(r) => Verdict::Reject(r),
        }
    }

    /// Checks a verified block's batch data: each batch matches its
    /// reference, is signed by its producer, matches its `data_root`, and
    /// continues the producer's chain.
    pub fn verify_batches(&self, block: &Block, batches: &[Option<&Batch>]) -> Result<(), Rejection> {
        let mut next = self.producers.clone();
        let mut sigs = SigBatch::new();
        for (i, (r, b)) in block.batches.iter().zip(batches).enumerate() {
            let b = b.ok_or(Rejection::MissingBatch(i))?;
            if !r.matches(&b.header) {
                return Err(Rejection::BatchMismatch(i));
            }
            b.check_data().map_err(|_| Rejection::BadBatchData(i))?;
            let key = self
                .producer_keys
                .get(&r.producer)
                .ok_or(Rejection::BadBatchSignature(i))?;
            sigs.push(key, &b.header.body.signing_message(&self.chain), &b.header.sig);
            let (seq, id) = next.get(&r.producer).copied().unwrap_or((0, [0; 32]));
            if r.seq != seq + 1 || b.header.body.prev != id {
                return Err(Rejection::BrokenProducerChain(i));
            }
            next.insert(r.producer, (r.seq, r.id));
        }
        if batches.len() != block.batches.len() {
            return Err(Rejection::MissingBatch(batches.len().min(block.batches.len())));
        }
        if let Some(i) = sigs.verify().iter().position(|v| !v) {
            return Err(Rejection::BadBatchSignature(i));
        }
        Ok(())
    }

    /// Advances past a block that passed `verify` and `verify_batches`.
    /// `set_change` is a notary-set change the block's batches carried; it
    /// takes effect `SET_CHANGE_DELAY` blocks later.
    pub fn advance(&mut self, block: &Block, set_change: Option<&NotarySetChange>) {
        for r in &block.batches {
            self.producers.insert(r.producer, (r.seq, r.id));
        }
        self.height = block.height;
        self.last_hash = block.hash();
        self.last_time = block.time_ns;
        self.accepted.insert(block.height, block.hash());
        if block.height > ACCEPTED_WINDOW {
            self.accepted.remove(&(block.height - ACCEPTED_WINDOW));
        }
        if let Some(change) = set_change {
            self.pending = Some((block.height + SET_CHANGE_DELAY, NotarySet::from(change)));
        }
        if self.pending.as_ref().is_some_and(|(at, _)| *at == block.height + 1) {
            self.set = self.pending.take().expect("checked").1;
        }
    }
}
