//! Notary batch store (implementation plan, chunk 6).
//!
//! A notary keeps every batch it receives, verified, and decides two things
//! from that local view: what to propose (every available batch, in chain
//! order) and whether to vote for someone else's proposal (only if it holds
//! every referenced batch, and the references continue each producer's
//! chain). Both are pure functions of the store, so a simulator can run
//! them for many notaries. Consensus itself (Malachite) is outside.

use std::collections::BTreeMap;

use sequencer::Equivocation;
use types::batch::{Batch, BatchHeader};
use types::block::BatchRef;
use types::hash::Hash32;
use types::{ChainId, Height, ProducerId, PublicKey};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejected {
    UnknownProducer,
    BadSignature,
    /// The data doesn't match the header's count and `data_root`.
    BadData,
    /// The producer has equivocated; its batches are no longer accepted.
    Faulty,
    /// A second, different batch for a slot already held.
    Equivocation(Box<Equivocation>),
    /// The header's `prev` doesn't link to the producer's previous batch.
    BrokenChain,
}

/// Why a proposal can't be voted for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    /// Batches to fetch before deciding.
    Missing(Vec<Hash32>),
    Invalid(&'static str),
}

/// What a notary holds about one producer.
#[derive(Clone, Debug, Default)]
struct Chain {
    /// Held batches by sequence number.
    slots: BTreeMap<u64, Hash32>,
    /// Highest sequence number in a finalized block, and its batch ID.
    included: u64,
    included_id: Hash32,
}

pub struct Store {
    chain: ChainId,
    producers: BTreeMap<ProducerId, PublicKey>,
    batches: BTreeMap<Hash32, Batch>,
    chains: BTreeMap<ProducerId, Chain>,
    faulty: BTreeMap<ProducerId, Equivocation>,
    /// Height at which each finalized batch was included, for retention.
    included_at: BTreeMap<Hash32, Height>,
    /// Batches a block may reference from each notary producer (not the
    /// sequencer). Per producer, so no notary's fallback path can crowd out
    /// another's, and none can push unbounded data into a block.
    notary_batch_cap: usize,
}

/// The sequencer's producer ID; notary `i` produces as `i + 1`.
pub const SEQUENCER: ProducerId = 0;

impl Store {
    pub fn new(chain: ChainId, producers: BTreeMap<ProducerId, PublicKey>, notary_batch_cap: usize) -> Self {
        Store {
            chain,
            chains: producers.keys().map(|p| (*p, Chain::default())).collect(),
            producers,
            batches: BTreeMap::new(),
            faulty: BTreeMap::new(),
            included_at: BTreeMap::new(),
            notary_batch_cap,
        }
    }

    pub fn get(&self, id: &Hash32) -> Option<&Batch> {
        self.batches.get(id)
    }

    pub fn len(&self) -> usize {
        self.batches.len()
    }

    pub fn is_empty(&self) -> bool {
        self.batches.is_empty()
    }

    pub fn is_faulty(&self, p: ProducerId) -> bool {
        self.faulty.contains_key(&p)
    }

    pub fn evidence(&self) -> impl Iterator<Item = &Equivocation> {
        self.faulty.values()
    }

    /// Verifies and stores a batch. `Ok(false)` if it was already held.
    pub fn insert(&mut self, batch: Batch) -> Result<bool, Rejected> {
        let b = batch.header.body;
        let key = self.producers.get(&b.producer).ok_or(Rejected::UnknownProducer)?;
        if self.faulty.contains_key(&b.producer) {
            return Err(Rejected::Faulty);
        }
        if !crypto::sig::verify(key, &b.signing_message(&self.chain), &batch.header.sig) {
            return Err(Rejected::BadSignature);
        }
        batch.check_data().map_err(|_| Rejected::BadData)?;
        let id = b.id();
        let chain = self.chains.get_mut(&b.producer).expect("chain per producer");
        if let Some(held) = chain.slots.get(&b.seq) {
            if *held == id {
                return Ok(false);
            }
            let ev = Equivocation {
                a: self.batches[held].header,
                b: batch.header,
            };
            self.faulty.insert(b.producer, ev.clone());
            return Err(Rejected::Equivocation(Box::new(ev)));
        }
        if b.seq > 1
            && let Some(prev) = chain.slots.get(&(b.seq - 1))
            && *prev != b.prev
        {
            return Err(Rejected::BrokenChain);
        }
        chain.slots.insert(b.seq, id);
        self.batches.insert(id, batch);
        Ok(true)
    }

    /// Accepts evidence gossiped by another notary, if it checks out.
    pub fn accept_evidence(&mut self, ev: Equivocation) -> bool {
        let p = ev.a.body.producer;
        match self.producers.get(&p) {
            Some(key) if ev.verify(&self.chain, key) => {
                self.faulty.entry(p).or_insert(ev);
                true
            }
            _ => false,
        }
    }

    /// Producers in block order: the sequencer, then notaries by ID.
    fn producer_order(&self) -> Vec<ProducerId> {
        let mut v: Vec<ProducerId> = self.producers.keys().copied().collect();
        v.sort_by_key(|p| (*p != SEQUENCER, *p));
        v
    }

    /// What an honest proposer references: for each non-faulty producer,
    /// the held batches that continue its finalized chain, in order. Each
    /// notary producer is capped per block.
    pub fn proposal(&self) -> Vec<BatchRef> {
        let mut refs = Vec::new();
        for p in self.producer_order() {
            if self.faulty.contains_key(&p) {
                continue;
            }
            let chain = &self.chains[&p];
            let mut prev = chain.included_id;
            let mut seq = chain.included + 1;
            let mut taken = 0;
            while let Some(id) = chain.slots.get(&seq) {
                let b = self.batches[id].header.body;
                if b.prev != prev || (p != SEQUENCER && taken >= self.notary_batch_cap) {
                    break;
                }
                taken += 1;
                refs.push(BatchRef {
                    producer: p,
                    seq,
                    id: *id,
                });
                prev = *id;
                seq += 1;
            }
        }
        refs
    }

    /// The availability rule: vote only if every referenced batch is held,
    /// and the references continue each producer's finalized chain in the
    /// required order.
    pub fn check(&self, refs: &[BatchRef]) -> Verdict {
        let missing: Vec<Hash32> = refs
            .iter()
            .filter(|r| !self.batches.contains_key(&r.id))
            .map(|r| r.id)
            .collect();
        if !missing.is_empty() {
            return Verdict::Missing(missing);
        }
        let order = self.producer_order();
        let rank = |p: ProducerId| order.iter().position(|x| *x == p);
        let mut next: BTreeMap<ProducerId, (u64, Hash32)> = self
            .chains
            .iter()
            .map(|(p, c)| (*p, (c.included + 1, c.included_id)))
            .collect();
        let mut last_rank = 0;
        let mut per_producer: BTreeMap<ProducerId, usize> = BTreeMap::new();
        for r in refs {
            let Some(rk) = rank(r.producer) else {
                return Verdict::Invalid("unknown producer");
            };
            if rk < last_rank {
                return Verdict::Invalid("batches out of producer order");
            }
            last_rank = rk;
            if self.faulty.contains_key(&r.producer) {
                return Verdict::Invalid("batch from a producer that equivocated");
            }
            let b = self.batches[&r.id].header.body;
            let (want_seq, want_prev) = next[&r.producer];
            if b.producer != r.producer || b.seq != r.seq || r.seq != want_seq || b.prev != want_prev {
                return Verdict::Invalid("reference doesn't continue the producer's chain");
            }
            let n = per_producer.entry(r.producer).or_default();
            *n += 1;
            if r.producer != SEQUENCER && *n > self.notary_batch_cap {
                return Verdict::Invalid("too many batches from one notary");
            }
            next.insert(r.producer, (want_seq + 1, r.id));
        }
        Verdict::Valid
    }

    /// Records a finalized block's batches as included.
    pub fn finalize(&mut self, height: Height, refs: &[BatchRef]) {
        for r in refs {
            let c = self.chains.get_mut(&r.producer).expect("known producer");
            if r.seq > c.included {
                c.included = r.seq;
                c.included_id = r.id;
            }
            self.included_at.insert(r.id, height);
        }
    }

    /// Removes batches included more than `window` blocks before `height`
    /// and returns them for archiving.
    pub fn prune(&mut self, height: Height, window: u64) -> Vec<Batch> {
        let cutoff = height.saturating_sub(window);
        let old: Vec<Hash32> = self
            .included_at
            .iter()
            .filter(|(_, h)| **h < cutoff)
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::with_capacity(old.len());
        for id in old {
            self.included_at.remove(&id);
            if let Some(b) = self.batches.remove(&id) {
                if let Some(c) = self.chains.get_mut(&b.header.body.producer) {
                    c.slots.remove(&b.header.body.seq);
                }
                out.push(b);
            }
        }
        out
    }

    /// Gaps in producer chains: sequence numbers after the last finalized
    /// batch, below the highest held one, that this notary doesn't hold. A
    /// lost push leaves such a gap, and a proposer can't propose past it, so
    /// notaries repair gaps by fetching these slots. At most `limit`.
    pub fn gaps(&self, limit: usize) -> Vec<(ProducerId, u64)> {
        let mut out = Vec::new();
        for (p, c) in &self.chains {
            if self.faulty.contains_key(p) {
                continue;
            }
            let Some(&high) = c.slots.keys().next_back() else {
                continue;
            };
            for seq in c.included + 1..high {
                if !c.slots.contains_key(&seq) {
                    out.push((*p, seq));
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// The batch held for a producer's sequence number.
    pub fn get_slot(&self, producer: ProducerId, seq: u64) -> Option<&Batch> {
        self.chains
            .get(&producer)?
            .slots
            .get(&seq)
            .and_then(|id| self.batches.get(id))
    }

    /// The header a reference names, if held.
    pub fn header(&self, id: &Hash32) -> Option<&BatchHeader> {
        self.batches.get(id).map(|b| &b.header)
    }
}
