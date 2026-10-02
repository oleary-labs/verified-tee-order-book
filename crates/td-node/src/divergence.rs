//! Divergence detection: replicas exchange signed commitments and compare
//! them height by height.
//!
//! Replicas agree when they record the same block, outcomes, state and
//! market data. The code measurement and the commitment chain are left out
//! of the comparison, so replicas running different approved builds (during
//! a blue/green upgrade) are still compared on what they computed.
//!
//! A disagreement can't say which replica is wrong, so every replica stops
//! signing at the first divergent height and an operator replays from the
//! last agreed snapshot to find the faulty one.

use std::collections::{BTreeMap, BTreeSet};

use types::commitment::{BlockCommitment, SignedCommitment};
use types::hash::{Domain, Hash32, hash_parts};
use types::{ChainId, Height, PublicKey};

/// Heights kept for comparison.
pub const WINDOW: Height = 4_096;

/// What replicas must agree on at a height.
pub fn agreement(c: &BlockCommitment) -> Hash32 {
    hash_parts(
        Domain::Agreement,
        &[
            &c.height.to_le_bytes(),
            &c.block_hash,
            &c.outcomes_root,
            &c.state_root,
            &c.market_data_hash,
        ],
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Divergence {
    pub height: Height,
    /// Each distinct result, with the replicas that reported it.
    pub results: Vec<(Hash32, BTreeSet<u16>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejected {
    UnknownReplica,
    BadSignature,
}

pub struct Checker {
    chain: ChainId,
    /// Each replica's current output key (from its attestation).
    keys: BTreeMap<u16, PublicKey>,
    seen: BTreeMap<Height, BTreeMap<Hash32, BTreeSet<u16>>>,
    first: Option<Divergence>,
}

impl Checker {
    pub fn new(chain: ChainId, keys: BTreeMap<u16, PublicKey>) -> Self {
        Checker {
            chain,
            keys,
            seen: BTreeMap::new(),
            first: None,
        }
    }

    /// A replica restarted with a new output key.
    pub fn set_key(&mut self, replica: u16, key: PublicKey) {
        self.keys.insert(replica, key);
    }

    /// Records a replica's commitment. Returns the earliest divergence seen
    /// so far, if any.
    pub fn observe(&mut self, replica: u16, sc: &SignedCommitment) -> Result<Option<&Divergence>, Rejected> {
        let key = self.keys.get(&replica).ok_or(Rejected::UnknownReplica)?;
        if !crypto::sig::verify(key, &sc.commitment.signing_message(&self.chain), &sc.sig) {
            return Err(Rejected::BadSignature);
        }
        let h = sc.commitment.height;
        let at = self.seen.entry(h).or_default();
        at.entry(agreement(&sc.commitment)).or_default().insert(replica);
        if at.len() > 1 && self.first.as_ref().is_none_or(|d| h < d.height) {
            self.first = Some(Divergence {
                height: h,
                results: at.iter().map(|(d, r)| (*d, r.clone())).collect(),
            });
        }
        while let Some((&low, _)) = self.seen.first_key_value() {
            if low + WINDOW > h {
                break;
            }
            self.seen.pop_first();
        }
        Ok(self.first.as_ref())
    }

    pub fn divergence(&self) -> Option<&Divergence> {
        self.first.as_ref()
    }
}
