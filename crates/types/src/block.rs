//! Blocks of batch headers, and the certificates that finalize them.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::ProducerId;
use crate::batch::BatchHeader;
use crate::canonical::{Canonical, Error, strictly_increasing};
use crate::hash::{Domain, Hash32, hash_value, signing_message};
use crate::{ChainId, Height, NotaryIndex, Signature};

/// A block's reference to one batch: 42 bytes. The signed header and the
/// data travel separately; `id` binds both.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BatchRef {
    pub producer: ProducerId,
    pub seq: u64,
    /// `BatchBody::id()` of the referenced batch.
    pub id: Hash32,
}

impl BatchRef {
    pub fn of(header: &BatchHeader) -> Self {
        BatchRef {
            producer: header.body.producer,
            seq: header.body.seq,
            id: header.body.id(),
        }
    }

    /// Whether `header` is the batch this reference names.
    pub fn matches(&self, header: &BatchHeader) -> bool {
        *self == BatchRef::of(header)
    }
}

/// 42 bytes per referenced batch, regardless of transaction volume.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Block {
    pub height: Height,
    pub prev_hash: Hash32,
    /// BFT time.
    pub time_ns: u64,
    pub notary_set_hash: Hash32,
    /// In the deterministic order defined in the design doc.
    pub batches: Vec<BatchRef>,
}

impl Block {
    pub fn hash(&self) -> Hash32 {
        hash_value(Domain::Block, self)
    }
}

/// What a notary signs to vote for a block.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Vote {
    pub height: Height,
    pub round: u32,
    pub block_hash: Hash32,
}

impl Vote {
    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(Domain::Vote, chain, self)
    }
}

/// Signatures from more than two-thirds of voting power over a `Vote`.
/// Sorted by notary index, with no duplicates.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CommitCertificate {
    pub height: Height,
    pub round: u32,
    pub block_hash: Hash32,
    pub sigs: Vec<(NotaryIndex, Signature)>,
}

impl CommitCertificate {
    pub fn vote(&self) -> Vote {
        Vote {
            height: self.height,
            round: self.round,
            block_hash: self.block_hash,
        }
    }
}

impl Canonical for CommitCertificate {
    fn validate(&self) -> Result<(), Error> {
        strictly_increasing(
            self.sigs.iter().map(|(i, _)| *i),
            "certificate signatures not sorted by notary",
        )
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FinalizedBlock {
    pub block: Block,
    pub cert: CommitCertificate,
}

impl Canonical for Block {}

impl Canonical for FinalizedBlock {
    fn validate(&self) -> Result<(), Error> {
        self.cert.validate()?;
        if self.cert.height != self.block.height || self.cert.block_hash != self.block.hash() {
            return Err(Error::NonCanonical("certificate does not match its block"));
        }
        Ok(())
    }
}
