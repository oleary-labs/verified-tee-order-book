use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::Canonical;
use crate::hash::{Domain, Hash32, hash_value, signing_message};
use crate::{ChainId, Height, Signature};

/// What every replica computes for every block, byte for byte.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockCommitment {
    pub height: Height,
    pub block_hash: Hash32,
    pub prev_commitment: Hash32,
    pub outcomes_root: Hash32,
    pub state_root: Hash32,
    pub market_data_hash: Hash32,
    /// MRTD/RTMR digest the signing TD attested to.
    pub code_measurement: [u8; 48],
}

impl BlockCommitment {
    pub fn hash(&self) -> Hash32 {
        hash_value(Domain::Commitment, self)
    }

    pub fn signing_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(Domain::Commitment, chain, self)
    }
}

/// Signed with the TD's attested output key.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedCommitment {
    pub commitment: BlockCommitment,
    pub sig: Signature,
}

impl Canonical for BlockCommitment {}
impl Canonical for SignedCommitment {}
