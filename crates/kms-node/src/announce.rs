//! The epoch announcement: what every honest node builds identically from
//! the DKG's public transcript and the membership snapshot. Each one names
//! the announcement before it, and is valid once t members of that one have
//! signed its hash (a link; see [`crate::chain`]).

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};
use types::PublicKey;

use crate::msg::{Epoch, NodeId};

/// A member as the announcement records it: enough for anyone holding the
/// announcement to check the next link without reading the registry.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub id: NodeId,
    /// The identity key (scheme 0: an address).
    pub identity: Vec<u8>,
    /// The operator's address, which signs re-key tickets.
    pub operator: Vec<u8>,
    /// Re-keys so far: a ticket for this rotation or later is valid.
    pub rotations: u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub chain_id: u64,
    pub registry: [u8; 20],
    pub epoch: Epoch,
    /// How many emergency anchors apply to this epoch. A later generation of
    /// the same epoch replaces an earlier one.
    pub generation: u64,
    /// The announcement this one links from: (epoch, hash). `None` only for
    /// the genesis announcement.
    pub prev: Option<(Epoch, [u8; 32])>,
    /// When the epoch starts (ms), from the registry's schedule. Attestations
    /// in the next link are appraised at this time, so every verifier agrees.
    pub start_ms: u64,
    /// The membership snapshot, sorted by node.
    pub members: Vec<Listed>,
    /// The members whose DKG contributions the key is made of, sorted.
    /// They hold shares; any `threshold` of them reconstruct the key.
    pub holders: Vec<NodeId>,
    /// The epoch's threshold, and also how many of its members must sign the
    /// next link.
    pub threshold: u16,
    /// The hash of the policy (allowed measurements, TCB rules) the epoch
    /// releases keys under, from the membership snapshot.
    pub policy: [u8; 32],
    /// The policy custodians' own images must meet (`attest::Policy`, as
    /// JSON): what a new key in the next link must be attested against.
    pub custodian_policy: Vec<u8>,
    /// Each holder's transport key for this epoch.
    pub transport: Vec<(NodeId, PublicKey)>,
    /// The group public key Y (compressed P-256), what clients encrypt to.
    pub group_key: Vec<u8>,
    /// Each holder's public verifying share, so a TD can check a released
    /// share before using it.
    pub verifying_shares: Vec<(NodeId, Vec<u8>)>,
    /// Hash of every holder's round-1 package, sorted by node.
    pub transcript: [u8; 32],
}

impl Announcement {
    pub fn encode(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("encodable")
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"vtob/kms/v1/announcement");
        h.update(self.encode());
        h.finalize().into()
    }

    pub fn member(&self, id: NodeId) -> Option<&Listed> {
        self.members.iter().find(|m| m.id == id)
    }
}
