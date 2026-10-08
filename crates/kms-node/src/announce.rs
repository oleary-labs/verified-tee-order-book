//! The epoch announcement: what every honest node builds identically from
//! the DKG's public transcript, and what each posts the hash of. It is
//! valid once 2/3+1 of the epoch's members have posted the same hash.

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};
use types::PublicKey;

use crate::msg::{Epoch, NodeId};

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub chain_id: u64,
    pub registry: [u8; 20],
    pub epoch: Epoch,
    /// The membership snapshot: (node, identity key), sorted by node.
    pub members: Vec<(NodeId, Vec<u8>)>,
    /// The members whose DKG contributions the key is made of, sorted.
    /// They hold shares; any `threshold` of them reconstruct the key.
    pub holders: Vec<NodeId>,
    pub threshold: u16,
    /// The hash of the policy (allowed measurements, TCB rules) the epoch
    /// releases keys under, from the membership snapshot.
    pub policy: [u8; 32],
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
}
