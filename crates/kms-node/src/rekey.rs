//! Re-keying: a node's identity doesn't survive a restart.
//!
//! TDX can't keep a secret across restarts, and the host controls the disk,
//! so a restarted node makes a fresh identity key and registers it:
//!
//! - **Ticket.** The operator signs, ahead of time, a standing ticket for the
//!   node's next rotation: `digest(node, Rekey, rotation, 0)`, with the
//!   operator's Ethereum key. It doesn't name the new key, so it can be
//!   pre-signed and handed to the host; the registry accepts it once (the
//!   rotation count moves on).
//! - **Attestation.** The new node quotes, binding its node ID and new
//!   address ([`report_data`]). The registry records the evidence with the
//!   key (it can't check a TDX quote cheaply); peers check it against their
//!   policy, and leave a member whose key isn't attested out of the
//!   membership snapshot.
//!
//! So a stolen ticket lets its holder register a key, but not one peers will
//! accept unless it lives in an approved TD; at worst it keeps the node out
//! until the operator signs the next ticket.

use borsh::{BorshDeserialize, BorshSerialize};
use kms_identity::ecdsa::{self, EcdsaKey};
use kms_identity::message::{Context, Kind, digest};

use crate::msg::NodeId;

/// The operator's authorization for node `node`'s rotation number
/// `rotation`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub node: NodeId,
    pub rotation: u64,
    /// ECDSA (65 bytes) by the operator's address over [`Ticket::digest`].
    pub sig: Vec<u8>,
}

impl Ticket {
    pub fn digest(ctx: &Context, node: NodeId, rotation: u64) -> [u8; 32] {
        digest(ctx, node, Kind::Rekey, rotation, &[0; 32])
    }

    pub fn issue(operator: &EcdsaKey, ctx: &Context, node: NodeId, rotation: u64) -> Ticket {
        Ticket {
            node,
            rotation,
            sig: operator.sign(&Self::digest(ctx, node, rotation)).to_vec(),
        }
    }

    /// Signed by `operator` (an address) for this node's next rotation.
    pub fn valid(&self, ctx: &Context, operator: &[u8], rotations: u64) -> bool {
        self.rotation == rotations && self.signed_by(ctx, operator)
    }

    /// Signed by `operator`, for whatever rotation it names.
    pub fn signed_by(&self, ctx: &Context, operator: &[u8]) -> bool {
        ecdsa::verify(operator, &Self::digest(ctx, self.node, self.rotation), &self.sig)
    }
}

/// What a new identity's attestation must bind: the registry, the node and
/// its new address.
pub fn report_data(ctx: &Context, node: NodeId, address: &[u8]) -> [u8; 64] {
    attest::binding(
        b"vtob/kms/v1/identity",
        &[&ctx.chain_id.to_be_bytes(), &ctx.registry, &node.to_be_bytes(), address],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickets_bind_node_rotation_and_operator() {
        let ctx = Context {
            chain_id: 1,
            registry: [7; 20],
        };
        let op = EcdsaKey::from_bytes(&[5; 32]).unwrap();
        let addr = op.address();
        let t = Ticket::issue(&op, &ctx, 3, 0);
        assert!(t.valid(&ctx, &addr, 0));
        // Used once: the rotation count moved on.
        assert!(!t.valid(&ctx, &addr, 1));
        // Another operator, node or registry.
        assert!(!t.valid(&ctx, &EcdsaKey::from_bytes(&[6; 32]).unwrap().address(), 0));
        let mut other = t.clone();
        other.node = 4;
        assert!(!other.valid(&ctx, &addr, 0));
        let ctx2 = Context {
            chain_id: 1,
            registry: [8; 20],
        };
        assert!(!t.valid(&ctx2, &addr, 0));
    }
}
