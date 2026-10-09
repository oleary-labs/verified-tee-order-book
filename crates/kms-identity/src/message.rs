//! What a node's identity key signs: a domain-separated digest, so a
//! signature for one registry, chain, node, kind or epoch is useless for any
//! other. It must match `KmsRegistry.digest` byte for byte:
//!
//! ```text
//! sha256( "KMS-REGISTRY-V1" || chain_id (uint256) || registry (address)
//!         || node_id (uint32) || kind (uint8) || epoch (uint64) || payload (bytes32) )
//! ```
//!
//! (Solidity's `abi.encodePacked` of those types: 15 + 32 + 20 + 4 + 1 + 8 +
//! 32 bytes.)

use sha2::{Digest, Sha256};

pub const DOMAIN: &[u8] = b"KMS-REGISTRY-V1";

/// What a signature authorises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A link: the node's signature over an epoch's announcement hash
    /// (which commits to its transport and layer keys). `epoch` is the epoch
    /// it is for. Checkpoints carry t of these.
    Link = 1,
    /// Replacing the node's identity key. `epoch` carries the node's
    /// rotation count, and `payload` the hash of the new (scheme, key).
    Rotate = 2,
    /// The operator's standing authorization to replace the node's identity
    /// key with a fresh one from an attested boot. `epoch` carries the
    /// node's rotation count and `payload` is zero: the ticket can be signed
    /// ahead of time, before the new key exists, so the node can re-key on
    /// its own after a restart. Peers accept the new key only with an
    /// attestation that binds it.
    Rekey = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub chain_id: u64,
    pub registry: [u8; 20],
}

pub fn digest(ctx: &Context, node_id: u32, kind: Kind, epoch: u64, payload: &[u8; 32]) -> [u8; 32] {
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&ctx.chain_id.to_be_bytes());
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(chain);
    h.update(ctx.registry);
    h.update(node_id.to_be_bytes());
    h.update([kind as u8]);
    h.update(epoch.to_be_bytes());
    h.update(payload);
    h.finalize().into()
}

/// The payload of a rotation: what the new key is.
pub fn rotation_payload(scheme: u16, public_key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(scheme.to_be_bytes());
    h.update(public_key);
    h.finalize().into()
}
