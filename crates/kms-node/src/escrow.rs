//! Escrow of a node's identity key with its peers.
//!
//! TDX can't seal a secret across restarts, and the host controls the disk,
//! so a node's identity key is held by its peers instead:
//!
//! - **Split.** The owner splits its secp256k1 key t-of-(n-1) among the other
//!   members with a verifiable split (FROST's dealer split): every share
//!   comes with a commitment to the polynomial, whose constant term is the
//!   owner's public key.
//! - **Recover.** A restarted owner, with no key, asks its peers. The request
//!   carries an attestation binding a fresh one-time wrapping key, and a
//!   ticket from the node's operator (a peer won't hand node X's share to an
//!   approved image that someone else launched claiming to be X). Each peer
//!   seals its share to the wrapping key.
//! - **Check.** The owner keeps only shares that verify against their
//!   commitment, and whose commitment's key has the owner's registered
//!   address, then reconstructs from t of them and checks the address again.
//!   A peer that returns a bad share is simply outvoted.
//! - **At rest.** A peer keeps the shares it holds for others on its own
//!   disk, encrypted under a key derived from its own identity key, which
//!   its peers can restore.

use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use frost_secp256k1 as frost;
use kms_identity::ecdsa::EcdsaKey;
use sha2::{Digest, Sha256};
use types::Signature;

use crate::msg::NodeId;
use crate::rng::SeededRng;

pub const SEAL_INFO: &[u8] = b"vtob/kms/v1/escrow";

fn ident(node: NodeId) -> frost::Identifier {
    frost::Identifier::try_from(u16::try_from(node + 1).expect("node IDs below 65535")).expect("non-zero")
}

/// The threshold for `holders` peers: the KMS threshold for the whole set,
/// but never more than there are holders.
pub fn threshold(members: usize) -> u16 {
    (crate::node::threshold(members)).min(members.saturating_sub(1) as u16)
}

/// Splits `key` among `holders`, `min` of them needed to recover it.
/// Returns each holder's serialized share.
pub fn split(key: &EcdsaKey, holders: &[NodeId], min: u16, rng: &mut SeededRng) -> BTreeMap<NodeId, Vec<u8>> {
    let secret = frost::SigningKey::deserialize(&key.to_bytes()).expect("a valid scalar");
    let ids: Vec<frost::Identifier> = holders.iter().map(|h| ident(*h)).collect();
    let (shares, _) = frost::keys::split(
        &secret,
        holders.len() as u16,
        min,
        frost::keys::IdentifierList::Custom(&ids),
        rng,
    )
    .expect("split");
    holders
        .iter()
        .map(|h| (*h, shares[&ident(*h)].serialize().expect("serializable")))
        .collect()
}

/// The address a share's commitment is for, if the share verifies against
/// its own commitment.
fn share_address(share: &frost::keys::SecretShare) -> Option<[u8; 20]> {
    let (_, vk) = share.verify().ok()?;
    let sec1 = vk.serialize().ok()?;
    let k = k256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).ok()?;
    Some(kms_identity::ecdsa::address(&k))
}

/// Rebuilds the owner's key from shares returned by peers (holder =>
/// serialized share), if enough of them verify, agree, and belong to
/// `address`.
pub fn recover(shares: &BTreeMap<NodeId, Vec<u8>>, address: &[u8; 20]) -> Option<EcdsaKey> {
    let mut good: Vec<frost::keys::KeyPackage> = Vec::new();
    let mut commitment = None;
    for bytes in shares.values() {
        let Ok(share) = frost::keys::SecretShare::deserialize(bytes) else {
            continue;
        };
        if share_address(&share).as_ref() != Some(address) {
            continue;
        }
        // All shares used must come from one split (one commitment).
        let c = share.commitment().clone();
        if *commitment.get_or_insert_with(|| c.clone()) != c {
            continue;
        }
        if let Ok(kp) = frost::keys::KeyPackage::try_from(share) {
            good.push(kp);
        }
    }
    let min = *good.first()?.min_signers() as usize;
    if good.len() < min {
        return None;
    }
    let secret = frost::keys::reconstruct(&good[..min]).ok()?;
    let bytes: [u8; 32] = secret.serialize().try_into().ok()?;
    let key = EcdsaKey::from_bytes(&bytes)?;
    (key.address() == *address).then_some(key)
}

/// An operator's authorization for an instance to recover node `node`'s
/// identity, until `not_after` (ms).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub node: NodeId,
    pub not_after: u64,
    pub sig: Signature,
}

impl Ticket {
    pub fn message(node: NodeId, not_after: u64) -> Vec<u8> {
        let mut m = b"vtob/kms/v1/recovery-ticket".to_vec();
        m.extend(node.to_be_bytes());
        m.extend(not_after.to_be_bytes());
        m
    }

    pub fn issue(operator: &crypto::sig::Keypair, node: NodeId, not_after: u64) -> Ticket {
        Ticket {
            node,
            not_after,
            sig: operator.sign(&Self::message(node, not_after)),
        }
    }

    pub fn valid(&self, operator: &types::PublicKey, now: u64) -> bool {
        now <= self.not_after && crypto::sig::verify(operator, &Self::message(self.node, self.not_after), &self.sig)
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(borsh::to_vec(self).expect("encodable")).into()
    }
}

/// What a recovery request's attestation must bind: the node, its one-time
/// wrapping key and its ticket.
pub fn report_data(node: NodeId, wrap_key: &[u8; 32], ticket: &Ticket) -> [u8; 64] {
    attest::binding(b"vtob/kms/v1/recover", &[&node.to_be_bytes(), wrap_key, &ticket.hash()])
}

fn store_key(identity: &EcdsaKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"vtob/kms/v1/store");
    h.update(identity.to_bytes());
    h.finalize().into()
}

/// Encrypts `plain` for this node's own disk.
pub fn seal_store(identity: &EcdsaKey, plain: &[u8], rng: &mut SeededRng) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new_from_slice(&store_key(identity)).expect("32-byte key");
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&rng.bytes32()[..24]);
    let mut buf = plain.to_vec();
    let tag = cipher
        .encrypt_inout_detached(
            &XNonce::try_from(&nonce[..]).expect("24 bytes"),
            b"",
            buf.as_mut_slice().into(),
        )
        .expect("encrypt");
    [&nonce[..], &tag[..], &buf].concat()
}

pub fn open_store(identity: &EcdsaKey, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 40 {
        return None;
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&store_key(identity)).expect("32-byte key");
    let (nonce, rest) = sealed.split_at(24);
    let (tag, ct) = rest.split_at(16);
    let mut buf = ct.to_vec();
    cipher
        .decrypt_inout_detached(
            &XNonce::try_from(nonce).ok()?,
            b"",
            buf.as_mut_slice().into(),
            &Tag::try_from(tag).ok()?,
        )
        .ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_recover_with_bad_shares_outvoted() {
        let key = EcdsaKey::from_bytes(&[7; 32]).unwrap();
        let addr = key.address();
        let holders = [1, 2, 3, 4, 5, 6];
        let min = threshold(7);
        assert_eq!(min, 5);
        let mut rng = SeededRng::new(b"split");
        let shares = split(&key, &holders, min, &mut rng);
        // Any 5 recover it.
        let five: BTreeMap<NodeId, Vec<u8>> = shares.iter().take(5).map(|(k, v)| (*k, v.clone())).collect();
        assert_eq!(recover(&five, &addr).unwrap().to_bytes(), key.to_bytes());
        // 4 don't.
        let four: BTreeMap<NodeId, Vec<u8>> = shares.iter().take(4).map(|(k, v)| (*k, v.clone())).collect();
        assert!(recover(&four, &addr).is_none());
        // A corrupted share among six is outvoted.
        let mut bad = shares.clone();
        let v = bad.get_mut(&3).unwrap();
        let last = v.len() - 40;
        v[last] ^= 1;
        assert_eq!(recover(&bad, &addr).unwrap().to_bytes(), key.to_bytes());
        // Shares of another key, offered for this address: refused.
        let other = split(&EcdsaKey::from_bytes(&[8; 32]).unwrap(), &holders, min, &mut rng);
        assert!(recover(&other, &addr).is_none());
        // Shares from two splits of the same key don't mix.
        let again = split(&key, &holders, min, &mut rng);
        let mixed: BTreeMap<NodeId, Vec<u8>> = [1, 2, 3]
            .iter()
            .map(|h| (*h, shares[h].clone()))
            .chain([4, 5].iter().map(|h| (*h, again[h].clone())))
            .collect();
        assert!(recover(&mixed, &addr).is_none());
    }

    #[test]
    fn store_round_trip() {
        let key = EcdsaKey::from_bytes(&[3; 32]).unwrap();
        let mut rng = SeededRng::new(b"store");
        let sealed = seal_store(&key, b"held shares", &mut rng);
        assert_eq!(open_store(&key, &sealed).unwrap(), b"held shares");
        assert!(open_store(&EcdsaKey::from_bytes(&[4; 32]).unwrap(), &sealed).is_none());
        let mut bad = sealed.clone();
        bad[50] ^= 1;
        assert!(open_store(&key, &bad).is_none());
    }
}
