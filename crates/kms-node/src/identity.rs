//! The node's long-lived identity key: scheme 0, a secp256k1 ECDSA key known
//! to the registry as its Ethereum address (`kms_identity::ecdsa`). It signs
//! the registry post once per epoch and the certificate of each transport
//! key. LMS (scheme 1) can replace it behind the same functions. It lives
//! only as long as the instance: a restarted node makes a fresh one and
//! re-keys (`rekey`).

use kms_identity::ecdsa::{self, EcdsaKey};
use sha2::{Digest, Sha256};

pub struct Identity {
    key: EcdsaKey,
}

impl Identity {
    /// A key derived from `seed` (first boot, or a simulation).
    pub fn from_seed(seed: [u8; 32]) -> Identity {
        let mut s = seed;
        loop {
            if let Some(key) = EcdsaKey::from_bytes(&s) {
                return Identity { key };
            }
            s = Sha256::digest(s).into();
        }
    }

    pub fn from_key(key: EcdsaKey) -> Identity {
        Identity { key }
    }

    pub fn key(&self) -> &EcdsaKey {
        &self.key
    }

    /// What the registry and peers know the node by: its address.
    pub fn public(&self) -> Vec<u8> {
        self.key.address().to_vec()
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        self.key.sign(digest).to_vec()
    }

    pub fn verify(public: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
        ecdsa::verify(public, digest, sig)
    }
}
