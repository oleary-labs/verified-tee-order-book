//! Ed25519 with ZIP-215 verification rules.

use ed25519_consensus::batch::{Item, Verifier};
use ed25519_consensus::{Signature as EdSig, SigningKey, VerificationKey, VerificationKeyBytes};
use rand_core_06::OsRng;
use types::{PublicKey, Signature};

#[derive(Clone)]
pub struct Keypair(SigningKey);

impl Keypair {
    /// A key from 32 bytes of secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Keypair(SigningKey::from(seed))
    }

    pub fn public(&self) -> PublicKey {
        self.0.verification_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.0.sign(msg).to_bytes()
    }
}

/// ZIP-215 verification of one signature.
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    VerificationKey::try_from(*pk).is_ok_and(|vk| vk.verify(&EdSig::from(*sig), msg).is_ok())
}

/// Collects signature checks and verifies them together. Batch
/// verification is several times cheaper per signature; if the batch fails,
/// each signature is checked individually to find the bad ones. Under
/// ZIP-215 the two methods accept exactly the same signatures, so the result
/// for each check is the same either way.
///
/// The batch uses random coefficients from the OS RNG. They must be
/// unpredictable to an attacker, or a crafted batch of invalid signatures
/// could pass. They don't affect which signatures are valid.
#[derive(Default)]
pub struct Batch {
    items: Vec<Item>,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Queues a check; returns its index in the result.
    pub fn push(&mut self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> usize {
        self.items
            .push(Item::from((VerificationKeyBytes::from(*pk), EdSig::from(*sig), msg)));
        self.items.len() - 1
    }

    /// Whether each queued signature is valid, in queue order.
    pub fn verify(self) -> Vec<bool> {
        if self.items.is_empty() {
            return Vec::new();
        }
        let n = self.items.len();
        let mut v = Verifier::new();
        for it in &self.items {
            v.queue(it.clone());
        }
        if v.verify(OsRng).is_ok() {
            return vec![true; n];
        }
        self.items.into_iter().map(|it| it.verify_single().is_ok()).collect()
    }
}
