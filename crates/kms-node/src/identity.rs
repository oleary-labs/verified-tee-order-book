//! The node's long-lived identity key: it signs the registry post once per
//! epoch and the certificate of each transport key.
//!
//! Placeholder: Ed25519, so step 1 can run. Step 2 replaces it with scheme 0
//! (a secp256k1 ECDSA key, registered as an Ethereum address), and later
//! LMS (scheme 1), behind the same three functions.

use crypto::sig::Keypair;

pub struct Identity {
    key: Keypair,
}

impl Identity {
    pub fn from_seed(seed: [u8; 32]) -> Identity {
        Identity {
            key: Keypair::from_seed(seed),
        }
    }

    /// What the registry and peers know the node by.
    pub fn public(&self) -> Vec<u8> {
        self.key.public().to_vec()
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        self.key.sign(digest).to_vec()
    }

    pub fn verify(public: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else {
            return false;
        };
        crypto::sig::verify(&pk, digest, &sig)
    }
}
