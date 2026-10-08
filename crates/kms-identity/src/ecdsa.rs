//! Scheme 0: a secp256k1 ECDSA key, known to the registry as its Ethereum
//! address. Signs the registry's 32-byte digest directly (no Ethereum
//! message prefix) as `r || s || v`, with v = 27 or 28 and s in the lower
//! half, which is what `EcdsaIdentityVerifier.sol` accepts.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

pub const SIGNATURE_LEN: usize = 65;

pub struct EcdsaKey {
    key: SigningKey,
}

impl EcdsaKey {
    /// From a 32-byte secret; fails if it isn't a valid scalar (zero, or
    /// not below the group order).
    pub fn from_bytes(secret: &[u8; 32]) -> Option<EcdsaKey> {
        SigningKey::from_bytes(secret.into()).ok().map(|key| EcdsaKey { key })
    }

    /// The 32-byte secret, for splitting into escrow shares.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.key.to_bytes().into()
    }

    pub fn address(&self) -> [u8; 20] {
        address(self.key.verifying_key())
    }

    pub fn sign(&self, digest: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
        let (sig, recid) = self
            .key
            .sign_prehash_recoverable(digest)
            .expect("signing a 32-byte digest");
        // k256 signs with low s already; normalize anyway so v stays right.
        let (sig, recid) = match sig.normalize_s() {
            Some(n) => (n, RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced())),
            None => (sig, recid),
        };
        let mut out = [0u8; SIGNATURE_LEN];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + recid.to_byte();
        out
    }
}

/// The Ethereum address of a public key: the last 20 bytes of the keccak
/// of its uncompressed coordinates.
pub fn address(key: &VerifyingKey) -> [u8; 20] {
    let point = key.to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
}

/// The address that signed `digest`, if `sig` is a well-formed low-s
/// signature.
pub fn recover(digest: &[u8; 32], sig: &[u8]) -> Option<[u8; 20]> {
    if sig.len() != SIGNATURE_LEN || !(27..=28).contains(&sig[64]) {
        return None;
    }
    let s = Signature::from_slice(&sig[..64]).ok()?;
    if s.normalize_s().is_some() {
        return None; // high s: the malleable twin
    }
    let recid = RecoveryId::from_byte(sig[64] - 27)?;
    VerifyingKey::recover_from_prehash(digest, &s, recid)
        .ok()
        .map(|k| address(&k))
}

pub fn verify(address: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
    address.len() == 20 && recover(digest, sig).is_some_and(|a| a[..] == *address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_address_sign_and_recover() {
        // The private key 1's address is well known.
        let mut one = [0u8; 32];
        one[31] = 1;
        let k = EcdsaKey::from_bytes(&one).unwrap();
        assert_eq!(crate::hex(&k.address()), "7e5f4552091a69125d5dfcb7b8c2659029395bdf");
        assert!(EcdsaKey::from_bytes(&[0u8; 32]).is_none());

        for i in 0u8..32 {
            let k = EcdsaKey::from_bytes(&[i + 1; 32]).unwrap();
            let d = [i; 32];
            let sig = k.sign(&d);
            assert!(verify(&k.address(), &d, &sig));
            // Another digest, another address, a flipped byte: no.
            assert!(!verify(&k.address(), &[i ^ 1; 32], &sig));
            let mut bad = sig;
            bad[10] ^= 1;
            assert!(!verify(&k.address(), &d, &bad));
        }
    }

    #[test]
    fn high_s_is_refused() {
        let k = EcdsaKey::from_bytes(&[5; 32]).unwrap();
        let d = [9; 32];
        let sig = k.sign(&d);
        // The malleable twin: s' = n - s, v flipped.
        let s = Signature::from_slice(&sig[..64]).unwrap();
        let (r, low) = s.split_scalars();
        let high = Signature::from_scalars(r, -*low).unwrap();
        let mut twin = [0u8; 65];
        twin[..64].copy_from_slice(&high.to_bytes());
        twin[64] = if sig[64] == 27 { 28 } else { 27 };
        assert!(recover(&d, &twin).is_none());
    }
}
