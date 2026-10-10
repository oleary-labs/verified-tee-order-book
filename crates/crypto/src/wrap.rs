//! Wrapping secrets to a one-time key: HPKE base mode (X25519, HKDF-SHA256,
//! ChaCha20-Poly1305), single shot. The KMS uses it to release keys to a
//! TD's boot-time wrapping key, which the TD's quote binds.

use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};

use crate::envelope::{Aead, Kdf};

/// Wrapping keys stay X25519: they're one-time keys a TD makes for itself,
/// never threshold-shared.
type Kem = hpke::kem::X25519HkdfSha256;

pub struct WrapKey {
    sk: <Kem as KemTrait>::PrivateKey,
    pk: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwrapError;

impl WrapKey {
    /// A receiving key from 32 bytes of fresh randomness.
    pub fn from_seed(ikm: &[u8; 32]) -> Self {
        let (sk, pk) = Kem::derive_keypair(ikm);
        WrapKey {
            sk,
            pk: pk.to_bytes().into(),
        }
    }

    pub fn public(&self) -> [u8; 32] {
        self.pk
    }

    pub fn open(&self, info: &[u8], aad: &[u8], enc: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, UnwrapError> {
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| UnwrapError)?;
        let mut ctx =
            hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &self.sk, &enc, info).map_err(|_| UnwrapError)?;
        ctx.open(ct, aad).map_err(|_| UnwrapError)
    }
}

/// Seals `pt` to `to`. Returns the encapsulated key and the ciphertext.
pub fn seal(
    to: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<([u8; 32], Vec<u8>), UnwrapError> {
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(to).map_err(|_| UnwrapError)?;
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info, rng).map_err(|_| UnwrapError)?;
    let ct = ctx.seal(pt, aad).map_err(|_| UnwrapError)?;
    Ok((enc.to_bytes().into(), ct))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::TestRng;

    #[test]
    fn round_trip_and_binding() {
        let k = WrapKey::from_seed(&[7; 32]);
        let mut rng = TestRng::new(b"wrap");
        let (enc, ct) = seal(&k.public(), b"info", b"aad", b"secret", &mut rng).unwrap();
        assert_eq!(k.open(b"info", b"aad", &enc, &ct).unwrap(), b"secret");
        assert!(k.open(b"info", b"other", &enc, &ct).is_err());
        assert!(k.open(b"other", b"aad", &enc, &ct).is_err());
        assert!(WrapKey::from_seed(&[8; 32]).open(b"info", b"aad", &enc, &ct).is_err());
    }
}
