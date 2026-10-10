//! HPKE envelopes: per-order (the fallback path) and account operations.
//!
//! The KEM is `DHKEM(P-256, HKDF-SHA256)`: the epoch key is a P-256 scalar,
//! which custodians generate by DKG and TDs reconstruct from shares
//! (X25519's clamping breaks threshold scalars).

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use types::account::AccountOp;
use types::envelope::{
    ACCOUNT_OP_CIPHERTEXT, AccountOpEnvelope, ENVELOPE_CIPHERTEXT, Envelope, pad_account_op, pad_signed_order,
    unpad_account_op, unpad_signed_order,
};
use types::order::SignedOrder;
use types::{ChainId, KeyEpoch};

pub type Kem = DhP256HkdfSha256;
pub type Kdf = HkdfSha256;
pub type Aead = ChaCha20Poly1305;

const INFO_ORDER: &[u8] = b"vtob/v1/hpke/order";
const INFO_ACCOUNT_OP: &[u8] = b"vtob/v1/hpke/account-op";
/// HPKE exporter context for an order channel's key.
pub const CHANNEL_KEY_CONTEXT: &[u8] = b"vtob/v1/channel-key";

/// A TD's decryption key for one key epoch.
#[derive(Clone)]
pub struct EpochSecret {
    pub epoch: KeyEpoch,
    sk: <Kem as KemTrait>::PrivateKey,
    pk: <Kem as KemTrait>::PublicKey,
}

/// What clients encrypt to: an uncompressed SEC1 P-256 point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochPublic {
    pub epoch: KeyEpoch,
    pub pk: [u8; EPOCH_PK],
}

pub const EPOCH_PK: usize = 65;

impl EpochSecret {
    /// Derives the epoch key pair from 32 bytes of keying material (RFC 9180 DeriveKeyPair).
    pub fn derive(epoch: KeyEpoch, ikm: &[u8; 32]) -> Self {
        let (sk, pk) = Kem::derive_keypair(ikm);
        EpochSecret { epoch, sk, pk }
    }

    /// The key pair for a reconstructed epoch secret: a big-endian P-256
    /// scalar (what custodians' shares reconstruct to). `None` if it isn't a
    /// valid non-zero scalar.
    pub fn from_scalar(epoch: KeyEpoch, scalar: &[u8; 32]) -> Option<Self> {
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(scalar).ok()?;
        let pk = Kem::sk_to_pk(&sk);
        Some(EpochSecret { epoch, sk, pk })
    }

    pub fn public(&self) -> EpochPublic {
        EpochPublic {
            epoch: self.epoch,
            pk: self.pk.to_bytes().into(),
        }
    }
}

/// Why an envelope didn't open. Pre-validation records `DECRYPT` for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Bad encapsulated key or failed authentication.
    Decrypt,
    /// Authenticated, but the plaintext isn't a canonical padded value.
    Malformed,
}

fn info(base: &[u8], chain: &ChainId) -> Vec<u8> {
    [base, chain].concat()
}

/// The envelope header is the AAD, so it can't be altered in transit.
fn aad(epoch: KeyEpoch, chain: &ChainId) -> Vec<u8> {
    [&epoch.to_le_bytes()[..], chain].concat()
}

/// Encrypts a signed order to an epoch key.
pub fn seal_order(chain: &ChainId, to: &EpochPublic, order: &SignedOrder, rng: &mut impl CryptoRng) -> Envelope {
    let pt = pad_signed_order(order).expect("a signed order fits its slot");
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(&to.pk).expect("valid epoch key");
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, &info(INFO_ORDER, chain), rng)
            .expect("encapsulation to a valid key");
    let ct = ctx.seal(&pt, &aad(to.epoch, chain)).expect("sealing");
    Envelope {
        key_epoch: to.epoch,
        enc: enc.to_bytes().into(),
        ciphertext: <[u8; ENVELOPE_CIPHERTEXT]>::try_from(ct.as_slice()).expect("fixed size"),
    }
}

pub fn open_order(chain: &ChainId, key: &EpochSecret, env: &Envelope) -> Result<SignedOrder, OpenError> {
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&env.enc).map_err(|_| OpenError::Decrypt)?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &key.sk, &enc, &info(INFO_ORDER, chain))
        .map_err(|_| OpenError::Decrypt)?;
    let pt = ctx
        .open(&env.ciphertext, &aad(env.key_epoch, chain))
        .map_err(|_| OpenError::Decrypt)?;
    let pt: [u8; types::envelope::SIGNED_ORDER_SIZE] = pt.try_into().map_err(|_| OpenError::Malformed)?;
    unpad_signed_order(&pt).map_err(|_| OpenError::Malformed)
}

/// An account operation being built: the encapsulation exists before the
/// operation is signed, because the signature covers `enc`.
pub struct AccountOpSender {
    pub key_epoch: KeyEpoch,
    pub enc: [u8; types::envelope::HPKE_ENC],
    ctx: hpke::aead::AeadCtxS<Aead, Kdf, Kem>,
    chain: ChainId,
}

impl AccountOpSender {
    pub fn new(chain: &ChainId, to: &EpochPublic, rng: &mut impl CryptoRng) -> Self {
        let pk = <Kem as KemTrait>::PublicKey::from_bytes(&to.pk).expect("valid epoch key");
        let (enc, ctx) =
            hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, &info(INFO_ACCOUNT_OP, chain), rng)
                .expect("encapsulation to a valid key");
        AccountOpSender {
            key_epoch: to.epoch,
            enc: enc.to_bytes().into(),
            ctx,
            chain: *chain,
        }
    }

    /// The order channel key an `OpenChannel` in this envelope establishes.
    pub fn channel_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        self.ctx.export(CHANNEL_KEY_CONTEXT, &mut k).expect("export");
        k
    }

    pub fn seal(mut self, op: &AccountOp) -> AccountOpEnvelope {
        let pt = pad_account_op(op).expect("an account op fits its slot");
        let ct = self.ctx.seal(&pt, &aad(self.key_epoch, &self.chain)).expect("sealing");
        AccountOpEnvelope {
            key_epoch: self.key_epoch,
            enc: self.enc,
            ciphertext: <[u8; ACCOUNT_OP_CIPHERTEXT]>::try_from(ct.as_slice()).expect("fixed size"),
        }
    }
}

/// Opens an account operation, returning it and the channel key its HPKE
/// exchange exports (used only if it is an `OpenChannel`).
pub fn open_account_op(
    chain: &ChainId,
    key: &EpochSecret,
    env: &AccountOpEnvelope,
) -> Result<(AccountOp, [u8; 32]), OpenError> {
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&env.enc).map_err(|_| OpenError::Decrypt)?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &key.sk, &enc, &info(INFO_ACCOUNT_OP, chain))
        .map_err(|_| OpenError::Decrypt)?;
    let pt = ctx
        .open(&env.ciphertext, &aad(env.key_epoch, chain))
        .map_err(|_| OpenError::Decrypt)?;
    let pt: [u8; types::envelope::ACCOUNT_OP_SIZE] = pt.try_into().map_err(|_| OpenError::Malformed)?;
    let op = unpad_account_op(&pt).map_err(|_| OpenError::Malformed)?;
    let mut ck = [0u8; 32];
    ctx.export(CHANNEL_KEY_CONTEXT, &mut ck).expect("export");
    Ok((op, ck))
}
