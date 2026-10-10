//! Encrypted envelopes: what batch producers and notaries see.
//!
//! Each envelope's plaintext is padded to its fixed size before encryption,
//! so ciphertext size reveals only the envelope class, never the order type.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::account::AccountOp;
use crate::canonical::{Canonical, Error, pad, unpad};
use crate::order::{ChannelOrder, SignedOrder};
use crate::{ChannelId, KeyEpoch};

pub const AEAD_TAG: usize = 16;
/// An HPKE `DHKEM(P-256, HKDF-SHA256)` encapsulated key: an uncompressed
/// SEC1 point.
pub const HPKE_ENC: usize = 65;

/// Padded plaintext of an order on the per-order HPKE path.
pub const SIGNED_ORDER_SIZE: usize = 100;
/// Padded plaintext of an order on an order channel.
pub const CHANNEL_ORDER_SIZE: usize = 88;
/// Padded plaintext of an account operation.
pub const ACCOUNT_OP_SIZE: usize = 176;

pub const ENVELOPE_CIPHERTEXT: usize = SIGNED_ORDER_SIZE + AEAD_TAG;
pub const CHANNEL_CIPHERTEXT: usize = CHANNEL_ORDER_SIZE + AEAD_TAG;
pub const ACCOUNT_OP_CIPHERTEXT: usize = ACCOUNT_OP_SIZE + AEAD_TAG;

/// Per-order HPKE envelope: the fallback path. 150 bytes.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Envelope {
    pub key_epoch: KeyEpoch,
    pub enc: [u8; HPKE_ENC],
    pub ciphertext: [u8; ENVELOPE_CIPHERTEXT],
}

/// Order-channel envelope: the primary path. 112 bytes. The sequencer may
/// blind `(channel, seq)` before notaries see it.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChannelEnvelope {
    pub channel: ChannelId,
    pub seq: u32,
    pub ciphertext: [u8; CHANNEL_CIPHERTEXT],
}

/// Account operation envelope (open or close a channel, rotate a key,
/// withdraw). 259 bytes. Notaries learn that an account operation happened,
/// but not which one or whose.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountOpEnvelope {
    pub key_epoch: KeyEpoch,
    pub enc: [u8; HPKE_ENC],
    pub ciphertext: [u8; ACCOUNT_OP_CIPHERTEXT],
}

impl Canonical for Envelope {}
impl Canonical for ChannelEnvelope {}
impl Canonical for AccountOpEnvelope {}

pub fn pad_signed_order(o: &SignedOrder) -> Result<[u8; SIGNED_ORDER_SIZE], Error> {
    pad(o)
}

pub fn unpad_signed_order(b: &[u8; SIGNED_ORDER_SIZE]) -> Result<SignedOrder, Error> {
    unpad(b)
}

pub fn pad_channel_order(o: &ChannelOrder) -> Result<[u8; CHANNEL_ORDER_SIZE], Error> {
    pad(o)
}

pub fn unpad_channel_order(b: &[u8; CHANNEL_ORDER_SIZE]) -> Result<ChannelOrder, Error> {
    unpad(b)
}

pub fn pad_account_op(o: &AccountOp) -> Result<[u8; ACCOUNT_OP_SIZE], Error> {
    pad(o)
}

pub fn unpad_account_op(b: &[u8; ACCOUNT_OP_SIZE]) -> Result<AccountOp, Error> {
    unpad(b)
}
