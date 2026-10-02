//! Order channel encryption: ChaCha20-Poly1305 under the channel key.
//!
//! The nonce is the sequence number, so a channel must never reuse one; the
//! state machine's sequence window rejects reuse anyway. The AAD binds the
//! chain ID, channel and sequence number, so a ciphertext can't be moved to
//! another channel or position.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use types::envelope::{
    CHANNEL_CIPHERTEXT, CHANNEL_ORDER_SIZE, ChannelEnvelope, pad_channel_order, unpad_channel_order,
};
use types::order::ChannelOrder;
use types::{ChainId, ChannelId};

use crate::envelope::OpenError;

fn nonce(seq: u32) -> Nonce {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(n)
}

fn aad(chain: &ChainId, channel: ChannelId, seq: u32) -> Vec<u8> {
    [&chain[..], &channel.to_le_bytes(), &seq.to_le_bytes()].concat()
}

pub fn seal(key: &[u8; 32], chain: &ChainId, channel: ChannelId, seq: u32, order: &ChannelOrder) -> ChannelEnvelope {
    let pt = pad_channel_order(order).expect("a channel order fits its slot");
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let ct = cipher
        .encrypt(
            &nonce(seq),
            Payload {
                msg: &pt,
                aad: &aad(chain, channel, seq),
            },
        )
        .expect("sealing");
    ChannelEnvelope {
        channel,
        seq,
        ciphertext: <[u8; CHANNEL_CIPHERTEXT]>::try_from(ct.as_slice()).expect("fixed size"),
    }
}

pub fn open(key: &[u8; 32], chain: &ChainId, env: &ChannelEnvelope) -> Result<ChannelOrder, OpenError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let pt = cipher
        .decrypt(
            &nonce(env.seq),
            Payload {
                msg: &env.ciphertext,
                aad: &aad(chain, env.channel, env.seq),
            },
        )
        .map_err(|_| OpenError::Decrypt)?;
    let pt: [u8; CHANNEL_ORDER_SIZE] = pt.try_into().map_err(|_| OpenError::Malformed)?;
    unpad_channel_order(&pt).map_err(|_| OpenError::Malformed)
}
