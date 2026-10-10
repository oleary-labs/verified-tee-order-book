//! Account registration and account operations.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::canonical::Canonical;
use crate::hash::{Domain, signing_message};
use crate::{AccountId, AssetId, ChainId, ChannelId, KeyEpoch, PublicKey, Signature};

/// Creates an account. Public: the account index is assigned in log order,
/// and the key is visible. `possession` is the new key's signature over its
/// own public key, proving the registrant holds it.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegisterAccount {
    pub pubkey: PublicKey,
    pub possession: Signature,
}

impl RegisterAccount {
    pub fn possession_message(&self, chain: &ChainId) -> Vec<u8> {
        signing_message(Domain::RegisterAccount, chain, &self.pubkey)
    }
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountOpBody {
    /// The channel key is derived from the enclosing envelope's HPKE exchange.
    OpenChannel {
        ingress_pk: PublicKey,
        expires_at: u32,
    },
    CloseChannel {
        channel: ChannelId,
    },
    /// Closes all of the account's channels. `possession` is the new key's
    /// signature over `(account, nonce, new_pubkey)`.
    RotateKey {
        new_pubkey: PublicKey,
        possession: Signature,
    },
    /// `destination` is an address on the settlement chain, left-padded.
    Withdraw {
        asset: AssetId,
        amount: u64,
        destination: [u8; 32],
    },
}

/// Plaintext of an [`AccountOpEnvelope`](crate::envelope::AccountOpEnvelope).
/// At most 173 bytes, padded to 176.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountOp {
    pub account: AccountId,
    /// Shares the account's nonce space with per-order HPKE orders.
    pub nonce: u64,
    pub body: AccountOpBody,
    pub sig: Signature,
}

#[derive(BorshSerialize)]
struct AccountOpPayload<'a> {
    key_epoch: KeyEpoch,
    enc: &'a [u8; crate::envelope::HPKE_ENC],
    account: AccountId,
    nonce: u64,
    body: AccountOpBody,
}

#[derive(BorshSerialize)]
struct RotateKeyPayload {
    account: AccountId,
    nonce: u64,
    new_pubkey: PublicKey,
}

impl AccountOp {
    /// The account key signs the operation bound to its envelope's HPKE
    /// exchange, so an `OpenChannel` authorizes exactly the key derived from it.
    pub fn signing_message(
        &self,
        chain: &ChainId,
        key_epoch: KeyEpoch,
        enc: &[u8; crate::envelope::HPKE_ENC],
    ) -> Vec<u8> {
        let payload = AccountOpPayload {
            key_epoch,
            enc,
            account: self.account,
            nonce: self.nonce,
            body: self.body,
        };
        signing_message(Domain::AccountOp, chain, &payload)
    }

    /// For `RotateKey`: the message the new key signs.
    pub fn rotate_possession_message(&self, chain: &ChainId) -> Option<Vec<u8>> {
        match self.body {
            AccountOpBody::RotateKey { new_pubkey, .. } => {
                let payload = RotateKeyPayload {
                    account: self.account,
                    nonce: self.nonce,
                    new_pubkey,
                };
                Some(signing_message(Domain::RotateKey, chain, &payload))
            }
            _ => None,
        }
    }
}

impl Canonical for RegisterAccount {}
impl Canonical for AccountOp {}
