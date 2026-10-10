//! What `apply` consumes: transactions after stateless pre-validation.
//!
//! Pre-validation (chunk 5) decrypts envelopes, decodes them and verifies
//! signatures against the key context fixed at the start of the block. Its
//! output is one [`Input`] per transaction position. Failures it can decide
//! without state arrive as [`Input::Rejected`].

use borsh::{BorshDeserialize, BorshSerialize};
use types::account::{AccountOp, RegisterAccount};
use types::order::{ChannelOrder, Order};
use types::system::{AdminTx, Deposit, NotarySetChange, OracleUpdate};
use types::{ChannelId, Height, KeyEpoch};

use crate::outcome::Code;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Input {
    /// Rejected by pre-validation: `Decrypt`, `Sig`, `Context` (wrong key
    /// epoch) or `Channel` (unknown channel).
    Rejected(Code),
    /// An order from a per-order HPKE envelope.
    Order(Order),
    /// An order from an order channel envelope.
    ChannelOrder {
        channel: ChannelId,
        seq: u32,
        order: ChannelOrder,
    },
    /// `channel_key` is the HPKE-exported key, for `OpenChannel` only.
    AccountOp {
        op: AccountOp,
        channel_key: Option<[u8; 32]>,
    },
    RegisterAccount(RegisterAccount),
    Deposit(Deposit),
    Admin(AdminTx),
    Oracle(OracleUpdate),
    NotarySetChange(NotarySetChange),
    /// A custody link that verified against the chain head in state
    /// (pre-validation checks it): the next key epoch, when it starts, and
    /// the new head.
    KeyEpoch {
        epoch: KeyEpoch,
        start_ns: u64,
        head: Vec<u8>,
    },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct InputBlock {
    pub height: Height,
    pub time_ns: u64,
    pub inputs: Vec<Input>,
}
