//! Session messages: length-prefixed borsh over the TLS stream.

use std::io::{self, Read, Write};

use borsh::{BorshDeserialize, BorshSerialize};
use types::hash::Hash32;
use types::order::OrderId;
use types::{AccountId, AssetId, Height, MarketId, PublicKey, Signature};

/// Largest message either side accepts.
pub const MAX_MESSAGE: usize = 16 << 20;

/// A mock TDX quote: the attestor signs the TD's measurement and report
/// data. Chunk 9 replaces it with a real quote checked by `dcap-qvl`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct MockQuote {
    pub measurement: [u8; 48],
    /// `H(tls certificate || output key)`: binds this TLS session's key and
    /// the replica's commitment-signing key to the measurement.
    pub report_data: Hash32,
    pub sig: Signature,
}

/// The first message on every session, from the server.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub quote: MockQuote,
    pub output_key: PublicKey,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Proves control of the account's key over this TLS session: a
    /// signature over the session's exported keying material.
    Auth {
        account: AccountId,
        sig: Signature,
    },
    Balances,
    OpenOrders,
    /// Fills with sequence numbers above `after`.
    Fills {
        after: u64,
    },
    /// What happened to the account's orders and operations, with sequence
    /// numbers above `after`: filled, rested, cancelled or rejected.
    Activity {
        after: u64,
    },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityRow {
    /// Per-account sequence number, from 1.
    pub seq: u64,
    pub height: Height,
    pub outcome: td_node::OrderOutcome,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceRow {
    pub asset: AssetId,
    pub free: u128,
    pub locked: u128,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenOrder {
    pub market: MarketId,
    pub id: OrderId,
    /// 0 for a bid, 1 for an ask.
    pub side: u8,
    pub price_ticks: u64,
    pub qty_lots: u64,
    pub expiry_height: u32,
    pub locked: u128,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRow {
    /// Per-account sequence number, from 1.
    pub seq: u64,
    pub height: Height,
    pub market: MarketId,
    pub order: OrderId,
    pub maker: bool,
    /// The account's side: 0 bid, 1 ask.
    pub side: u8,
    pub price_ticks: u64,
    pub qty_lots: u64,
    /// In quote units; negative for a rebate.
    pub fee: i128,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum Response {
    Authenticated,
    /// `height` is the chain height the answer reflects.
    Balances {
        height: Height,
        rows: Vec<BalanceRow>,
    },
    OpenOrders {
        height: Height,
        orders: Vec<OpenOrder>,
    },
    /// `next` is the cursor for the following request; fills older than
    /// the server's retention are gone and `truncated` says so.
    Fills {
        height: Height,
        fills: Vec<FillRow>,
        next: u64,
        truncated: bool,
    },
    Activity {
        height: Height,
        rows: Vec<ActivityRow>,
        next: u64,
    },
    /// The replica hasn't caught up to the latest certified height.
    NotCaughtUp {
        height: Height,
        latest: Height,
    },
    Denied(String),
}

pub fn write_msg<T: BorshSerialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    let bytes = borsh::to_vec(msg)?;
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(&bytes)?;
    w.flush()
}

pub fn read_msg<T: BorshDeserialize>(r: &mut impl Read) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    borsh::from_slice(&buf)
}
