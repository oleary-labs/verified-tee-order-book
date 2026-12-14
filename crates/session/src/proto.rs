//! Session messages: length-prefixed borsh over the TLS stream.

use std::io::{self, Read, Write};

use borsh::{BorshDeserialize, BorshSerialize};
use types::order::OrderId;
use types::{AccountId, AssetId, Height, MarketId, PublicKey, Signature};

/// Largest message either side accepts.
pub const MAX_MESSAGE: usize = 16 << 20;

/// The first message on every session, from the server: the TD's boot
/// evidence and everything its report data binds, except the certificate,
/// which the client takes from the TLS connection itself; the output key's
/// registration; and proof that the server holds the output key.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub evidence: attest::Evidence,
    pub output_key: PublicKey,
    pub wrap_key: [u8; 32],
    pub nonce: [u8; 32],
    /// The trust roots the TD booted with, as its quote binds them
    /// ([`attest::td_report_data`]).
    pub roots: [u8; 32],
    /// The registration of `output_key` by custodians (or the single KMS)
    /// that attested this TD, encoded by the deployment. Opaque here: the
    /// client's policy checks it.
    pub registration: Vec<u8>,
    /// The output key's signature over this connection's exported keying
    /// material: the server holds the key, so it isn't replaying another
    /// TD's evidence and registration. Set per connection.
    pub possession: Signature,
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
    /// What happened to the account, with sequence numbers above `after`:
    /// its orders and operations (filled, rested, cancelled or rejected),
    /// and block-level work on it (liquidation, ADL, collateral passing to
    /// the insurance fund, payouts, waiting, channels closed).
    Activity {
        after: u64,
    },
    /// Open perp positions and the account's margin at current marks.
    Positions,
    /// The account's resting stop and take-profit triggers.
    Triggers,
    /// The account's live TWAPs and their progress.
    Twaps,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityRow {
    /// Per-account sequence number, from 1.
    pub seq: u64,
    pub height: Height,
    pub event: td_node::Event,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct TriggerRow {
    /// The nonce of the operation that placed it.
    pub trigger: u64,
    pub order: types::account::TriggerOrder,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwapRow {
    /// The nonce of the operation that started it.
    pub twap: u64,
    pub order: types::account::TwapOrder,
    /// Children run so far, lots filled, and children that failed.
    pub done: u16,
    pub filled_lots: u64,
    pub failures: u16,
    /// The chain height its next child runs at (state height − 1).
    pub next_height: Height,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionRow {
    pub market: MarketId,
    /// Signed lots: positive is long.
    pub size_lots: i64,
    /// Signed entry cost in quote units.
    pub entry_cost: i128,
    /// The market's mark, if it has one.
    pub mark_ticks: Option<u64>,
    /// Funding owed (negative) or due since the position last changed;
    /// it counts in equity, and is paid when the position next changes.
    pub pending_funding: i128,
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
    /// `equity` is collateral plus cash plus unrealized P&L; below
    /// `maintenance`, the account is liquidated.
    Positions {
        height: Height,
        rows: Vec<PositionRow>,
        equity: i128,
        initial: u128,
        maintenance: u128,
    },
    Triggers {
        height: Height,
        rows: Vec<TriggerRow>,
    },
    Twaps {
        height: Height,
        rows: Vec<TwapRow>,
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
