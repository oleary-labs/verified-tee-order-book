//! Workload adapter (implementation plan, chunk 1).
//!
//! Chunk 0 workloads are order intents. This crate turns them into plaintext
//! [`Order`]s on the per-order path, so chunks 2 and 3 can run the shared
//! workload corpus before any cryptography exists.
//!
//! Faults that live in order fields are realized here: stale nonces,
//! expired orders, unknown markets and replays. Faults that need
//! cryptography (bad signatures, undecryptable or wrong-epoch envelopes) are
//! carried as an [`EnvelopeFault`] for the chunk 5 envelope builder.
//!
//! Genesis keys and signatures are deterministic placeholders until chunk 5.

use std::collections::BTreeMap;

pub mod book_ops;
pub mod inputs;

use borsh::BorshSerialize;
use types::hash::{Domain, hash_parts};
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{AdminAction, AdminTx, ChannelPolicy, Deposit, MarketConfig, MarketStatus};
use types::tx::Tx;
use types::{AccountId, account::RegisterAccount};
use workload::{Fault, Op, PlaceKind, Workload};

/// An expiry that never passes. Valid orders use it, since the workload has
/// no notion of block heights.
pub const NO_EXPIRY: u32 = u32::MAX;
/// Heights start at 1, so an order valid only through height 0 is always expired.
pub const ALWAYS_EXPIRED: u32 = 0;
/// A market ID no workload uses.
pub const UNKNOWN_MARKET: u16 = u16::MAX;

/// Genesis fee schedule `(maker_bps, taker_bps)`: a maker rebate, so fee
/// conservation is exercised from the first fill.
pub const GENESIS_FEES: (i16, u16) = (-1, 4);

/// Default order channel policy (see the design doc), in blocks at 500 ms.
pub const DEFAULT_CHANNEL_POLICY: ChannelPolicy = ChannelPolicy {
    max_lifetime_blocks: 172_800,
    idle_timeout_blocks: 7_200,
    max_per_account: 16,
};

/// Faults the envelope builder (chunk 5) applies.
#[derive(BorshSerialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeFault {
    None,
    BadSignature,
    Undecryptable,
    WrongEpoch,
    /// Byte-identical resubmission of the envelope for entry `of`.
    Replay {
        of: u64,
    },
}

/// The fault the TD should record for an entry, as the workload intended it.
#[derive(BorshSerialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    Valid,
    Rejected(workload::Fault),
}

#[derive(BorshSerialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adapted {
    pub index: u64,
    pub t_ns: u64,
    pub order: Order,
    pub envelope: EnvelopeFault,
}

/// Maps each workload entry to an order. Per account, nonces start at 1 and
/// each entry takes the next one, except replays (which copy their
/// original) and stale-nonce faults (which reuse an earlier nonce).
pub fn adapt(w: &Workload) -> Result<Vec<Adapted>, String> {
    let markets = w.header.genesis.markets.len();
    if markets >= UNKNOWN_MARKET as usize {
        return Err(format!("{markets} markets leaves no unused market ID"));
    }
    let mut next_nonce: BTreeMap<AccountId, u64> = BTreeMap::new();
    let mut last_valid_nonce: BTreeMap<AccountId, u64> = BTreeMap::new();
    let mut placed: BTreeMap<(AccountId, u64), u64> = BTreeMap::new(); // (account, client_id) -> nonce
    let mut out: Vec<Adapted> = Vec::with_capacity(w.entries.len());
    let mut t = 0u64;

    for (i, e) in w.entries.iter().enumerate() {
        t += e.delta_ns;
        if let Fault::ReplayOf { entry } = e.fault {
            let original = out
                .get(entry as usize)
                .ok_or_else(|| format!("entry {i} replays a later entry"))?;
            // A replay is a byte-identical copy of the original envelope, so
            // it fails pre-validation exactly as the original did.
            let envelope = match original.envelope {
                f @ (EnvelopeFault::BadSignature | EnvelopeFault::Undecryptable | EnvelopeFault::WrongEpoch) => f,
                _ => EnvelopeFault::Replay { of: entry },
            };
            out.push(Adapted {
                index: i as u64,
                t_ns: t,
                order: original.order,
                envelope,
            });
            continue;
        }
        let account = e.account;
        let nonce = if matches!(e.fault, Fault::StaleNonce) {
            last_valid_nonce.get(&account).copied().unwrap_or(0)
        } else {
            let n = next_nonce.entry(account).or_insert(1);
            *n += 1;
            *n - 1
        };
        let body = match e.op {
            Op::Place {
                market,
                side,
                kind,
                price_ticks,
                qty_lots,
                client_id,
            } => {
                if e.fault.is_none() {
                    placed.insert((account, client_id), nonce);
                }
                let market = if matches!(e.fault, Fault::UnknownMarket) {
                    UNKNOWN_MARKET
                } else {
                    market
                };
                OrderBody::Place {
                    market,
                    side_kind: side_kind(side, kind),
                    price_ticks,
                    qty_lots,
                }
            }
            Op::Cancel { client_id, .. } => {
                // No order has nonce 0, so an unknown-market cancel targets nothing.
                let target = match e.fault {
                    Fault::UnknownMarket => 0,
                    _ => *placed.get(&(account, client_id)).ok_or_else(|| {
                        format!("entry {i}: cancel of client_id {client_id} that account {account} never placed")
                    })?,
                };
                OrderBody::Cancel {
                    target: OrderId::Nonce(target),
                }
            }
            Op::CancelAll { market } => {
                let market = if matches!(e.fault, Fault::UnknownMarket) {
                    UNKNOWN_MARKET
                } else {
                    market
                };
                OrderBody::CancelAll { market }
            }
        };
        let expiry_height = if matches!(e.fault, Fault::Expired) {
            ALWAYS_EXPIRED
        } else {
            NO_EXPIRY
        };
        if e.fault.is_none() {
            last_valid_nonce.insert(account, nonce);
        }
        let envelope = match e.fault {
            Fault::BadSignature => EnvelopeFault::BadSignature,
            Fault::Undecryptable => EnvelopeFault::Undecryptable,
            Fault::WrongEpoch => EnvelopeFault::WrongEpoch,
            _ => EnvelopeFault::None,
        };
        out.push(Adapted {
            index: i as u64,
            t_ns: t,
            order: Order {
                account,
                nonce,
                expiry_height,
                body,
            },
            envelope,
        });
    }
    Ok(out)
}

fn side_kind(side: workload::Side, kind: PlaceKind) -> SideKind {
    let side = match side {
        workload::Side::Bid => Side::Bid,
        workload::Side::Ask => Side::Ask,
    };
    let kind = match kind {
        PlaceKind::Limit => OrderKind::Limit,
        PlaceKind::PostOnly => OrderKind::PostOnly,
        PlaceKind::Ioc => OrderKind::Ioc,
        PlaceKind::Market => OrderKind::Market,
    };
    SideKind::new(side, kind, Stp::CancelTaker)
}

/// What the TD should record for each adapted entry.
pub fn expected(w: &Workload) -> Vec<Expected> {
    w.entries
        .iter()
        .map(|e| {
            if e.fault.is_none() {
                Expected::Valid
            } else {
                Expected::Rejected(e.fault)
            }
        })
        .collect()
}

/// A deterministic placeholder public key for an account, until chunk 5
/// derives real keys from a seed.
pub fn placeholder_pubkey(account: AccountId) -> [u8; 32] {
    hash_parts(Domain::PlaceholderKey, &[&account.to_le_bytes()])
}

/// Genesis as transactions: market configs and the channel policy (admin),
/// one registration per account (account `i` is the `i`th registration), and
/// one deposit per account balance. Signatures are zero placeholders.
pub fn genesis(w: &Workload) -> Vec<Tx> {
    let g = &w.header.genesis;
    let mut txs = Vec::new();
    let mut admin_seq = 0u64;
    let mut admin = |action| {
        admin_seq += 1;
        Tx::Admin(AdminTx {
            seq: admin_seq,
            action,
            sig: [0; 64],
        })
    };
    for m in &g.markets {
        txs.push(admin(AdminAction::MarketConfig(MarketConfig {
            market: m.id,
            base_asset: m.base_asset,
            quote_asset: m.quote_asset,
            tick_size: 1,
            lot_size: 1,
            maker_fee_bps: GENESIS_FEES.0,
            taker_fee_bps: GENESIS_FEES.1,
            status: MarketStatus::Active,
        })));
    }
    txs.push(admin(AdminAction::ChannelPolicy(DEFAULT_CHANNEL_POLICY)));
    for a in &g.accounts {
        txs.push(Tx::RegisterAccount(RegisterAccount {
            pubkey: placeholder_pubkey(a.id),
            possession: [0; 64],
        }));
    }
    let mut deposit_id = 0u64;
    for a in &g.accounts {
        for &(asset, amount) in &a.balances {
            deposit_id += 1;
            txs.push(Tx::Deposit(Deposit {
                account: a.id,
                asset,
                amount,
                deposit_id,
                attestations: vec![],
            }));
        }
    }
    txs
}
