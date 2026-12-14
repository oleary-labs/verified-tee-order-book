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
pub mod envelopes;
pub mod inputs;
pub mod perps;

use borsh::BorshSerialize;
use types::AccountId;
use types::hash::{Domain, hash_parts};
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, ChannelPolicy, CollateralConfig, CollateralPrice, MarketConfig, MarketStatus, OracleConfig,
    OracleUpdate, PerpRisk, RiskTier,
};
use types::tx::Tx;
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

/// The chain ID test corpora are signed for.
pub const TEST_CHAIN: [u8; 32] = [0x7e; 32];
/// Deposits need this many of the test attestors' signatures.
pub const TEST_QUORUM: usize = 2;

fn test_key(label: &[u8], i: u32) -> crypto::sig::Keypair {
    crypto::sig::Keypair::from_seed(hash_parts(Domain::PlaceholderKey, &[label, &i.to_le_bytes()]))
}

/// An account's signing key in test corpora: deterministic from its index.
pub fn account_keypair(account: AccountId) -> crypto::sig::Keypair {
    test_key(b"account", account)
}

pub fn admin_keypair() -> crypto::sig::Keypair {
    test_key(b"admin", 0)
}

/// Three test attestors; deposits are signed by the first `TEST_QUORUM`.
pub fn attestor_keypairs() -> Vec<crypto::sig::Keypair> {
    (0..3).map(|i| test_key(b"attestor", i)).collect()
}

/// The TD's decryption key for key epoch 1, the only accepted epoch in tests.
pub fn epoch_secret() -> crypto::envelope::EpochSecret {
    crypto::envelope::EpochSecret::derive(1, &hash_parts(Domain::PlaceholderKey, &[b"epoch", &1u32.to_le_bytes()]))
}

/// An epoch key the TD doesn't hold, for wrong-epoch faults.
pub fn wrong_epoch_public() -> crypto::envelope::EpochPublic {
    crypto::envelope::EpochSecret::derive(9, &[0x99; 32]).public()
}

/// Risk tiers for perps workloads: 5% initial and 2.5% maintenance up to
/// 10^9 notional, then 10% and 5%.
pub fn perp_risk() -> PerpRisk {
    PerpRisk {
        tiers: vec![
            RiskTier {
                notional_ceiling: 1_000_000_000,
                initial_bps: 500,
                maintenance_bps: 250,
            },
            RiskTier {
                notional_ceiling: 1 << 100,
                initial_bps: 1_000,
                maintenance_bps: 500,
            },
        ],
        liquidation_fee_bps: 100,
    }
}

/// The oracle config for perps workloads: one source (pinned oracle 0) that
/// never goes stale, and a 30-block basis EMA, so the mark follows the book
/// slowly from the genesis quote.
pub fn perp_oracle(market: u16) -> OracleConfig {
    OracleConfig {
        market,
        sources: vec![0],
        min_sources: 1,
        max_age_ns: u64::MAX / 4,
        max_lag_ns: u64::MAX / 4,
        future_tolerance_ns: u64::MAX / 4,
        max_move_bps: 0,
        ema_blocks: 30,
    }
}

/// Genesis as transactions: market configs and the channel policy (admin),
/// one registration per account (account `i` is the `i`th registration), and
/// one deposit per account balance. Signatures are zero placeholders.
///
/// For a perps profile, the quote asset is the settlement asset, every
/// market is a perp with an oracle config, and a quote marks each at its
/// initial mid.
/// Those oracle updates carry no signature, so this genesis suits the state
/// machine directly (`inputs::StateStage`), not pre-validation.
pub fn genesis(w: &Workload) -> Vec<Tx> {
    let g = &w.header.genesis;
    let mut txs = Vec::new();
    let admin_key = admin_keypair();
    let mut admin_seq = 0u64;
    let mut admin = |action| {
        admin_seq += 1;
        crypto::client::admin(&TEST_CHAIN, &admin_key, admin_seq, action)
    };
    let perps = w.header.config.profile.is_perps();
    if perps {
        txs.push(admin(AdminAction::Collateral(CollateralConfig {
            asset: workload::QUOTE_ASSET,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        })));
    }
    for m in &g.markets {
        let config = MarketConfig {
            market: m.id,
            base_asset: m.base_asset,
            quote_asset: m.quote_asset,
            tick_size: 1,
            lot_size: 1,
            maker_fee_bps: GENESIS_FEES.0,
            taker_fee_bps: GENESIS_FEES.1,
            status: MarketStatus::Active,
        };
        txs.push(admin(if perps {
            AdminAction::PerpMarket {
                config,
                risk: perp_risk(),
            }
        } else {
            AdminAction::MarketConfig(config)
        }));
        if perps {
            txs.push(admin(AdminAction::OracleConfig(perp_oracle(m.id))));
        }
    }
    txs.push(admin(AdminAction::ChannelPolicy(DEFAULT_CHANNEL_POLICY)));
    for a in &g.accounts {
        txs.push(crypto::client::register(&TEST_CHAIN, &account_keypair(a.id)));
    }
    let attestors = attestor_keypairs();
    let signers: Vec<(u16, &crypto::sig::Keypair)> = attestors
        .iter()
        .take(TEST_QUORUM)
        .enumerate()
        .map(|(i, k)| (i as u16, k))
        .collect();
    let mut deposit_id = 0u64;
    for a in &g.accounts {
        for &(asset, amount) in &a.balances {
            deposit_id += 1;
            txs.push(crypto::client::deposit(
                &TEST_CHAIN,
                &signers,
                a.id,
                asset,
                amount,
                deposit_id,
            ));
        }
    }
    if perps {
        for m in &g.markets {
            txs.push(Tx::OracleUpdate(OracleUpdate {
                oracle: 0,
                market: m.id,
                price_ticks: m.initial_mid_ticks,
                publish_time_ns: 0,
                sig: [0; 64],
            }));
        }
    }
    txs
}
