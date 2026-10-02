//! Fixed example values: the largest variant of each type, for golden
//! vectors, size gates and benchmarks.

use crate::account::{AccountOp, AccountOpBody, RegisterAccount};
use crate::batch::{Batch, BatchBody, BatchHeader, data_root};
use crate::block::{BatchRef, Block, CommitCertificate, FinalizedBlock};
use crate::commitment::{BlockCommitment, SignedCommitment};
use crate::envelope::{
    ACCOUNT_OP_CIPHERTEXT, AccountOpEnvelope, CHANNEL_CIPHERTEXT, ChannelEnvelope, ENVELOPE_CIPHERTEXT, Envelope,
};
use crate::order::{ChannelOrder, Order, OrderBody, OrderId, OrderKind, Side, SideKind, SignedOrder, Stp};
use crate::system::{
    AdminAction, AdminTx, Attestation, ChannelPolicy, Deposit, MarketConfig, MarketStatus, NotaryInfo, NotarySetChange,
    OracleUpdate,
};
use crate::tx::Tx;

/// Bytes `start, start+1, ...`, so every field is distinguishable.
pub fn bytes<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|i| start.wrapping_add(i as u8))
}

pub const CHAIN: [u8; 32] = [0x42; 32];

pub fn place() -> OrderBody {
    OrderBody::Place {
        market: 7,
        side_kind: SideKind::new(Side::Ask, OrderKind::PostOnly, Stp::CancelTaker),
        price_ticks: 1_234_567,
        qty_lots: 89,
    }
}

pub fn order() -> Order {
    Order {
        account: 1001,
        nonce: 77,
        expiry_height: 500_000,
        body: place(),
    }
}

pub fn signed_order() -> SignedOrder {
    SignedOrder {
        order: order(),
        sig: bytes(1),
    }
}

pub fn channel_order() -> ChannelOrder {
    ChannelOrder {
        expiry_height: 500_000,
        body: place(),
        sig: bytes(2),
    }
}

pub fn cancel_channel_order() -> ChannelOrder {
    ChannelOrder {
        expiry_height: 9,
        body: OrderBody::Cancel {
            target: OrderId::Channel { channel: 3, seq: 4 },
        },
        sig: bytes(3),
    }
}

pub fn account_op_rotate() -> AccountOp {
    AccountOp {
        account: 1001,
        nonce: 78,
        body: AccountOpBody::RotateKey {
            new_pubkey: bytes(4),
            possession: bytes(5),
        },
        sig: bytes(6),
    }
}

pub fn account_op_open() -> AccountOp {
    AccountOp {
        account: 1001,
        nonce: 79,
        body: AccountOpBody::OpenChannel {
            ingress_pk: bytes(7),
            expires_at: 600_000,
        },
        sig: bytes(8),
    }
}

pub fn envelope() -> Envelope {
    Envelope {
        key_epoch: 3,
        enc: bytes(9),
        ciphertext: bytes::<ENVELOPE_CIPHERTEXT>(10),
    }
}

pub fn channel_envelope() -> ChannelEnvelope {
    ChannelEnvelope {
        channel: 12,
        seq: 34,
        ciphertext: bytes::<CHANNEL_CIPHERTEXT>(11),
    }
}

pub fn account_op_envelope() -> AccountOpEnvelope {
    AccountOpEnvelope {
        key_epoch: 3,
        enc: bytes(12),
        ciphertext: bytes::<ACCOUNT_OP_CIPHERTEXT>(13),
    }
}

pub fn deposit() -> Deposit {
    Deposit {
        account: 1001,
        asset: 1,
        amount: 5_000_000,
        deposit_id: 99,
        attestations: vec![
            Attestation {
                attestor: 0,
                sig: bytes(14),
            },
            Attestation {
                attestor: 2,
                sig: bytes(15),
            },
        ],
    }
}

pub fn admin_market() -> AdminTx {
    AdminTx {
        seq: 1,
        action: AdminAction::MarketConfig(MarketConfig {
            market: 7,
            base_asset: 8,
            quote_asset: 0,
            tick_size: 100,
            lot_size: 1_000,
            maker_fee_bps: -1,
            taker_fee_bps: 5,
            status: MarketStatus::Active,
        }),
        sig: bytes(16),
    }
}

pub fn admin_channel_policy() -> AdminTx {
    AdminTx {
        seq: 2,
        action: AdminAction::ChannelPolicy(ChannelPolicy {
            max_lifetime_blocks: 172_800,
            idle_timeout_blocks: 7_200,
            max_per_account: 16,
        }),
        sig: bytes(17),
    }
}

pub fn oracle() -> OracleUpdate {
    OracleUpdate {
        oracle: 1,
        market: 7,
        price_ticks: 1_234_000,
        publish_time_ns: 1_700_000_000_000_000_000,
        sig: bytes(18),
    }
}

pub fn notary_set() -> NotarySetChange {
    NotarySetChange {
        notaries: (0..4)
            .map(|i| NotaryInfo {
                pubkey: bytes(20 + i * 32),
                power: 10 + i as u64,
            })
            .collect(),
    }
}

pub fn register() -> RegisterAccount {
    RegisterAccount {
        pubkey: bytes(19),
        possession: bytes(21),
    }
}

pub fn txs() -> Vec<Tx> {
    vec![
        Tx::Order(envelope()),
        Tx::ChannelOrder(channel_envelope()),
        Tx::AccountOp(account_op_envelope()),
        Tx::RegisterAccount(register()),
        Tx::Deposit(deposit()),
        Tx::Admin(admin_market()),
        Tx::OracleUpdate(oracle()),
        Tx::NotarySetChange(notary_set()),
    ]
}

pub fn batch() -> Batch {
    let txs = txs();
    let body = BatchBody {
        producer: 0,
        seq: 5,
        prev: bytes(22),
        data_root: data_root(&txs),
        count: txs.len() as u32,
    };
    Batch {
        header: BatchHeader { body, sig: bytes(23) },
        txs,
    }
}

pub fn block() -> Block {
    let b = batch();
    Block {
        height: 42,
        prev_hash: bytes(24),
        time_ns: 1_700_000_000_123_456_789,
        notary_set_hash: notary_set().set_hash(),
        batches: vec![
            BatchRef::of(&b.header),
            BatchRef {
                producer: 1,
                seq: 2,
                id: bytes(40),
            },
        ],
    }
}

pub fn finalized_block() -> FinalizedBlock {
    let block = block();
    let cert = CommitCertificate {
        height: block.height,
        round: 0,
        block_hash: block.hash(),
        sigs: vec![(0, bytes(25)), (1, bytes(26)), (3, bytes(27))],
    };
    FinalizedBlock { block, cert }
}

pub fn commitment() -> BlockCommitment {
    BlockCommitment {
        height: 42,
        block_hash: block().hash(),
        prev_commitment: bytes(28),
        outcomes_root: bytes(29),
        state_root: bytes(30),
        market_data_hash: bytes(31),
        code_measurement: bytes(32),
    }
}

pub fn signed_commitment() -> SignedCommitment {
    SignedCommitment {
        commitment: commitment(),
        sig: bytes(33),
    }
}
