//! Random well-formed inputs, shared by the random-block tests.

use detrand::Rng;
use state::{Code, Input};
use types::account::{AccountOp, AccountOpBody, RegisterAccount};
use types::order::{ChannelOrder, Order, OrderBody, OrderId, SideKind};
use types::system::{
    AdminAction, AdminTx, ChannelPolicy, CollateralConfig, CollateralPrice, Deposit, MarketConfig, MarketStatus,
    NotaryInfo, NotarySetChange, OracleUpdate, PerpRisk, RiskTier,
};

/// Markets 0–3 are usually spot and 4–7 usually perps, but admin txs may
/// try either kind on any ID.
pub fn body(r: &mut Rng) -> OrderBody {
    let market = r.below(8) as u16;
    match r.below(10) {
        0..=6 => {
            let side_kind = loop {
                if let Some(sk) = SideKind::from_byte(r.below(32) as u8) {
                    break sk;
                }
            };
            let price = match r.below(20) {
                0 => r.next_u64(),
                1 => 0,
                _ => r.range(90, 110),
            };
            let qty = match r.below(20) {
                0 => r.next_u64(),
                1 => 0,
                _ => r.range(1, 50),
            };
            OrderBody::Place {
                market,
                side_kind,
                price_ticks: price,
                qty_lots: qty,
            }
        }
        7 | 8 => OrderBody::Cancel {
            target: if r.below(2) == 0 {
                OrderId::Nonce(r.below(400))
            } else {
                OrderId::Channel {
                    channel: r.below(20) as u32,
                    seq: r.below(50) as u32,
                }
            },
        },
        _ => OrderBody::CancelAll { market },
    }
}

pub fn input(r: &mut Rng, h: u64, admin_seq: &mut u64, accounts: &mut u32) -> Input {
    let account = r.below(*accounts as u64 + 2) as u32;
    let nonce = r.below(500);
    let expiry = if r.below(10) == 0 {
        r.below(h + 5) as u32
    } else {
        u32::MAX
    };
    match r.below(100) {
        0..=54 => Input::Order(Order {
            account,
            nonce,
            expiry_height: expiry,
            body: body(r),
        }),
        55..=69 => Input::ChannelOrder {
            channel: r.below(20) as u32,
            seq: r.below(60) as u32,
            order: ChannelOrder {
                expiry_height: expiry,
                body: body(r),
                sig: [0; 64],
            },
        },
        70..=79 => {
            let b = match r.below(4) {
                0 => AccountOpBody::OpenChannel {
                    ingress_pk: [1; 32],
                    expires_at: r.below(h + 300) as u32,
                },
                1 => AccountOpBody::CloseChannel {
                    channel: r.below(20) as u32,
                },
                2 => AccountOpBody::RotateKey {
                    new_pubkey: [r.below(9) as u8; 32],
                    possession: [0; 64],
                },
                _ => AccountOpBody::Withdraw {
                    asset: r.below(3) as u16,
                    amount: r.below(10_000),
                    destination: [0; 32],
                },
            };
            let key = (r.below(4) != 0).then_some([r.below(255) as u8; 32]);
            Input::AccountOp {
                op: AccountOp {
                    account,
                    nonce,
                    body: b,
                    sig: [0; 64],
                },
                channel_key: key,
            }
        }
        80..=84 => {
            *accounts += 1;
            Input::RegisterAccount(RegisterAccount {
                pubkey: [3; 32],
                possession: [0; 64],
            })
        }
        85..=89 => {
            let asset = r.below(3) as u16;
            let amount = r.below(1_000_000);
            Input::Deposit(Deposit {
                account,
                asset,
                amount,
                deposit_id: r.below(5_000),
                attestations: vec![],
            })
        }
        90..=93 => {
            let seq = if r.below(3) == 0 {
                r.below(*admin_seq + 3)
            } else {
                *admin_seq + 1
            };
            let action = match r.below(8) {
                0 => AdminAction::ChannelPolicy(ChannelPolicy {
                    max_lifetime_blocks: r.below(400) as u32,
                    idle_timeout_blocks: r.below(200) as u32,
                    max_per_account: r.below(4) as u16,
                }),
                1..=3 => {
                    let m = r.below(4) as u16;
                    AdminAction::MarketConfig(config(r, m))
                },
                4 => {
                    let m = r.below(8) as u16;
                    AdminAction::MarketConfig(config(r, m))
                },
                // Usually asset 0 as the settlement asset, so perp markets
                // (which quote in asset 0) can exist.
                5 => AdminAction::Collateral(match r.below(4) {
                    0 | 1 => CollateralConfig {
                        asset: 0,
                        haircut_bps: 0,
                        price: CollateralPrice::Settlement,
                    },
                    _ => CollateralConfig {
                        asset: r.below(3) as u16,
                        haircut_bps: r.below(11_000) as u16,
                        price: if r.below(4) == 0 {
                            CollateralPrice::Settlement
                        } else {
                            CollateralPrice::Market(r.below(8) as u16)
                        },
                    },
                }),
                _ => {
                    let m = 4 + r.below(4) as u16;
                    AdminAction::PerpMarket {
                        config: config(r, m),
                        risk: risk(r),
                    }
                }
            };
            Input::Admin(AdminTx {
                seq,
                action,
                sig: [0; 64],
            })
        }
        94 | 95 => Input::Rejected([Code::Decrypt, Code::Sig, Code::Context, Code::Channel][r.below(4) as usize]),
        96 | 97 => Input::Oracle(OracleUpdate {
            oracle: 0,
            market: r.below(9) as u16,
            price_ticks: if r.below(4) == 0 { r.next_u64() } else { r.range(80, 120) },
            publish_time_ns: 0,
            sig: [0; 64],
        }),
        _ => Input::NotarySetChange(NotarySetChange {
            notaries: vec![NotaryInfo {
                pubkey: [1; 32],
                power: 1,
            }],
        }),
    }
}

/// Usually valid tiers; sometimes out of order or out of range.
fn risk(r: &mut Rng) -> PerpRisk {
    let mut ceiling = 0u128;
    let tiers = (0..r.range(0, 4))
        .map(|i| {
            ceiling += if r.below(20) == 0 { 0 } else { r.range(1_000, 100_000) as u128 };
            RiskTier {
                notional_ceiling: ceiling,
                initial_bps: (500 * (i + 1) + r.below(3) * 50) as u16,
                maintenance_bps: (250 * (i + 1)) as u16,
            }
        })
        .collect();
    PerpRisk { tiers }
}

fn config(r: &mut Rng, market: u16) -> MarketConfig {
    let status = [MarketStatus::Active, MarketStatus::Active, MarketStatus::CancelOnly, MarketStatus::Halted]
        [r.below(4) as usize];
    let tick = if r.below(10) == 0 { r.next_u64() } else { r.range(1, 3) };
    MarketConfig {
        market,
        base_asset: 1 + r.below(2) as u16,
        quote_asset: 0,
        tick_size: tick,
        lot_size: r.range(1, 3),
        maker_fee_bps: r.below(20) as i16 - 10,
        taker_fee_bps: r.below(20) as u16,
        status,
    }
}
