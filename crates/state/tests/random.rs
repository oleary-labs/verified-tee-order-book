//! Gate (chunk 3): arbitrary well-formed blocks never panic `apply`, and the
//! accounting invariants hold after every block.

use std::collections::BTreeMap;

use detrand::Rng;
use state::{Code, Input, InputBlock, State, Status};
use types::account::{AccountOp, AccountOpBody, RegisterAccount};
use types::order::{ChannelOrder, Order, OrderBody, OrderId, SideKind};
use types::system::{
    AdminAction, AdminTx, ChannelPolicy, Deposit, MarketConfig, MarketStatus, NotaryInfo, NotarySetChange, OracleUpdate,
};

fn body(r: &mut Rng) -> OrderBody {
    let market = r.below(4) as u16;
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

fn input(r: &mut Rng, h: u64, admin_seq: &mut u64, accounts: &mut u32) -> Input {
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
            let action = if r.below(3) == 0 {
                AdminAction::ChannelPolicy(ChannelPolicy {
                    max_lifetime_blocks: r.below(400) as u32,
                    idle_timeout_blocks: r.below(200) as u32,
                    max_per_account: r.below(4) as u16,
                })
            } else {
                let status =
                    [MarketStatus::Active, MarketStatus::CancelOnly, MarketStatus::Halted][r.below(3) as usize];
                let tick = if r.below(10) == 0 { r.next_u64() } else { r.range(1, 3) };
                AdminAction::MarketConfig(MarketConfig {
                    market: r.below(4) as u16,
                    base_asset: 1 + r.below(2) as u16,
                    quote_asset: 0,
                    tick_size: tick,
                    lot_size: r.range(1, 3),
                    maker_fee_bps: r.below(20) as i16 - 10,
                    taker_fee_bps: r.below(20) as u16,
                    status,
                })
            };
            Input::Admin(AdminTx {
                seq,
                action,
                sig: [0; 64],
            })
        }
        94..=96 => Input::Rejected([Code::Decrypt, Code::Sig, Code::Context, Code::Channel][r.below(4) as usize]),
        97 => Input::Oracle(OracleUpdate {
            oracle: 0,
            market: r.below(5) as u16,
            price_ticks: r.next_u64(),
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

#[test]
fn random_blocks_never_panic_and_conserve() {
    let mut r = Rng::new(17);
    let mut s = State::new();
    let mut supply: BTreeMap<u16, u128> = BTreeMap::new();
    let mut admin_seq = 0u64;
    let mut accounts = 0u32;
    let mut accepted = 0usize;
    let mut total = 0usize;
    for h in 1..=1_500u64 {
        let n = r.below(60) as usize;
        let inputs: Vec<Input> = (0..n)
            .map(|_| input(&mut r, h, &mut admin_seq, &mut accounts))
            .collect();
        let out = s
            .apply(&InputBlock {
                height: h,
                time_ns: 0,
                inputs: inputs.clone(),
            })
            .unwrap();
        accounts = s.account_count() as u32;
        // Track supply and admin sequence from what was actually accepted.
        for rec in out.outcomes.iter().filter(|o| o.index != state::BLOCK_LEVEL) {
            total += 1;
            if rec.status != Status::Accepted {
                continue;
            }
            accepted += 1;
            for e in &rec.effects {
                match *e {
                    state::Effect::Deposited { asset, amount, .. } => {
                        *supply.entry(asset).or_default() += amount as u128
                    }
                    state::Effect::Withdrawn { asset, amount, .. } => {
                        *supply.entry(asset).or_default() -= amount as u128
                    }
                    _ => {}
                }
            }
            if let Input::Admin(a) = &inputs[rec.index as usize] {
                admin_seq = a.seq;
            }
        }
        s.audit(&supply);
    }
    println!(
        "{total} random inputs, {accepted} accepted, {} resting orders, {} channels",
        s.resting_orders(),
        s.open_channels()
    );
    assert!(accepted > total / 10, "too few accepted inputs to be meaningful");
}
