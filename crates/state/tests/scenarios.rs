//! Hand-checked scenarios: exact balances, locks, fees and rejection codes.

use std::collections::BTreeMap;

use state::*;
use types::account::{AccountOp, AccountOpBody, RegisterAccount};
use types::order::{ChannelOrder, Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{AdminAction, AdminTx, ChannelPolicy, Deposit, MarketConfig, MarketStatus};

const QUOTE: u16 = 0;
const BASE: u16 = 1;
const M: u16 = 0;

struct T {
    s: State,
    h: u64,
    nonce: BTreeMap<u32, u64>,
    admin: u64,
    deposit: u64,
    supply: BTreeMap<u16, i128>,
}

fn market(status: MarketStatus) -> MarketConfig {
    MarketConfig {
        market: M,
        base_asset: BASE,
        quote_asset: QUOTE,
        tick_size: 1,
        lot_size: 1,
        maker_fee_bps: -1,
        taker_fee_bps: 4,
        status,
    }
}

impl T {
    fn new() -> Self {
        let mut t = T {
            s: State::new(),
            h: 0,
            nonce: BTreeMap::new(),
            admin: 0,
            deposit: 0,
            supply: BTreeMap::new(),
        };
        let mut g = vec![];
        for i in 0..3u8 {
            g.push(Input::RegisterAccount(RegisterAccount {
                pubkey: [i; 32],
                possession: [0; 64],
            }));
        }
        g.push(t.admin(AdminAction::MarketConfig(market(MarketStatus::Active))));
        for a in 0..3 {
            g.push(t.deposit(a, QUOTE, 1_000_000_000));
            g.push(t.deposit(a, BASE, 1_000_000));
        }
        let out = t.block(g);
        assert!(out.iter().all(|s| *s == Status::Accepted), "{out:?}");
        t
    }

    fn admin(&mut self, action: AdminAction) -> Input {
        self.admin += 1;
        Input::Admin(AdminTx {
            seq: self.admin,
            action,
            sig: [0; 64],
        })
    }

    fn deposit(&mut self, account: u32, asset: u16, amount: u64) -> Input {
        self.deposit += 1;
        *self.supply.entry(asset).or_default() += amount as i128;
        Input::Deposit(Deposit {
            account,
            asset,
            amount,
            deposit_id: self.deposit,
            attestations: vec![],
        })
    }

    fn order(&mut self, account: u32, body: OrderBody) -> Input {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        Input::Order(Order {
            account,
            nonce: *n,
            expiry_height: u32::MAX,
            body,
        })
    }

    fn place(&mut self, account: u32, side: Side, kind: OrderKind, price: u64, qty: u64) -> Input {
        let side_kind = SideKind::new(side, kind, Stp::CancelTaker);
        self.order(
            account,
            OrderBody::Place {
                market: M,
                side_kind,
                price_ticks: price,
                qty_lots: qty,
            },
        )
    }

    fn account_op(&mut self, account: u32, body: AccountOpBody, channel_key: Option<[u8; 32]>) -> Input {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        Input::AccountOp {
            op: AccountOp {
                account,
                nonce: *n,
                body,
                sig: [0; 64],
            },
            channel_key,
        }
    }

    /// Applies a block and returns the per-input statuses.
    fn block(&mut self, inputs: Vec<Input>) -> Vec<Status> {
        self.block_full(inputs)
            .outcomes
            .iter()
            .filter(|o| o.index != BLOCK_LEVEL)
            .map(|o| o.status)
            .collect()
    }

    fn block_full(&mut self, inputs: Vec<Input>) -> BlockOutput {
        self.h += 1;
        let n = inputs.len();
        let out = self
            .s
            .apply(&InputBlock {
                height: self.h,
                time_ns: 0,
                inputs,
            })
            .unwrap();
        assert_eq!(
            out.outcomes.iter().filter(|o| o.index != BLOCK_LEVEL).count(),
            n,
            "one outcome per input"
        );
        self.s.audit(&self.supply);
        out
    }

    fn bal(&self, a: u32, asset: u16) -> (u128, u128) {
        let b = self.s.balance(a, asset);
        (b.free, b.locked)
    }
}

const R: fn(Code) -> Status = Status::Rejected;

#[test]
fn fill_settles_exactly_with_fees() {
    let mut t = T::new();
    let ask = t.place(1, Side::Ask, OrderKind::Limit, 1_000, 100);
    assert_eq!(t.block(vec![ask]), [Status::Accepted]);
    assert_eq!(t.bal(1, BASE), (1_000_000 - 100, 100), "ask locks base");

    let bid = t.place(0, Side::Bid, OrderKind::Ioc, 1_000, 100);
    assert_eq!(t.block(vec![bid]), [Status::Accepted]);
    // Notional 100,000; taker fee ceil(40) = 40; maker rebate floor(10) = 10.
    // The bid locked 100,000 + 40 + 100 slack; it spent 100,040 and got 100 back.
    assert_eq!(t.bal(0, QUOTE), (1_000_000_000 - 100_040, 0));
    assert_eq!(t.bal(0, BASE), (1_000_000 + 100, 0));
    assert_eq!(t.bal(1, QUOTE), (1_000_000_000 + 100_000 + 10, 0));
    assert_eq!(t.bal(1, BASE), (1_000_000 - 100, 0));
    assert_eq!(t.bal(PROTOCOL_ACCOUNT, QUOTE), (30, 0));
    assert_eq!(t.s.resting_orders(), 0);
}

#[test]
fn resting_bid_locks_and_cancel_releases() {
    let mut t = T::new();
    let bid = t.place(0, Side::Bid, OrderKind::Limit, 500, 10);
    let nonce = 1;
    assert_eq!(t.block(vec![bid]), [Status::Accepted]);
    // 5,000 notional + ceil(2) fee + 10 slack.
    assert_eq!(t.bal(0, QUOTE), (1_000_000_000 - 5_012, 5_012));
    let cancel = t.order(
        0,
        OrderBody::Cancel {
            target: OrderId::Nonce(nonce),
        },
    );
    assert_eq!(t.block(vec![cancel]), [Status::Accepted]);
    assert_eq!(t.bal(0, QUOTE), (1_000_000_000, 0));
    let again = t.order(
        0,
        OrderBody::Cancel {
            target: OrderId::Nonce(nonce),
        },
    );
    assert_eq!(t.block(vec![again]), [R(Code::Book)], "already gone");
}

#[test]
fn partial_fill_keeps_the_rest_locked() {
    let mut t = T::new();
    let bid = t.place(0, Side::Bid, OrderKind::Limit, 1_000, 100);
    let ask = t.place(1, Side::Ask, OrderKind::Ioc, 1_000, 40);
    assert_eq!(t.block(vec![bid, ask]), [Status::Accepted, Status::Accepted]);
    // Bid locked 100,000 + 40 + 100 = 100,140. It filled 40 as maker:
    // spent 40,000 quote and got a 4 rebate.
    let (free, locked) = t.bal(0, QUOTE);
    assert_eq!(locked, 100_140 - 40_000);
    assert_eq!(free, 1_000_000_000 - 100_140 + 4);
    // Seller paid a taker fee of 16 from proceeds.
    assert_eq!(t.bal(1, QUOTE), (1_000_000_000 + 40_000 - 16, 0));
    assert_eq!(t.bal(PROTOCOL_ACCOUNT, QUOTE), (12, 0));
    assert_eq!(t.s.resting_orders(), 1);
}

#[test]
fn rejection_codes() {
    let mut t = T::new();
    // Insufficient funds.
    let big = t.place(2, Side::Bid, OrderKind::Limit, 1_000_000, 1_000_000);
    // Unknown market.
    let unknown = t.order(2, OrderBody::CancelAll { market: 9 });
    // Unknown account.
    let ghost = Input::Order(Order {
        account: 77,
        nonce: 1,
        expiry_height: u32::MAX,
        body: OrderBody::CancelAll { market: M },
    });
    // Expired.
    let expired = {
        let n = t.nonce.entry(2).or_insert(0);
        *n += 1;
        Input::Order(Order {
            account: 2,
            nonce: *n,
            expiry_height: 0,
            body: OrderBody::CancelAll { market: M },
        })
    };
    // Replay of an earlier nonce, and nonce zero.
    let replay = Input::Order(Order {
        account: 2,
        nonce: 1,
        expiry_height: u32::MAX,
        body: OrderBody::CancelAll { market: M },
    });
    let zero = Input::Order(Order {
        account: 2,
        nonce: 0,
        expiry_height: u32::MAX,
        body: OrderBody::CancelAll { market: M },
    });
    // Zero quantity: rejected by the book, after the lock check.
    let zero_qty = t.place(2, Side::Ask, OrderKind::Limit, 10, 0);
    // A crypto rejection from pre-validation.
    let sig = Input::Rejected(Code::Sig);
    assert_eq!(
        t.block(vec![big, unknown, ghost, expired, replay, zero, zero_qty, sig]),
        [
            R(Code::Funds),
            R(Code::Context),
            R(Code::Context),
            R(Code::Expired),
            R(Code::Nonce),
            R(Code::Nonce),
            R(Code::Book),
            R(Code::Sig)
        ]
    );
    // Rejected orders consumed their nonces: a rejected order can't be replayed into success.
    assert_eq!(
        t.s.nonce_window(2).unwrap().high,
        4,
        "nonces 1-4 were used by the four account-2 orders that passed the nonce check"
    );
}

#[test]
fn post_only_cross_is_book_rejection_and_releases_lock() {
    let mut t = T::new();
    let ask = t.place(1, Side::Ask, OrderKind::Limit, 100, 5);
    let po = t.place(0, Side::Bid, OrderKind::PostOnly, 100, 5);
    assert_eq!(t.block(vec![ask, po]), [Status::Accepted, R(Code::Book)]);
    assert_eq!(t.bal(0, QUOTE), (1_000_000_000, 0));
}

#[test]
fn market_status_gates_actions() {
    let mut t = T::new();
    let bid = t.place(0, Side::Bid, OrderKind::Limit, 100, 5);
    t.block(vec![bid]);
    let cancel_only = t.admin(AdminAction::MarketConfig(market(MarketStatus::CancelOnly)));
    let place = t.place(0, Side::Bid, OrderKind::Limit, 100, 5);
    let cancel = t.order(
        0,
        OrderBody::Cancel {
            target: OrderId::Nonce(1),
        },
    );
    assert_eq!(
        t.block(vec![cancel_only, place, cancel]),
        [Status::Accepted, R(Code::Context), Status::Accepted]
    );
    let halted = t.admin(AdminAction::MarketConfig(market(MarketStatus::Halted)));
    let cancel_all = t.order(0, OrderBody::CancelAll { market: M });
    assert_eq!(t.block(vec![halted, cancel_all]), [Status::Accepted, R(Code::Context)]);
    // Only status may change after creation.
    let mut fee_change = market(MarketStatus::Active);
    fee_change.taker_fee_bps = 9;
    let bad = t.admin(AdminAction::MarketConfig(fee_change));
    assert_eq!(t.block(vec![bad]), [R(Code::Invalid)]);
    // A rejected admin tx doesn't consume its sequence number.
    let ok = Input::Admin(AdminTx {
        seq: t.admin,
        action: AdminAction::MarketConfig(market(MarketStatus::Active)),
        sig: [0; 64],
    });
    assert_eq!(t.block(vec![ok]), [Status::Accepted]);
}

#[test]
fn deposits_and_withdrawals() {
    let mut t = T::new();
    let replayed = Input::Deposit(Deposit {
        account: 0,
        asset: QUOTE,
        amount: 5,
        deposit_id: 1,
        attestations: vec![],
    });
    let to_ghost = Input::Deposit(Deposit {
        account: 50,
        asset: QUOTE,
        amount: 5,
        deposit_id: 999,
        attestations: vec![],
    });
    let w = t.account_op(
        1,
        AccountOpBody::Withdraw {
            asset: QUOTE,
            amount: 400,
            destination: [9; 32],
        },
        None,
    );
    *t.supply.get_mut(&QUOTE).unwrap() -= 400;
    let too_much = t.account_op(
        1,
        AccountOpBody::Withdraw {
            asset: QUOTE,
            amount: u64::MAX,
            destination: [9; 32],
        },
        None,
    );
    assert_eq!(
        t.block(vec![replayed, to_ghost, w, too_much]),
        [R(Code::Invalid), R(Code::Invalid), Status::Accepted, R(Code::Funds)]
    );
    assert_eq!(t.bal(1, QUOTE), (1_000_000_000 - 400, 0));
}

#[test]
fn order_channel_lifecycle() {
    let mut t = T::new();
    let policy = t.admin(AdminAction::ChannelPolicy(ChannelPolicy {
        max_lifetime_blocks: 1_000,
        idle_timeout_blocks: 100,
        max_per_account: 2,
    }));
    let open = t.account_op(
        0,
        AccountOpBody::OpenChannel {
            ingress_pk: [1; 32],
            expires_at: 500,
        },
        Some([7; 32]),
    );
    let open_no_key = t.account_op(
        0,
        AccountOpBody::OpenChannel {
            ingress_pk: [1; 32],
            expires_at: 500,
        },
        None,
    );
    let out = t.block_full(vec![policy, open, open_no_key]);
    assert_eq!(
        out.outcomes.iter().map(|o| o.status).collect::<Vec<_>>(),
        [Status::Accepted, Status::Accepted, R(Code::Invalid)]
    );
    let ch = match out.outcomes[1].effects[0] {
        Effect::ChannelOpened { channel, .. } => channel,
        e => panic!("{e:?}"),
    };
    let h_open = t.h;
    assert_eq!(t.s.channel_key(ch, h_open), None, "usable from the next block");
    assert_eq!(t.s.channel_key(ch, h_open + 1), Some(([7; 32], 0)));

    let side_kind = SideKind::new(Side::Bid, OrderKind::Limit, Stp::CancelTaker);
    let corder = |seq| Input::ChannelOrder {
        channel: ch,
        seq,
        order: ChannelOrder {
            expiry_height: u32::MAX,
            body: OrderBody::Place {
                market: M,
                side_kind,
                price_ticks: 10,
                qty_lots: 1,
            },
            sig: [0; 64],
        },
    };
    let cancel_it = Input::ChannelOrder {
        channel: ch,
        seq: 3,
        order: ChannelOrder {
            expiry_height: u32::MAX,
            body: OrderBody::Cancel {
                target: OrderId::Channel { channel: ch, seq: 2 },
            },
            sig: [0; 64],
        },
    };
    // Out-of-order sequence numbers are fine; replays aren't; unknown channels aren't.
    let unknown = Input::ChannelOrder {
        channel: 999,
        seq: 1,
        order: ChannelOrder {
            expiry_height: 9,
            body: OrderBody::CancelAll { market: M },
            sig: [0; 64],
        },
    };
    assert_eq!(
        t.block(vec![corder(2), corder(1), corder(2), cancel_it, unknown]),
        [
            Status::Accepted,
            Status::Accepted,
            R(Code::Nonce),
            Status::Accepted,
            R(Code::Channel)
        ]
    );
    assert_eq!(
        t.s.resting_orders(),
        1,
        "seq 1 rests; seq 2 was cancelled by its (channel, seq) ID"
    );

    // Per-account limit, then rotation closes everything.
    let o2 = t.account_op(
        0,
        AccountOpBody::OpenChannel {
            ingress_pk: [2; 32],
            expires_at: 900,
        },
        Some([8; 32]),
    );
    let o3 = t.account_op(
        0,
        AccountOpBody::OpenChannel {
            ingress_pk: [3; 32],
            expires_at: 900,
        },
        Some([9; 32]),
    );
    assert_eq!(t.block(vec![o2, o3]), [Status::Accepted, R(Code::Channel)]);
    assert_eq!(t.s.open_channels(), 2);
    let rot = t.account_op(
        0,
        AccountOpBody::RotateKey {
            new_pubkey: [42; 32],
            possession: [0; 64],
        },
        None,
    );
    assert_eq!(t.block(vec![rot]), [Status::Accepted]);
    assert_eq!(t.s.open_channels(), 0);
    assert_eq!(t.s.account_key(0), Some([42; 32]));
    assert_eq!(t.block(vec![corder(9)]), [R(Code::Channel)], "closed by rotation");
    assert_eq!(t.s.resting_orders(), 1, "resting orders outlive their channel");
}

#[test]
fn channels_expire_and_idle_out() {
    let mut t = T::new();
    let policy = t.admin(AdminAction::ChannelPolicy(ChannelPolicy {
        max_lifetime_blocks: 1_000,
        idle_timeout_blocks: 70,
        max_per_account: 16,
    }));
    t.block(vec![policy]);
    let opened_at = t.h + 1;
    let short = t.account_op(
        1,
        AccountOpBody::OpenChannel {
            ingress_pk: [1; 32],
            expires_at: 40,
        },
        Some([1; 32]),
    );
    // Asks for far more than the policy allows; capped at 1,000 blocks.
    let long = t.account_op(
        2,
        AccountOpBody::OpenChannel {
            ingress_pk: [2; 32],
            expires_at: 1_000_000,
        },
        Some([2; 32]),
    );
    let out = t.block_full(vec![short, long]);
    match out.outcomes[1].effects[0] {
        Effect::ChannelOpened { expires_at, .. } => assert_eq!(expires_at, opened_at + 1_000),
        e => panic!("{e:?}"),
    }
    let mut ended = vec![];
    for _ in 0..200 {
        let out = t.block_full(vec![]);
        for o in out.outcomes.iter().filter(|o| o.index == BLOCK_LEVEL) {
            for e in &o.effects {
                if let Effect::ChannelClosed { end, .. } = e {
                    ended.push((t.h, *end));
                }
            }
        }
    }
    // Expired the block after its expiry height; idled out at the first sweep
    // (every 64 blocks) after 70 blocks unused.
    let first_sweep = (opened_at + 70).div_ceil(IDLE_SWEEP_INTERVAL) * IDLE_SWEEP_INTERVAL;
    assert_eq!(ended, [(41, ChannelEnd::Expired), (first_sweep, ChannelEnd::Idle)]);
    assert_eq!(t.s.open_channels(), 0);
}

#[test]
fn heights_must_be_consecutive() {
    let mut s = State::new();
    assert_eq!(
        s.apply(&InputBlock {
            height: 2,
            time_ns: 0,
            inputs: vec![]
        }),
        Err(ApplyError::WrongHeight { expected: 1, got: 2 })
    );
}
