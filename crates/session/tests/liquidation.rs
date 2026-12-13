//! Liquidation outcomes reach their owners: a scripted perps chain through
//! a real replica, its account events indexed by the node, and real
//! sessions. The liquidated account sees its cancelled order, its closing
//! orders, one wait while the book is empty, being deleveraged and the
//! insurance payout; the ADL counterparty sees being deleveraged; and both
//! see their positions afterwards.
//!
//! Account 0 goes 100 lots long at 1,000 against account 1 with 6,000 of
//! collateral, and rests a bid at 500. Account 2 bids 30 lots at 940. The
//! insurance fund holds 1,000.
//! - **Mark 950:** equity 1,000 against 2,375 of maintenance. The bid is
//!   cancelled; a close of 97 lots, no worse than 940 (the bankruptcy
//!   price), fills 30 into account 2's bid; rechecked, a close of 68 finds
//!   nothing. Still solvent with the book empty, account 0 waits for
//!   liquidity, block after block.
//! - **Mark 900:** equity −2,800, so bankrupt. The book is still empty, so
//!   its 70 lots are deleveraged against account 1's short at 926, where its
//!   equity plus the fund reaches zero, and the fund pays the 980 deficit.

use std::collections::BTreeMap;
use std::sync::Arc;

use adapter::TEST_CHAIN;
use adapter::inputs::TEST_BLINDING_KEY;
use attest::{Measurement, MockQuoter};
use crypto::client::Account;
use crypto::rng::TestRng;
use crypto::sig::Keypair;
use ingress::Pinned;
use session::proto::{Request, Response};
use session::view::NodeView;
use session::{Client, Identity, Policy, Server};
use state::{CancelReason, Deferral, INSURANCE_ACCOUNT, Input};
use td_node::testkit::{Chain, config, keys};
use td_node::{Crypto, Event, Replica};
use types::account::RegisterAccount;
use types::order::{OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, MarketConfig, MarketStatus, OracleConfig,
    OracleUpdate,
};
use types::tx::Tx;

const USDC: u16 = 0;
const PERP: u16 = 0;
const MEASUREMENT: Measurement = Measurement {
    mrtd: [0x4d; 48],
    rtmr: [[0; 48]; 4],
};
const ROOTS: [u8; 32] = [0x60; 32];

fn oracle_key() -> Keypair {
    Keypair::from_seed([0x0c; 32])
}

fn quoter() -> MockQuoter {
    MockQuoter {
        key: Keypair::from_seed([0xa7; 32]),
        measurement: MEASUREMENT,
    }
}

fn genesis() -> Vec<Input> {
    let mut seq = 0;
    let mut admin = |action| {
        seq += 1;
        Input::Admin(AdminTx {
            seq,
            action,
            sig: [0; 64],
        })
    };
    let mut v = vec![
        admin(AdminAction::Collateral(CollateralConfig {
            asset: USDC,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        })),
        admin(AdminAction::PerpMarket {
            config: MarketConfig {
                market: PERP,
                base_asset: 1,
                quote_asset: USDC,
                tick_size: 1,
                lot_size: 1,
                maker_fee_bps: 0,
                taker_fee_bps: 0,
                status: MarketStatus::Active,
            },
            risk: adapter::perp_risk(),
        }),
        // The mark is the latest quote: no basis.
        admin(AdminAction::OracleConfig(OracleConfig {
            ema_blocks: u32::MAX,
            ..adapter::perp_oracle(PERP)
        })),
    ];
    for a in 0..3 {
        v.push(Input::RegisterAccount(RegisterAccount {
            pubkey: adapter::account_keypair(a).public(),
            possession: [0; 64],
        }));
    }
    for (i, (account, amount)) in [(0, 6_000), (1, 1_000_000), (2, 1_000_000), (INSURANCE_ACCOUNT, 1_000)]
        .into_iter()
        .enumerate()
    {
        v.push(Input::Deposit(Deposit {
            account,
            asset: USDC,
            amount,
            deposit_id: i as u64 + 1,
            attestations: vec![],
        }));
    }
    v.push(Input::Oracle(OracleUpdate {
        oracle: 0,
        market: PERP,
        price_ticks: 1_000,
        publish_time_ns: 0,
        sig: [0; 64],
    }));
    v
}

fn quote(price_ticks: u64, publish_time_ns: u64) -> Tx {
    let mut o = OracleUpdate {
        oracle: 0,
        market: PERP,
        price_ticks,
        publish_time_ns,
        sig: [0; 64],
    };
    o.sig = oracle_key().sign(&o.signing_message(&TEST_CHAIN));
    Tx::OracleUpdate(o)
}

struct Traders {
    accounts: Vec<Account>,
    rng: TestRng,
}

impl Traders {
    fn place(&mut self, a: u32, side: Side, kind: OrderKind, price_ticks: u64, qty_lots: u64) -> Tx {
        let epoch = adapter::epoch_secret().public();
        self.accounts[a as usize].order(
            &TEST_CHAIN,
            &epoch,
            u32::MAX,
            OrderBody::Place {
                market: PERP,
                side_kind: SideKind::new(side, kind, Stp::CancelTaker),
                price_ticks,
                qty_lots,
            },
            &mut self.rng,
        )
    }
}

fn activity(c: &mut Client) -> Vec<Event> {
    match c.request(&Request::Activity { after: 0 }).unwrap() {
        Response::Activity { rows, .. } => rows.into_iter().map(|r| r.event).collect(),
        other => panic!("{other:?}"),
    }
}

fn positions(c: &mut Client) -> (Vec<(u16, i64)>, i128) {
    match c.request(&Request::Positions).unwrap() {
        Response::Positions { rows, equity, .. } => (rows.iter().map(|r| (r.market, r.size_lots)).collect(), equity),
        other => panic!("{other:?}"),
    }
}

#[test]
fn liquidation_and_adl_reach_their_owners() {
    let mut t = Traders {
        accounts: (0..3).map(|a| Account::new(a, adapter::account_keypair(a))).collect(),
        rng: TestRng::new(b"liquidation"),
    };
    let mut txs = vec![
        t.place(1, Side::Ask, OrderKind::Limit, 1_000, 100),
        t.place(0, Side::Bid, OrderKind::Ioc, 1_000, 100),
        t.place(0, Side::Bid, OrderKind::Limit, 500, 1),
        t.place(2, Side::Bid, OrderKind::Limit, 940, 30),
        quote(950, 1),
    ];
    // Blocks go by with account 0 waiting for liquidity.
    for _ in 0..3 {
        txs.push(t.place(2, Side::Bid, OrderKind::Limit, 100, 1));
    }
    txs.push(quote(900, 2));
    txs.push(t.place(2, Side::Bid, OrderKind::Limit, 100, 1));
    // One transaction per block.
    let chain = Chain::build(TEST_CHAIN, 4, &txs, 1, 1);
    let crypto = Crypto {
        chain: TEST_CHAIN,
        epochs: BTreeMap::from([(1, adapter::epoch_secret())]),
        pinned: Pinned {
            oracles: vec![oracle_key().public()],
            ..Pinned::default()
        },
        threads: 1,
        custody: None,
    };
    let replica = Replica::genesis(config(TEST_CHAIN, 4, 2), keys(0, TEST_BLINDING_KEY), crypto, genesis());
    let view = Arc::new(NodeView::new(replica, 1_000));
    for fb in &chain.blocks {
        let batches = chain.batches_for(fb);
        view.with_replica(|r| {
            let a = r.apply_block(fb, &batches).unwrap();
            ((), Some(a))
        });
    }

    let identity = Identity::attested(&quoter(), keys(0, TEST_BLINDING_KEY).output, ROOTS, b"registered".to_vec()).unwrap();
    let server = Server::start("127.0.0.1:0", TEST_CHAIN, identity, view.clone()).unwrap();
    let policy = Policy {
        chain: TEST_CHAIN,
        roots: ROOTS,
        attestation: attest::Policy {
            measurements: vec![MEASUREMENT],
            tcb_statuses: vec![],
            mock_attestor: Some(quoter().key.public()),
            ..attest::Policy::default()
        },
        registration: None,
    };
    let connect = |a: u32| Client::connect(server.addr, &policy, a, &adapter::account_keypair(a)).unwrap();

    // The liquidated account.
    let mut c = connect(0);
    let rows: Vec<Event> = activity(&mut c)
        .into_iter()
        .filter(|e| !matches!(e, Event::Order(_)))
        .collect();
    assert_eq!(
        rows[0],
        Event::OrderCancelled {
            market: PERP,
            id: OrderId::Nonce(2),
            qty_lots: 1,
            reason: CancelReason::Liquidation,
        }
    );
    assert_eq!(
        rows[1],
        Event::Liquidation {
            market: PERP,
            seq: 0,
            side: 1,
            qty_lots: 97,
            limit_ticks: 940,
            filled_lots: 30,
            fee: 0,
        }
    );
    // Rechecked, it's still below maintenance: the least that restores it
    // now is 68 lots, and nothing is left to fill them.
    assert_eq!(
        rows[2],
        Event::Liquidation {
            market: PERP,
            seq: 1,
            side: 1,
            qty_lots: 68,
            limit_ticks: 940,
            filled_lots: 0,
            fee: 0,
        }
    );
    assert_eq!(
        rows[3],
        Event::Waiting {
            reason: Deferral::NoLiquidity
        }
    );
    // While it waits, it retries a closing order every block, but the wait
    // itself is recorded once.
    let waits = rows.iter().filter(|e| matches!(e, Event::Waiting { .. })).count();
    let retries = rows
        .iter()
        .filter(|e| matches!(e, Event::Liquidation { filled_lots: 0, .. }))
        .count();
    assert_eq!(waits, 1, "{rows:#?}");
    assert!(retries >= 3, "{rows:#?}");
    let tail = &rows[rows.len() - 2..];
    assert_eq!(tail, [
        Event::Adl {
            market: PERP,
            bankrupt: true,
            side: 1,
            qty_lots: 70,
            price: 926,
        },
        Event::InsurancePayout { amount: 980 },
    ]);
    assert_eq!(positions(&mut c), (vec![], 0));

    // The ADL counterparty: deleveraged, buying back 70 of its 100 short.
    let mut c = connect(1);
    let rows: Vec<Event> = activity(&mut c)
        .into_iter()
        .filter(|e| !matches!(e, Event::Order(_)))
        .collect();
    assert_eq!(rows, [Event::Adl {
        market: PERP,
        bankrupt: false,
        side: 0,
        qty_lots: 70,
        price: 926,
    }]);
    assert_eq!(positions(&mut c).0, [(PERP, -30)]);

    // The maker filled by the closing order sees only its own orders, and
    // its fill.
    let mut c = connect(2);
    assert!(activity(&mut c).iter().all(|e| matches!(e, Event::Order(_))));
    match c.request(&Request::Fills { after: 0 }).unwrap() {
        Response::Fills { fills, .. } => {
            assert_eq!(fills.len(), 1);
            assert!(fills[0].maker && fills[0].qty_lots == 30 && fills[0].price_ticks == 940);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(positions(&mut c).0, [(PERP, 30)]);
}
