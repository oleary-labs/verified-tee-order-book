//! Perps ledger and cross margin (perps plan, chunk P1): hand-checked
//! positions, P&L, margin decisions, debt and collateral.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use merkle::Blinding;
use state::snapshot::{Image, rebuild_state, restore};
use state::*;
use types::account::{AccountOp, AccountOpBody, RegisterAccount, TriggerDirection, TriggerOrder, TwapOrder};
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig, MarketStatus,
    OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const BTC: u16 = 1;
const ETH: u16 = 2;
/// Spot BTC/USDC, which prices BTC collateral.
const SPOT: u16 = 0;
/// ETH perp, no fees.
const PERP: u16 = 1;
/// ETH perp with a maker rebate and a taker fee.
const FEES: u16 = 2;

const R: fn(Code) -> Status = Status::Rejected;
const OK: Status = Status::Accepted;

fn spot() -> MarketConfig {
    MarketConfig {
        market: SPOT,
        base_asset: BTC,
        quote_asset: USDC,
        tick_size: 1,
        lot_size: 1,
        maker_fee_bps: 0,
        taker_fee_bps: 0,
        status: MarketStatus::Active,
    }
}

fn perp(market: u16, maker_fee_bps: i16, taker_fee_bps: u16) -> MarketConfig {
    MarketConfig {
        market,
        base_asset: ETH,
        quote_asset: USDC,
        tick_size: 1,
        lot_size: 1,
        maker_fee_bps,
        taker_fee_bps,
        status: MarketStatus::Active,
    }
}

/// 10% initial and 5% maintenance up to 100,000 notional, then 20% and 10%
/// up to 1,000,000.
fn risk() -> PerpRisk {
    PerpRisk {
        tiers: vec![
            RiskTier {
                notional_ceiling: 100_000,
                initial_bps: 1_000,
                maintenance_bps: 500,
            },
            RiskTier {
                notional_ceiling: 1_000_000,
                initial_bps: 2_000,
                maintenance_bps: 1_000,
            },
        ],
        liquidation_fee_bps: 100,
    }
}

struct T {
    s: State,
    h: u64,
    nonce: BTreeMap<u32, u64>,
    admin: u64,
    deposit: u64,
    supply: BTreeMap<u16, i128>,
    committer: Committer,
    image: Image,
    /// Every block, its output and the state root after it.
    log: Vec<(InputBlock, BlockOutput, [u8; 32])>,
}

fn blinding() -> Blinding {
    Blinding::new([7; 32])
}

impl T {
    /// Accounts 0 and 1 hold 10,000 USDC; account 2 holds 100 BTC (worth
    /// 9,000 as collateral at 100 with a 10% haircut). ETH marks at 1,000.
    fn empty() -> Self {
        T {
            s: State::new(),
            h: 0,
            nonce: BTreeMap::new(),
            admin: 0,
            deposit: 0,
            supply: BTreeMap::new(),
            committer: Committer::new(blinding()),
            image: Image::new(),
            log: Vec::new(),
        }
    }

    fn new() -> Self {
        let mut t = T::empty();
        let mut g = vec![];
        for i in 0..3u8 {
            g.push(Input::RegisterAccount(RegisterAccount {
                pubkey: [i; 32],
                possession: [0; 64],
            }));
        }
        g.push(t.admin(AdminAction::Collateral(CollateralConfig {
            asset: USDC,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        })));
        g.push(t.admin(AdminAction::MarketConfig(spot())));
        g.push(t.admin(AdminAction::Collateral(CollateralConfig {
            asset: BTC,
            haircut_bps: 1_000,
            price: CollateralPrice::Market(SPOT),
        })));
        g.push(t.admin(AdminAction::PerpMarket {
            config: perp(PERP, 0, 0),
            risk: risk(),
        }));
        g.push(t.admin(AdminAction::PerpMarket {
            config: perp(FEES, -1, 4),
            risk: risk(),
        }));
        for m in [PERP, FEES] {
            g.push(t.admin(AdminAction::OracleConfig(one_source(m))));
        }
        g.push(oracle(SPOT, 100));
        g.push(oracle(PERP, 1_000));
        g.push(oracle(FEES, 1_000));
        g.push(t.deposit(0, USDC, 10_000));
        g.push(t.deposit(1, USDC, 10_000));
        g.push(t.deposit(2, BTC, 100));
        let out = t.block(g);
        assert!(out.iter().all(|s| *s == OK), "{out:?}");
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

    fn op(&mut self, account: u32, body: AccountOpBody) -> Input {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        Input::AccountOp {
            op: AccountOp {
                account,
                nonce: *n,
                body,
                sig: [0; 64],
            },
            channel_key: None,
        }
    }

    /// The nonce the account's next order or operation will use.
    fn next_nonce(&self, account: u32) -> u64 {
        self.nonce.get(&account).copied().unwrap_or(0) + 1
    }

    fn withdraw(&mut self, account: u32, asset: u16, amount: u64) -> Input {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        Input::AccountOp {
            op: AccountOp {
                account,
                nonce: *n,
                body: AccountOpBody::Withdraw {
                    asset,
                    amount,
                    destination: [0; 32],
                },
                sig: [0; 64],
            },
            channel_key: None,
        }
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

    fn place(&mut self, account: u32, market: u16, side: Side, kind: OrderKind, price: u64, qty: u64) -> Input {
        self.order(
            account,
            OrderBody::Place {
                market,
                side_kind: SideKind::new(side, kind, Stp::CancelTaker),
                price_ticks: price,
                qty_lots: qty,
            },
        )
    }

    /// Applies a block, audits, and returns the per-input statuses.
    fn block(&mut self, inputs: Vec<Input>) -> Vec<Status> {
        self.h += 1;
        // One second of BFT time per block.
        let block = InputBlock {
            height: self.h,
            time_ns: self.h * 1_000_000_000,
            inputs,
        };
        let out = self.s.apply(&block).unwrap();
        let root = self.committer.commit(self.h, &out.changes).state_root;
        self.image.apply(self.h, &out.changes);
        self.log.push((block, out.clone(), root));
        // Withdrawals leave the supply.
        for o in &out.outcomes {
            for e in &o.effects {
                if let Effect::Withdrawn { asset, amount, .. } = e {
                    *self.supply.get_mut(asset).unwrap() -= *amount as i128;
                }
            }
        }
        self.s.audit(&self.supply);
        out.outcomes
            .iter()
            .filter(|o| o.index != BLOCK_LEVEL)
            .map(|o| o.status)
            .collect()
    }

    fn usdc(&self, a: u32) -> u128 {
        self.s.balance(a, USDC).free
    }

    /// The last block's block-level effects: its liquidation pass.
    fn liquidation(&self) -> Vec<Effect> {
        let (_, out, _) = self.log.last().unwrap();
        out.outcomes
            .iter()
            .filter(|o| o.index == BLOCK_LEVEL)
            .flat_map(|o| o.effects.clone())
            .collect()
    }

    /// Replays the whole log, restoring from a snapshot image at every
    /// height and replaying the rest from there: the same outputs and roots.
    fn check_replay(&self) {
        let mut original = State::new();
        let mut committer: Committer = Committer::new(blinding());
        let mut image = Image::new();
        for (i, (block, out, root)) in self.log.iter().enumerate() {
            assert_eq!(&original.apply(block).unwrap(), out);
            assert_eq!(committer.commit(block.height, &out.changes).state_root, *root);
            image.apply(block.height, &out.changes);
            let r = restore(blinding(), &image.to_state_image(), root, 2).unwrap();
            let (mut state, mut c) = (r.state, r.committer);
            for (block, out, root) in &self.log[i + 1..] {
                let got = state.apply(block).unwrap();
                assert_eq!(&got, out, "height {}", block.height);
                assert_eq!(c.commit(block.height, &got.changes).state_root, *root);
            }
            state.audit(&self.supply);
        }
    }
}

/// One source, no staleness, no clamp, and an EMA too slow to move: the
/// mark is the latest quote, from the end of the block that carries it.
fn one_source(market: u16) -> OracleConfig {
    OracleConfig {
        market,
        sources: vec![0],
        min_sources: 1,
        max_age_ns: u64::MAX / 4,
        max_lag_ns: u64::MAX / 4,
        future_tolerance_ns: u64::MAX / 4,
        max_move_bps: 0,
        ema_blocks: u32::MAX,
    }
}

/// Each quote is newer than the last, as a source's must be.
static QUOTE_TIME: AtomicU64 = AtomicU64::new(1);

fn oracle(market: u16, price_ticks: u64) -> Input {
    Input::Oracle(OracleUpdate {
        oracle: 0,
        market,
        price_ticks,
        publish_time_ns: QUOTE_TIME.fetch_add(1, Ordering::Relaxed),
        sig: [0; 64],
    })
}

#[test]
fn open_mark_and_close_realizes_pnl() {
    let mut t = T::new();
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 10);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 10);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    assert_eq!(t.s.position(0, PERP), (10, 10_000));
    assert_eq!(t.s.position(1, PERP), (-10, -10_000));
    assert_eq!(t.s.open_interest(PERP), Some(10));
    // No money moves on opening.
    assert_eq!((t.usdc(0), t.usdc(1)), (10_000, 10_000));

    assert_eq!(t.block(vec![oracle(PERP, 1_100)]), [OK]);
    let m = t.s.margin(0);
    assert_eq!(m.equity, 11_000);
    assert_eq!((m.initial, m.maintenance), (1_100, 550));
    assert_eq!(t.s.margin(1).equity, 9_000);

    let ask = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_100, 10);
    let bid = t.place(1, PERP, Side::Bid, OrderKind::Ioc, 1_100, 10);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    assert_eq!(t.s.position(0, PERP), (0, 0));
    assert_eq!(t.s.open_interest(PERP), Some(0));
    assert_eq!((t.usdc(0), t.usdc(1)), (11_000, 9_000));
    assert_eq!(
        t.s.margin(0),
        Margin {
            equity: 11_000,
            initial: 0,
            maintenance: 0
        }
    );
}

#[test]
fn initial_margin_counts_resting_orders_on_the_worse_side() {
    let mut t = T::new();
    // 100 lots at mark 1,000 is 100,000 notional: exactly 10,000 initial.
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 100);
    assert_eq!(t.block(vec![b]), [OK]);
    assert_eq!(t.s.margin(0).initial, 10_000);
    // One more lot crosses into the 20% bracket.
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 1);
    assert_eq!(t.block(vec![b]), [R(Code::Funds)]);
    // Asks up to the bids' size don't add to the worse side.
    let a = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_200, 100);
    assert_eq!(t.block(vec![a]), [OK]);
    let a = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_200, 1);
    assert_eq!(t.block(vec![a]), [R(Code::Funds)]);
    // Cancel-all frees it all.
    let c = t.order(0, OrderBody::CancelAll { market: PERP });
    assert_eq!(t.block(vec![c]), [OK]);
    assert_eq!(t.s.margin(0).initial, 0);
}

#[test]
fn orders_stay_within_the_last_bracket() {
    let mut t = T::new();
    let d = t.deposit(0, USDC, 1_000_000_000);
    assert_eq!(t.block(vec![d]), [OK]);
    // 1,000 lots at 1,000 is the last ceiling; 1,001 is past it.
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 1_001);
    assert_eq!(t.block(vec![b]), [R(Code::Funds)]);
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 1_000);
    assert_eq!(t.block(vec![b]), [OK]);
}

#[test]
fn an_account_below_initial_margin_can_still_reduce() {
    let mut t = T::new();
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 90);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 90);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    // Mark falls 5%: account 0's equity is 5,500 against 8,550 initial.
    assert_eq!(t.block(vec![oracle(PERP, 950)]), [OK]);
    assert!(!t.s.margin(0).meets_initial());
    let more = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 1);
    let less = t.place(0, PERP, Side::Ask, OrderKind::Limit, 960, 30);
    assert_eq!(t.block(vec![more, less]), [R(Code::Funds), OK]);
    // Flipping short adds to the worse side, so it's checked.
    let flip = t.place(0, PERP, Side::Ask, OrderKind::Limit, 960, 200);
    assert_eq!(t.block(vec![flip]), [R(Code::Funds)]);
}

#[test]
fn losses_past_the_settlement_balance_become_debt_backed_by_collateral() {
    let mut t = T::new();
    // Account 2 holds only BTC: 9,000 of collateral. Short 50 at 1,000.
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Limit, 1_000, 50);
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Ioc, 1_000, 50);
    assert_eq!(t.block(vec![bid, ask]), [OK, OK]);
    assert_eq!(t.s.margin(2).initial, 5_000);

    assert_eq!(t.block(vec![oracle(PERP, 1_100)]), [OK]);
    let ask = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_100, 50);
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Ioc, 1_100, 50);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    // Account 2 lost 5,000 with no USDC: it owes it.
    assert_eq!(t.s.cash(2), -5_000);
    assert_eq!(t.usdc(0), 15_000);
    assert_eq!(t.s.margin(2).equity, 4_000);

    // BTC backs the debt: 50 BTC would leave −500 of equity, 40 leaves 400.
    let w = t.withdraw(2, BTC, 50);
    assert_eq!(t.block(vec![w]), [R(Code::Funds)]);
    let w = t.withdraw(2, BTC, 40);
    assert_eq!(t.block(vec![w]), [OK]);
    assert_eq!(t.s.margin(2).equity, 400);

    // Opening 10 short at 1,100 needs 1,100 of initial margin.
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Limit, 1_100, 10);
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Ioc, 1_100, 10);
    assert_eq!(t.block(vec![bid, ask]), [OK, R(Code::Funds)]);
    // With 20 more BTC (1,800 of collateral) it can. A gain then pays the
    // debt down before any USDC is credited.
    let d = t.deposit(2, BTC, 20);
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Ioc, 1_100, 10);
    assert_eq!(t.block(vec![d, ask]), [OK, OK]);
    assert_eq!(t.block(vec![oracle(PERP, 1_000)]), [OK]);
    let ask = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_000, 10);
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Ioc, 1_000, 10);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    assert_eq!(t.s.cash(2), -4_000);
    assert_eq!(t.usdc(2), 0);
}

/// The settlement doc's example: winners can't withdraw more USDC than the
/// vault holds while a loser's debt in it is backed only by BTC.
#[test]
fn withdrawals_never_take_more_of_a_token_than_the_vault_holds() {
    let mut t = T::new();
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Limit, 1_000, 50);
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Ioc, 1_000, 50);
    assert_eq!(t.block(vec![bid, ask, oracle(PERP, 1_100)]), [OK, OK, OK]);
    let ask = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_100, 50);
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Ioc, 1_100, 50);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    // The vault holds 20,000 USDC; accounts 0 and 1 hold 25,000 between
    // them, and account 2 owes the other 5,000 against its BTC.
    assert_eq!((t.usdc(0), t.usdc(1), t.s.cash(2)), (15_000, 10_000, -5_000));
    let w1 = t.withdraw(1, USDC, 10_000);
    let w0 = t.withdraw(0, USDC, 15_000);
    let w0_part = t.withdraw(0, USDC, 10_000);
    assert_eq!(t.block(vec![w1, w0, w0_part]), [OK, R(Code::Vault), OK]);
    // Account 0's last 5,000 waits until USDC comes back in.
    let w0 = t.withdraw(0, USDC, 5_000);
    assert_eq!(t.block(vec![w0]), [R(Code::Vault)]);
    let d = t.deposit(2, USDC, 5_000);
    let w0 = t.withdraw(0, USDC, 5_000);
    assert_eq!(t.block(vec![d, w0]), [OK, OK]);
}

#[test]
fn fees_come_out_of_perps_cash() {
    let mut t = T::new();
    let ask = t.place(1, FEES, Side::Ask, OrderKind::Limit, 1_000, 10);
    let bid = t.place(0, FEES, Side::Bid, OrderKind::Ioc, 1_000, 10);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    // Notional 10,000: taker fee ceil(4) = 4, maker rebate floor(1) = 1.
    assert_eq!((t.usdc(0), t.usdc(1)), (9_996, 10_001));
    assert_eq!(t.s.balance(PROTOCOL_ACCOUNT, USDC).free, 3);
}

#[test]
fn spot_locks_of_collateral_respect_perps_margin() {
    let mut t = T::new();
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 100);
    assert_eq!(t.block(vec![b]), [OK]);
    // All 10,000 USDC backs the perp bid; a spot bid can't lock any of it.
    let spot = t.place(0, SPOT, Side::Bid, OrderKind::Limit, 50, 1);
    assert_eq!(t.block(vec![spot]), [R(Code::Funds)]);
    let c = t.order(
        0,
        OrderBody::Cancel {
            target: OrderId::Nonce(1),
        },
    );
    let spot = t.place(0, SPOT, Side::Bid, OrderKind::Limit, 50, 1);
    assert_eq!(t.block(vec![c, spot]), [OK, OK]);
}

#[test]
fn perp_orders_need_a_mark_and_sane_prices() {
    let mut t = T::new();
    let new = t.admin(AdminAction::PerpMarket {
        config: perp(7, 0, 0),
        risk: risk(),
    });
    assert_eq!(t.block(vec![new]), [OK]);
    // A perp market without an oracle config can't be priced or traded.
    let b = t.place(0, 7, Side::Bid, OrderKind::Limit, 900, 1);
    assert_eq!(t.block(vec![b, oracle(7, 100)]), [R(Code::Context), R(Code::Context)]);
    // Configured but not yet quoted: still no mark.
    let c = t.admin(AdminAction::OracleConfig(one_source(7)));
    let b = t.place(0, 7, Side::Bid, OrderKind::Limit, 900, 1);
    assert_eq!(t.block(vec![c, b]), [OK, R(Code::Context)]);
    assert_eq!(
        t.block(vec![oracle(7, 0), oracle(7, MAX_PERP_PRICE_TICKS + 1)]),
        [R(Code::Invalid), R(Code::Invalid)]
    );
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, MAX_PERP_PRICE_TICKS + 1, 1);
    assert_eq!(t.block(vec![b]), [R(Code::Book)]);
}

#[test]
fn perps_admin_rules() {
    let mut fresh = T::empty();
    // No perp market or priced collateral before the settlement asset.
    let p = fresh.admin(AdminAction::PerpMarket {
        config: perp(PERP, 0, 0),
        risk: risk(),
    });
    assert_eq!(fresh.block(vec![p]), [R(Code::Invalid)]);

    let mut t = T::new();
    let cases = [
        // The settlement asset is set once.
        AdminAction::Collateral(CollateralConfig {
            asset: ETH,
            haircut_bps: 0,
            price: CollateralPrice::Settlement,
        }),
        // The settlement asset has no haircut.
        AdminAction::Collateral(CollateralConfig {
            asset: USDC,
            haircut_bps: 1,
            price: CollateralPrice::Settlement,
        }),
        // Priced by a market that doesn't quote it in the settlement asset.
        AdminAction::Collateral(CollateralConfig {
            asset: ETH,
            haircut_bps: 1_000,
            price: CollateralPrice::Market(SPOT),
        }),
        // Priced by a perp market.
        AdminAction::Collateral(CollateralConfig {
            asset: ETH,
            haircut_bps: 1_000,
            price: CollateralPrice::Market(PERP),
        }),
        // A perp market must settle in the settlement asset.
        AdminAction::PerpMarket {
            config: MarketConfig {
                quote_asset: BTC,
                ..perp(9, 0, 0)
            },
            risk: risk(),
        },
        // Perp markets are created once.
        AdminAction::PerpMarket {
            config: perp(PERP, 0, 0),
            risk: risk(),
        },
        // Tiers must rise.
        AdminAction::PerpMarket {
            config: perp(9, 0, 0),
            risk: PerpRisk {
                tiers: vec![risk().tiers[1], risk().tiers[0]],
                liquidation_fee_bps: 100,
            },
        },
    ];
    for action in cases {
        let a = t.admin(action.clone());
        assert_eq!(t.block(vec![a]), [R(Code::Invalid)], "{action:?}");
        t.admin -= 1;
    }
    // A haircut may change; the price source may not.
    let ok = t.admin(AdminAction::Collateral(CollateralConfig {
        asset: BTC,
        haircut_bps: 2_000,
        price: CollateralPrice::Market(SPOT),
    }));
    assert_eq!(t.block(vec![ok]), [OK]);
    assert_eq!(t.s.margin(2).equity, 8_000);
    // A perp market's status can change like any other's.
    let halt = t.admin(AdminAction::MarketConfig(MarketConfig {
        status: MarketStatus::CancelOnly,
        ..perp(PERP, 0, 0)
    }));
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 1);
    assert_eq!(t.block(vec![halt, b]), [OK, R(Code::Context)]);
}

/// Positions, debt, resting perp orders and collateral, restored from the
/// image at every height: the restored replica must produce the same
/// outputs and roots for every later block.
#[test]
fn restored_perps_state_replays_identically() {
    let mut t = T::new();
    let resting = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 20);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Limit, 1_000, 50);
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Ioc, 1_000, 50);
    let maker = t.place(1, FEES, Side::Ask, OrderKind::Limit, 1_010, 5);
    assert_eq!(t.block(vec![resting, bid, ask, maker]), [OK; 4]);
    assert_eq!(t.block(vec![oracle(PERP, 1_100), oracle(SPOT, 90)]), [OK, OK]);
    let ask = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_100, 30);
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Ioc, 1_100, 30);
    let taker = t.place(0, FEES, Side::Bid, OrderKind::Ioc, 1_010, 5);
    assert_eq!(t.block(vec![ask, bid, taker]), [OK; 3]);
    assert!(t.s.cash(2) < 0, "account 2 is in debt");
    let w = t.withdraw(2, BTC, 10);
    let c = t.order(0, OrderBody::CancelAll { market: PERP });
    assert_eq!(t.block(vec![w, c, oracle(PERP, 1_050)]), [OK; 3]);
    t.check_replay();
}

/// Cross-checks the root can't make: a restored image must describe a
/// state `apply` could have produced.
#[test]
fn inconsistent_perps_images_are_refused() {
    let mut t = T::new();
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Limit, 1_000, 50);
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Ioc, 1_000, 50);
    assert_eq!(t.block(vec![bid, ask]), [OK, OK]);
    let good = t.image.to_state_image();
    assert!(rebuild_state(&good).is_ok());
    let ns = |n: merkle::Namespace| n as u8;
    let tamper = |f: &dyn Fn(&mut state::snapshot::ImageLeaf) -> bool| {
        let mut img = good.clone();
        assert!(img.leaves.iter_mut().any(f), "nothing tampered");
        rebuild_state(&img).is_err()
    };
    // Account 0's long grows by one lot: open interest no longer matches.
    assert!(tamper(&|l| {
        if l.ns == ns(merkle::Namespace::Position) && l.id == borsh::to_vec(&(0u32, PERP)).unwrap() {
            l.value = borsh::to_vec(&(51i64, 51_000i128)).unwrap();
            return true;
        }
        false
    }));
    // A position in the spot market.
    assert!(tamper(&|l| {
        if l.ns == ns(merkle::Namespace::Position) {
            l.id = borsh::to_vec(&(0u32, SPOT)).unwrap();
            return true;
        }
        false
    }));
    // A second settlement asset.
    assert!(tamper(&|l| {
        if l.ns == ns(merkle::Namespace::Collateral) && l.id == borsh::to_vec(&BTC).unwrap() {
            l.value = borsh::to_vec(&(0u16, CollateralPrice::Settlement)).unwrap();
            return true;
        }
        false
    }));
}

/// Quotes in a block move the mark only at its end: every order in the
/// block is checked against the mark the previous block set.
#[test]
fn quotes_take_effect_at_the_end_of_the_block() {
    let mut t = T::new();
    // 100 lots at mark 1,000 is exactly account 0's 10,000 of initial margin.
    let up = oracle(PERP, 1_001);
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 100);
    assert_eq!(t.block(vec![up, b]), [OK, OK]);
    assert_eq!(t.s.mark(PERP), Some(1_001));
    // At 1,001 the same order no longer fits.
    let c = t.order(0, OrderBody::CancelAll { market: PERP });
    let b = t.place(0, PERP, Side::Bid, OrderKind::Limit, 900, 100);
    assert_eq!(t.block(vec![c, b]), [OK, R(Code::Funds)]);
}

/// A market whose sources go quiet is stale: orders that add exposure are
/// refused, while reducing and cancelling still work.
#[test]
fn a_stale_market_only_allows_reducing() {
    let mut t = T::new();
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 10);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 10);
    let quiet = t.admin(AdminAction::OracleConfig(OracleConfig {
        max_age_ns: 1,
        ..one_source(PERP)
    }));
    assert_eq!(t.block(vec![ask, bid, quiet]), [OK, OK, OK]);
    assert!(t.s.is_stale(PERP));
    assert_eq!(t.s.mark(PERP), Some(1_000), "the last mark holds");
    let more = t.place(0, PERP, Side::Bid, OrderKind::Limit, 990, 1);
    let less = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_010, 4);
    assert_eq!(t.block(vec![more, less]), [R(Code::Context), OK]);
}

// Liquidation (perps plan, chunk P3).

const LIQ0: OrderKey = OrderKey {
    account: 0,
    id: OrderId::Liquidation { seq: 0 },
};

/// Account 0 goes long 90 lots at 1,000 against account 1, with 10,000 of
/// USDC: 9,000 of initial margin. At a mark of 900 its equity is 1,000
/// against 4,050 of maintenance.
fn long_90(t: &mut T) {
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 90);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 90);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
}

/// The basic case: orders cancelled, then the least that restores
/// maintenance closed into the book, no worse than the bankruptcy price,
/// and the fee to the insurance fund.
#[test]
fn a_liquidation_closes_just_enough_at_no_worse_than_bankruptcy() {
    let mut t = T::new();
    let resting = t.place(0, PERP, Side::Bid, OrderKind::Limit, 500, 1);
    assert_eq!(t.block(vec![resting]), [OK]);
    long_90(&mut t);
    // Account 2 bids at 900 for 85 lots, then the mark drops to 900.
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Limit, 900, 85);
    assert_eq!(t.block(vec![bid, oracle(PERP, 900)]), [OK, OK]);
    // Budget: 1,000 of equity. Keeping n of notional needs 5% of n, and
    // closing the rest costs the 1% fee: 5%·n + 1%·(81,000 − n) ≤ 1,000
    // gives n ≤ 4,750, so 5 lots stay and 85 close. The bankruptcy price
    // for 85 lots is 900 − 1,000 / 85 = 888.2, so no lower than 889.
    let maker = OrderKey {
        account: 2,
        id: OrderId::Nonce(1),
    };
    assert_eq!(
        t.liquidation(),
        vec![
            Effect::Cancelled {
                market: PERP,
                order: OrderKey {
                    account: 0,
                    id: OrderId::Nonce(1)
                },
                qty_lots: 1,
                reason: CancelReason::Liquidation,
            },
            Effect::Fill {
                market: PERP,
                maker,
                taker: LIQ0,
                taker_side: 1,
                price_ticks: 900,
                qty_lots: 85,
                quote_amount: 76_500,
                maker_fee: 0,
                taker_fee: 0,
            },
            Effect::Position {
                market: PERP,
                account: 0,
                size: 5,
                realized: -8_500,
            },
            Effect::Position {
                market: PERP,
                account: 2,
                size: 85,
                realized: 0,
            },
            Effect::Liquidation {
                market: PERP,
                account: 0,
                seq: 0,
                side: 1,
                qty_lots: 85,
                limit_ticks: 889,
                filled_lots: 85,
                fee: 765,
            },
        ]
    );
    // 10,000 − 8,500 realized − 765 fee. Equity 235 against 225 of maintenance.
    assert_eq!(t.s.position(0, PERP), (5, 5_000));
    assert_eq!(t.usdc(0), 735);
    assert_eq!(t.s.insurance_fund(), 765);
    assert_eq!(
        t.s.margin(0),
        Margin {
            equity: 235,
            initial: 450,
            maintenance: 225
        }
    );
    // Healthy now: the next block leaves it alone.
    assert_eq!(t.block(vec![]), []);
    assert_eq!(t.liquidation(), vec![]);
    t.check_replay();
}

/// The makers a liquidation fills against are rechecked in the same block.
/// One that bought far above the mark is now below maintenance, and is
/// liquidated in turn.
#[test]
fn liquidation_runs_to_a_fixed_point() {
    let mut t = T::new();
    long_90(&mut t);
    // Account 2 (9,000 of BTC collateral) bids 990 for 85; account 1 bids 900.
    let high = t.place(2, PERP, Side::Bid, OrderKind::Limit, 990, 85);
    let low = t.place(1, PERP, Side::Bid, OrderKind::Limit, 900, 100);
    assert_eq!(t.block(vec![high, low, oracle(PERP, 900)]), [OK, OK, OK]);
    let fx = t.liquidation();
    let closes: Vec<_> = fx
        .iter()
        .filter(|e| matches!(e, Effect::Liquidation { .. }))
        .copied()
        .collect();
    // Account 0 sells 85 to account 2 at 990. Account 2 is then long 85 at
    // 990: equity 9,000 − 85 × 90 = 1,350 against 3,825. It keeps 16 lots
    // (5%·n + 1%·(76,500 − n) ≤ 1,350 gives n ≤ 14,625) and sells 69 to
    // account 1 at 900, its bankruptcy price 900 − 1,350 / 69 = 880.4.
    assert_eq!(
        closes,
        vec![
            Effect::Liquidation {
                market: PERP,
                account: 0,
                seq: 0,
                side: 1,
                qty_lots: 85,
                limit_ticks: 889,
                filled_lots: 85,
                fee: 842,
            },
            Effect::Liquidation {
                market: PERP,
                account: 2,
                seq: 1,
                side: 1,
                qty_lots: 69,
                limit_ticks: 881,
                filled_lots: 69,
                fee: 621,
            },
        ]
    );
    assert_eq!(t.s.position(2, PERP), (16, 15_840));
    // Account 2 has no USDC: its loss and fee are a debt against its BTC.
    assert_eq!(t.s.cash(2), -6_210 - 621);
    assert_eq!(t.s.margin(2).equity, 729);
    assert!(t.s.margin(2).meets_maintenance());
    assert_eq!(t.s.insurance_fund(), 842 + 621);
    t.check_replay();
}

/// An account waits while the book can't fill within its bankruptcy price,
/// and while its market is stale; then it's liquidated.
#[test]
fn liquidation_waits_for_liquidity_and_a_fresh_mark() {
    let mut t = T::new();
    long_90(&mut t);
    // No bids: nothing could fill a closing order, so none is placed.
    assert_eq!(t.block(vec![oracle(PERP, 900)]), [OK]);
    assert_eq!(
        t.liquidation(),
        vec![Effect::LiquidationDeferred {
            account: 0,
            reason: Deferral::NoLiquidity,
        },]
    );
    // A bid arrives in the same block as the market goes stale.
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Limit, 900, 85);
    let quiet = t.admin(AdminAction::OracleConfig(OracleConfig {
        max_age_ns: 1,
        ..one_source(PERP)
    }));
    assert_eq!(t.block(vec![bid, quiet]), [OK, OK]);
    assert!(t.s.is_stale(PERP));
    assert_eq!(
        t.liquidation(),
        vec![Effect::LiquidationDeferred {
            account: 0,
            reason: Deferral::Stale,
        }]
    );
    assert_eq!(t.s.position(0, PERP), (90, 90_000));
    // Fresh again: liquidated as in the basic case.
    let fresh = t.admin(AdminAction::OracleConfig(one_source(PERP)));
    assert_eq!(t.block(vec![fresh, oracle(PERP, 900)]), [OK, OK]);
    assert_eq!(t.s.position(0, PERP), (5, 5_000));
    assert_eq!(t.s.insurance_fund(), 765);
    t.check_replay();
}

/// Worst shortfall ratio first, and the block's cap defers the rest.
#[test]
fn liquidations_go_worst_first_up_to_the_cap() {
    let mut t = T::new();
    let reg = Input::RegisterAccount(RegisterAccount {
        pubkey: [3; 32],
        possession: [0; 64],
    });
    let d3 = t.deposit(3, USDC, 10_000);
    let d1 = t.deposit(1, USDC, 20_000);
    let cap = t.admin(AdminAction::LiquidationCap(1));
    assert_eq!(t.block(vec![reg, d3, d1, cap]), [OK; 4]);
    assert_eq!(t.s.liquidation_cap(), 1);
    // Accounts 0 and 3 go long 90 and 95 against account 1.
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 185);
    let b0 = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 90);
    let b3 = t.place(3, PERP, Side::Bid, OrderKind::Ioc, 1_000, 95);
    assert_eq!(t.block(vec![ask, b0, b3]), [OK, OK, OK]);
    // At 900, account 0 has 1,000 against 4,050 (a 75% shortfall) and
    // account 3 has 500 against 4,275 (88%): account 3 goes first, takes
    // the block's one order (into account 2's one-lot bid), and account 0
    // waits.
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Limit, 999, 1);
    assert_eq!(t.block(vec![bid, oracle(PERP, 900)]), [OK, OK]);
    let fx = t.liquidation();
    let n = fx.len();
    assert!(
        matches!(
            fx[n - 3],
            Effect::Liquidation {
                account: 3,
                filled_lots: 1,
                ..
            }
        ),
        "{fx:?}"
    );
    assert_eq!(
        &fx[n - 2..],
        [
            Effect::LiquidationDeferred {
                account: 3,
                reason: Deferral::NoLiquidity,
            },
            Effect::LiquidationDeferred {
                account: 0,
                reason: Deferral::Cap,
            },
        ]
    );
    // The cap is committed state: a restored replica defers the same way.
    t.check_replay();
}

/// A bankrupt account (here at −800 after a gap to 880) may fill past its
/// own bankruptcy price by as much as the insurance fund holds; the fund
/// then pays the deficit.
#[test]
fn the_insurance_fund_backs_a_bankrupt_close() {
    let mut t = T::new();
    let seed = t.deposit(INSURANCE_ACCOUNT, USDC, 5_000);
    assert_eq!(t.block(vec![seed]), [OK]);
    assert_eq!(t.s.insurance_fund(), 5_000);
    long_90(&mut t);
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Limit, 870, 90);
    assert_eq!(t.block(vec![bid, oracle(PERP, 880)]), [OK, OK]);
    // Equity −800 plus the fund's 5,000: the whole position may sell down
    // to (90 × 880 − 4,200) / 90 = 833.3, so 834. It sells at 870.
    let fx = t.liquidation();
    assert_eq!(
        &fx[3..],
        [
            Effect::Liquidation {
                market: PERP,
                account: 0,
                seq: 0,
                side: 1,
                qty_lots: 90,
                limit_ticks: 834,
                filled_lots: 90,
                fee: 0,
            },
            Effect::InsurancePayout {
                account: 0,
                amount: 1_700,
            },
        ]
    );
    // 10,000 − 11,700 realized: the fund pays the 1,700 the account owes.
    assert_eq!((t.s.position(0, PERP), t.usdc(0), t.s.cash(0)), ((0, 0), 0, 0));
    assert_eq!(t.s.insurance_fund(), 3_300);
    t.check_replay();
}

/// With no bids and too little in the fund, the position is deleveraged
/// against the opposing holder, past the mark by what the fund can't cover.
#[test]
fn adl_closes_what_the_book_and_fund_cannot() {
    let mut t = T::new();
    let seed = t.deposit(INSURANCE_ACCOUNT, USDC, 500);
    assert_eq!(t.block(vec![seed]), [OK]);
    long_90(&mut t);
    assert_eq!(t.block(vec![oracle(PERP, 880)]), [OK]);
    // Equity −800, fund 500: a closing order could go no lower than
    // (90 × 880 + 300) / 90 = 883.3, so 884, but there are no bids, so none
    // is placed. Account 1's short is bought back at 884, not the mark: it
    // bears 360 of the 800 deficit (plus 60 of rounding), and the fund pays
    // 440.
    assert_eq!(
        t.liquidation(),
        vec![
            Effect::Adl {
                market: PERP,
                bankrupt: 0,
                account: 1,
                side: 1,
                qty_lots: 90,
                price: 884,
            },
            Effect::Position {
                market: PERP,
                account: 0,
                size: 0,
                realized: -10_440,
            },
            Effect::Position {
                market: PERP,
                account: 1,
                size: 0,
                realized: 10_440,
            },
            Effect::InsurancePayout {
                account: 0,
                amount: 440,
            },
        ]
    );
    assert_eq!(t.usdc(1), 20_440);
    assert_eq!((t.usdc(0), t.s.cash(0)), (0, 0));
    assert_eq!(t.s.insurance_fund(), 60);
    assert_eq!(t.s.open_interest(PERP), Some(0));
    t.check_replay();
}

/// Account 2, whose only collateral is BTC, is deleveraged to zero equity
/// and left owing 9,000. Its BTC passes to the fund, which takes on the
/// debt.
#[test]
fn a_bankrupt_accounts_collateral_passes_to_the_fund_with_its_debt() {
    let mut t = T::new();
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Limit, 1_000, 90);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 90);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    // At 1,150, account 2 has 9,000 − 13,500 = −4,500, and the fund nothing.
    assert_eq!(t.block(vec![oracle(PERP, 1_150)]), [OK]);
    assert_eq!(
        t.liquidation(),
        [
            Effect::Adl {
                market: PERP,
                bankrupt: 2,
                account: 0,
                side: 0,
                qty_lots: 90,
                price: 1_100,
            },
            Effect::Position {
                market: PERP,
                account: 2,
                size: 0,
                realized: -9_000,
            },
            Effect::Position {
                market: PERP,
                account: 0,
                size: 0,
                realized: 9_000,
            },
            Effect::CollateralSeized {
                account: 2,
                asset: BTC,
                amount: 100,
                value: 9_000,
            },
        ]
    );
    // Account 2 is clear; the fund holds the BTC and owes the 9,000.
    assert_eq!((t.s.cash(2), t.s.balance(2, BTC).free), (0, 0));
    assert_eq!(t.s.balance(INSURANCE_ACCOUNT, BTC).free, 100);
    assert_eq!((t.s.insurance_fund(), t.s.insurance_debt()), (0, 9_000));
    // A top-up adds to what the fund can pay out; its debt waits for the
    // BTC to be converted.
    let top_up = t.deposit(INSURANCE_ACCOUNT, USDC, 10_000);
    assert_eq!(t.block(vec![top_up]), [OK]);
    assert_eq!((t.s.insurance_fund(), t.s.insurance_debt()), (10_000, 9_000));
    // Only the settlement asset can go to the fund.
    let wrong = t.deposit(INSURANCE_ACCOUNT, BTC, 1);
    t.supply.insert(BTC, 100);
    assert_eq!(t.block(vec![wrong]), [R(Code::Invalid)]);
    t.check_replay();
}

/// A flat account whose collateral no longer covers its debt, with nothing
/// in the fund: the collateral goes to the fund, and the rest is bad debt,
/// recorded every block it remains.
#[test]
fn a_deficit_the_fund_cannot_cover_is_recorded_as_bad_debt() {
    let mut t = T::new();
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Limit, 1_000, 10);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 10);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    // Account 2 buys back at 1,100: a 1,000 loss, owed against its BTC.
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_100, 10);
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Ioc, 1_100, 10);
    assert_eq!(t.block(vec![ask, bid]), [OK, OK]);
    assert_eq!(t.s.cash(2), -1_000);
    // BTC falls to 5: its 100 are worth 450 after the haircut.
    assert_eq!(t.block(vec![oracle(SPOT, 5)]), [OK]);
    assert_eq!(
        t.liquidation(),
        vec![
            Effect::CollateralSeized {
                account: 2,
                asset: BTC,
                amount: 100,
                value: 450,
            },
            Effect::LiquidationDeferred {
                account: 2,
                reason: Deferral::Bankrupt,
            },
        ]
    );
    assert_eq!(
        (t.s.cash(2), t.s.insurance_fund(), t.s.insurance_debt()),
        (-550, 0, 450)
    );
    assert_eq!(t.block(vec![]), []);
    assert_eq!(
        t.liquidation(),
        vec![Effect::LiquidationDeferred {
            account: 2,
            reason: Deferral::Bankrupt,
        }]
    );
    t.check_replay();
}

/// Funding (P4): every 2 s of block time, with an empty book, so the rate
/// is just the interest, 0.015% of the mark: 0.15 per lot at 1,000. Account
/// 0 is long 90 and account 1 short 90.
/// - **First tick:** the index rises 0.15 per lot. Account 0 owes 13.5 and
///   account 1 is owed 13.5; it counts in their equity at once (−14 and
///   +13: payers round up, receivers down) but nothing is paid.
/// - **A trade between them** settles both first: account 0 pays 14 and
///   account 1 receives 13, through the protocol account, which keeps 1.
/// - **Second tick:** 60 lots each now, 9 each way, exactly.
#[test]
fn funding_accrues_lazily_and_settles_when_a_position_changes() {
    let mut t = T::new();
    let config = t.admin(AdminAction::FundingConfig(FundingConfig {
        market: PERP,
        interval_ns: 2_000_000_000,
        interest_ppb: 150_000,
        cap_ppb: 3_000_000,
        impact_notional: 1_000,
    }));
    // Block 2, at 2 s: the funding clock starts in interval 1.
    assert_eq!(t.block(vec![config]), [OK]);
    long_90(&mut t);
    let equity = |t: &T, a| t.s.margin(a).equity;
    assert_eq!((equity(&t, 0), equity(&t, 1)), (10_000, 10_000));
    // Block 4, at 4 s: interval 2, the first tick.
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(
        t.liquidation(),
        [Effect::FundingTick {
            market: PERP,
            rate_ppb: 150_000,
            index: 150_000_000,
        }]
    );
    assert_eq!((equity(&t, 0), equity(&t, 1)), (10_000 - 14, 10_000 + 13));
    assert_eq!((t.usdc(0), t.usdc(1)), (10_000, 10_000), "nothing paid yet");

    // Block 5: account 0 sells 30 to account 1, settling both first.
    let bid = t.place(1, PERP, Side::Bid, OrderKind::Limit, 1_000, 30);
    let sell = t.place(0, PERP, Side::Ask, OrderKind::Ioc, 1_000, 30);
    assert_eq!(t.block(vec![bid, sell]), [OK, OK]);
    let (_, out, _) = t.log.last().unwrap();
    let settled: Vec<Effect> = out
        .outcomes
        .iter()
        .flat_map(|o| o.effects.iter().copied())
        .filter(|e| matches!(e, Effect::FundingSettled { .. }))
        .collect();
    assert_eq!(
        settled,
        [
            Effect::FundingSettled {
                market: PERP,
                account: 0,
                amount: -14,
            },
            Effect::FundingSettled {
                market: PERP,
                account: 1,
                amount: 13,
            },
        ]
    );
    assert_eq!((t.usdc(0), t.usdc(1)), (10_000 - 14, 10_000 + 13));
    assert_eq!(t.usdc(PROTOCOL_ACCOUNT), 1, "the pool keeps the rounding");
    assert_eq!((t.s.position(0, PERP).0, t.s.position(1, PERP).0), (60, -60));

    // Block 6, at 6 s: the second tick, on 60 lots each.
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(
        t.liquidation(),
        [Effect::FundingTick {
            market: PERP,
            rate_ppb: 150_000,
            index: 300_000_000,
        }]
    );
    assert_eq!((equity(&t, 0), equity(&t, 1)), (10_000 - 14 - 9, 10_000 + 13 + 9));
    // A restored replica carries the index, the samples and every
    // position's entry: the same outputs and roots from any height.
    t.check_replay();
}

/// A funding tick alone can push a position below maintenance, and it's
/// liquidated in the same block: the tick comes before the pass. Account 0
/// goes long 90 at 1,000 with 10,000 of USDC, and the mark falls to 936 in
/// the same block: equity 4,240 against 4,212 of maintenance, 28 to spare,
/// so nothing happens. The next block ticks at 5 bps (the interest; with
/// no premium samples, it can move the rate no further): 0.468 per lot, so
/// account 0 owes 42.12, rounded up to 43, and is 15 short. The least that
/// restores maintenance is 1 lot, at any price (the bankruptcy price for
/// one lot is below zero); it fills at 930 against account 2's bid,
/// realizing −70, after settling the 43. The fee, 1% of 930, is 10.
#[test]
fn a_funding_tick_can_trigger_a_liquidation_in_the_same_block() {
    let mut t = T::new();
    let config = t.admin(AdminAction::FundingConfig(FundingConfig {
        market: PERP,
        interval_ns: 2_000_000_000,
        interest_ppb: 500_000,
        cap_ppb: 1_000_000,
        impact_notional: 1_000,
    }));
    assert_eq!(t.block(vec![config]), [OK]);
    // Block 3, at 3 s (no tick): the position, then the mark at 936.
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 90);
    let bid = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 90);
    assert_eq!(t.block(vec![ask, bid, oracle(PERP, 936)]), [OK, OK, OK]);
    assert_eq!(t.liquidation(), []);
    let m = t.s.margin(0);
    assert_eq!((m.equity, m.maintenance), (4_240, 4_212));
    // Block 4, at 4 s: account 2's bid rests, then the tick, then the pass.
    let bid = t.place(2, PERP, Side::Bid, OrderKind::Limit, 930, 5);
    assert_eq!(t.block(vec![bid]), [OK]);
    let maker = OrderKey {
        account: 2,
        id: OrderId::Nonce(1),
    };
    assert_eq!(
        t.liquidation(),
        [
            Effect::FundingTick {
                market: PERP,
                rate_ppb: 500_000,
                index: 468_000_000,
            },
            Effect::Fill {
                market: PERP,
                maker,
                taker: LIQ0,
                taker_side: 1,
                price_ticks: 930,
                qty_lots: 1,
                quote_amount: 930,
                maker_fee: 0,
                taker_fee: 0,
            },
            Effect::FundingSettled {
                market: PERP,
                account: 0,
                amount: -43,
            },
            Effect::Position {
                market: PERP,
                account: 0,
                size: 89,
                realized: -70,
            },
            Effect::Position {
                market: PERP,
                account: 2,
                size: 1,
                realized: 0,
            },
            Effect::Liquidation {
                market: PERP,
                account: 0,
                seq: 0,
                side: 1,
                qty_lots: 1,
                limit_ticks: 1,
                filled_lots: 1,
                fee: 10,
            },
        ]
    );
    assert!(t.s.margin(0).meets_maintenance());
    assert_eq!(t.usdc(0), 10_000 - 43 - 70 - 10);
    // The pool collected 43; account 1's short is owed 42 of it (42.12,
    // rounded down), unsettled.
    assert_eq!(t.usdc(PROTOCOL_ACCOUNT), 43);
    assert_eq!(t.s.pending_funding(1, PERP), 42);
    assert_eq!(t.s.insurance_fund(), 10);
    t.check_replay();
}

/// Reduce-only (P5): an IOC or market order that may only shrink a
/// position, clipped to it. Account 0 is long 90 against account 1; a
/// reduce-only sell of 200 sells 90, into account 1's bid, and leaves both
/// flat. Refused: on the side that would add, with no position, on an
/// order that could rest, and in a spot market.
#[test]
fn reduce_only_orders_are_clipped_to_the_position_they_reduce() {
    let mut t = T::new();
    long_90(&mut t);
    let ro = |t: &mut T, account, market, side, kind, price, qty| {
        t.order(
            account,
            OrderBody::Place {
                market,
                side_kind: SideKind::new(side, kind, Stp::CancelMaker).reduce_only(),
                price_ticks: price,
                qty_lots: qty,
            },
        )
    };
    let refused = Status::Rejected(Code::ReduceOnly);
    let same_side = ro(&mut t, 0, PERP, Side::Bid, OrderKind::Ioc, 1_010, 5);
    let flat = ro(&mut t, 2, PERP, Side::Ask, OrderKind::Ioc, 990, 5);
    let resting = ro(&mut t, 0, PERP, Side::Ask, OrderKind::Limit, 1_010, 5);
    let spot = ro(&mut t, 2, SPOT, Side::Ask, OrderKind::Ioc, 1, 5);
    assert_eq!(t.block(vec![same_side, flat, resting, spot]), [refused; 4]);
    assert_eq!(t.s.position(0, PERP).0, 90);

    // Account 1 bids 150; account 0's reduce-only sell of 200 takes 90.
    let bid = t.place(1, PERP, Side::Bid, OrderKind::Limit, 1_000, 150);
    let sell = ro(&mut t, 0, PERP, Side::Ask, OrderKind::Ioc, 990, 200);
    assert_eq!(t.block(vec![bid, sell]), [OK, OK]);
    let (_, out, _) = t.log.last().unwrap();
    let filled: u64 = out.outcomes[1]
        .effects
        .iter()
        .map(|e| match e {
            Effect::Fill { qty_lots, .. } => *qty_lots,
            _ => 0,
        })
        .sum();
    assert_eq!(filled, 90);
    assert!(
        !out.outcomes[1]
            .effects
            .iter()
            .any(|e| matches!(e, Effect::Cancelled { .. })),
        "nothing left over"
    );
    assert_eq!((t.s.position(0, PERP).0, t.s.position(1, PERP).0), (0, 0));
    // The rest of account 1's bid rests.
    assert_eq!(t.s.orders_of(1).iter().map(|(_, r, _)| r.qty_lots).sum::<u64>(), 60);
    t.check_replay();
}

/// Cancel-maker, the default (P5), on a perp: an account's incoming order
/// that would match its own resting order cancels that order and keeps
/// going. The slot's resting lots follow the book.
#[test]
fn cancel_maker_removes_the_stale_resting_order() {
    let mut t = T::new();
    let ask = t.place(0, PERP, Side::Ask, OrderKind::Limit, 1_000, 10);
    assert_eq!(t.block(vec![ask]), [OK]);
    let buy = t.order(
        0,
        OrderBody::Place {
            market: PERP,
            side_kind: SideKind::new(Side::Bid, OrderKind::Ioc, Stp::CancelMaker),
            price_ticks: 1_000,
            qty_lots: 10,
        },
    );
    assert_eq!(t.block(vec![buy]), [OK]);
    let (_, out, _) = t.log.last().unwrap();
    let reasons: Vec<CancelReason> = out.outcomes[0]
        .effects
        .iter()
        .filter_map(|e| match e {
            Effect::Cancelled { reason, .. } => Some(*reason),
            _ => None,
        })
        .collect();
    // Its own ask goes (self-trade); with nothing else to match, the IOC's
    // remainder goes unfilled.
    assert_eq!(reasons, [CancelReason::SelfTrade, CancelReason::Unfilled]);
    assert!(t.s.orders_of(0).is_empty());
    assert_eq!(t.s.position(0, PERP).0, 0);
    t.check_replay();
}

fn trigger(
    direction: TriggerDirection,
    trigger_ticks: u64,
    side: Side,
    limit_ticks: u64,
    qty_lots: u64,
) -> TriggerOrder {
    TriggerOrder {
        market: PERP,
        direction,
        trigger_ticks,
        side_kind: SideKind::new(side, OrderKind::Market, Stp::CancelMaker),
        limit_ticks,
        qty_lots,
    }
}

/// A stop-loss (P5): account 0, long 90 at 1,000, rests a reduce-only stop
/// to sell 200 (so all of it) once the mark is at or below 950, no worse
/// than 900, and a take-profit above at 1,100. At 960 neither fires; at 945
/// the stop fires once, its order clipped to 90 and filled at 940 against
/// account 1's bid; the take-profit keeps resting, through a restore.
#[test]
fn a_stop_fires_once_when_the_mark_crosses_it() {
    let mut t = T::new();
    long_90(&mut t);
    let stop_id = t.next_nonce(0);
    let mut stop = trigger(TriggerDirection::Below, 950, Side::Ask, 900, 200);
    stop.side_kind = stop.side_kind.reduce_only();
    let stop = t.op(0, AccountOpBody::PlaceTrigger(stop));
    let take_id = t.next_nonce(0);
    let take = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Above, 1_100, Side::Ask, 1_050, 10)),
    );
    let bid = t.place(1, PERP, Side::Bid, OrderKind::Limit, 940, 90);
    assert_eq!(t.block(vec![stop, take, bid]), [OK, OK, OK]);
    assert_eq!(t.s.triggers_of(0).len(), 2);
    // Not crossed: nothing fires.
    assert_eq!(t.block(vec![oracle(PERP, 960)]), [OK]);
    assert_eq!(t.liquidation(), []);
    assert_eq!(t.s.position(0, PERP).0, 90);
    // Crossed: the stop fires, once.
    assert_eq!(t.block(vec![oracle(PERP, 945)]), [OK]);
    let fx = t.liquidation();
    assert_eq!(
        fx.last(),
        Some(&Effect::TriggerFired {
            market: PERP,
            account: 0,
            trigger: stop_id,
            status: OK,
        })
    );
    let filled: Vec<(u64, u64)> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Fill {
                taker,
                price_ticks,
                qty_lots,
                ..
            } if taker.account == 0 && taker.id == OrderId::Nonce(stop_id) => Some((*price_ticks, *qty_lots)),
            _ => None,
        })
        .collect();
    assert_eq!(filled, [(940, 90)]);
    assert_eq!((t.s.position(0, PERP).0, t.s.position(1, PERP).0), (0, 0));
    assert_eq!(
        t.s.triggers_of(0).iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [take_id]
    );
    // Further down, nothing fires again.
    assert_eq!(t.block(vec![oracle(PERP, 930)]), [OK]);
    assert!(!t.liquidation().iter().any(|e| matches!(e, Effect::TriggerFired { .. })));
    t.check_replay();
}

/// Triggers refused, cancelled by their owner or a cancel-all, fired in
/// order of trigger price, and used up even when their order is refused.
#[test]
fn triggers_are_checked_cancelled_ordered_and_used_up() {
    let mut t = T::new();
    long_90(&mut t);
    let refused = Status::Rejected(Code::Trigger);
    // Would fire at once (the mark is 1,000), not an IOC or market order, a
    // spot market, and a cancel of a trigger account 0 doesn't have.
    let at_once = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Above, 1_000, Side::Ask, 990, 1)),
    );
    let mut limit = trigger(TriggerDirection::Below, 900, Side::Ask, 890, 1);
    limit.side_kind = SideKind::new(Side::Ask, OrderKind::Limit, Stp::CancelMaker);
    let limit = t.op(0, AccountOpBody::PlaceTrigger(limit));
    let mut spot = trigger(TriggerDirection::Below, 900, Side::Ask, 890, 1);
    spot.market = SPOT;
    let spot = t.op(0, AccountOpBody::PlaceTrigger(spot));
    let unknown = t.op(0, AccountOpBody::CancelTrigger { trigger: 999 });
    assert_eq!(
        t.block(vec![at_once, limit, spot, unknown]),
        [refused, refused, Status::Rejected(Code::Context), refused]
    );

    // Cancelled by the owner, and by a cancel-all in the market.
    let a = t.next_nonce(0);
    let first = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 900, Side::Ask, 890, 1)),
    );
    let cancel = t.op(0, AccountOpBody::CancelTrigger { trigger: a });
    let second = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 900, Side::Ask, 890, 1)),
    );
    let all = t.order(0, OrderBody::CancelAll { market: PERP });
    assert_eq!(t.block(vec![first, cancel, second, all]), [OK; 4]);
    assert!(t.s.triggers_of(0).is_empty());

    // Three triggers crossed in one block fire in the order the falling
    // mark reached them: account 2's at 990, a buy of 100 it can't margin
    // (9,400 against 9,000 of collateral), refused and used up all the
    // same; account 0's at 955, a buy of 5 more, refused too (4,600 of
    // equity against 8,930); account 1's at 950, a reduce-only buy closing
    // 10 of its short into account 2's ask.
    let ask = t.place(2, PERP, Side::Ask, OrderKind::Limit, 1_200, 20);
    let mut cover = trigger(TriggerDirection::Below, 950, Side::Bid, 1_300, 10);
    cover.side_kind = cover.side_kind.reduce_only();
    let id1 = t.next_nonce(1);
    let cover = t.op(1, AccountOpBody::PlaceTrigger(cover));
    let id0 = t.next_nonce(0);
    let more = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 955, Side::Bid, 1_300, 5)),
    );
    let id2 = t.next_nonce(2);
    let big = t.op(
        2,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 990, Side::Bid, 1_300, 100)),
    );
    assert_eq!(t.block(vec![ask, cover, more, big]), [OK; 4]);
    assert_eq!(t.block(vec![oracle(PERP, 940)]), [OK]);
    let fired: Vec<(u32, u64, Status)> = t
        .liquidation()
        .iter()
        .filter_map(|e| match *e {
            Effect::TriggerFired {
                account,
                trigger,
                status,
                ..
            } => Some((account, trigger, status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        fired,
        [
            (2, id2, Status::Rejected(Code::Funds)),
            (0, id0, Status::Rejected(Code::Funds)),
            (1, id1, OK)
        ]
    );
    assert_eq!((t.s.position(0, PERP).0, t.s.position(1, PERP).0), (90, -80));
    assert!(t.s.triggers_of(0).is_empty() && t.s.triggers_of(2).is_empty());
    t.check_replay();
}

fn twap(side: Side, total_lots: u64, slices: u16, interval_blocks: u16) -> TwapOrder {
    TwapOrder {
        market: PERP,
        side_kind: SideKind::new(side, OrderKind::Market, Stp::CancelMaker),
        limit_ticks: if side == Side::Bid { 1_100 } else { 900 },
        total_lots,
        slices,
        interval_blocks,
    }
}

/// The TWAP effects in the last block.
fn twap_effects(t: &T) -> Vec<Effect> {
    let (_, out, _) = t.log.last().unwrap();
    out.outcomes
        .iter()
        .flat_map(|o| o.effects.iter().copied())
        .filter(|e| matches!(e, Effect::TwapSlice { .. } | Effect::TwapEnded { .. }))
        .collect()
}

/// A TWAP (P5): account 0 buys 30 lots in 3 slices, every 2 blocks.
/// Children run at the start of the block after it's placed, then 2 and 4
/// blocks later, and in no other block. The first finds only 5 lots of
/// asks, so the next ones catch up: ⌈25 / 2⌉ = 13, then 12. Replayed through
/// a restore at every height, so the schedule survives snapshots.
#[test]
fn a_twap_emits_its_children_at_their_scheduled_heights() {
    let mut t = T::new();
    let id = t.next_nonce(0);
    let place = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 30, 3, 2)));
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 5);
    assert_eq!(t.block(vec![place, ask]), [OK, OK]);
    let start = t.h;
    let slice = |n, qty, filled| Effect::TwapSlice {
        market: PERP,
        account: 0,
        twap: id,
        slice: n,
        qty_lots: qty,
        filled_lots: filled,
        status: OK,
    };
    // Block start + 1: the first child, 10 lots, 5 filled.
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(twap_effects(&t), [slice(1, 10, 5)]);
    // More asks; block start + 2 has no child.
    let ask = t.place(1, PERP, Side::Ask, OrderKind::Limit, 1_000, 50);
    assert_eq!(t.block(vec![ask]), [OK]);
    assert_eq!(twap_effects(&t), []);
    assert_eq!(t.h, start + 2);
    // Block start + 3: 13 lots; start + 4: none; start + 5: the last 12.
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(twap_effects(&t), [slice(2, 13, 13)]);
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(twap_effects(&t), []);
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(
        twap_effects(&t),
        [
            slice(3, 12, 12),
            Effect::TwapEnded {
                market: PERP,
                account: 0,
                twap: id,
                end: TwapEnd::Completed,
            },
        ]
    );
    assert_eq!(t.s.position(0, PERP).0, 30);
    assert!(t.s.twaps_of(0).is_empty());
    t.check_replay();
}

/// A TWAP ends after three children fill nothing; by its owner; by a
/// cancel-all in its market; and by its owner's liquidation. Malformed
/// ones are refused.
#[test]
fn twaps_end_on_failures_cancels_and_liquidation() {
    let mut t = T::new();
    let refused = Status::Rejected(Code::Twap);
    let mut limit = twap(Side::Bid, 10, 2, 1);
    limit.side_kind = SideKind::new(Side::Bid, OrderKind::Limit, Stp::CancelMaker);
    let limit = t.op(0, AccountOpBody::PlaceTwap(limit));
    let no_slices = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 10, 0, 1)));
    let unknown = t.op(0, AccountOpBody::CancelTwap { twap: 999 });
    assert_eq!(t.block(vec![limit, no_slices, unknown]), [refused; 3]);

    // No asks at all: three children in a row fill nothing.
    let starved = t.next_nonce(0);
    let place = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 10, 5, 1)));
    assert_eq!(t.block(vec![place]), [OK]);
    for _ in 0..3 {
        t.block(vec![]);
    }
    assert_eq!(
        twap_effects(&t).last(),
        Some(&Effect::TwapEnded {
            market: PERP,
            account: 0,
            twap: starved,
            end: TwapEnd::Failed,
        })
    );

    // Cancelled by its owner, and by a cancel-all.
    let a = t.next_nonce(0);
    let first = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 10, 5, 50)));
    let cancel = t.op(0, AccountOpBody::CancelTwap { twap: a });
    let b = t.next_nonce(0);
    let second = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 10, 5, 50)));
    let all = t.order(0, OrderBody::CancelAll { market: PERP });
    assert_eq!(t.block(vec![first, cancel, second, all]), [OK; 4]);
    let ends: Vec<(u64, TwapEnd)> = twap_effects(&t)
        .iter()
        .filter_map(|e| match *e {
            Effect::TwapEnded { twap, end, .. } => Some((twap, end)),
            _ => None,
        })
        .collect();
    assert_eq!(ends, [(a, TwapEnd::Cancelled), (b, TwapEnd::CancelAll)]);

    // Liquidation ends the account's TWAPs.
    long_90(&mut t);
    let c = t.next_nonce(0);
    let more = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 5, 5, 50)));
    assert_eq!(t.block(vec![more]), [OK]);
    assert_eq!(t.block(vec![oracle(PERP, 900)]), [OK]);
    assert!(t.liquidation().contains(&Effect::TwapEnded {
        market: PERP,
        account: 0,
        twap: c,
        end: TwapEnd::Liquidated,
    }));
    assert!(t.s.twaps_of(0).is_empty());
    t.check_replay();
}

/// Effects of `kind` in the last block, by any record.
fn last_effects(t: &T, keep: impl Fn(&Effect) -> bool) -> Vec<Effect> {
    let (_, out, _) = t.log.last().unwrap();
    out.outcomes
        .iter()
        .flat_map(|o| o.effects.iter().copied())
        .filter(|e| keep(e))
        .collect()
}

fn post(t: &mut T, account: u32, side: Side, price: u64, qty: u64) -> Input {
    t.place(account, PERP, side, OrderKind::PostOnly, price, qty)
}

/// The speed bump (P5), 2 blocks on the perp: a taker's order waits, while
/// a maker's cancel the next block pulls the stale quote first, so the
/// taker finds nothing. Queued orders reserve margin, are checked again
/// when they run (and refused if they no longer pass), and can be
/// cancelled. Liquidation closes never wait.
#[test]
fn the_speed_bump_delays_takers_but_not_cancels() {
    let mut t = T::new();
    let bump = t.admin(AdminAction::SpeedBump {
        market: PERP,
        blocks: 2,
    });
    assert_eq!(t.block(vec![bump]), [OK]);
    let fills = |t: &T| last_effects(t, |e| matches!(e, Effect::Fill { .. })).len();

    // Block h: account 1 quotes (post-only: at once); account 0's IOC buy
    // waits until h + 2.
    let ask = post(&mut t, 1, Side::Ask, 1_000, 10);
    let buy_id = t.next_nonce(0);
    let buy = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 10);
    assert_eq!(t.block(vec![ask, buy]), [OK, OK]);
    let h = t.h;
    let taker = OrderKey {
        account: 0,
        id: OrderId::Nonce(buy_id),
    };
    assert_eq!(
        last_effects(&t, |e| matches!(e, Effect::Queued { .. })),
        [Effect::Queued {
            market: PERP,
            order: taker,
            until: h + 2,
        }]
    );
    assert_eq!(fills(&t), 0);
    // h + 1: account 1 pulls its stale quote and re-quotes higher.
    let pull = t.order(1, OrderBody::CancelAll { market: PERP });
    let requote = post(&mut t, 1, Side::Ask, 1_010, 10);
    assert_eq!(t.block(vec![pull, requote]), [OK, OK]);
    // h + 2: the taker runs, and finds nothing at 1,000.
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(fills(&t), 0);
    assert!(last_effects(&t, |e| matches!(e, Effect::QueuedReleased { status: OK, .. })).len() == 1);
    assert_eq!(t.s.position(0, PERP).0, 0);

    // Reservation: a queued buy of 90 (9,000 of initial margin) leaves no
    // room for another 20 in the same block.
    let id90 = t.next_nonce(0);
    let b90 = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_020, 90);
    let b20 = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_020, 20);
    assert_eq!(t.block(vec![b90, b20]), [OK, Status::Rejected(Code::Funds)]);
    // The mark rises to 1,200 before it runs: 90 lots now need 10,800 of
    // initial margin, so it's refused when it runs, never executed.
    assert_eq!(t.block(vec![oracle(PERP, 1_200)]), [OK]);
    assert_eq!(t.block(vec![]), Vec::<Status>::new());
    assert_eq!(
        last_effects(&t, |e| matches!(e, Effect::QueuedReleased { .. })),
        [Effect::QueuedReleased {
            market: PERP,
            order: OrderKey {
                account: 0,
                id: OrderId::Nonce(id90),
            },
            status: Status::Rejected(Code::Funds),
        }]
    );
    assert_eq!((fills(&t), t.s.position(0, PERP).0), (0, 0));

    // A queued order cancelled by its ID releases its reservation.
    let back = t.block(vec![oracle(PERP, 1_000)]);
    assert_eq!(back, [OK]);
    let id = t.next_nonce(0);
    let b = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_010, 90);
    assert_eq!(t.block(vec![b]), [OK]);
    let cancel = t.order(
        0,
        OrderBody::Cancel {
            target: OrderId::Nonce(id),
        },
    );
    assert_eq!(t.block(vec![cancel]), [OK]);
    assert_eq!(
        last_effects(&t, |e| matches!(e, Effect::Cancelled { .. })),
        [Effect::Cancelled {
            market: PERP,
            order: OrderKey {
                account: 0,
                id: OrderId::Nonce(id),
            },
            qty_lots: 90,
            reason: CancelReason::User,
        }]
    );
    assert!(t.s.queued_of(0).is_empty());
    t.block(vec![]);
    assert_eq!(fills(&t), 0, "nothing ran at its height");

    // Liquidation closes never wait: account 0 goes long 90 (its buy
    // waiting out the bump), the mark falls, and the close fills in that
    // same block.
    let ask = post(&mut t, 1, Side::Ask, 1_000, 90);
    let buy = t.place(0, PERP, Side::Bid, OrderKind::Ioc, 1_000, 90);
    assert_eq!(t.block(vec![ask, buy]), [OK, OK]);
    t.block(vec![]);
    t.block(vec![]);
    assert_eq!(t.s.position(0, PERP).0, 90);
    let bid = post(&mut t, 2, Side::Bid, 900, 50);
    assert_eq!(t.block(vec![bid, oracle(PERP, 900)]), [OK, OK]);
    assert!(
        t.liquidation()
            .iter()
            .any(|e| matches!(e, Effect::Liquidation { account: 0, filled_lots, .. } if *filled_lots > 0)),
        "{:?}",
        t.liquidation()
    );
    t.check_replay();
}

/// A queued spot order holds its lock while it waits, and releases it when
/// it runs; a fired stop waits out the bump like any order.
#[test]
fn queued_orders_hold_their_locks_and_fired_triggers_wait() {
    let mut t = T::new();
    long_90(&mut t);
    let bumps = vec![
        t.admin(AdminAction::SpeedBump {
            market: SPOT,
            blocks: 1,
        }),
        t.admin(AdminAction::SpeedBump {
            market: PERP,
            blocks: 2,
        }),
    ];
    assert_eq!(t.block(bumps), [OK, OK]);
    // Account 2 sells 10 BTC (IOC, nothing to match): locked for a block.
    let sell = t.place(2, SPOT, Side::Ask, OrderKind::Ioc, 1, 10);
    assert_eq!(t.block(vec![sell]), [OK]);
    assert_eq!(t.s.balance(2, BTC).locked, 10);
    t.block(vec![]);
    assert_eq!((t.s.balance(2, BTC).free, t.s.balance(2, BTC).locked), (100, 0));

    // A reduce-only stop below 950 fires at 945, and its order waits two
    // blocks before selling into account 1's bid.
    let mut stop = trigger(TriggerDirection::Below, 950, Side::Ask, 900, 90);
    stop.side_kind = stop.side_kind.reduce_only();
    let stop = t.op(0, AccountOpBody::PlaceTrigger(stop));
    let bid = post(&mut t, 1, Side::Bid, 940, 90);
    assert_eq!(t.block(vec![stop, bid]), [OK, OK]);
    assert_eq!(t.block(vec![oracle(PERP, 945)]), [OK]);
    assert!(
        t.liquidation()
            .iter()
            .any(|e| matches!(e, Effect::TriggerFired { status: OK, .. }))
    );
    assert!(t.liquidation().iter().any(|e| matches!(e, Effect::Queued { .. })));
    assert_eq!(t.s.position(0, PERP).0, 90);
    t.block(vec![]);
    assert_eq!(t.s.position(0, PERP).0, 90);
    t.block(vec![]);
    assert_eq!(t.s.position(0, PERP).0, 0);
    t.check_replay();
}

/// A TWAP in a market with a speed bump keeps one child in flight: with a
/// 2-block bump and a 1-block interval, a child is emitted every 2 blocks,
/// each resolving as the next is emitted, and the total never overfills.
#[test]
fn a_twap_waits_for_its_queued_child() {
    let mut t = T::new();
    let bump = t.admin(AdminAction::SpeedBump {
        market: PERP,
        blocks: 2,
    });
    let ask = post(&mut t, 1, Side::Ask, 1_000, 100);
    assert_eq!(t.block(vec![bump, ask]), [OK, OK]);
    let place = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 30, 3, 1)));
    assert_eq!(t.block(vec![place]), [OK]);
    let start = t.h;
    let mut slices = Vec::new();
    for _ in 0..8 {
        t.block(vec![]);
        for e in last_effects(&t, |e| matches!(e, Effect::TwapSlice { .. } | Effect::TwapEnded { .. })) {
            slices.push((t.h - start, e));
        }
    }
    let heights: Vec<(u64, u16, u64)> = slices
        .iter()
        .filter_map(|(dh, e)| match *e {
            Effect::TwapSlice { slice, filled_lots, .. } => Some((*dh, slice, filled_lots)),
            _ => None,
        })
        .collect();
    // Emitted at +1, +3, +5; each resolves 2 blocks later.
    assert_eq!(heights, [(3, 1, 10), (5, 2, 10), (7, 3, 10)]);
    assert!(matches!(
        slices.last(),
        Some((
            7,
            Effect::TwapEnded {
                end: TwapEnd::Completed,
                ..
            }
        ))
    ));
    assert_eq!(t.s.position(0, PERP).0, 30);
    t.check_replay();
}

/// A TWAP's queued child shares the TWAP's ID, so a plain cancel by that ID
/// takes out the child alone. The TWAP isn't left waiting for it: the slice
/// is retried at the next scheduled block, and the total still fills.
#[test]
fn cancelling_a_queued_twap_child_does_not_strand_the_twap() {
    let mut t = T::new();
    let bump = t.admin(AdminAction::SpeedBump {
        market: PERP,
        blocks: 2,
    });
    let ask = post(&mut t, 1, Side::Ask, 1_000, 100);
    assert_eq!(t.block(vec![bump, ask]), [OK, OK]);
    let id = t.next_nonce(0);
    let place = t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 30, 3, 1)));
    assert_eq!(t.block(vec![place]), [OK]);
    t.block(vec![]);
    assert_eq!(t.s.queued_of(0).len(), 1);
    let cancel = t.order(
        0,
        OrderBody::Cancel {
            target: OrderId::Nonce(id),
        },
    );
    assert_eq!(t.block(vec![cancel]), [OK]);
    assert!(t.s.queued_of(0).is_empty());
    assert_eq!(t.s.twaps_of(0).len(), 1, "the TWAP itself goes on");
    for _ in 0..10 {
        t.block(vec![]);
    }
    assert_eq!(t.s.position(0, PERP).0, 30);
    assert!(t.s.twaps_of(0).is_empty());
    t.check_replay();
}

/// The triggers fired in the last block, by ID.
fn fired(t: &T) -> Vec<u64> {
    last_effects(t, |e| matches!(e, Effect::TriggerFired { .. }))
        .iter()
        .map(|e| match *e {
            Effect::TriggerFired { trigger, .. } => trigger,
            _ => unreachable!(),
        })
        .collect()
}

/// The per-block cap, at 2: a fall to 900 reaches five stops. Two run at
/// once, and the rest have fired all the same: they run two at a time in the
/// order the mark reached them, though it's back at 1,000. Until they've
/// run, a new stop inside that range is refused; one below it isn't, and
/// doesn't fire.
#[test]
fn stops_past_the_cap_run_in_later_blocks_in_order() {
    let mut t = T::new();
    let cap = t.admin(AdminAction::ScheduledCap(2));
    let too_low = t.admin(AdminAction::ScheduledCap(1));
    assert_eq!(t.block(vec![cap, too_low]), [OK, Status::Rejected(Code::Invalid)]);
    t.admin -= 1; // The refused action didn't use its sequence number.
    let mut ids = BTreeMap::new();
    let mut inputs = Vec::new();
    for at in [920, 960, 940, 980, 950] {
        ids.insert(at, t.next_nonce(0));
        let stop = trigger(TriggerDirection::Below, at, Side::Ask, 800, 1);
        inputs.push(t.op(0, AccountOpBody::PlaceTrigger(stop)));
    }
    assert_eq!(t.block(inputs), [OK; 5]);
    assert_eq!(t.block(vec![oracle(PERP, 900)]), [OK]);
    assert_eq!(fired(&t), [ids[&980], ids[&960]]);
    // Back up: what's left still runs. 930 is inside the range being worked
    // through; 890 is past it.
    let inside = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 930, Side::Ask, 800, 1)),
    );
    let past = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 890, Side::Ask, 800, 1)),
    );
    assert_eq!(
        t.block(vec![oracle(PERP, 1_000), inside, past]),
        [OK, Status::Rejected(Code::Trigger), OK]
    );
    assert_eq!(fired(&t), [ids[&950], ids[&940]]);
    t.block(vec![]);
    assert_eq!(fired(&t), [ids[&920]]);
    // All run: the range is open again, and only the stop at 890 rests.
    let again = t.op(
        0,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 930, Side::Ask, 800, 1)),
    );
    assert_eq!(t.block(vec![again]), [OK]);
    assert!(fired(&t).is_empty());
    assert_eq!(t.s.triggers_of(0).len(), 2);
    t.check_replay();
}

/// TWAPs run first in a block but get at most half the cap: three due every
/// block, at a cap of 2, run one child a block in turn, and a stop still
/// fires in the block the mark reaches it.
#[test]
fn twaps_take_at_most_half_the_cap() {
    let mut t = T::new();
    let cap = t.admin(AdminAction::ScheduledCap(2));
    let ask = post(&mut t, 1, Side::Ask, 1_000, 50);
    assert_eq!(t.block(vec![cap, ask]), [OK, OK]);
    let mut twaps = Vec::new();
    let mut inputs = Vec::new();
    for _ in 0..3 {
        twaps.push(t.next_nonce(0));
        inputs.push(t.op(0, AccountOpBody::PlaceTwap(twap(Side::Bid, 2, 2, 1))));
    }
    let stop = t.next_nonce(2);
    inputs.push(t.op(
        2,
        AccountOpBody::PlaceTrigger(trigger(TriggerDirection::Below, 990, Side::Ask, 900, 1)),
    ));
    assert_eq!(t.block(inputs), [OK; 4]);
    let mut ran = Vec::new();
    for i in 0..6 {
        t.block(if i == 1 { vec![oracle(PERP, 985)] } else { vec![] });
        let slices: Vec<u64> = last_effects(&t, |e| matches!(e, Effect::TwapSlice { .. }))
            .iter()
            .map(|e| match *e {
                Effect::TwapSlice { twap, .. } => twap,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(slices.len(), 1, "one child a block");
        ran.extend(slices);
        assert_eq!(fired(&t), if i == 1 { vec![stop] } else { vec![] });
    }
    // Longest overdue first, so each gets its turn.
    let [a, b, c] = twaps[..] else { unreachable!() };
    assert_eq!(ran[..3], [a, b, c]);
    let mut last = ran[3..].to_vec();
    last.sort_unstable();
    assert_eq!(last, [a, b, c]);
    assert!(t.s.twaps_of(0).is_empty());
    assert_eq!(t.s.position(0, PERP).0, 6);
    t.check_replay();
}

/// What the book would refuse is refused on arrival, not queued: no lots,
/// no price, or either out of range, in a perp or a spot market.
#[test]
fn malformed_orders_are_refused_before_the_speed_bump() {
    let mut t = T::new();
    let bumps = [PERP, SPOT].map(|market| t.admin(AdminAction::SpeedBump { market, blocks: 2 }));
    assert_eq!(t.block(bumps.to_vec()), [OK, OK]);
    for market in [PERP, SPOT] {
        for (price, qty) in [(1_000, 0), (0, 10), (u64::MAX, 1), (1, u64::MAX)] {
            for side in [Side::Bid, Side::Ask] {
                let order = t.place(0, market, side, OrderKind::Ioc, price, qty);
                assert_eq!(t.block(vec![order]), [Status::Rejected(Code::Book)], "{price} × {qty}");
            }
        }
    }
    assert!(t.s.queued_of(0).is_empty());
    t.check_replay();
}

/// A reduce-only order larger than the position is clipped when it's queued
/// too, so it reserves nothing beyond the position: a stop to sell 200
/// closes a long of 90 whose owner couldn't margin a short of 110.
#[test]
fn a_queued_reduce_only_order_reserves_only_the_position() {
    let mut t = T::new();
    long_90(&mut t);
    let bump = t.admin(AdminAction::SpeedBump {
        market: PERP,
        blocks: 2,
    });
    let mut stop = trigger(TriggerDirection::Below, 950, Side::Ask, 900, 200);
    stop.side_kind = stop.side_kind.reduce_only();
    let stop = t.op(0, AccountOpBody::PlaceTrigger(stop));
    let bid = post(&mut t, 1, Side::Bid, 940, 90);
    assert_eq!(t.block(vec![bump, stop, bid]), [OK; 3]);
    assert_eq!(t.block(vec![oracle(PERP, 945)]), [OK]);
    assert_eq!(last_effects(&t, |e| matches!(e, Effect::TriggerFired { .. })).len(), 1);
    assert_eq!(t.s.queued_of(0).iter().map(|q| q.2).collect::<Vec<_>>(), [90]);
    t.block(vec![]);
    t.block(vec![]);
    assert_eq!((t.s.position(0, PERP).0, t.s.position(1, PERP).0), (0, 0));
    t.check_replay();
}
