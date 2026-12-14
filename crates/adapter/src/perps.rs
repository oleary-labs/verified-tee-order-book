//! Perps workloads (perps plan, P6) as state machine blocks: orders arrive
//! as plaintext, as [`crate::inputs`] does for the spot corpus.

use state::{Input, InputBlock};
use types::account::{AccountOp, AccountOpBody, RegisterAccount, TriggerDirection, TriggerOrder, TwapOrder};
use types::order::{Order, OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, FundingConfig, MarketConfig, MarketStatus,
    OracleConfig, OracleUpdate, PerpRisk, RiskTier,
};
use workload::PlaceKind;
use workload::perps::{PerpsConfig, PerpsOp, PerpsWorkload, USDC};

use crate::NO_EXPIRY;

/// When the timed part starts, in block time: on the hour, so every funding
/// interval that divides one starts on a boundary.
pub const START_NS: u64 = 3_600_000_000_000;
/// Setup operations per block, and the block time between setup blocks.
const SETUP_BLOCK: usize = 50_000;
const SETUP_STEP_NS: u64 = 1_000_000;

/// A spot asset counts for 90% of its index as collateral.
pub const HAIRCUT_BPS: u16 = 1_000;

/// 40× and 1.25% maintenance to 10^11 of notional, then 20× and 2.5%, then
/// 10× and 5%.
pub fn risk() -> PerpRisk {
    let tier = |notional_ceiling, initial_bps, maintenance_bps| RiskTier {
        notional_ceiling,
        initial_bps,
        maintenance_bps,
    };
    PerpRisk {
        tiers: vec![
            tier(100_000_000_000, 250, 125),
            tier(10_000_000_000_000, 500, 250),
            tier(1 << 100, 1_000, 500),
        ],
        liquidation_fee_bps: 50,
    }
}

pub fn market_config(cfg: &PerpsConfig, market: u16) -> MarketConfig {
    MarketConfig {
        market,
        base_asset: if cfg.is_perp(market) {
            // Names the underlying, and is never held.
            10_000 + market
        } else {
            cfg.base_asset(market)
        },
        quote_asset: USDC,
        tick_size: 1,
        lot_size: 1,
        maker_fee_bps: -1,
        taker_fee_bps: 4,
        status: MarketStatus::Active,
    }
}

/// A majority of sources must be fresh, within 3 s.
pub fn oracle_config(cfg: &PerpsConfig, market: u16) -> OracleConfig {
    let sources = cfg.params.sources as u16;
    OracleConfig {
        market,
        sources: (0..sources).collect(),
        min_sources: (sources / 2 + 1) as u8,
        max_age_ns: 3_000_000_000,
        max_lag_ns: 1_000_000_000,
        future_tolerance_ns: 1_000_000_000,
        max_move_bps: 0,
        ema_blocks: 150,
    }
}

pub fn funding_config(cfg: &PerpsConfig, market: u16) -> FundingConfig {
    FundingConfig {
        market,
        interval_ns: cfg.params.funding_ms * 1_000_000,
        interest_ppb: 100_000,
        cap_ppb: 5_000_000,
        impact_notional: 2 * cfg.params.maker_lots as u128 * 1_000,
    }
}

/// The chain's configuration, in order.
pub fn admin_actions(cfg: &PerpsConfig) -> Vec<AdminAction> {
    let mut v = vec![AdminAction::Collateral(CollateralConfig {
        asset: USDC,
        haircut_bps: 0,
        price: CollateralPrice::Settlement,
    })];
    for market in 0..cfg.markets() {
        let config = market_config(cfg, market);
        if cfg.is_perp(market) {
            v.push(AdminAction::PerpMarket { config, risk: risk() });
            v.push(AdminAction::OracleConfig(oracle_config(cfg, market)));
            v.push(AdminAction::FundingConfig(funding_config(cfg, market)));
            if cfg.params.speed_bump > 0 {
                v.push(AdminAction::SpeedBump {
                    market,
                    blocks: cfg.params.speed_bump as u8,
                });
            }
        } else {
            v.push(AdminAction::MarketConfig(config));
            v.push(AdminAction::Collateral(CollateralConfig {
                asset: cfg.base_asset(market),
                haircut_bps: HAIRCUT_BPS,
                price: CollateralPrice::Market(market),
            }));
        }
    }
    v
}

/// Cuts a workload into state machine blocks: genesis at height 1, setup in
/// blocks of 50,000, then one block per `block_ms` of arrivals, empty ones
/// included.
pub struct Blocks<'a> {
    w: &'a PerpsWorkload,
    block_ns: u64,
    actions: Vec<AdminAction>,
    height: u64,
    setup: usize,
    next: usize,
    window: u64,
    deposits: u64,
}

impl<'a> Blocks<'a> {
    /// `extra` configuration follows the workload's own at genesis.
    pub fn new(w: &'a PerpsWorkload, block_ms: u64, extra: Vec<AdminAction>) -> Self {
        let mut actions = admin_actions(&w.config);
        actions.extend(extra);
        Blocks {
            w,
            block_ns: block_ms * 1_000_000,
            actions,
            height: 0,
            setup: 0,
            next: 0,
            window: 0,
            deposits: 0,
        }
    }

    /// Whether the next block belongs to the timed part.
    pub fn timed(&self) -> bool {
        self.height > 0 && self.setup == self.w.setup.len()
    }

    fn genesis(&mut self) -> Vec<Input> {
        let mut v: Vec<Input> = (0..self.w.config.accounts)
            .map(|a| {
                let mut pubkey = [0; 32];
                pubkey[..4].copy_from_slice(&a.to_le_bytes());
                Input::RegisterAccount(RegisterAccount {
                    pubkey,
                    possession: [0; 64],
                })
            })
            .collect();
        let actions = std::mem::take(&mut self.actions);
        v.extend((1..).zip(actions).map(|(seq, action)| {
            Input::Admin(AdminTx {
                seq,
                action,
                sig: [0; 64],
            })
        }));
        let fund = self.w.config.params.insurance_per_account * self.w.config.accounts as u64;
        if fund > 0 {
            v.push(self.deposit(state::INSURANCE_ACCOUNT, USDC, fund));
        }
        // The first quotes: perps take no orders before they have a mark.
        while let Some(op @ PerpsOp::Quote { .. }) = self.w.setup.get(self.setup) {
            self.setup += 1;
            let input = self.input(op, 0);
            v.push(input);
        }
        v
    }

    fn deposit(&mut self, account: u32, asset: u16, amount: u64) -> Input {
        self.deposits += 1;
        Input::Deposit(Deposit {
            account,
            asset,
            amount,
            deposit_id: self.deposits,
            attestations: vec![],
        })
    }

    fn input(&mut self, op: &PerpsOp, time_ns: u64) -> Input {
        let order = |account, nonce, body| {
            Input::Order(Order {
                account,
                nonce,
                expiry_height: NO_EXPIRY,
                body,
            })
        };
        let account_op = |account, nonce, body| Input::AccountOp {
            op: AccountOp {
                account,
                nonce,
                body,
                sig: [0; 64],
            },
            channel_key: None,
        };
        match *op {
            PerpsOp::Deposit { account, asset, amount } => self.deposit(account, asset, amount),
            PerpsOp::Quote {
                source,
                market,
                price_ticks,
            } => Input::Oracle(OracleUpdate {
                oracle: source,
                market,
                price_ticks,
                publish_time_ns: time_ns,
                sig: [0; 64],
            }),
            PerpsOp::Place {
                account,
                nonce,
                market,
                side,
                kind,
                reduce_only,
                price_ticks,
                qty_lots,
            } => {
                let body = OrderBody::Place {
                    market,
                    side_kind: side_kind(side, kind, reduce_only),
                    price_ticks,
                    qty_lots,
                };
                order(account, nonce, body)
            }
            PerpsOp::Cancel { account, nonce, target } => {
                let target = OrderId::Nonce(target);
                order(account, nonce, OrderBody::Cancel { target })
            }
            PerpsOp::CancelAll { account, nonce, market } => order(account, nonce, OrderBody::CancelAll { market }),
            PerpsOp::PlaceTrigger {
                account,
                nonce,
                market,
                above,
                trigger_ticks,
                side,
                reduce_only,
                limit_ticks,
                qty_lots,
            } => {
                let trigger = TriggerOrder {
                    market,
                    direction: if above {
                        TriggerDirection::Above
                    } else {
                        TriggerDirection::Below
                    },
                    trigger_ticks,
                    side_kind: side_kind(side, PlaceKind::Market, reduce_only),
                    limit_ticks,
                    qty_lots,
                };
                account_op(account, nonce, AccountOpBody::PlaceTrigger(trigger))
            }
            PerpsOp::CancelTrigger { account, nonce, target } => {
                account_op(account, nonce, AccountOpBody::CancelTrigger { trigger: target })
            }
            PerpsOp::PlaceTwap {
                account,
                nonce,
                market,
                side,
                reduce_only,
                limit_ticks,
                total_lots,
                slices,
                interval_blocks,
            } => {
                let twap = TwapOrder {
                    market,
                    side_kind: side_kind(side, PlaceKind::Market, reduce_only),
                    limit_ticks,
                    total_lots,
                    slices,
                    interval_blocks,
                };
                account_op(account, nonce, AccountOpBody::PlaceTwap(twap))
            }
        }
    }
}

impl Iterator for Blocks<'_> {
    type Item = InputBlock;

    fn next(&mut self) -> Option<InputBlock> {
        let w = self.w;
        self.height += 1;
        let height = self.height;
        if height == 1 {
            return Some(InputBlock {
                height,
                time_ns: 0,
                inputs: self.genesis(),
            });
        }
        if self.setup < w.setup.len() {
            let time_ns = (height - 1) * SETUP_STEP_NS;
            let from = self.setup;
            self.setup = w.setup.len().min(from + SETUP_BLOCK);
            return Some(InputBlock {
                height,
                time_ns,
                inputs: w.setup[from..self.setup]
                    .iter()
                    .map(|op| self.input(op, time_ns))
                    .collect(),
            });
        }
        let opens = self.window * self.block_ns;
        if opens >= w.config.duration_ms * 1_000_000 {
            return None;
        }
        self.window += 1;
        let from = self.next;
        self.next += w.entries[from..].partition_point(|e| e.t_ns < opens + self.block_ns);
        let entries = &w.entries[from..self.next];
        Some(InputBlock {
            height,
            time_ns: START_NS + entries.last().map_or(opens, |e| e.t_ns),
            inputs: entries.iter().map(|e| self.input(&e.op, START_NS + e.t_ns)).collect(),
        })
    }
}

fn side_kind(side: workload::Side, kind: PlaceKind, reduce_only: bool) -> SideKind {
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
    let sk = SideKind::new(side, kind, Stp::CancelMaker);
    if reduce_only { sk.reduce_only() } else { sk }
}
