//! Triggers against a simple model (perps plan, P5), on a generated
//! workload: two perps whose marks wander, jump and go stale, with far more
//! triggers reached at once than the per-block cap lets run.
//!
//! The model keeps each trigger with one flag: whether a fresh mark has
//! reached it. After every block:
//! - only reached triggers fire, each once, and as many as the cap allows;
//! - in each market and direction they fire in the order the mark reached
//!   them, then by account and ID;
//! - a trigger is accepted exactly when it's past the mark and past
//!   everything that market still has waiting to run.
//!
//! At the end the backlog drains, however the marks have moved, and the log
//! replays from snapshots restored along the way.

use std::collections::BTreeMap;

use detrand::Rng;
use merkle::Blinding;
use state::snapshot::{Image, restore};
use state::*;
use types::account::{AccountOp, AccountOpBody, RegisterAccount, TriggerDirection, TriggerOrder};
use types::order::{OrderKind, Side, SideKind, Stp};
use types::system::{
    AdminAction, AdminTx, CollateralConfig, CollateralPrice, Deposit, MarketConfig, MarketStatus, OracleConfig,
    OracleUpdate, PerpRisk, RiskTier,
};

const USDC: u16 = 0;
const PERPS: [u16; 2] = [1, 2];
const ACCOUNTS: u32 = 12;
const CAP: usize = 5;
const SEC: u64 = 1_000_000_000;

type Book = (u16, TriggerDirection);

struct Trigger {
    book: Book,
    price: u64,
    reached: bool,
}

/// Rises in the order the mark reaches triggers.
fn order(d: TriggerDirection, price: u64) -> i64 {
    match d {
        TriggerDirection::Above => price as i64,
        TriggerDirection::Below => -(price as i64),
    }
}

fn blinding() -> Blinding {
    Blinding::new([5; 32])
}

struct Sim {
    s: State,
    committer: Committer,
    nonce: BTreeMap<u32, u64>,
    log: Vec<(InputBlock, BlockOutput, [u8; 32])>,
}

impl Sim {
    fn op(&mut self, account: u32, body: AccountOpBody) -> (u64, Input) {
        let n = self.nonce.entry(account).or_insert(0);
        *n += 1;
        let op = AccountOp {
            account,
            nonce: *n,
            body,
            sig: [0; 64],
        };
        (*n, Input::AccountOp { op, channel_key: None })
    }

    fn quote(&self, market: u16, price_ticks: u64) -> Input {
        Input::Oracle(OracleUpdate {
            oracle: 0,
            market,
            price_ticks,
            publish_time_ns: (self.log.len() as u64 + 1) * SEC,
            sig: [0; 64],
        })
    }

    fn block(&mut self, inputs: Vec<Input>) -> BlockOutput {
        let height = self.log.len() as u64 + 1;
        let block = InputBlock {
            height,
            time_ns: height * SEC,
            inputs,
        };
        let out = self.s.apply(&block).unwrap();
        let root = self.committer.commit(height, &out.changes).state_root;
        self.log.push((block, out.clone(), root));
        out
    }
}

fn genesis() -> Vec<Input> {
    let mut actions = vec![AdminAction::Collateral(CollateralConfig {
        asset: USDC,
        haircut_bps: 0,
        price: CollateralPrice::Settlement,
    })];
    for market in PERPS {
        actions.push(AdminAction::PerpMarket {
            config: MarketConfig {
                market,
                base_asset: 10 + market,
                quote_asset: USDC,
                tick_size: 1,
                lot_size: 1,
                maker_fee_bps: 0,
                taker_fee_bps: 0,
                status: MarketStatus::Active,
            },
            risk: PerpRisk {
                tiers: vec![RiskTier {
                    notional_ceiling: 1 << 100,
                    initial_bps: 500,
                    maintenance_bps: 250,
                }],
                liquidation_fee_bps: 100,
            },
        });
        // Stale after 3 s without a quote.
        actions.push(AdminAction::OracleConfig(OracleConfig {
            market,
            sources: vec![0],
            min_sources: 1,
            max_age_ns: 3 * SEC,
            max_lag_ns: u64::MAX / 4,
            future_tolerance_ns: u64::MAX / 4,
            max_move_bps: 0,
            ema_blocks: u32::MAX,
        }));
    }
    actions.push(AdminAction::ScheduledCap(CAP as u32));
    let mut g: Vec<Input> = (0..ACCOUNTS)
        .map(|i| {
            Input::RegisterAccount(RegisterAccount {
                pubkey: [i as u8; 32],
                possession: [0; 64],
            })
        })
        .collect();
    g.extend((1..).zip(actions).map(|(seq, action)| {
        Input::Admin(AdminTx {
            seq,
            action,
            sig: [0; 64],
        })
    }));
    g.extend((0..ACCOUNTS).map(|account| {
        Input::Deposit(Deposit {
            account,
            asset: USDC,
            amount: 1 << 40,
            deposit_id: account as u64 + 1,
            attestations: vec![],
        })
    }));
    g
}

#[test]
fn reached_triggers_fire_once_in_order_within_the_cap() {
    let mut t = Sim {
        s: State::new(),
        committer: Committer::new(blinding()),
        nonce: BTreeMap::new(),
        log: Vec::new(),
    };
    let mut g = genesis();
    g.extend(PERPS.map(|m| t.quote(m, 1_000)));
    assert!(t.block(g).outcomes.iter().all(|o| o.status == Status::Accepted));

    let mut r = Rng::new(21);
    let mut model: BTreeMap<(u32, u64), Trigger> = BTreeMap::new();
    // How far each market's mark got, while what it reached still waits.
    let mut backlog: BTreeMap<Book, i64> = BTreeMap::new();
    let mut price = BTreeMap::from(PERPS.map(|m| (m, 1_000i64)));
    let mut quiet = BTreeMap::from(PERPS.map(|m| (m, 0u64)));
    let mut stats: BTreeMap<&str, u64> = BTreeMap::new();
    let mut count = |k: &'static str, n: usize| *stats.entry(k).or_default() += n as u64;
    let blocks = 4_000;
    for b in 0..blocks + 500 {
        let draining = b >= blocks;
        let mut inputs = Vec::new();
        let mut expect = Vec::new();
        for _ in 0..if draining { 0 } else { r.below(8) } {
            let account = r.below(ACCOUNTS as u64) as u32;
            let held: Vec<u64> = model
                .range((account, 0)..=(account, u64::MAX))
                .map(|(k, _)| k.1)
                .collect();
            if !held.is_empty() && (held.len() == 64 || r.below(10) == 0) {
                let id = held[r.below(held.len() as u64) as usize];
                inputs.push(t.op(account, AccountOpBody::CancelTrigger { trigger: id }).1);
                expect.push(true);
                model.remove(&(account, id));
                count("cancelled", 1);
                continue;
            }
            let market = PERPS[r.below(2) as usize];
            let up = r.below(2) == 0;
            let direction = if up {
                TriggerDirection::Above
            } else {
                TriggerDirection::Below
            };
            // Round prices, so triggers cluster; now and then on the wrong side.
            let off = (r.below(12) as i64 - 1) * 10;
            let mark = t.s.mark(market).unwrap() as i64;
            let at = ((if up { mark + off } else { mark - off }) / 10 * 10).max(10) as u64;
            let (id, input) = t.op(
                account,
                AccountOpBody::PlaceTrigger(TriggerOrder {
                    market,
                    direction,
                    trigger_ticks: at,
                    side_kind: SideKind::new(Side::Bid, OrderKind::Ioc, Stp::CancelMaker),
                    limit_ticks: 1,
                    qty_lots: 1,
                }),
            );
            inputs.push(input);
            let book = (market, direction);
            let past_mark = order(direction, at) > order(direction, mark as u64);
            let past_backlog = backlog.get(&book).is_none_or(|&far| order(direction, at) > far);
            expect.push(past_mark && past_backlog);
            if past_mark && past_backlog {
                let trigger = Trigger {
                    book,
                    price: at,
                    reached: false,
                };
                model.insert((account, id), trigger);
            } else if past_mark {
                count("refused inside a backlog", 1);
            }
        }
        let placed = inputs.len();
        for m in PERPS {
            let p = price.get_mut(&m).unwrap();
            let jump = if r.below(25) == 0 { 120 } else { 6 };
            *p = (*p + r.below(2 * jump + 1) as i64 - jump as i64).clamp(500, 2_000);
            let q = quiet.get_mut(&m).unwrap();
            if *q > 0 && !draining {
                *q -= 1;
            } else if r.below(60) == 0 && !draining {
                *q = 4 + r.below(6);
            } else {
                inputs.push(t.quote(m, *p as u64));
            }
        }
        let out = t.block(inputs);
        let h = t.log.len();
        let got: Vec<bool> = out
            .outcomes
            .iter()
            .filter(|o| (o.index as usize) < placed)
            .map(|o| o.status == Status::Accepted)
            .collect();
        assert_eq!(got, expect, "placements and cancels, height {h}");

        // What fresh marks have reached.
        let fresh: BTreeMap<u16, u64> = PERPS
            .iter()
            .filter(|&&m| !t.s.is_stale(m))
            .map(|&m| (m, t.s.mark(m).unwrap()))
            .collect();
        count("market stale", PERPS.len() - fresh.len());
        for k in model.values_mut() {
            if let Some(&mark) = fresh.get(&k.book.0) {
                k.reached |= order(k.book.1, k.price) <= order(k.book.1, mark);
            }
        }
        // In each market and direction, in the order the mark reached them.
        let mut waiting: BTreeMap<Book, Vec<(i64, u32, u64)>> = BTreeMap::new();
        for (&(a, id), k) in model.iter().filter(|(_, k)| k.reached && fresh.contains_key(&k.book.0)) {
            waiting
                .entry(k.book)
                .or_default()
                .push((order(k.book.1, k.price), a, id));
        }
        let due: usize = waiting.values().map(Vec::len).sum();
        let mut ran: BTreeMap<Book, Vec<(i64, u32, u64)>> = BTreeMap::new();
        let mut n = 0;
        for e in out.outcomes.iter().flat_map(|o| &o.effects) {
            if let Effect::TriggerFired { account, trigger, .. } = *e {
                let k = model.remove(&(account, trigger)).expect("fired twice, or never placed");
                assert!(k.reached, "fired before the mark reached it, height {h}");
                let row = (order(k.book.1, k.price), account, trigger);
                ran.entry(k.book).or_default().push(row);
                n += 1;
            }
        }
        assert_eq!(n, due.min(CAP), "triggers run, height {h}");
        count("fired", n);
        count("blocks at the cap with more waiting", usize::from(due > CAP));
        for (book, rows) in &ran {
            let all = waiting.get_mut(book).expect("reached");
            all.sort_unstable();
            assert_eq!(rows[..], all[..rows.len()], "order in {book:?}, height {h}");
        }
        for (&m, &mark) in &fresh {
            for d in [TriggerDirection::Above, TriggerDirection::Below] {
                let left = model.values().any(|k| k.book == (m, d) && k.reached);
                let far = order(d, mark).max(backlog.get(&(m, d)).copied().unwrap_or(i64::MIN));
                if left {
                    backlog.insert((m, d), far);
                } else {
                    backlog.remove(&(m, d));
                }
            }
        }
        t.s.audit(&BTreeMap::from([(USDC, (ACCOUNTS as i128) << 40)]));
    }
    println!("{stats:?}");
    assert!(!model.values().any(|k| k.reached), "the backlog drains");
    assert!(backlog.is_empty());
    for k in [
        "fired",
        "blocks at the cap with more waiting",
        "refused inside a backlog",
        "cancelled",
        "market stale",
    ] {
        assert!(stats.get(k).copied().unwrap_or(0) > 50, "too few: {k}");
    }

    // Replayed from a snapshot every 101 blocks, for the 101 after it.
    let mut image = Image::new();
    for (i, (block, out, root)) in t.log.iter().enumerate() {
        image.apply(block.height, &out.changes);
        if block.height % 101 == 0 {
            let r = restore(blinding(), &image.to_state_image(), root, 2).unwrap();
            let (mut state, mut c) = (r.state, r.committer);
            for (block, out, root) in t.log[i + 1..].iter().take(101) {
                assert_eq!(&state.apply(block).unwrap(), out, "height {}", block.height);
                assert_eq!(c.commit(block.height, &out.changes).state_root, *root);
            }
        }
    }
}
