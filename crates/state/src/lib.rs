//! State machine (implementation plan, chunk 3).
//!
//! `State::apply` is a pure function of the state and one block of
//! pre-validated inputs: no clocks, no randomness, no I/O, no hash-order
//! iteration. It records exactly one outcome per input and returns the leaf
//! changes the block made. Hashing those changes into `state_root` is the
//! [`Committer`]'s job, so the two can run on different threads.
//!
//! Funds: a resting or incoming order locks what it could spend. A bid
//! locks quote: notional at its limit price, plus the larger fee rate, plus
//! one tick per lot of slack for per-fill fee rounding, which guarantees its
//! fills never spend more than it locked. An ask locks base. Fees accrue to
//! [`PROTOCOL_ACCOUNT`], so every movement is a transfer and balances are
//! conserved exactly.
//!
//! Perp markets take no locks: positions and cross margin live in [`perp`],
//! and the end-of-block liquidation pass in [`liquidate`].

mod commit;
mod funding;
pub mod input;
mod liquidate;
mod oracle;
pub mod outcome;
mod perp;
pub mod snapshot;
mod speed;
mod trigger;
mod twap;
mod window;

use std::collections::{BTreeMap, BTreeSet};

use book::{Book, Event, Fees, NewOrder, OrderRef};
use borsh::BorshSerialize;
use merkle::Namespace;
use types::account::{AccountOpBody, RegisterAccount};
use types::market_data::{self, BookImage, Level, LevelUpdate, MarketData, MarketUpdate, Trade};
use types::order::{OrderBody, OrderId, OrderKind, Side, SideKind};
use types::system::{
    AdminAction, ChannelPolicy, CollateralConfig, CollateralPrice, Deposit, KeySchedule, MarketConfig, MarketStatus,
    NotarySetChange,
};

use oracle::Oracle;
use types::{AccountId, AssetId, ChannelId, Height, MarketId, PublicKey};

pub use commit::{Committer, StateChanges, StateRoots};
pub use input::{Input, InputBlock};
pub use liquidate::{DEFAULT_LIQUIDATION_CAP, INSURANCE_ACCOUNT};
pub use outcome::{
    BLOCK_LEVEL, CancelReason, ChannelEnd, Code, Deferral, Effect, OrderKey, OutcomeRecord, Status, TwapEnd,
    outcomes_root,
};
pub use perp::{MAX_PERP_LOTS, MAX_PERP_PRICE_TICKS, Margin};
pub use trigger::DEFAULT_SCHEDULED_CAP;
pub use window::Window;

use perp::{Perp, Rate, Slot, collateral_value, requirement};

/// Collects protocol fees. Not a real account: it has no key and can't trade.
pub const PROTOCOL_ACCOUNT: AccountId = AccountId::MAX;
/// Channels idle past the policy's timeout are swept every this many blocks.
pub const IDLE_SWEEP_INTERVAL: u64 = 64;
/// Bounds on a market's tick and lot sizes, so asset amounts fit in `u128`.
pub const MAX_TICK_OR_LOT: u64 = 1 << 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, BorshSerialize)]
pub struct Balance {
    pub free: u128,
    pub locked: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Account {
    pubkey: PublicKey,
    nonces: Window,
    channels: u16,
}

#[derive(Clone)]
struct Market {
    config: MarketConfig,
    book: Book,
    /// The price set directly by any pinned oracle, for a spot market
    /// without an [`Oracle`]. Unused once a market has one.
    oracle_price: Option<u64>,
    /// Present for a perp market.
    perp: Option<Perp>,
    /// Oracle aggregation, if configured. Perp markets need one to trade.
    oracle: Option<Oracle>,
    /// Blocks an order that can match on arrival waits (P5); 0 for none.
    speed_bump: u8,
}

impl Market {
    /// The mark: the oracle's, or the directly set price.
    fn mark(&self) -> Option<u64> {
        match &self.oracle {
            Some(o) => o.mark,
            None => self.oracle_price,
        }
    }

    /// The index, which prices collateral: the oracle's, or the directly
    /// set price.
    fn index(&self) -> Option<u64> {
        match &self.oracle {
            Some(o) => o.index,
            None => self.oracle_price,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Lock {
    asset: AssetId,
    amount: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Channel {
    account: AccountId,
    key: [u8; 32],
    active_from: Height,
    expires_at: Height,
    last_used: Height,
    seqs: Window,
}

/// A state leaf touched in the current block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Leaf {
    Balance(AccountId, AssetId),
    Account(AccountId),
    Order(MarketId, OrderKey),
    Market(MarketId),
    Channel(ChannelId),
    Global,
    Deposit(u64),
    Position(AccountId, MarketId),
    Margin(AccountId),
    Collateral(AssetId),
    Oracle(MarketId),
    Funding(MarketId),
    Trigger(AccountId, u64),
    Twap(AccountId, u64),
    Queued(Height, Height, u32),
    TriggerDue(MarketId, types::account::TriggerDirection),
}

/// The stages of [`State::apply`], in order, each named for the work that
/// just ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Expired and idle channels.
    Channels,
    /// Orders that waited out a speed bump.
    Released,
    /// TWAP children.
    Twaps,
    Inputs,
    /// Indexes and marks.
    Oracles,
    Triggers,
    Funding,
    Liquidation,
    /// The change set and the market data.
    Output,
}

impl Stage {
    pub const ALL: [Stage; 9] = [
        Stage::Channels,
        Stage::Released,
        Stage::Twaps,
        Stage::Inputs,
        Stage::Oracles,
        Stage::Triggers,
        Stage::Funding,
        Stage::Liquidation,
        Stage::Output,
    ];
}

/// What one block did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockOutput {
    pub height: Height,
    /// The block-level record (if any) first, then one per input, in order.
    pub outcomes: Vec<OutcomeRecord>,
    pub changes: StateChanges,
    /// The public feed message for this block (chunk 8).
    pub market_data: MarketData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// Blocks must arrive at consecutive heights.
    WrongHeight { expected: Height, got: Height },
}

const DEFAULT_POLICY: ChannelPolicy = ChannelPolicy {
    max_lifetime_blocks: 172_800,
    idle_timeout_blocks: 7_200,
    max_per_account: 16,
};

/// Cloneable for tests that compare against a reference; a replica never
/// needs to.
#[derive(Clone)]
pub struct State {
    height: Height,
    accounts: Vec<Account>,
    balances: BTreeMap<(AccountId, AssetId), Balance>,
    markets: BTreeMap<MarketId, Market>,
    /// Market of every resting order.
    resting: BTreeMap<OrderKey, MarketId>,
    /// What each resting (or in-flight) order has locked and not yet spent.
    locks: BTreeMap<OrderKey, Lock>,
    channels: BTreeMap<ChannelId, Channel>,
    channel_expiry: BTreeSet<(Height, ChannelId)>,
    next_channel: ChannelId,
    policy: ChannelPolicy,
    admin_seq: u64,
    deposits: BTreeSet<u64>,
    notary_set: Option<NotarySetChange>,
    /// The custody set's key schedule (only its hash is committed, in the
    /// global leaf, once there is one).
    key_schedule: Option<KeySchedule>,
    dirty: BTreeSet<Leaf>,
    /// Trades in the current block, by market, in execution order.
    trades: BTreeMap<MarketId, Vec<Trade>>,
    /// Collateral assets, and the settlement asset among them.
    collateral: BTreeMap<AssetId, CollateralConfig>,
    settlement: Option<AssetId>,
    /// Every perp market an account has a position or resting order in.
    slots: BTreeMap<(AccountId, MarketId), Slot>,
    /// Perps cash: never positive (see [`perp`]); absent when zero.
    cash: BTreeMap<AccountId, i128>,
    /// Resting stop and take-profit triggers by (account, trigger ID), and
    /// the trigger book: (market, direction, trigger price, account, ID).
    triggers: BTreeMap<(AccountId, u64), types::account::TriggerOrder>,
    trigger_book: BTreeSet<trigger::BookKey>,
    /// Where the per-block cap left fired triggers waiting: how far the mark
    /// reached, as a rank (see [`trigger::rank`]).
    trigger_due: BTreeMap<(MarketId, types::account::TriggerDirection), u64>,
    /// Live TWAPs by (account, TWAP ID), and when each next runs: (height,
    /// account, ID).
    twaps: BTreeMap<(AccountId, u64), twap::Twap>,
    twap_schedule: BTreeSet<(Height, AccountId, u64)>,
    /// Orders waiting out a speed bump, by (target height, height queued,
    /// position), and where each order is. The position counts from 0 in
    /// each block, so it needn't be committed.
    queue: BTreeMap<speed::QueuePos, speed::Queued>,
    queued: BTreeMap<OrderKey, speed::QueuePos>,
    queue_next: u32,
    /// Side and remaining lots of every resting perp order: what its
    /// account's slot counts. Derived from the books.
    perp_orders: BTreeMap<OrderKey, (Side, u64)>,
    /// What the vault holds of each token: deposits less withdrawals.
    /// Withdrawals may never take it below zero, so the vault never owes
    /// more of a token than it holds, even while an account owes the
    /// settlement asset against other collateral. Derived: it equals each
    /// token's balances, plus cash less entry cost for the settlement asset.
    net_deposits: BTreeMap<AssetId, u128>,
    /// Most liquidation orders a block may place.
    liquidation_cap: u32,
    /// Fired triggers and TWAP children one block may run.
    scheduled_cap: u32,
    /// How walks over every account are run; not part of the state.
    walks: liquidate::Walks,
    /// Tests only: leave out the liquidation pass, to see the state it starts from.
    #[cfg(feature = "test-hooks")]
    skip_liquidation: bool,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

fn key(r: &OrderRef) -> OrderKey {
    OrderKey {
        account: r.account,
        id: r.id,
    }
}

fn side_byte(s: Side) -> u8 {
    if s == Side::Bid { 0 } else { 1 }
}

impl State {
    pub fn new() -> Self {
        State {
            height: 0,
            accounts: Vec::new(),
            balances: BTreeMap::new(),
            markets: BTreeMap::new(),
            resting: BTreeMap::new(),
            locks: BTreeMap::new(),
            channels: BTreeMap::new(),
            channel_expiry: BTreeSet::new(),
            next_channel: 1,
            policy: DEFAULT_POLICY,
            admin_seq: 0,
            deposits: BTreeSet::new(),
            notary_set: None,
            key_schedule: None,
            // The global leaf exists from the first block, so the set of
            // leaves is a function of the state alone (see `snapshot`).
            dirty: BTreeSet::from([Leaf::Global]),
            trades: BTreeMap::new(),
            collateral: BTreeMap::new(),
            settlement: None,
            slots: BTreeMap::new(),
            cash: BTreeMap::new(),
            triggers: BTreeMap::new(),
            trigger_book: BTreeSet::new(),
            trigger_due: BTreeMap::new(),
            twaps: BTreeMap::new(),
            twap_schedule: BTreeSet::new(),
            queue: BTreeMap::new(),
            queued: BTreeMap::new(),
            queue_next: 0,
            perp_orders: BTreeMap::new(),
            net_deposits: BTreeMap::new(),
            liquidation_cap: DEFAULT_LIQUIDATION_CAP,
            scheduled_cap: DEFAULT_SCHEDULED_CAP,
            walks: liquidate::Walks::default(),
            #[cfg(feature = "test-hooks")]
            skip_liquidation: false,
        }
    }

    pub fn height(&self) -> Height {
        self.height
    }

    pub fn balance(&self, account: AccountId, asset: AssetId) -> Balance {
        self.balances.get(&(account, asset)).copied().unwrap_or_default()
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn account_key(&self, account: AccountId) -> Option<PublicKey> {
        self.accounts.get(account as usize).map(|a| a.pubkey)
    }

    pub fn nonce_window(&self, account: AccountId) -> Option<Window> {
        self.accounts.get(account as usize).map(|a| a.nonces)
    }

    /// Every non-zero balance an account holds, by asset.
    pub fn balances_of(&self, account: AccountId) -> Vec<(AssetId, Balance)> {
        self.balances
            .range((account, 0)..=(account, AssetId::MAX))
            .filter(|(_, b)| **b != Balance::default())
            .map(|((_, asset), b)| (*asset, *b))
            .collect()
    }

    /// An account's resting orders, in order-ID order, with what each has locked.
    pub fn orders_of(&self, account: AccountId) -> Vec<(MarketId, book::Resting, u128)> {
        let from = OrderKey {
            account,
            id: OrderId::Nonce(0),
        };
        self.resting
            .range(from..)
            .take_while(|(k, _)| k.account == account)
            .filter_map(|(k, m)| {
                let r = self.markets[m].book.get(&OrderRef {
                    account: k.account,
                    id: k.id,
                })?;
                Some((*m, r, self.locks.get(k).map_or(0, |l| l.amount)))
            })
            .collect()
    }

    /// An account's position in a perp market: signed lots and signed entry cost.
    pub fn position(&self, account: AccountId, market: MarketId) -> (i64, i128) {
        self.slots.get(&(account, market)).map_or((0, 0), |s| (s.size, s.cost))
    }

    /// An account's open positions, by market: signed lots and signed
    /// entry cost.
    pub fn positions_of(&self, account: AccountId) -> Vec<(MarketId, i64, i128)> {
        self.slots
            .range((account, 0)..=(account, MarketId::MAX))
            .filter(|(_, s)| s.size != 0)
            .map(|(&(_, market), s)| (market, s.size, s.cost))
            .collect()
    }

    /// What an account's position in a perp market owes (negative) or is
    /// owed in funding since it was last settled.
    pub fn pending_funding(&self, account: AccountId, market: MarketId) -> i128 {
        self.slots
            .get(&(account, market))
            .map_or(0, |s| funding::pending(s, self.funding_index(market)))
    }

    /// An account's perps cash: zero or a debt.
    pub fn cash(&self, account: AccountId) -> i128 {
        self.cash.get(&account).copied().unwrap_or(0)
    }

    /// An account's margin at current marks.
    pub fn margin(&self, account: AccountId) -> Margin {
        self.margin_with(account, None)
    }

    /// A market's mark: its oracle's, or the price set directly.
    pub fn mark(&self, market: MarketId) -> Option<u64> {
        self.markets.get(&market)?.mark()
    }

    /// A market's index, which prices collateral.
    pub fn index(&self, market: MarketId) -> Option<u64> {
        self.markets.get(&market)?.index()
    }

    /// Whether a market's oracle has too few fresh sources.
    pub fn is_stale(&self, market: MarketId) -> bool {
        self.markets
            .get(&market)
            .and_then(|m| m.oracle.as_ref())
            .is_some_and(|o| o.stale)
    }

    /// Long lots in a perp market, which equal short lots.
    pub fn open_interest(&self, market: MarketId) -> Option<u64> {
        self.markets.get(&market)?.perp.as_ref().map(|p| p.open_interest)
    }

    /// Threads for the walks over every account in the liquidation pass
    /// (default 4). Only speed depends on it, so replicas may differ. Not
    /// part of the state: a restored one starts at the default.
    pub fn set_walk_threads(&mut self, threads: usize) {
        self.walks.threads = threads.max(1);
    }

    /// Tests only: split the walks however few accounts there are, and sort
    /// the ADL queues `adl_batch` entries at a time.
    #[cfg(feature = "test-hooks")]
    pub fn force_walks(&mut self, threads: usize, adl_batch: usize) {
        self.walks = liquidate::Walks {
            threads,
            min_accounts: 0,
            adl_batch,
        };
    }

    /// Tests only: whether `apply` leaves out the liquidation pass, so a test
    /// can see the state the pass starts from (and run a reference on it).
    #[cfg(feature = "test-hooks")]
    pub fn skip_liquidation(&mut self, skip: bool) {
        self.skip_liquidation = skip;
    }

    #[cfg(feature = "test-hooks")]
    fn liquidation_skipped(&self) -> bool {
        self.skip_liquidation
    }

    #[cfg(not(feature = "test-hooks"))]
    fn liquidation_skipped(&self) -> bool {
        false
    }

    /// The insurance fund's free settlement-asset balance: what it can pay
    /// out to cover deficits.
    pub fn insurance_fund(&self) -> u128 {
        self.settlement.map_or(0, |a| self.balance(INSURANCE_ACCOUNT, a).free)
    }

    /// What the insurance fund owes, in the settlement asset, for the
    /// collateral it took from bankrupt accounts (held as its ordinary
    /// balances). Repaid only once that collateral is converted.
    pub fn insurance_debt(&self) -> u128 {
        self.cash(INSURANCE_ACCOUNT).unsigned_abs()
    }

    /// The liquidation scan alone over a range of accounts: how many are
    /// below maintenance. For measuring a parallel pre-pass.
    #[cfg(feature = "test-hooks")]
    pub fn scan_below_maintenance(&self, accounts: std::ops::RangeInclusive<AccountId>) -> usize {
        self.below_maintenance(accounts).len()
    }

    pub fn liquidation_cap(&self) -> u32 {
        self.liquidation_cap
    }

    /// Fired triggers and TWAP children one block may run.
    pub fn scheduled_cap(&self) -> u32 {
        self.scheduled_cap
    }

    pub fn settlement_asset(&self) -> Option<AssetId> {
        self.settlement
    }

    pub fn resting_orders(&self) -> usize {
        self.resting.len()
    }

    pub fn book(&self, market: MarketId) -> Option<&Book> {
        self.markets.get(&market).map(|m| &m.book)
    }

    /// For pre-validation: the key of a channel usable at `height`.
    pub fn channel_key(&self, channel: ChannelId, height: Height) -> Option<([u8; 32], AccountId)> {
        self.channels
            .get(&channel)
            .filter(|c| c.active_from <= height && c.expires_at >= height)
            .map(|c| (c.key, c.account))
    }

    pub fn open_channels(&self) -> usize {
        self.channels.len()
    }

    /// Applies one block. The block must be at the next height.
    pub fn apply(&mut self, block: &InputBlock) -> Result<BlockOutput, ApplyError> {
        self.apply_observed(block, |_, _, _| {})
    }

    /// [`State::apply`], calling `observe` as each stage ends with the state
    /// and the outcome records so far. It only looks: a bench reads its own
    /// clock there, and a test checks a stage against the state it started
    /// from.
    pub fn apply_observed(
        &mut self,
        block: &InputBlock,
        mut observe: impl FnMut(Stage, &State, &[OutcomeRecord]),
    ) -> Result<BlockOutput, ApplyError> {
        let expected = self.height + 1;
        if block.height != expected {
            return Err(ApplyError::WrongHeight {
                expected,
                got: block.height,
            });
        }
        let h = block.height;
        self.height = h;
        self.queue_next = 0;
        let mut outcomes = Vec::with_capacity(block.inputs.len() + 1);
        let mut block_effects = Vec::new();
        self.collect_channels(h, &mut block_effects);
        if !block_effects.is_empty() {
            outcomes.push(OutcomeRecord {
                index: BLOCK_LEVEL,
                status: Status::Accepted,
                effects: block_effects,
            });
        }
        observe(Stage::Channels, self, &outcomes);
        // Orders that waited out a speed bump, then TWAP children due this
        // block, before its inputs.
        let mut released = Vec::new();
        self.release_queued(h, &mut released);
        if !released.is_empty() {
            outcomes.push(OutcomeRecord {
                index: BLOCK_LEVEL,
                status: Status::Accepted,
                effects: released,
            });
        }
        observe(Stage::Released, self, &outcomes);
        let mut twaps = Vec::new();
        // Fired triggers and TWAP children share a cap. TWAPs run first, so
        // they get at most half: they can't hold back a stop.
        let scheduled = self.scheduled_cap as usize;
        let children = self.run_twaps(h, scheduled / 2, &mut twaps);
        if !twaps.is_empty() {
            outcomes.push(OutcomeRecord {
                index: BLOCK_LEVEL,
                status: Status::Accepted,
                effects: twaps,
            });
        }
        observe(Stage::Twaps, self, &outcomes);
        for (i, input) in block.inputs.iter().enumerate() {
            let mut effects = Vec::new();
            let status = match self.apply_input(h, block.time_ns, input, &mut effects) {
                Ok(()) => Status::Accepted,
                Err(code) => Status::Rejected(code),
            };
            outcomes.push(OutcomeRecord {
                index: i as u32,
                status,
                effects,
            });
        }
        observe(Stage::Inputs, self, &outcomes);
        self.aggregate_oracles(block.time_ns);
        observe(Stage::Oracles, self, &outcomes);
        // Triggers fire on the new mark, before funding and liquidation.
        let mut fired = Vec::new();
        self.fire_triggers(h, scheduled - children, &mut fired);
        if !fired.is_empty() {
            outcomes.push(OutcomeRecord {
                index: BLOCK_LEVEL,
                status: Status::Accepted,
                effects: fired,
            });
        }
        observe(Stage::Triggers, self, &outcomes);
        let mut funding = Vec::new();
        self.fund(block.time_ns, &mut funding);
        if !funding.is_empty() {
            outcomes.push(OutcomeRecord {
                index: BLOCK_LEVEL,
                status: Status::Accepted,
                effects: funding,
            });
        }
        observe(Stage::Funding, self, &outcomes);
        // Liquidation runs against the marks just set.
        let mut liquidations = Vec::new();
        if !self.liquidation_skipped() {
            self.liquidate(h, &mut liquidations);
        }
        if !liquidations.is_empty() {
            outcomes.push(OutcomeRecord {
                index: BLOCK_LEVEL,
                status: Status::Accepted,
                effects: liquidations,
            });
        }
        observe(Stage::Liquidation, self, &outcomes);
        let out = BlockOutput {
            height: h,
            outcomes,
            changes: self.drain_changes(),
            market_data: self.drain_market_data(h),
        };
        observe(Stage::Output, self, &out.outcomes);
        Ok(out)
    }

    /// Trades and changed levels per market, plus full images at image
    /// heights. Only aggregates: nothing identifies an account or order.
    fn drain_market_data(&mut self, h: Height) -> MarketData {
        let image_height = h.is_multiple_of(market_data::IMAGE_EVERY);
        let mut trades = std::mem::take(&mut self.trades);
        let mut markets = Vec::new();
        for (id, m) in self.markets.iter_mut() {
            let levels: Vec<LevelUpdate> = m
                .book
                .take_level_changes()
                .into_iter()
                .map(|c| LevelUpdate {
                    side: side_byte(c.side),
                    price_ticks: c.price_ticks,
                    qty_lots: c.qty,
                    count: c.count,
                })
                .collect();
            let trades = trades.remove(id).unwrap_or_default();
            let image = image_height.then(|| {
                let level = |(price_ticks, qty_lots, count)| Level {
                    price_ticks,
                    qty_lots,
                    count,
                };
                BookImage {
                    bids: m.book.depth(Side::Bid, usize::MAX).into_iter().map(level).collect(),
                    asks: m.book.depth(Side::Ask, usize::MAX).into_iter().map(level).collect(),
                }
            });
            if !levels.is_empty() || !trades.is_empty() || image.is_some() {
                markets.push(MarketUpdate {
                    market: *id,
                    trades,
                    levels,
                    image,
                });
            }
        }
        MarketData { markets }
    }

    fn apply_input(&mut self, h: Height, now_ns: u64, input: &Input, fx: &mut Vec<Effect>) -> Result<(), Code> {
        match input {
            Input::Rejected(code) => Err(*code),
            Input::Order(o) => {
                self.use_nonce(o.account, o.nonce)?;
                self.apply_order(h, o.account, o.expiry_height, o.body, OrderId::Nonce(o.nonce), fx)
            }
            Input::ChannelOrder { channel, seq, order } => {
                let c = self
                    .channels
                    .get_mut(channel)
                    .filter(|c| c.active_from <= h && c.expires_at >= h);
                let c = c.ok_or(Code::Channel)?;
                if !c.seqs.use_number(*seq as u64) {
                    return Err(Code::Nonce);
                }
                c.last_used = h;
                let account = c.account;
                self.dirty.insert(Leaf::Channel(*channel));
                let id = OrderId::Channel {
                    channel: *channel,
                    seq: *seq,
                };
                self.apply_order(h, account, order.expiry_height, order.body, id, fx)
            }
            Input::AccountOp { op, channel_key } => {
                self.use_nonce(op.account, op.nonce)?;
                self.apply_account_op(h, op.account, op.nonce, op.body, *channel_key, fx)
            }
            Input::RegisterAccount(RegisterAccount { pubkey, .. }) => {
                let id = self.accounts.len() as AccountId;
                if id >= INSURANCE_ACCOUNT {
                    return Err(Code::Invalid);
                }
                self.accounts.push(Account {
                    pubkey: *pubkey,
                    nonces: Window::default(),
                    channels: 0,
                });
                self.dirty.insert(Leaf::Account(id));
                fx.push(Effect::AccountRegistered { account: id });
                Ok(())
            }
            Input::Deposit(d) => self.apply_deposit(d, fx),
            Input::Admin(a) => {
                if a.seq != self.admin_seq + 1 {
                    return Err(Code::Invalid);
                }
                self.apply_admin(&a.action, fx)?;
                self.admin_seq = a.seq;
                self.dirty.insert(Leaf::Global);
                Ok(())
            }
            Input::Oracle(o) => {
                let m = self.markets.get_mut(&o.market).ok_or(Code::Context)?;
                match &mut m.oracle {
                    // Recorded now; it moves the index and mark at the end of the block.
                    Some(oracle) => {
                        oracle
                            .quote(o.oracle, o.price_ticks, o.publish_time_ns, now_ns)
                            .map_err(|_| Code::Invalid)?;
                        self.dirty.insert(Leaf::Oracle(o.market));
                        fx.push(Effect::OracleQuote {
                            market: o.market,
                            oracle: o.oracle,
                            price_ticks: o.price_ticks,
                        });
                    }
                    // A perp market is priced only through its oracle config.
                    None if m.perp.is_some() => return Err(Code::Context),
                    None => {
                        m.oracle_price = Some(o.price_ticks);
                        self.dirty.insert(Leaf::Market(o.market));
                        fx.push(Effect::OraclePrice {
                            market: o.market,
                            price_ticks: o.price_ticks,
                        });
                    }
                }
                Ok(())
            }
            Input::NotarySetChange(n) => {
                self.notary_set = Some(n.clone());
                self.dirty.insert(Leaf::Global);
                fx.push(Effect::NotarySetChanged);
                Ok(())
            }
            Input::KeyEpoch { epoch, start_ns, head } => {
                let s = self.key_schedule.get_or_insert_with(KeySchedule::default);
                if !s.schedule(*epoch, *start_ns, head.clone()) {
                    return Err(Code::Context);
                }
                self.dirty.insert(Leaf::Global);
                fx.push(Effect::KeyEpochScheduled { epoch: *epoch });
                Ok(())
            }
        }
    }

    fn use_nonce(&mut self, account: AccountId, nonce: u64) -> Result<(), Code> {
        let a = self.accounts.get_mut(account as usize).ok_or(Code::Context)?;
        if !a.nonces.use_number(nonce) {
            return Err(Code::Nonce);
        }
        self.dirty.insert(Leaf::Account(account));
        Ok(())
    }

    /// Places an order: an input's, or a fired trigger's. Reduce-only
    /// orders are clipped first; perp orders are checked for margin, spot
    /// orders lock what they could spend.
    #[allow(clippy::too_many_arguments)]
    fn place_order(
        &mut self,
        h: Height,
        me: OrderKey,
        market: MarketId,
        side_kind: SideKind,
        price_ticks: u64,
        mut qty_lots: u64,
        expiry: u32,
        fx: &mut Vec<Effect>,
    ) -> Result<(), Code> {
        let (account, id) = (me.account, me.id);
        let m = self.markets.get(&market).ok_or(Code::Context)?;
        if m.config.status != MarketStatus::Active {
            return Err(Code::Context);
        }
        if self.resting.contains_key(&me) {
            return Err(Code::Book);
        }
        let side = side_kind.side();
        if side_kind.is_reduce_only() {
            qty_lots = self.reduce_only_qty(account, market, side_kind, qty_lots)?;
        }
        if m.perp.is_some() {
            self.check_perp_order(account, market, side, price_ticks, qty_lots)?;
        } else {
            let cfg = m.config;
            self.lock_spot(account, &cfg, side, price_ticks, qty_lots, me)?;
        }
        let order = NewOrder {
            account,
            id,
            side,
            kind: side_kind.kind(),
            stp: side_kind.stp(),
            price_ticks,
            qty_lots,
            expiry_height: expiry,
        };
        let mut events = Vec::new();
        self.markets
            .get_mut(&market)
            .expect("checked")
            .book
            .place(order, h, &mut events);
        let rejected = events.iter().any(|e| matches!(e, Event::Rejected { .. }));
        self.settle(market, &events, Some(me), fx);
        if rejected { Err(Code::Book) } else { Ok(()) }
    }

    fn apply_order(
        &mut self,
        h: Height,
        account: AccountId,
        expiry: u32,
        body: OrderBody,
        id: OrderId,
        fx: &mut Vec<Effect>,
    ) -> Result<(), Code> {
        if (expiry as u64) < h {
            return Err(Code::Expired);
        }
        let me = OrderKey { account, id };
        match body {
            OrderBody::Place {
                market,
                side_kind,
                price_ticks,
                qty_lots,
            } if self.delayed(market, side_kind.kind()) => self.enqueue(
                h,
                me,
                market,
                side_kind,
                price_ticks,
                qty_lots,
                expiry,
                speed::Source::Input,
                fx,
            ),
            OrderBody::Place {
                market,
                side_kind,
                price_ticks,
                qty_lots,
            } => self.place_order(h, me, market, side_kind, price_ticks, qty_lots, expiry, fx),
            OrderBody::Cancel { target } => {
                let target = OrderKey { account, id: target };
                if self.cancel_queued(target, CancelReason::User, fx) {
                    return Ok(());
                }
                let market = *self.resting.get(&target).ok_or(Code::Book)?;
                if self.markets[&market].config.status == MarketStatus::Halted {
                    return Err(Code::Context);
                }
                let mut events = Vec::new();
                let r = OrderRef { account, id: target.id };
                self.markets
                    .get_mut(&market)
                    .expect("resting order's market")
                    .book
                    .cancel(r, &mut events);
                self.settle(market, &events, None, fx);
                Ok(())
            }
            OrderBody::CancelAll { market } => {
                let m = self.markets.get_mut(&market).ok_or(Code::Context)?;
                if m.config.status == MarketStatus::Halted {
                    return Err(Code::Context);
                }
                let mut events = Vec::new();
                m.book.cancel_all(account, &mut events);
                self.settle(market, &events, None, fx);
                self.cancel_triggers_in(account, market, fx);
                self.cancel_queued_for(account, Some(market), CancelReason::CancelAll, fx);
                self.cancel_twaps(account, Some(market), outcome::TwapEnd::CancelAll, fx);
                Ok(())
            }
        }
    }

    /// Settles a book call's events: moves funds for fills, then releases
    /// the remaining lock of every touched order that is no longer resting.
    fn settle(&mut self, market: MarketId, events: &[Event], incoming: Option<OrderKey>, fx: &mut Vec<Effect>) {
        let cfg = self.markets[&market].config;
        let is_perp = self.markets[&market].perp.is_some();
        let tick = cfg.tick_size as u128;
        let lot = cfg.lot_size as u128;
        let mut touched: BTreeSet<OrderKey> = incoming.into_iter().collect();
        for e in events {
            match *e {
                Event::Fill {
                    maker,
                    taker,
                    taker_side,
                    price_ticks,
                    qty_lots,
                    maker_fee,
                    taker_fee,
                } => {
                    let (maker, taker) = (key(&maker), key(&taker));
                    touched.insert(maker);
                    touched.insert(taker);
                    let quote_amount = price_ticks as u128 * qty_lots as u128 * tick;
                    let base_amount = qty_lots as u128 * lot;
                    let (maker_fee, taker_fee) = (maker_fee * tick as i128, taker_fee * tick);
                    let (buyer, seller) = if taker_side == Side::Bid {
                        (taker, maker)
                    } else {
                        (maker, taker)
                    };
                    if is_perp {
                        fx.push(Effect::Fill {
                            market,
                            maker,
                            taker,
                            taker_side: side_byte(taker_side),
                            price_ticks,
                            qty_lots,
                            quote_amount,
                            maker_fee,
                            taker_fee,
                        });
                        let price = price_ticks as u128 * tick;
                        for (who, fee) in [(taker, taker_fee as i128), (maker, maker_fee)] {
                            self.settle_funding(who.account, market, fx);
                            let realized = self.perp_fill(who.account, market, who == buyer, qty_lots, price);
                            self.cash_delta(who.account, realized - fee);
                            let size = self.slots[&(who.account, market)].size;
                            fx.push(Effect::Position {
                                market,
                                account: who.account,
                                size,
                                realized,
                            });
                        }
                        let net = taker_fee as i128 + maker_fee;
                        let settlement = self.settlement.expect("perp markets need a settlement asset");
                        self.credit(PROTOCOL_ACCOUNT, settlement, net as u128);
                        self.trades.entry(market).or_default().push(Trade {
                            price_ticks,
                            qty_lots,
                            taker_side: side_byte(taker_side),
                        });
                        continue;
                    }
                    // Buyer pays quote from its lock and receives base.
                    self.spend_lock(buyer, quote_amount);
                    self.credit(buyer.account, cfg.base_asset, base_amount);
                    // Seller delivers base from its lock and receives quote.
                    self.spend_lock(seller, base_amount);
                    self.credit(seller.account, cfg.quote_asset, quote_amount);
                    // Fees, in quote: a buyer pays from its lock, a seller from its proceeds.
                    for (who, fee) in [(taker, taker_fee as i128), (maker, maker_fee)] {
                        if fee >= 0 {
                            let fee = fee as u128;
                            if who == buyer {
                                self.spend_lock(who, fee);
                            } else {
                                self.debit_free(who.account, cfg.quote_asset, fee);
                            }
                        } else {
                            self.credit(who.account, cfg.quote_asset, fee.unsigned_abs());
                        }
                    }
                    let net = taker_fee as i128 + maker_fee;
                    debug_assert!(net >= 0, "fees net out negative");
                    self.credit(PROTOCOL_ACCOUNT, cfg.quote_asset, net as u128);
                    self.trades.entry(market).or_default().push(Trade {
                        price_ticks,
                        qty_lots,
                        taker_side: side_byte(taker_side),
                    });
                    fx.push(Effect::Fill {
                        market,
                        maker,
                        taker,
                        taker_side: side_byte(taker_side),
                        price_ticks,
                        qty_lots,
                        quote_amount,
                        maker_fee,
                        taker_fee,
                    });
                }
                Event::Rested {
                    order,
                    price_ticks,
                    qty_lots,
                    ..
                } => {
                    let k = key(&order);
                    self.resting.insert(k, market);
                    touched.insert(k);
                    // The book's next priority number moved.
                    self.dirty.insert(Leaf::Market(market));
                    fx.push(Effect::Rested {
                        market,
                        order: k,
                        price_ticks,
                        qty_lots,
                    });
                }
                Event::Cancelled {
                    order,
                    qty_lots,
                    reason,
                } => {
                    let k = key(&order);
                    touched.insert(k);
                    let reason = match reason {
                        book::CancelReason::User => CancelReason::User,
                        book::CancelReason::CancelAll => CancelReason::CancelAll,
                        book::CancelReason::Unfilled => CancelReason::Unfilled,
                        book::CancelReason::SelfTrade => CancelReason::SelfTrade,
                        book::CancelReason::Expired => CancelReason::Expired,
                        book::CancelReason::Liquidation => CancelReason::Liquidation,
                    };
                    fx.push(Effect::Cancelled {
                        market,
                        order: k,
                        qty_lots,
                        reason,
                    });
                }
                Event::Rejected { order, .. } => {
                    touched.insert(key(&order));
                }
            }
        }
        let book = &self.markets[&market].book;
        let gone: Vec<OrderKey> = touched
            .iter()
            .copied()
            .filter(|k| {
                book.get(&OrderRef {
                    account: k.account,
                    id: k.id,
                })
                .is_none()
            })
            .collect();
        for k in &touched {
            self.dirty.insert(Leaf::Order(market, *k));
        }
        if is_perp {
            self.reconcile_perp_orders(market, &touched);
        }
        for k in gone {
            self.resting.remove(&k);
            if let Some(l) = self.locks.remove(&k) {
                let b = self
                    .balances
                    .get_mut(&(k.account, l.asset))
                    .expect("locked balance exists");
                b.locked -= l.amount;
                b.free += l.amount;
                self.dirty.insert(Leaf::Balance(k.account, l.asset));
            }
        }
    }

    /// Locks what a spot order could spend. An account trading perps may
    /// lock collateral only while it keeps its initial margin.
    fn lock_spot(
        &mut self,
        account: AccountId,
        cfg: &MarketConfig,
        side: Side,
        price_ticks: u64,
        qty_lots: u64,
        me: OrderKey,
    ) -> Result<(), Code> {
        let (asset, amount) = lock_for(cfg, side, price_ticks, qty_lots).ok_or(Code::Funds)?;
        // Rejection paths must not create empty balance entries.
        let bal = self
            .balances
            .get_mut(&(account, asset))
            .filter(|b| b.free >= amount)
            .ok_or(Code::Funds)?;
        bal.free -= amount;
        bal.locked += amount;
        if self.collateral.contains_key(&asset) && self.has_perps(account) && !self.margin(account).meets_initial() {
            let bal = self.balances.get_mut(&(account, asset)).expect("just locked");
            bal.free += amount;
            bal.locked -= amount;
            return Err(Code::Funds);
        }
        self.dirty.insert(Leaf::Balance(account, asset));
        self.locks.insert(me, Lock { asset, amount });
        Ok(())
    }

    /// Checks a perp order, counting its full quantity as resting on its
    /// side. An order that doesn't add to the account's worse side in this
    /// market is always allowed, so an account below its initial margin can
    /// still reduce. Any other order must stay within the market's last
    /// bracket and leave the account at or above its initial margin.
    fn check_perp_order(
        &self,
        account: AccountId,
        market: MarketId,
        side: Side,
        price_ticks: u64,
        qty_lots: u64,
    ) -> Result<(), Code> {
        if price_ticks > MAX_PERP_PRICE_TICKS || qty_lots > MAX_PERP_LOTS {
            return Err(Code::Book);
        }
        let mk = &self.markets[&market];
        let oracle = mk.oracle.as_ref().ok_or(Code::Context)?;
        let mark = oracle.mark.ok_or(Code::Context)?;
        let before = self.slots.get(&(account, market)).copied().unwrap_or_default();
        let mut after = before;
        *open_lots(&mut after, side) += qty_lots;
        let worse = after.worse_side();
        if worse <= before.worse_side() {
            return Ok(());
        }
        // On a stale mark, only orders that don't add exposure are allowed.
        if oracle.stale {
            return Err(Code::Context);
        }
        let per_lot = mark as u128 * mk.config.tick_size as u128;
        let risk = &mk.perp.as_ref().expect("perp market").risk;
        if worse > MAX_PERP_LOTS as u128 || worse * per_lot > perp::max_notional(risk) {
            return Err(Code::Funds);
        }
        if !self.margin_with(account, Some((market, after))).meets_initial() {
            return Err(Code::Funds);
        }
        Ok(())
    }

    /// A reduce-only order's quantity: clipped to the position it reduces.
    /// It must be an IOC or market order in a perp market, on the side that
    /// shrinks the position. It executes in the input that places it, so
    /// nothing else can change the position before it fills: it can't
    /// overshoot, and never rests.
    fn reduce_only_qty(&self, account: AccountId, market: MarketId, sk: SideKind, qty: u64) -> Result<u64, Code> {
        let perp = self.markets.get(&market).is_some_and(|m| m.perp.is_some());
        if !perp || !matches!(sk.kind(), OrderKind::Ioc | OrderKind::Market) {
            return Err(Code::ReduceOnly);
        }
        let size = self.slots.get(&(account, market)).map_or(0, |s| s.size);
        let reduces = match sk.side() {
            Side::Bid => size < 0,
            Side::Ask => size > 0,
        };
        if !reduces {
            return Err(Code::ReduceOnly);
        }
        Ok(qty.min(size.unsigned_abs()))
    }

    /// Whether an account has anything at stake in perps.
    fn has_perps(&self, account: AccountId) -> bool {
        self.cash.contains_key(&account)
            || self
                .slots
                .range((account, 0)..=(account, MarketId::MAX))
                .next()
                .is_some()
    }

    /// An account's margin at current marks, with `over` in place of (or
    /// in addition to) its slot in one market. O(its slots and the
    /// collateral assets).
    fn margin_with(&self, account: AccountId, over: Option<(MarketId, Slot)>) -> Margin {
        let mut m = Margin {
            equity: self.cash(account),
            ..Margin::default()
        };
        for (&asset, c) in &self.collateral {
            let free = self.balances.get(&(account, asset)).map_or(0, |b| b.free);
            if free == 0 {
                continue;
            }
            m.equity = m.equity.saturating_add(self.collateral_worth(c, free) as i128);
        }
        let mut add = |market: MarketId, s: &Slot| {
            let mk = &self.markets[&market];
            let perp = mk.perp.as_ref().expect("slot in a perp market");
            let risk = &perp.risk;
            let per_lot = mk.mark().unwrap_or(0) as u128 * mk.config.tick_size as u128;
            m.equity = m.equity.saturating_add(s.unrealized(per_lot));
            if let Some(f) = &perp.funding {
                m.equity = m.equity.saturating_add(funding::pending(s, f.index));
            }
            m.initial = m
                .initial
                .saturating_add(requirement(risk, s.worse_side() * per_lot, Rate::Initial));
            m.maintenance = m.maintenance.saturating_add(requirement(
                risk,
                s.size.unsigned_abs() as u128 * per_lot,
                Rate::Maintenance,
            ));
        };
        let mut over_seen = false;
        for (&(_, market), s) in self.slots.range((account, 0)..=(account, MarketId::MAX)) {
            match over {
                Some((om, os)) if om == market => {
                    add(market, &os);
                    over_seen = true;
                }
                _ => add(market, s),
            }
        }
        if let Some((om, os)) = over
            && !over_seen
        {
            add(om, &os);
        }
        m
    }

    /// What `amount` of a collateral asset counts for in equity.
    fn collateral_worth(&self, c: &CollateralConfig, amount: u128) -> u128 {
        match c.price {
            CollateralPrice::Settlement => collateral_value(amount, 1, 1, 1, 0),
            CollateralPrice::Market(id) => {
                let mk = &self.markets[&id];
                mk.index().map_or(0, |p| {
                    collateral_value(amount, p, mk.config.tick_size, mk.config.lot_size, c.haircut_bps)
                })
            }
        }
    }

    /// Applies one side of a perp fill to the account's slot and the
    /// market's open interest. Returns the P&L it realizes.
    fn perp_fill(&mut self, account: AccountId, market: MarketId, buy: bool, qty: u64, price: u128) -> i128 {
        let index = self.funding_index(market);
        let s = self.slots.entry((account, market)).or_default();
        // Funding was settled before the fill; a position opening from flat
        // owes nothing for intervals before it.
        if s.size == 0 {
            s.funding_entry = index;
        }
        debug_assert_eq!(s.funding_entry, index, "funding settled before the position changes");
        let old = s.size;
        let realized = s.fill(buy, qty, price);
        let new = s.size;
        let p = self
            .markets
            .get_mut(&market)
            .and_then(|m| m.perp.as_mut())
            .expect("perp market");
        let oi = p.open_interest as i128 + new.max(0) as i128 - old.max(0) as i128;
        p.open_interest = u64::try_from(oi).expect("open interest stays non-negative");
        self.dirty
            .extend([Leaf::Position(account, market), Leaf::Market(market)]);
        realized
    }

    /// Moves an account's perps cash by `delta`. A gain first pays down any
    /// debt and the rest goes to the settlement balance; a loss comes out of
    /// the free settlement balance first and the rest becomes debt.
    fn cash_delta(&mut self, account: AccountId, delta: i128) {
        if delta == 0 {
            return;
        }
        let settlement = self.settlement.expect("perp markets need a settlement asset");
        let old = self.cash(account);
        let mut v = old + delta;
        if v > 0 {
            self.credit(account, settlement, v as u128);
            v = 0;
        } else if v < 0
            && let Some(b) = self.balances.get_mut(&(account, settlement))
        {
            let take = b.free.min(v.unsigned_abs());
            if take > 0 {
                b.free -= take;
                v += take as i128;
                self.dirty.insert(Leaf::Balance(account, settlement));
            }
        }
        if v != old {
            if v == 0 {
                self.cash.remove(&account);
            } else {
                self.cash.insert(account, v);
            }
            self.dirty.insert(Leaf::Margin(account));
        }
    }

    /// Brings slots' resting lots in line with the book for every order a
    /// book call touched, and drops slots left empty.
    fn reconcile_perp_orders(&mut self, market: MarketId, touched: &BTreeSet<OrderKey>) {
        for k in touched {
            let now = self.markets[&market]
                .book
                .get(&OrderRef {
                    account: k.account,
                    id: k.id,
                })
                .map(|r| (r.side, r.qty_lots));
            let was = self.perp_orders.get(k).copied();
            let slot = self.slots.entry((k.account, market)).or_default();
            if let Some((side, q)) = was {
                *open_lots(slot, side) -= q;
            }
            if let Some((side, q)) = now {
                *open_lots(slot, side) += q;
            }
            if slot.is_empty() {
                self.slots.remove(&(k.account, market));
            }
            match now {
                Some(v) => self.perp_orders.insert(*k, v),
                None => self.perp_orders.remove(k),
            };
        }
    }

    fn spend_lock(&mut self, k: OrderKey, amount: u128) {
        let l = self.locks.get_mut(&k).expect("filled order holds a lock");
        l.amount = l
            .amount
            .checked_sub(amount)
            .expect("fill spends more than its order locked");
        let asset = l.asset;
        let b = self
            .balances
            .get_mut(&(k.account, asset))
            .expect("locked balance exists");
        b.locked -= amount;
        self.dirty.insert(Leaf::Balance(k.account, asset));
    }

    fn credit(&mut self, account: AccountId, asset: AssetId, amount: u128) {
        self.balances.entry((account, asset)).or_default().free += amount;
        self.dirty.insert(Leaf::Balance(account, asset));
    }

    fn debit_free(&mut self, account: AccountId, asset: AssetId, amount: u128) {
        let b = self
            .balances
            .get_mut(&(account, asset))
            .expect("seller was just credited");
        b.free = b.free.checked_sub(amount).expect("fee exceeds proceeds");
        self.dirty.insert(Leaf::Balance(account, asset));
    }

    fn apply_account_op(
        &mut self,
        h: Height,
        account: AccountId,
        nonce: u64,
        body: AccountOpBody,
        channel_key: Option<[u8; 32]>,
        fx: &mut Vec<Effect>,
    ) -> Result<(), Code> {
        match body {
            AccountOpBody::OpenChannel { ingress_pk, expires_at } => {
                let key = channel_key.ok_or(Code::Invalid)?;
                if self.accounts[account as usize].channels >= self.policy.max_per_account {
                    return Err(Code::Channel);
                }
                let expires_at = (expires_at as u64).min(h + self.policy.max_lifetime_blocks as u64);
                if expires_at <= h {
                    return Err(Code::Invalid);
                }
                let id = self.next_channel;
                self.next_channel = self.next_channel.checked_add(1).ok_or(Code::Invalid)?;
                self.channels.insert(
                    id,
                    Channel {
                        account,
                        key,
                        active_from: h + 1,
                        expires_at,
                        last_used: h,
                        seqs: Window::default(),
                    },
                );
                self.channel_expiry.insert((expires_at, id));
                self.accounts[account as usize].channels += 1;
                self.dirty
                    .extend([Leaf::Channel(id), Leaf::Account(account), Leaf::Global]);
                fx.push(Effect::ChannelOpened {
                    channel: id,
                    account,
                    expires_at,
                    ingress_pk,
                });
                Ok(())
            }
            AccountOpBody::CloseChannel { channel } => {
                if self.channels.get(&channel).is_none_or(|c| c.account != account) {
                    return Err(Code::Channel);
                }
                self.close_channel(channel, ChannelEnd::Closed, fx);
                Ok(())
            }
            AccountOpBody::RotateKey { new_pubkey, .. } => {
                self.accounts[account as usize].pubkey = new_pubkey;
                let mine: Vec<ChannelId> = self
                    .channels
                    .iter()
                    .filter(|(_, c)| c.account == account)
                    .map(|(id, _)| *id)
                    .collect();
                for id in mine {
                    self.close_channel(id, ChannelEnd::KeyRotated, fx);
                }
                self.dirty.insert(Leaf::Account(account));
                Ok(())
            }
            AccountOpBody::Withdraw {
                asset,
                amount,
                destination,
            } => {
                let b = self
                    .balances
                    .get_mut(&(account, asset))
                    .filter(|b| b.free >= amount as u128)
                    .ok_or(Code::Funds)?;
                if self.net_deposits.get(&asset).copied().unwrap_or(0) < amount as u128 {
                    return Err(Code::Vault);
                }
                b.free -= amount as u128;
                // Collateral may leave only while the account keeps its initial margin.
                if self.collateral.contains_key(&asset)
                    && self.has_perps(account)
                    && !self.margin(account).meets_initial()
                {
                    self.balances.get_mut(&(account, asset)).expect("just debited").free += amount as u128;
                    return Err(Code::Funds);
                }
                self.dirty.insert(Leaf::Balance(account, asset));
                *self.net_deposits.get_mut(&asset).expect("checked above") -= amount as u128;
                fx.push(Effect::Withdrawn {
                    account,
                    asset,
                    amount,
                    destination,
                });
                Ok(())
            }
            AccountOpBody::PlaceTrigger(t) => self.place_trigger(account, nonce, t, fx),
            AccountOpBody::CancelTrigger { trigger } => self.cancel_trigger(account, trigger, fx),
            AccountOpBody::PlaceTwap(o) => self.place_twap(h, account, nonce, o, fx),
            AccountOpBody::CancelTwap { twap } => self.cancel_twap(account, twap, fx),
        }
    }

    fn apply_deposit(&mut self, d: &Deposit, fx: &mut Vec<Effect>) -> Result<(), Code> {
        // Anyone may top up the insurance fund, in the settlement asset.
        let to_fund = d.account == INSURANCE_ACCOUNT && self.settlement == Some(d.asset);
        if (d.account as usize >= self.accounts.len() && !to_fund) || !self.deposits.insert(d.deposit_id) {
            return Err(Code::Invalid);
        }
        self.dirty.insert(Leaf::Deposit(d.deposit_id));
        // A top-up adds to the fund's free balance, its payout capacity; it
        // doesn't repay debt the fund took on with seized collateral.
        self.credit(d.account, d.asset, d.amount as u128);
        *self.net_deposits.entry(d.asset).or_default() += d.amount as u128;
        fx.push(Effect::Deposited {
            account: d.account,
            asset: d.asset,
            amount: d.amount,
        });
        Ok(())
    }

    fn apply_admin(&mut self, action: &AdminAction, fx: &mut Vec<Effect>) -> Result<(), Code> {
        match action {
            AdminAction::MarketConfig(cfg) => {
                let cfg = *cfg;
                let fees = market_fees(&cfg).ok_or(Code::Invalid)?;
                match self.markets.get_mut(&cfg.market) {
                    // Only status may change after creation: existing locks depend on the rest.
                    Some(m) => {
                        if (MarketConfig {
                            status: m.config.status,
                            ..cfg
                        }) != m.config
                        {
                            return Err(Code::Invalid);
                        }
                        m.config.status = cfg.status;
                    }
                    None => {
                        let book = Book::new(cfg.market, fees);
                        self.markets.insert(
                            cfg.market,
                            Market {
                                config: cfg,
                                book,
                                oracle_price: None,
                                perp: None,
                                oracle: None,
                                speed_bump: 0,
                            },
                        );
                    }
                }
                self.dirty.insert(Leaf::Market(cfg.market));
                fx.push(Effect::MarketConfigured { market: cfg.market });
            }
            AdminAction::ChannelPolicy(p) => {
                if p.max_lifetime_blocks == 0 || p.idle_timeout_blocks == 0 {
                    return Err(Code::Invalid);
                }
                self.policy = *p;
                fx.push(Effect::ChannelPolicySet);
            }
            AdminAction::PerpMarket { config, risk } => {
                let fees = market_fees(config).ok_or(Code::Invalid)?;
                if self.settlement != Some(config.quote_asset)
                    || self.markets.contains_key(&config.market)
                    || risk.validate().is_err()
                {
                    return Err(Code::Invalid);
                }
                self.markets.insert(
                    config.market,
                    Market {
                        config: *config,
                        book: Book::new(config.market, fees),
                        oracle_price: None,
                        perp: Some(Perp {
                            risk: risk.clone(),
                            open_interest: 0,
                            funding: None,
                        }),
                        oracle: None,
                        speed_bump: 0,
                    },
                );
                self.dirty.insert(Leaf::Market(config.market));
                fx.push(Effect::MarketConfigured { market: config.market });
            }
            AdminAction::Collateral(c) => {
                if c.haircut_bps >= 10_000 {
                    return Err(Code::Invalid);
                }
                match c.price {
                    CollateralPrice::Settlement => {
                        if c.haircut_bps != 0 || self.settlement.is_some_and(|a| a != c.asset) {
                            return Err(Code::Invalid);
                        }
                    }
                    CollateralPrice::Market(m) => {
                        let settlement = self.settlement.ok_or(Code::Invalid)?;
                        let mk = self.markets.get(&m).ok_or(Code::Invalid)?;
                        if mk.perp.is_some() || mk.config.base_asset != c.asset || mk.config.quote_asset != settlement {
                            return Err(Code::Invalid);
                        }
                    }
                }
                // Only the haircut may change.
                if self.collateral.get(&c.asset).is_some_and(|old| old.price != c.price) {
                    return Err(Code::Invalid);
                }
                self.collateral.insert(c.asset, *c);
                if c.price == CollateralPrice::Settlement {
                    self.settlement = Some(c.asset);
                }
                self.dirty.insert(Leaf::Collateral(c.asset));
                fx.push(Effect::CollateralConfigured { asset: c.asset });
            }
            AdminAction::OracleConfig(c) => {
                let m = self.markets.get_mut(&c.market).ok_or(Code::Invalid)?;
                c.validate().map_err(|_| Code::Invalid)?;
                match &mut m.oracle {
                    Some(o) => o.reconfigure(c.clone()),
                    None => {
                        m.oracle = Some(Oracle::new(c.clone()));
                        // The directly set price no longer applies.
                        if m.oracle_price.take().is_some() {
                            self.dirty.insert(Leaf::Market(c.market));
                        }
                    }
                }
                self.dirty.insert(Leaf::Oracle(c.market));
                fx.push(Effect::OracleConfigured { market: c.market });
            }
            AdminAction::FundingConfig(c) => {
                let p = self
                    .markets
                    .get_mut(&c.market)
                    .and_then(|m| m.perp.as_mut())
                    .ok_or(Code::Invalid)?;
                c.validate().map_err(|_| Code::Invalid)?;
                match &mut p.funding {
                    Some(f) => f.reconfigure(*c),
                    None => p.funding = Some(funding::Funding::new(*c)),
                }
                self.dirty.insert(Leaf::Funding(c.market));
                fx.push(Effect::FundingConfigured { market: c.market });
            }
            AdminAction::SpeedBump { market, blocks } => {
                let m = self.markets.get_mut(market).ok_or(Code::Invalid)?;
                if *blocks > speed::MAX_SPEED_BUMP {
                    return Err(Code::Invalid);
                }
                m.speed_bump = *blocks;
                self.dirty.insert(Leaf::Market(*market));
                fx.push(Effect::SpeedBumpSet {
                    market: *market,
                    blocks: *blocks,
                });
            }
            AdminAction::ScheduledCap(cap) => {
                if *cap < 2 {
                    return Err(Code::Invalid);
                }
                self.scheduled_cap = *cap;
                fx.push(Effect::ScheduledCapSet { cap: *cap });
            }
            AdminAction::LiquidationCap(cap) => {
                if *cap == 0 {
                    return Err(Code::Invalid);
                }
                self.liquidation_cap = *cap;
                fx.push(Effect::LiquidationCapSet { cap: *cap });
            }
        }
        Ok(())
    }

    /// End of block: every market with an oracle derives its index, basis
    /// EMA and mark from the quotes so far, the book and block time.
    fn aggregate_oracles(&mut self, now_ns: u64) {
        for (&id, m) in self.markets.iter_mut() {
            if let Some(o) = &mut m.oracle {
                let best = (m.book.best_bid(), m.book.best_ask());
                if o.aggregate(now_ns, best) {
                    self.dirty.insert(Leaf::Oracle(id));
                }
            }
        }
    }

    /// Block-level channel collection: hard expiry every block, idle sweep
    /// every `IDLE_SWEEP_INTERVAL` blocks. Deterministic in channel order.
    fn collect_channels(&mut self, h: Height, fx: &mut Vec<Effect>) {
        while let Some(&(exp, id)) = self.channel_expiry.first() {
            if exp >= h {
                break;
            }
            self.close_channel(id, ChannelEnd::Expired, fx);
        }
        if h.is_multiple_of(IDLE_SWEEP_INTERVAL) {
            let idle = self.policy.idle_timeout_blocks as u64;
            let stale: Vec<ChannelId> = self
                .channels
                .iter()
                .filter(|(_, c)| c.last_used + idle < h)
                .map(|(id, _)| *id)
                .collect();
            for id in stale {
                self.close_channel(id, ChannelEnd::Idle, fx);
            }
        }
    }

    fn close_channel(&mut self, id: ChannelId, end: ChannelEnd, fx: &mut Vec<Effect>) {
        let c = self.channels.remove(&id).expect("closing an open channel");
        self.channel_expiry.remove(&(c.expires_at, id));
        self.accounts[c.account as usize].channels -= 1;
        self.dirty.extend([Leaf::Channel(id), Leaf::Account(c.account)]);
        fx.push(Effect::ChannelClosed {
            channel: id,
            account: c.account,
            end,
        });
    }

    /// The current encoding of every leaf touched this block (`None` for a
    /// deleted leaf).
    fn drain_changes(&mut self) -> StateChanges {
        let mut out = StateChanges::default();
        for leaf in std::mem::take(&mut self.dirty) {
            let (ns, id, value) = self.leaf_value(leaf);
            out.insert(ns, id, value);
            match leaf {
                Leaf::Channel(c) => {
                    out.channel_keys.insert(c, self.channels.get(&c).map(|c| c.key));
                }
                Leaf::Global => {
                    out.notary_set.clone_from(&self.notary_set);
                    out.key_schedule.clone_from(&self.key_schedule);
                }
                _ => {}
            }
        }
        out
    }

    /// A leaf's namespace, entity ID and current encoding (`None` if absent).
    fn leaf_value(&self, leaf: Leaf) -> (Namespace, Vec<u8>, Option<Vec<u8>>) {
        match leaf {
            Leaf::Balance(a, asset) => {
                let b = self.balance(a, asset);
                let v = (b != Balance::default()).then(|| enc(&(b.free, b.locked)));
                (Namespace::Balance, enc(&(a, asset)), v)
            }
            Leaf::Account(a) => {
                let acc = &self.accounts[a as usize];
                (
                    Namespace::Account,
                    enc(&a),
                    Some(enc(&(acc.pubkey, acc.nonces.high, acc.nonces.used, acc.channels))),
                )
            }
            Leaf::Order(market, k) => {
                let v = self.markets[&market]
                    .book
                    .get(&OrderRef {
                        account: k.account,
                        id: k.id,
                    })
                    .map(|r| {
                        let lock = self.locks.get(&k).map_or(0, |l| l.amount);
                        enc(&(
                            side_byte(r.side),
                            r.price_ticks,
                            r.qty_lots,
                            r.expiry_height,
                            r.seq,
                            lock,
                        ))
                    });
                (Namespace::Order, enc(&(market, k)), v)
            }
            Leaf::Market(m) => {
                let mk = &self.markets[&m];
                // The speed bump joins once it's nonzero, so markets without
                // one encode as before.
                let bump = (mk.speed_bump > 0).then_some(mk.speed_bump);
                let v = match (&mk.perp, bump) {
                    (None, None) => enc(&(mk.config, mk.oracle_price, mk.book.next_seq())),
                    (None, Some(b)) => enc(&(mk.config, mk.oracle_price, mk.book.next_seq(), b)),
                    (Some(p), None) => enc(&(mk.config, mk.oracle_price, mk.book.next_seq(), &p.risk, p.open_interest)),
                    (Some(p), Some(b)) => enc(&(
                        mk.config,
                        mk.oracle_price,
                        mk.book.next_seq(),
                        &p.risk,
                        p.open_interest,
                        b,
                    )),
                };
                (Namespace::Market, enc(&m), Some(v))
            }
            Leaf::Position(a, m) => {
                // The funding entry joins once it's nonzero, so positions in
                // markets without funding encode as before.
                let v = self
                    .slots
                    .get(&(a, m))
                    .filter(|s| s.size != 0)
                    .map(|s| match s.funding_entry {
                        0 => enc(&(s.size, s.cost)),
                        e => enc(&(s.size, s.cost, e)),
                    });
                (Namespace::Position, enc(&(a, m)), v)
            }
            Leaf::Margin(a) => (Namespace::Margin, enc(&a), self.cash.get(&a).map(enc)),
            Leaf::Collateral(asset) => {
                let c = &self.collateral[&asset];
                (Namespace::Collateral, enc(&asset), Some(enc(&(c.haircut_bps, c.price))))
            }
            Leaf::Oracle(m) => {
                let o = self.markets[&m]
                    .oracle
                    .as_ref()
                    .expect("oracle leaf for a configured market");
                (
                    Namespace::Oracle,
                    enc(&m),
                    Some(enc(&(&o.config, o.quote_list(), o.index, o.stale, o.ema, o.mark))),
                )
            }
            Leaf::Channel(id) => {
                let v = self.channels.get(&id).map(|c| {
                    enc(&(
                        c.account,
                        c.active_from,
                        c.expires_at,
                        c.last_used,
                        c.seqs.high,
                        c.seqs.used,
                    ))
                });
                (Namespace::Channel, enc(&id), v)
            }
            Leaf::Global => {
                let notary_hash = self.notary_set.as_ref().map(|n| n.set_hash());
                // The schedule's hash joins the leaf only once there is one,
                // and each cap only once it differs from its default, so
                // earlier chains encode as before.
                let schedule = self.key_schedule.as_ref().map(|k| k.hash());
                let v = match (schedule, self.liquidation_cap) {
                    (k, cap) if self.scheduled_cap != DEFAULT_SCHEDULED_CAP => enc(&(
                        (self.admin_seq, self.next_channel, self.policy, notary_hash),
                        k,
                        cap,
                        self.scheduled_cap,
                    )),
                    (None, DEFAULT_LIQUIDATION_CAP) => {
                        enc(&(self.admin_seq, self.next_channel, self.policy, notary_hash))
                    }
                    (Some(k), DEFAULT_LIQUIDATION_CAP) => {
                        enc(&(self.admin_seq, self.next_channel, self.policy, notary_hash, k))
                    }
                    (k, cap) => enc(&(self.admin_seq, self.next_channel, self.policy, notary_hash, k, cap)),
                };
                (Namespace::Global, Vec::new(), Some(v))
            }
            Leaf::Deposit(id) => (Namespace::Deposit, enc(&id), Some(Vec::new())),
            Leaf::Trigger(a, id) => (Namespace::Trigger, enc(&(a, id)), self.triggers.get(&(a, id)).map(enc)),
            Leaf::Twap(a, id) => (Namespace::Twap, enc(&(a, id)), self.twaps.get(&(a, id)).map(enc)),
            Leaf::TriggerDue(m, d) => (
                Namespace::TriggerDue,
                enc(&(m, d)),
                self.trigger_due.get(&(m, d)).map(enc),
            ),
            Leaf::Queued(t, q, p) => (Namespace::Queued, enc(&(t, q, p)), self.queue.get(&(t, q, p)).map(enc)),
            Leaf::Funding(m) => {
                let f = self.markets[&m]
                    .perp
                    .as_ref()
                    .and_then(|p| p.funding.as_ref())
                    .expect("funding leaf for a funded market");
                (
                    Namespace::Funding,
                    enc(&m),
                    Some(enc(&(
                        f.config,
                        f.index,
                        f.premium_sum,
                        f.samples,
                        f.last_interval,
                        f.rate,
                    ))),
                )
            }
        }
    }

    /// Perps invariants: cash never positive, long and short open interest
    /// equal and as recorded, and every slot matching what the books and
    /// positions say it should be.
    fn audit_perps(&self) {
        assert!(
            self.cash.values().all(|&c| c < 0),
            "cash must be a debt, and absent when zero"
        );
        let mut expected: BTreeMap<(AccountId, MarketId), Slot> = BTreeMap::new();
        let mut orders: BTreeMap<OrderKey, (Side, u64)> = BTreeMap::new();
        for (&id, m) in &self.markets {
            let Some(p) = &m.perp else { continue };
            for r in m.book.orders() {
                let e = expected.entry((r.order.account, id)).or_default();
                *open_lots(e, r.side) += r.qty_lots;
                orders.insert(key(&r.order), (r.side, r.qty_lots));
            }
            // A queued order reserves its lots as if it rested.
            for q in self.queue.values().filter(|q| q.market == id) {
                let e = expected.entry((q.key.account, id)).or_default();
                *open_lots(e, q.side_kind.side()) += q.qty_lots;
                orders.insert(q.key, (q.side_kind.side(), q.qty_lots));
            }
            let (mut long, mut short) = (0u128, 0u128);
            for (&(a, mid), s) in &self.slots {
                if mid != id {
                    continue;
                }
                if s.size > 0 {
                    long += s.size as u128;
                } else {
                    short += s.size.unsigned_abs() as u128;
                }
                if s.size != 0 {
                    let e = expected.entry((a, id)).or_default();
                    (e.size, e.cost) = (s.size, s.cost);
                }
                // The funding entry is the slot's own record; it's checked
                // against the market's index elsewhere.
                if let Some(e) = expected.get_mut(&(a, id)) {
                    e.funding_entry = s.funding_entry;
                }
                assert!(s.size != 0 || s.cost == 0, "a flat position with cost left over");
            }
            assert_eq!(long, short, "market {id}: long and short open interest differ");
            assert_eq!(long, p.open_interest as u128, "market {id}: open interest out of date");
        }
        let book: BTreeSet<trigger::BookKey> = self
            .triggers
            .iter()
            .map(|(&(account, id), t)| trigger::book_key(t, account, id))
            .collect();
        assert_eq!(self.trigger_book, book, "trigger book out of sync with the triggers");
        let schedule: BTreeSet<(Height, AccountId, u64)> =
            self.twaps.iter().map(|(&(a, id), t)| (t.next, a, id)).collect();
        assert_eq!(self.twap_schedule, schedule, "TWAP schedule out of sync with the TWAPs");
        let queued: BTreeMap<OrderKey, speed::QueuePos> = self.queue.iter().map(|(&p, q)| (q.key, p)).collect();
        assert_eq!(self.queued, queued, "queue index out of sync with the queue");
        assert_eq!(queued.len(), self.queue.len(), "an order queued twice");
        assert_eq!(self.slots, expected, "slots out of sync with books and positions");
        assert_eq!(self.perp_orders, orders, "perp order index out of sync with the books");
    }

    /// The custody set's key schedule, once links have arrived.
    pub fn key_schedule(&self) -> Option<&KeySchedule> {
        self.key_schedule.as_ref()
    }

    /// Checks the accounting invariants; for tests. `supply` is deposits
    /// minus withdrawals per asset. Signed, though the vault cap keeps it
    /// non-negative: a negative supply is a failure `audit` reports.
    pub fn audit(&self, supply: &BTreeMap<AssetId, i128>) {
        let mut held: BTreeMap<AssetId, u128> = BTreeMap::new();
        let mut locked_by_balance: BTreeMap<(AccountId, AssetId), u128> = BTreeMap::new();
        for (&(a, asset), b) in &self.balances {
            *held.entry(asset).or_default() += b.free + b.locked;
            if b.locked > 0 {
                locked_by_balance.insert((a, asset), b.locked);
            }
        }
        // Fills are zero-sum, so in the settlement asset, balances plus
        // perps cash less open entry cost is what came in.
        let perps_adjust: i128 = self.cash.values().sum::<i128>() - self.slots.values().map(|s| s.cost).sum::<i128>();
        for (asset, &s) in supply {
            let mut h = held.get(asset).copied().unwrap_or(0) as i128;
            if Some(*asset) == self.settlement {
                h += perps_adjust;
            }
            assert_eq!(h, s, "asset {asset} not conserved");
        }
        if self.settlement.is_none() {
            assert_eq!(perps_adjust, 0, "perps cash without a settlement asset");
        }
        for (asset, &s) in supply {
            assert!(s >= 0, "asset {asset}: more withdrawn than deposited");
            let net = self.net_deposits.get(asset).copied().unwrap_or(0);
            assert_eq!(net as i128, s, "asset {asset}: tracked vault holdings out of date");
        }
        assert!(
            self.net_deposits.keys().all(|a| supply.contains_key(a)),
            "vault holdings of an asset nobody deposited"
        );
        self.audit_perps();
        assert!(
            held.iter().all(|(a, &n)| n == 0 || supply.contains_key(a)),
            "an asset appeared from nowhere"
        );
        let mut locked_by_orders: BTreeMap<(AccountId, AssetId), u128> = BTreeMap::new();
        for (k, l) in &self.locks {
            assert!(
                self.resting.contains_key(k) || self.queued.contains_key(k),
                "lock held by an order that isn't resting or queued"
            );
            if l.amount > 0 {
                *locked_by_orders.entry((k.account, l.asset)).or_default() += l.amount;
            }
        }
        assert_eq!(
            locked_by_balance, locked_by_orders,
            "locked balances don't match order locks"
        );
        let total: usize = self.markets.values().map(|m| m.book.len()).sum();
        assert_eq!(total, self.resting.len(), "resting index out of sync with the books");
        for m in self.markets.values() {
            m.book.check_invariants();
        }
        let per_account: usize = self.accounts.iter().map(|a| a.channels as usize).sum();
        assert_eq!(per_account, self.channels.len(), "channel counts out of sync");
    }
}

pub(crate) fn open_lots(s: &mut Slot, side: Side) -> &mut u64 {
    match side {
        Side::Bid => &mut s.bids,
        Side::Ask => &mut s.asks,
    }
}

/// A market config's fees, if its fees, sizes and assets are valid.
fn market_fees(cfg: &MarketConfig) -> Option<Fees> {
    let fees = Fees {
        maker_bps: cfg.maker_fee_bps,
        taker_bps: cfg.taker_fee_bps,
    };
    let sizes_ok = (1..=MAX_TICK_OR_LOT).contains(&cfg.tick_size) && (1..=MAX_TICK_OR_LOT).contains(&cfg.lot_size);
    (fees.validate().is_ok() && sizes_ok && cfg.base_asset != cfg.quote_asset).then_some(fees)
}

fn enc<T: BorshSerialize + ?Sized>(v: &T) -> Vec<u8> {
    borsh::to_vec(v).expect("encodable")
}

/// What an order must lock: `(asset, amount)`, or `None` on overflow.
fn lock_for(cfg: &MarketConfig, side: Side, price_ticks: u64, qty_lots: u64) -> Option<(AssetId, u128)> {
    let tick = cfg.tick_size as u128;
    match side {
        Side::Bid => {
            let notional = (price_ticks as u128).checked_mul(qty_lots as u128)?;
            let max_bps = cfg.taker_fee_bps.max(cfg.maker_fee_bps.max(0) as u16);
            let fee = Fees {
                maker_bps: 0,
                taker_bps: max_bps,
            }
            .for_fill(notional.min(1 << 123))
            .1;
            let slack = qty_lots as u128;
            let total = notional.checked_add(fee)?.checked_add(slack)?.checked_mul(tick)?;
            Some((cfg.quote_asset, total))
        }
        Side::Ask => Some((cfg.base_asset, (qty_lots as u128).checked_mul(cfg.lot_size as u128)?)),
    }
}
