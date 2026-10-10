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

mod commit;
pub mod input;
pub mod outcome;
pub mod snapshot;
mod window;

use std::collections::{BTreeMap, BTreeSet};

use book::{Book, Event, Fees, NewOrder, OrderRef};
use borsh::BorshSerialize;
use merkle::Namespace;
use types::account::{AccountOpBody, RegisterAccount};
use types::market_data::{self, BookImage, Level, LevelUpdate, MarketData, MarketUpdate, Trade};
use types::order::{OrderBody, OrderId, Side};
use types::system::{AdminAction, ChannelPolicy, Deposit, KeySchedule, MarketConfig, MarketStatus, NotarySetChange};
use types::{AccountId, AssetId, ChannelId, Height, MarketId, PublicKey};

pub use commit::{Committer, StateChanges, StateRoots};
pub use input::{Input, InputBlock};
pub use outcome::{
    BLOCK_LEVEL, CancelReason, ChannelEnd, Code, Effect, OrderKey, OutcomeRecord, Status, outcomes_root,
};
pub use window::Window;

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

struct Market {
    config: MarketConfig,
    book: Book,
    oracle_price: Option<u64>,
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
        let expected = self.height + 1;
        if block.height != expected {
            return Err(ApplyError::WrongHeight {
                expected,
                got: block.height,
            });
        }
        let h = block.height;
        self.height = h;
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
        for (i, input) in block.inputs.iter().enumerate() {
            let mut effects = Vec::new();
            let status = match self.apply_input(h, input, &mut effects) {
                Ok(()) => Status::Accepted,
                Err(code) => Status::Rejected(code),
            };
            outcomes.push(OutcomeRecord {
                index: i as u32,
                status,
                effects,
            });
        }
        Ok(BlockOutput {
            height: h,
            outcomes,
            changes: self.drain_changes(),
            market_data: self.drain_market_data(h),
        })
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

    fn apply_input(&mut self, h: Height, input: &Input, fx: &mut Vec<Effect>) -> Result<(), Code> {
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
                self.apply_account_op(h, op.account, op.body, *channel_key, fx)
            }
            Input::RegisterAccount(RegisterAccount { pubkey, .. }) => {
                let id = self.accounts.len() as AccountId;
                if id == PROTOCOL_ACCOUNT {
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
                self.apply_admin(a.action, fx)?;
                self.admin_seq = a.seq;
                self.dirty.insert(Leaf::Global);
                Ok(())
            }
            Input::Oracle(o) => {
                let m = self.markets.get_mut(&o.market).ok_or(Code::Context)?;
                m.oracle_price = Some(o.price_ticks);
                self.dirty.insert(Leaf::Market(o.market));
                fx.push(Effect::OraclePrice {
                    market: o.market,
                    price_ticks: o.price_ticks,
                });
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
            } => {
                let m = self.markets.get(&market).ok_or(Code::Context)?;
                if m.config.status != MarketStatus::Active {
                    return Err(Code::Context);
                }
                if self.resting.contains_key(&me) {
                    return Err(Code::Book);
                }
                let side = side_kind.side();
                let (asset, amount) = lock_for(&m.config, side, price_ticks, qty_lots).ok_or(Code::Funds)?;
                // Rejection paths must not create empty balance entries.
                let bal = self
                    .balances
                    .get_mut(&(account, asset))
                    .filter(|b| b.free >= amount)
                    .ok_or(Code::Funds)?;
                bal.free -= amount;
                bal.locked += amount;
                self.dirty.insert(Leaf::Balance(account, asset));
                self.locks.insert(me, Lock { asset, amount });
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
            OrderBody::Cancel { target } => {
                let target = OrderKey { account, id: target };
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
                Ok(())
            }
        }
    }

    /// Settles a book call's events: moves funds for fills, then releases
    /// the remaining lock of every touched order that is no longer resting.
    fn settle(&mut self, market: MarketId, events: &[Event], incoming: Option<OrderKey>, fx: &mut Vec<Effect>) {
        let cfg = self.markets[&market].config;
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
                b.free -= amount as u128;
                self.dirty.insert(Leaf::Balance(account, asset));
                fx.push(Effect::Withdrawn {
                    account,
                    asset,
                    amount,
                    destination,
                });
                Ok(())
            }
        }
    }

    fn apply_deposit(&mut self, d: &Deposit, fx: &mut Vec<Effect>) -> Result<(), Code> {
        if d.account as usize >= self.accounts.len() || !self.deposits.insert(d.deposit_id) {
            return Err(Code::Invalid);
        }
        self.dirty.insert(Leaf::Deposit(d.deposit_id));
        self.credit(d.account, d.asset, d.amount as u128);
        fx.push(Effect::Deposited {
            account: d.account,
            asset: d.asset,
            amount: d.amount,
        });
        Ok(())
    }

    fn apply_admin(&mut self, action: AdminAction, fx: &mut Vec<Effect>) -> Result<(), Code> {
        match action {
            AdminAction::MarketConfig(cfg) => {
                let fees = Fees {
                    maker_bps: cfg.maker_fee_bps,
                    taker_bps: cfg.taker_fee_bps,
                };
                let sizes_ok =
                    (1..=MAX_TICK_OR_LOT).contains(&cfg.tick_size) && (1..=MAX_TICK_OR_LOT).contains(&cfg.lot_size);
                if fees.validate().is_err() || !sizes_ok || cfg.base_asset == cfg.quote_asset {
                    return Err(Code::Invalid);
                }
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
                self.policy = p;
                fx.push(Effect::ChannelPolicySet);
            }
        }
        Ok(())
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
        fx.push(Effect::ChannelClosed { channel: id, end });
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
                (
                    Namespace::Market,
                    enc(&m),
                    Some(enc(&(mk.config, mk.oracle_price, mk.book.next_seq()))),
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
                // so chains without a custody set encode as before.
                let v = match &self.key_schedule {
                    None => enc(&(self.admin_seq, self.next_channel, self.policy, notary_hash)),
                    Some(k) => enc(&(self.admin_seq, self.next_channel, self.policy, notary_hash, k.hash())),
                };
                (Namespace::Global, Vec::new(), Some(v))
            }
            Leaf::Deposit(id) => (Namespace::Deposit, enc(&id), Some(Vec::new())),
        }
    }

    /// The custody set's key schedule, once links have arrived.
    pub fn key_schedule(&self) -> Option<&KeySchedule> {
        self.key_schedule.as_ref()
    }

    /// Checks the accounting invariants; for tests. `supply` is deposits
    /// minus withdrawals per asset.
    pub fn audit(&self, supply: &BTreeMap<AssetId, u128>) {
        let mut held: BTreeMap<AssetId, u128> = BTreeMap::new();
        let mut locked_by_balance: BTreeMap<(AccountId, AssetId), u128> = BTreeMap::new();
        for (&(a, asset), b) in &self.balances {
            *held.entry(asset).or_default() += b.free + b.locked;
            if b.locked > 0 {
                locked_by_balance.insert((a, asset), b.locked);
            }
        }
        for (asset, &s) in supply {
            assert_eq!(held.get(asset).copied().unwrap_or(0), s, "asset {asset} not conserved");
        }
        assert!(
            held.iter().all(|(a, &n)| n == 0 || supply.contains_key(a)),
            "an asset appeared from nowhere"
        );
        let mut locked_by_orders: BTreeMap<(AccountId, AssetId), u128> = BTreeMap::new();
        for (k, l) in &self.locks {
            assert!(self.resting.contains_key(k), "lock held by an order that isn't resting");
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
