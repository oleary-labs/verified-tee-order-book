//! The gateway: everything the launcher does besides supervising.
//!
//! - **Feed:** subscribes to the relay, verifies every frame against a
//!   replica key learned from that replica's attested session hello, and
//!   rebuilds each market's book.
//! - **Orders:** builds signed, encrypted orders for dev accounts (it holds
//!   their keys: custodial, for the demo) and submits them to the sequencer,
//!   falling back to a notary if no receipt arrives.
//! - **Sessions:** keeps an attested session to a serving replica for the
//!   account the UI is showing.
//! - **Prices:** a reference price per asset, drifting; perps and their
//!   spot markets share it. The gateway signs the oracle's quotes for the
//!   perps from it every second (it holds the devnet's oracle key, as a
//!   stand-in for external price signers), and can shock it.
//! - **Bots:** market makers and takers around the reference prices.
//! - **Stats:** receipt and finality latency, node status.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crypto::client::Account;
use crypto::envelope::EpochPublic;
use crypto::rng::TestRng;
use feed::{FeedError, L2Client, Verifier};
use session::proto::{Request, Response};
use session::{Client, Policy};
use types::batch::Receipt;
use types::hash::Hash32;
use types::market_data::MarketData;
use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};
use types::system::OracleUpdate;
use types::tx::Tx;
use types::{AccountId, Height, MarketId};

use crate::config::{Devnet, Node, START_MID, now_ns};
use crate::net::{Event, Msg, Net, NodeStatus, next_event};

/// Accounts 0..HUMANS are for the UI; bots use the rest.
pub const HUMANS: u32 = 4;

#[derive(Clone, Debug)]
pub struct TradeRow {
    pub price: u64,
    pub qty: u64,
    pub taker_side: u8,
    pub at_ms: u64,
}

#[derive(Default)]
pub struct AccountView {
    pub account: AccountId,
    pub height: Height,
    pub replica: Option<u16>,
    pub balances: Vec<(u16, u128, u128)>,
    pub orders: Vec<session::proto::OpenOrder>,
    pub fills: VecDeque<session::proto::FillRow>,
    pub fill_cursor: u64,
    pub activity: VecDeque<session::proto::ActivityRow>,
    pub activity_cursor: u64,
    /// Open perp positions, and equity and maintenance margin.
    pub positions: Vec<session::proto::PositionRow>,
    pub margin: (i128, u128),
    pub error: Option<String>,
}

struct Pending {
    submitted: Instant,
    tx: Tx,
    receipt: Option<(Hash32, Instant)>,
    resent: bool,
}

#[derive(Default)]
pub struct Stats {
    pub submitted: u64,
    pub receipted: u64,
    pub refused: u64,
    pub finalized: u64,
    pub resent: u64,
    pub frames_verified: u64,
    pub frames_rejected: u64,
    pub feed_restarts: u64,
    /// Recent latencies in ms.
    pub receipt_ms: VecDeque<f64>,
    pub final_ms: VecDeque<f64>,
    pub last_refusal: Option<String>,
}

pub struct State {
    pub client: L2Client,
    pub trades: BTreeMap<MarketId, VecDeque<TradeRow>>,
    pub nodes: BTreeMap<Node, (NodeStatus, Instant)>,
    pub account: AccountView,
    pub stats: Stats,
    pub bots_rate: u64,
    /// Log reference price per spot market, and what it reverts towards.
    reference: Vec<f64>,
    anchor: Vec<f64>,
    /// The last oracle price published per perp market.
    pub oracle: BTreeMap<MarketId, u64>,
    /// Publish the oracle now, not at the next second (after a shock).
    oracle_due: bool,
    pending: BTreeMap<u64, Pending>,
    /// Receipted batches awaiting finality: batch ID to submission tags.
    awaiting: BTreeMap<Hash32, Vec<u64>>,
    pub finalized_height: Height,
}

pub struct Gateway {
    pub d: Devnet,
    pub net: Net,
    pub state: Mutex<State>,
    verifier: Mutex<Verifier>,
    humans: Mutex<BTreeMap<AccountId, Account>>,
    rng: Mutex<TestRng>,
    /// The key orders are sealed to; with a custody set, it switches as
    /// epochs roll over.
    epoch: Mutex<EpochPublic>,
    custody_chain: Arc<Mutex<Option<kms_node::chain::Chain>>>,
    policy: Policy,
    next_tag: AtomicU64,
}

const WINDOW: usize = 5_000;

enum FrameResult {
    Applied,
    Fetch(Height, Height),
    Rejected,
}

fn push_window(q: &mut VecDeque<f64>, v: f64) {
    q.push_back(v);
    if q.len() > WINDOW {
        q.pop_front();
    }
}

pub fn percentile(q: &VecDeque<f64>, p: f64) -> f64 {
    if q.is_empty() {
        return 0.0;
    }
    let mut v: Vec<f64> = q.iter().copied().collect();
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * p).round() as usize]
}

/// Nonces for dev accounts start at the launcher's start time, so they stay
/// above anything used before a restart.
fn base_nonce() -> u64 {
    now_ns() / 1_000
}

impl Gateway {
    pub fn start(d: Devnet, bots_rate: u64) -> std::io::Result<Arc<Gateway>> {
        let mut addrs = BTreeMap::new();
        for n in d.nodes() {
            addrs.insert(n, d.addr(n).expect("addr"));
        }
        let (net, rx) = Net::start(Node::Client(1), None, addrs)?;
        let (epoch, chain) = if d.custodians > 0 {
            let (e, c) = custody_epoch(&d, &net, &rx)?;
            (e, Some(c))
        } else {
            (kms_epoch(&d, &net, &rx)?, None)
        };
        let custody_chain = Arc::new(Mutex::new(chain));
        // Sessions: only TDs whose output key is registered (by the KMS, or
        // by t custodians of its epoch) count. That's how a client inherits
        // the host-provenance check the KMS or custodians made at release.
        let kms = if d.custodians == 0 { Some(d.kms_public()?) } else { None };
        let (ctx, chain2) = (d.custody_ctx(), custody_chain.clone());
        let check = move |reg: &[u8], key: &[u8; 32]| -> bool {
            let Ok(reg) = borsh::from_slice::<crate::net::TdReg>(reg) else {
                return false;
            };
            reg.output_key() == *key
                && match &reg {
                    crate::net::TdReg::Kms(r) => kms.is_some_and(|k| r.verify(&k)),
                    crate::net::TdReg::Custody(r) => chain2
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .and_then(|c| c.best(r.epoch))
                        .is_some_and(|a| r.verify(&ctx, a)),
                }
        };
        let policy = Policy {
            chain: d.chain(),
            roots: d.trust_roots(kms.as_ref()),
            attestation: d.load_policy()?,
            registration: Some(session::RegistrationCheck(Arc::new(check))),
        };
        let humans = (0..HUMANS)
            .map(|a| {
                let mut acc = Account::new(a, d.account_key(a));
                acc.next_nonce = base_nonce();
                (a, acc)
            })
            .collect();
        let anchor: Vec<f64> = (0..d.markets)
            .map(|m| (START_MID[m as usize % START_MID.len()] as f64).ln())
            .collect();
        let gw = Arc::new(Gateway {
            epoch: Mutex::new(epoch),
            custody_chain,
            policy,
            verifier: Mutex::new(Verifier::new(d.chain(), BTreeMap::new())),
            d,
            net,
            state: Mutex::new(State {
                client: L2Client::new(),
                trades: BTreeMap::new(),
                nodes: BTreeMap::new(),
                account: AccountView::default(),
                stats: Stats::default(),
                bots_rate,
                reference: anchor.clone(),
                anchor,
                oracle: BTreeMap::new(),
                oracle_due: true,
                pending: BTreeMap::new(),
                awaiting: BTreeMap::new(),
                finalized_height: 0,
            }),
            humans: Mutex::new(humans),
            rng: Mutex::new(TestRng::new(&now_ns().to_le_bytes())),
            next_tag: AtomicU64::new(1),
        });
        let g = gw.clone();
        std::thread::spawn(move || g.io_loop(rx));
        let g = gw.clone();
        std::thread::spawn(move || g.session_loop());
        let g = gw.clone();
        std::thread::spawn(move || g.prices_loop());
        let g = gw.clone();
        std::thread::spawn(move || g.bots_loop());
        Ok(gw)
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn policy(&self) -> Policy {
        self.policy.clone()
    }

    /// The key orders are sealed to now.
    pub fn epoch(&self) -> EpochPublic {
        *self.epoch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Custody mode: switches to the new epoch's key a moment after it
    /// starts (blocks carry BFT time, which may lag; the grace window covers
    /// the old key), walking the announcement chain for it.
    fn roll_epoch(&self) {
        let Ok(origin) = self.d.custody_origin() else { return };
        let now = self.d.custody_now(origin).saturating_sub(1_000);
        let current = kms_node::node::epoch_of(&[], self.d.epoch_ms, now);
        if u64::from(self.epoch().epoch) >= current {
            return;
        }
        let next = self
            .custody_chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|c| c.best(current).and_then(kms_node::release::group_key_uncompressed));
        match next {
            Some(pk) => {
                *self.epoch.lock().unwrap_or_else(|e| e.into_inner()) = EpochPublic {
                    epoch: current as u16,
                    pk,
                };
                eprintln!("gateway: sealing to epoch {current}");
            }
            None => {
                for i in 0..self.d.custodians {
                    self.net.send(Node::Custodian(i), &Msg::GetLinks);
                }
            }
        }
    }

    fn on_links(&self, links: &[Vec<u8>]) {
        if let Some(c) = self.custody_chain.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            let mut ls: Vec<kms_node::chain::ChainLink> =
                links.iter().filter_map(|b| borsh::from_slice(b).ok()).collect();
            ls.sort_by_key(|l| (l.announcement.epoch, l.announcement.generation));
            for l in &ls {
                let _ = c.add(l);
            }
        }
    }

    /// Submits a transaction; `tag` tracks it to receipt and finality.
    pub fn submit(&self, tx: Tx) -> u64 {
        let tag = self.next_tag.fetch_add(1, Ordering::Relaxed);
        {
            let mut s = self.lock();
            s.stats.submitted += 1;
            s.pending.insert(
                tag,
                Pending {
                    submitted: Instant::now(),
                    tx: tx.clone(),
                    receipt: None,
                    resent: false,
                },
            );
        }
        self.net.send(Node::Sequencer, &Msg::Submit { tag, tx });
        tag
    }

    /// Places an order for a UI account. Returns the nonce (its order ID).
    pub fn order(&self, account: AccountId, body: OrderBody) -> Result<u64, String> {
        let tx = {
            let mut humans = self.humans.lock().unwrap_or_else(|e| e.into_inner());
            let acc = humans.get_mut(&account).ok_or("not a UI account")?;
            let mut rng = self.rng.lock().unwrap_or_else(|e| e.into_inner());
            let nonce = acc.next_nonce;
            let tx = acc.order(&self.d.chain(), &self.epoch(), u32::MAX, body, &mut *rng);
            (tx, nonce)
        };
        self.submit(tx.0);
        Ok(tx.1)
    }

    fn on_receipt(&self, tag: u64, receipt: Receipt) {
        let mut s = self.lock();
        let Some(p) = s.pending.get_mut(&tag) else { return };
        if p.receipt.is_some() {
            return;
        }
        let id = receipt.header.body.id();
        p.receipt = Some((id, Instant::now()));
        let ms = p.submitted.elapsed().as_secs_f64() * 1e3;
        s.stats.receipted += 1;
        push_window(&mut s.stats.receipt_ms, ms);
        s.awaiting.entry(id).or_default().push(tag);
    }

    fn on_finalized(&self, fb: &types::block::FinalizedBlock) {
        let mut s = self.lock();
        if fb.block.height <= s.finalized_height {
            return;
        }
        s.finalized_height = fb.block.height;
        for r in &fb.block.batches {
            let Some(tags) = s.awaiting.remove(&r.id) else { continue };
            for t in tags {
                if let Some(p) = s.pending.remove(&t) {
                    s.stats.finalized += 1;
                    let ms = p.submitted.elapsed().as_secs_f64() * 1e3;
                    push_window(&mut s.stats.final_ms, ms);
                }
            }
        }
    }

    /// Verifies and applies a feed frame; returns heights to fetch, if any.
    fn on_frame(&self, f: feed::Frame) -> FrameResult {
        let md: MarketData = match self.verifier.lock().unwrap_or_else(|e| e.into_inner()).verify(&f) {
            Ok(md) => md,
            Err(_) => {
                self.lock().stats.frames_rejected += 1;
                return FrameResult::Rejected;
            }
        };
        let mut s = self.lock();
        match s.client.apply(f.height(), &md) {
            Ok(true) => {
                s.stats.frames_verified += 1;
                let at = now_ns() / 1_000_000;
                for m in &md.markets {
                    let q = s.trades.entry(m.market).or_default();
                    for t in &m.trades {
                        q.push_front(TradeRow {
                            price: t.price_ticks,
                            qty: t.qty_lots,
                            taker_side: t.taker_side,
                            at_ms: at,
                        });
                    }
                    q.truncate(60);
                }
                FrameResult::Applied
            }
            Ok(false) => FrameResult::Applied,
            Err(FeedError::Gap { expected, got }) => FrameResult::Fetch(expected, got),
            Err(_) => {
                s.stats.feed_restarts += 1;
                s.client.reset();
                FrameResult::Applied
            }
        }
    }

    /// Learns each replica's output key from its attested session hello.
    fn refresh_keys(&self) {
        let policy = self.policy();
        for j in 0..self.d.tds {
            if let Ok(c) = Client::connect(self.d.session_addr(j), &policy, 0, &self.d.account_key(0)) {
                self.verifier
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .set_key(j, c.output_key);
            }
        }
    }

    fn io_loop(self: Arc<Self>, rx: std::sync::mpsc::Receiver<Event>) {
        let mut next_tick = Instant::now();
        let mut last_keys = Instant::now() - Duration::from_secs(60);
        let mut last_links = Instant::now();
        let mut last_feed = Instant::now() - Duration::from_secs(60);
        let mut subscribed_notary = None;
        loop {
            if let Some(Event::Msg(from, msg)) = next_event(&rx, Some(next_tick)) {
                match *msg {
                    Msg::Receipt { tag, receipt } => self.on_receipt(tag, receipt),
                    Msg::Refused { tag, reason } => {
                        let mut s = self.lock();
                        s.pending.remove(&tag);
                        s.stats.refused += 1;
                        s.stats.last_refusal = Some(reason);
                    }
                    Msg::Finalized(fb) => self.on_finalized(&fb),
                    Msg::Links(ls) => self.on_links(&ls),
                    Msg::Frame(f) => {
                        last_feed = Instant::now();
                        let h = f.height();
                        match self.on_frame(f) {
                            FrameResult::Applied => {}
                            FrameResult::Fetch(lo, hi) => {
                                self.net.send(Node::Relay, &Msg::FetchFrames { from: lo, to: hi });
                            }
                            // Most likely a restarted replica with a new key:
                            // relearn keys, then ask for the frame again.
                            FrameResult::Rejected if last_keys.elapsed() > Duration::from_millis(500) => {
                                last_keys = Instant::now();
                                self.refresh_keys();
                                self.net.send(Node::Relay, &Msg::FetchFrames { from: h, to: h });
                            }
                            FrameResult::Rejected => {}
                        }
                    }
                    Msg::NodeStatus(st) => {
                        self.lock().nodes.insert(from, (st, Instant::now()));
                    }
                    _ => {}
                }
            }
            if Instant::now() < next_tick {
                continue;
            }
            next_tick = Instant::now() + Duration::from_millis(250);
            if self.d.custodians > 0 {
                self.roll_epoch();
                // Keep the chain current, to check TDs' registrations.
                if last_links.elapsed() > Duration::from_secs(5) {
                    last_links = Instant::now();
                    for i in 0..self.d.custodians {
                        self.net.send(Node::Custodian(i), &Msg::GetLinks);
                    }
                }
            }
            for n in self.d.nodes() {
                self.net.send(n, &Msg::Status);
            }
            if last_keys.elapsed() > Duration::from_secs(5) {
                last_keys = Instant::now();
                self.refresh_keys();
            }
            if last_feed.elapsed() > Duration::from_secs(2) {
                last_feed = Instant::now();
                self.lock().client.reset();
                self.net.send(Node::Relay, &Msg::SubscribeFeed);
            }
            // Follow finality from one notary, moving on if it goes quiet.
            let live = subscribed_notary.is_some_and(|i| self.net.connected(Node::Notary(i)));
            if !live {
                for i in 0..self.d.notaries {
                    let from = self.lock().finalized_height + 1;
                    if self.net.send(Node::Notary(i), &Msg::Subscribe { from }) {
                        subscribed_notary = Some(i);
                        break;
                    }
                }
            }
            // Resend to a notary anything without a receipt after a second.
            let stale: Vec<(u64, Tx)> = {
                let mut s = self.lock();
                let mut out = Vec::new();
                for (tag, p) in s.pending.iter_mut() {
                    if p.receipt.is_none() && !p.resent && p.submitted.elapsed() > Duration::from_secs(1) {
                        p.resent = true;
                        out.push((*tag, p.tx.clone()));
                    }
                }
                s.stats.resent += out.len() as u64;
                // Forget anything stuck for a minute.
                s.pending.retain(|_, p| p.submitted.elapsed() < Duration::from_secs(60));
                out
            };
            for (tag, tx) in stale {
                let n = Node::Notary((tag % self.d.notaries as u64) as u16);
                self.net.send(n, &Msg::Submit { tag, tx });
            }
        }
    }

    /// Orders that got a receipt more than `older` ago but aren't finalized:
    /// zero once every receipted order has landed.
    pub fn receipted_unfinalized(&self, older: Duration) -> usize {
        self.lock()
            .pending
            .values()
            .filter(|p| p.receipt.is_some_and(|(_, at)| at.elapsed() > older))
            .count()
    }

    pub fn select_account(&self, a: AccountId) {
        let mut s = self.lock();
        if s.account.account != a {
            s.account = AccountView {
                account: a,
                ..AccountView::default()
            };
        }
    }

    fn session_loop(self: Arc<Self>) {
        let policy = self.policy();
        let mut client: Option<(AccountId, u16, Client)> = None;
        let mut next_td = 0u16;
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let account = self.lock().account.account;
            if client.as_ref().is_some_and(|(a, _, _)| *a != account) {
                client = None;
            }
            if client.is_none() {
                let j = next_td % self.d.tds;
                next_td = next_td.wrapping_add(1);
                match Client::connect(self.d.session_addr(j), &policy, account, &self.d.account_key(account)) {
                    Ok(c) => client = Some((account, j, c)),
                    Err(e) => {
                        self.lock().account.error = Some(format!("td-{j}: {e:?}"));
                        continue;
                    }
                }
            }
            let (_, j, c) = client.as_mut().expect("connected");
            let j = *j;
            let (cursor, activity) = {
                let s = self.lock();
                (s.account.fill_cursor, s.account.activity_cursor)
            };
            let answers = [
                Request::Balances,
                Request::OpenOrders,
                Request::Fills { after: cursor },
                Request::Activity { after: activity },
                Request::Positions,
            ]
            .iter()
            .map(|r| c.request(r))
            .collect::<Result<Vec<Response>, _>>();
            let mut s = self.lock();
            let v = &mut s.account;
            match answers {
                Err(e) => {
                    v.error = Some(format!("td-{j}: {e}"));
                    client = None;
                }
                Ok(rs) => {
                    v.replica = Some(j);
                    v.error = None;
                    for r in rs {
                        match r {
                            Response::Balances { height, rows } => {
                                v.height = height;
                                v.balances = rows.iter().map(|b| (b.asset, b.free, b.locked)).collect();
                            }
                            Response::OpenOrders { orders, .. } => v.orders = orders,
                            // The UI doesn't show triggers yet.
                            Response::Triggers { .. } | Response::Twaps { .. } => {}
                            Response::Positions {
                                rows,
                                equity,
                                maintenance,
                                ..
                            } => {
                                v.positions = rows;
                                v.margin = (equity, maintenance);
                            }
                            Response::Fills { fills, next, .. } => {
                                for f in fills {
                                    v.fills.push_front(f);
                                }
                                v.fills.truncate(50);
                                v.fill_cursor = next;
                            }
                            Response::Activity { rows, next, .. } => {
                                for r in rows {
                                    v.activity.push_front(r);
                                }
                                v.activity.truncate(50);
                                v.activity_cursor = next;
                            }
                            Response::NotCaughtUp { height, latest } => {
                                v.error = Some(format!("td-{j} catching up: {height} of {latest}"));
                                client = None;
                                break;
                            }
                            Response::Denied(why) => {
                                v.error = Some(why);
                                client = None;
                                break;
                            }
                            Response::Authenticated => {}
                        }
                    }
                }
            }
        }
    }

    /// Moves a market's asset price by `bps` (negative for a drop): its
    /// spot market and perp both, and what the price reverts towards, so
    /// it stays there. Makers re-quote around it, and the oracle publishes
    /// it at once.
    pub fn shock(&self, m: MarketId, bps: i64) {
        let u = self.d.underlying(m) as usize;
        let delta = (1.0 + bps as f64 / 10_000.0).max(0.01).ln();
        let mut s = self.lock();
        if u < s.reference.len() {
            s.reference[u] += delta;
            s.anchor[u] += delta;
            s.oracle_due = true;
        }
    }

    /// The reference price of market `m`'s asset, in ticks.
    fn reference(&self, m: MarketId) -> f64 {
        let s = self.lock();
        s.reference[self.d.underlying(m) as usize].exp()
    }

    /// Advances each asset's reference price, a mean-reverting random walk
    /// in log price, every 50 ms: d(log p) = −0.02 (log p − anchor) dt +
    /// 0.0004 √dt z. Every second (or at once after a shock), signs and
    /// submits an oracle quote for each perp at its asset's price.
    fn prices_loop(self: Arc<Self>) {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut rand = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        // Box-Muller from the xorshift.
        let mut normal = move || {
            let u1 = ((rand() >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
            let u2 = (rand() >> 11) as f64 / (1u64 << 53) as f64;
            (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
        };
        let key = self.d.oracle_key();
        let mut last_tick = Instant::now();
        let mut last_quote: Option<Instant> = None;
        loop {
            std::thread::sleep(Duration::from_millis(50));
            let dt = last_tick.elapsed().as_secs_f64();
            last_tick = Instant::now();
            let quotes: Vec<(MarketId, u64)> = {
                let mut s = self.lock();
                for u in 0..s.reference.len() {
                    let z = normal();
                    s.reference[u] += -0.02 * (s.reference[u] - s.anchor[u]) * dt + 0.0004 * dt.sqrt() * z;
                }
                if !(s.oracle_due || last_quote.is_none_or(|t| t.elapsed() >= Duration::from_secs(1))) {
                    continue;
                }
                s.oracle_due = false;
                let quotes: Vec<_> = (self.d.markets..self.d.markets + self.d.perps)
                    .map(|m| {
                        (
                            m,
                            s.reference[self.d.underlying(m) as usize].exp().round().max(1.0) as u64,
                        )
                    })
                    .collect();
                s.oracle.extend(quotes.iter().copied());
                quotes
            };
            last_quote = Some(Instant::now());
            for (market, price_ticks) in quotes {
                let mut o = OracleUpdate {
                    oracle: 0,
                    market,
                    price_ticks,
                    publish_time_ns: now_ns(),
                    sig: [0; 64],
                };
                o.sig = key.sign(&o.signing_message(&self.d.chain()));
                self.submit(Tx::OracleUpdate(o));
            }
        }
    }

    /// Trading bots, at `bots_rate` transactions per second in total, in
    /// every market, spot and perp, around its asset's reference price.
    ///
    /// - **Makers** (8 per market) each keep a ladder of six levels per side
    ///   around the reference, 1 bp apart from 1.5 bps out. When the reference has moved away from
    ///   their ladder, or the ladder is a few seconds old (some of it has
    ///   filled), they cancel it with one CancelAll and rebuild it a level at
    ///   a time. They never leave orphaned orders.
    /// - **Takers** send IOC orders reaching 3 bps past the reference: the
    ///   best one or two levels.
    fn bots_loop(self: Arc<Self>) {
        const MAKERS_PER_MARKET: u32 = 8;
        const LEVELS: usize = 6;
        let d = &self.d;
        let mut rng = TestRng::new(b"devnet bots");
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let markets = d.all_markets().len();
        let makers_total = (MAKERS_PER_MARKET as usize * markets).min((d.accounts - HUMANS) as usize / 2);
        let per_market = (makers_total / markets).max(1);
        let mut accounts: Vec<Account> = (HUMANS..d.accounts)
            .map(|a| {
                let mut acc = Account::new(a, d.account_key(a));
                acc.next_nonce = base_nonce();
                acc
            })
            .collect();
        // Maker `k` quotes market `k % markets`; the rest are takers.
        struct Ladder {
            center: f64,
            built_at: Instant,
            /// Levels still to place: (bid?, distance index).
            todo: Vec<(bool, usize)>,
        }
        let mut ladders: Vec<Option<Ladder>> = (0..per_market * markets).map(|_| None).collect();
        let start = Instant::now();
        let mut sent = 0u64;
        let mut rate_was = 0u64;
        loop {
            let rate = self.lock().bots_rate;
            if rate == 0 {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            if rate != rate_was {
                rate_was = rate;
                sent = (start.elapsed().as_secs_f64() * rate as f64) as u64;
            }
            let due = (start.elapsed().as_secs_f64() * rate as f64) as u64;
            if sent >= due {
                std::thread::sleep(Duration::from_micros((1e6 / rate as f64).min(20_000.0) as u64));
                continue;
            }
            sent += 1;
            let maker_turn = rand() % 100 < 82;
            let (acct, body) = if maker_turn {
                let k = (rand() % ladders.len() as u64) as usize;
                let m = (k % markets) as MarketId;
                let reference = self.reference(m);
                // Quotes start 1.5 bps from the reference, 1 bp apart.
                let bp = (reference * 0.0001).max(1.0);
                let stale = match &ladders[k] {
                    None => true,
                    Some(l) => (l.center - reference).abs() > 3.0 * bp || l.built_at.elapsed() > Duration::from_secs(4),
                };
                if stale {
                    let had = ladders[k].is_some();
                    let mut todo: Vec<(bool, usize)> = (0..LEVELS).flat_map(|i| [(true, i), (false, i)]).collect();
                    todo.reverse();
                    ladders[k] = Some(Ladder {
                        center: reference,
                        built_at: Instant::now(),
                        todo,
                    });
                    if had {
                        (k, OrderBody::CancelAll { market: m })
                    } else {
                        continue;
                    }
                } else {
                    let l = ladders[k].as_mut().expect("present");
                    let Some((bid, i)) = l.todo.pop() else { continue };
                    let off = bp * (1.5 + i as f64) + (rand() % 2) as f64;
                    let price = if bid { l.center - off } else { l.center + off };
                    // Bigger size further from the touch, as real books thicken.
                    let qty = 1 + rand() % (5 + 5 * i as u64);
                    (
                        k,
                        OrderBody::Place {
                            market: m,
                            side_kind: SideKind::new(
                                if bid { Side::Bid } else { Side::Ask },
                                OrderKind::PostOnly,
                                Stp::CancelMaker,
                            ),
                            price_ticks: price.round().max(1.0) as u64,
                            qty_lots: qty,
                        },
                    )
                }
            } else {
                let takers = accounts.len() - ladders.len();
                let k = ladders.len() + (rand() % takers.max(1) as u64) as usize;
                let m = (rand() % markets as u64) as MarketId;
                let reference = self.reference(m);
                let reach = (reference * 0.0003).max(2.0);
                let bid = rand() % 2 == 0;
                let price = if bid {
                    reference + reach
                } else {
                    (reference - reach).max(1.0)
                };
                (
                    k,
                    OrderBody::Place {
                        market: m,
                        side_kind: SideKind::new(
                            if bid { Side::Bid } else { Side::Ask },
                            OrderKind::Ioc,
                            Stp::CancelMaker,
                        ),
                        price_ticks: price.round() as u64,
                        qty_lots: 1 + rand() % 6,
                    },
                )
            };
            let last = accounts.len() - 1;
            let acc = &mut accounts[acct.min(last)];
            let tx = acc.order(&d.chain(), &self.epoch(), u32::MAX, body, &mut rng);
            self.submit(tx);
        }
    }

    pub fn market_name(&self, m: MarketId) -> String {
        self.d.market_name(m)
    }
}

/// The epoch key orders are encrypted to, signed by the single KMS.
fn kms_epoch(d: &Devnet, net: &Net, rx: &std::sync::mpsc::Receiver<Event>) -> std::io::Result<EpochPublic> {
    let kms = d.kms_public()?;
    loop {
        net.send(Node::Kms, &Msg::KmsEpoch);
        let end = Instant::now() + Duration::from_secs(1);
        while let Some(ev) = next_event(rx, Some(end)) {
            if let Event::Msg(_, m) = ev
                && let Msg::KmsEpochPublic { epoch, pk, sig } = *m
                && crypto::sig::verify(&kms, &crate::net::epoch_message(epoch, &pk), &sig)
            {
                return Ok(EpochPublic { epoch, pk });
            }
        }
    }
}

/// The epoch key from the custody set, as a client finds it: walk the
/// announcement chain from the pinned genesis, checking every link, and take
/// the current epoch's group key. Custodians only serve the links; they
/// can withhold but not forge.
fn custody_epoch(
    d: &Devnet,
    net: &Net,
    rx: &std::sync::mpsc::Receiver<Event>,
) -> std::io::Result<(EpochPublic, kms_node::chain::Chain)> {
    let origin = d.custody_origin()?;
    let mut chain = kms_node::chain::Chain::new(d.custody_ctx(), d.custody_genesis());
    loop {
        for i in 0..d.custodians {
            net.send(Node::Custodian(i), &Msg::GetLinks);
        }
        let end = Instant::now() + Duration::from_secs(1);
        while let Some(ev) = next_event(rx, Some(end)) {
            if let Event::Msg(_, m) = ev
                && let Msg::Links(ls) = *m
            {
                let mut links: Vec<kms_node::chain::ChainLink> =
                    ls.iter().filter_map(|b| borsh::from_slice(b).ok()).collect();
                links.sort_by_key(|l| (l.announcement.epoch, l.announcement.generation));
                for l in &links {
                    let _ = chain.add(l);
                }
            }
        }
        let current = kms_node::node::epoch_of(&[], d.epoch_ms, d.custody_now(origin));
        if let Some(a) = chain.best(current).filter(|a| !a.group_key.is_empty())
            && let Some(pk) = kms_node::release::group_key_uncompressed(a)
        {
            return Ok((
                EpochPublic {
                    epoch: current as u16,
                    pk,
                },
                chain,
            ));
        }
    }
}
