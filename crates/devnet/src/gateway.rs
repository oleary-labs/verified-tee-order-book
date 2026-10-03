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
//! - **Bots:** market makers and takers around a drifting mid.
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
use types::order::{OrderBody, OrderId, OrderKind, Side, SideKind, Stp};
use types::tx::Tx;
use types::{AccountId, Height, MarketId};

use crate::config::{Devnet, MARKET_NAMES, Node, START_MID, now_ns};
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
    epoch: EpochPublic,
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
        let humans = (0..HUMANS)
            .map(|a| {
                let mut acc = Account::new(a, d.account_key(a));
                acc.next_nonce = base_nonce();
                (a, acc)
            })
            .collect();
        let gw = Arc::new(Gateway {
            epoch: d.epoch_secret().public(),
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
        std::thread::spawn(move || g.bots_loop());
        Ok(gw)
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn policy(&self) -> Policy {
        Policy {
            chain: self.d.chain(),
            attestor: self.d.attestor().public(),
            measurements: std::collections::BTreeSet::from([self.d.measurement()]),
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
            let tx = acc.order(&self.d.chain(), &self.epoch, u32::MAX, body, &mut *rng);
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

    fn bots_loop(self: Arc<Self>) {
        let d = &self.d;
        let mut rng = TestRng::new(b"devnet bots");
        let mut bots: Vec<Account> = (HUMANS..d.accounts)
            .map(|a| {
                let mut acc = Account::new(a, d.account_key(a));
                acc.next_nonce = base_nonce();
                acc
            })
            .collect();
        let mut live: Vec<VecDeque<u64>> = vec![VecDeque::new(); bots.len()];
        let mut mid: Vec<f64> = (0..d.markets)
            .map(|m| START_MID[m as usize % START_MID.len()] as f64)
            .collect();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let start = Instant::now();
        let mut sent = 0u64;
        loop {
            let rate = self.lock().bots_rate;
            if rate == 0 {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            // Open loop: catch up to `rate` per second since the last change.
            let due = (start.elapsed().as_secs_f64() * rate as f64) as u64;
            if sent >= due {
                std::thread::sleep(Duration::from_micros((1e6 / rate as f64).min(50_000.0) as u64));
                if sent + rate * 2 < due {
                    sent = due;
                }
                continue;
            }
            sent += 1;
            let b = (rand() % bots.len() as u64) as usize;
            let m = (rand() % d.markets as u64) as u16;
            let mm = &mut mid[m as usize];
            // A slow random walk, a basis point at a time.
            let step = (*mm * 0.0001).max(1.0);
            *mm = (*mm + if rand() % 2 == 0 { step } else { -step }).max(5.0);
            let center = mm.round() as u64;
            let roll = rand() % 100;
            let body = if roll < 15 && !live[b].is_empty() {
                let target = live[b].pop_front().expect("non-empty");
                OrderBody::Cancel {
                    target: OrderId::Nonce(target),
                }
            } else {
                let bid = rand() % 2 == 0;
                let taker = roll >= 85;
                let spread = 1 + rand() % (center / 500).max(3);
                let (price, kind) = if taker {
                    let cross = (center / 1_000).max(2);
                    (
                        if bid {
                            center + cross
                        } else {
                            center.saturating_sub(cross).max(1)
                        },
                        OrderKind::Ioc,
                    )
                } else {
                    (
                        if bid {
                            center.saturating_sub(spread).max(1)
                        } else {
                            center + spread
                        },
                        OrderKind::Limit,
                    )
                };
                let side = if bid { Side::Bid } else { Side::Ask };
                OrderBody::Place {
                    market: m,
                    side_kind: SideKind::new(side, kind, Stp::CancelTaker),
                    price_ticks: price,
                    qty_lots: 1 + rand() % 25,
                }
            };
            let acc = &mut bots[b];
            let nonce = acc.next_nonce;
            let tx = acc.order(&d.chain(), &self.epoch, u32::MAX, body, &mut rng);
            if let OrderBody::Place { side_kind, .. } = body
                && side_kind.kind() == OrderKind::Limit
            {
                live[b].push_back(nonce);
                if live[b].len() > 40 {
                    live[b].pop_front();
                }
            }
            self.submit(tx);
        }
    }

    pub fn market_name(m: MarketId) -> String {
        MARKET_NAMES.get(m as usize).map_or(format!("M{m}"), |s| s.to_string())
    }
}
