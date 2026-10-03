//! The market-data feed outside the TD (implementation plan, chunk 8).
//!
//! A TD replica publishes one [`Frame`] per block: the block's
//! [`MarketData`] bytes with the replica's signed commitment, whose
//! `market_data_hash` covers them. Relays are untrusted: they fan frames
//! out and keep history, but a subscriber checks every frame against the
//! commitment and a replica key it trusts (from attestation), so a relay
//! can drop or delay data but not alter it.
//!
//! - [`Verifier`] checks a frame and decodes its message.
//! - [`L2Client`] rebuilds each market's depth from a full image plus
//!   deltas, detects gaps, and checks itself against every later image.
//! - [`Relay`] keeps recent frames, serves ranges for gap fill, and gives
//!   late joiners a starting point at the latest image.
//!
//! All three are sans-IO; `vtob feed-bench` puts the relay behind TCP.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use borsh::{BorshDeserialize, BorshSerialize};
use types::commitment::SignedCommitment;
use types::hash::{Domain, hash_parts};
use types::market_data::{ASK, BookImage, MarketData, Trade};
use types::{ChainId, Height, MarketId, PublicKey};

/// One block's feed message, as published by a replica.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Which replica signed the commitment.
    pub replica: u16,
    pub commitment: SignedCommitment,
    /// `borsh(MarketData)`.
    pub data: Vec<u8>,
}

impl Frame {
    pub fn height(&self) -> Height {
        self.commitment.commitment.height
    }

    pub fn new(replica: u16, commitment: SignedCommitment, data: &MarketData) -> Self {
        Frame {
            replica,
            commitment,
            data: borsh::to_vec(data).expect("encodable"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedError {
    UnknownReplica(u16),
    BadSignature,
    /// The data doesn't match the commitment's `market_data_hash`.
    HashMismatch,
    Decode,
    /// Heights `expected..got` are missing.
    Gap {
        expected: Height,
        got: Height,
    },
    /// The rebuilt book disagrees with a later full image.
    ImageMismatch {
        market: MarketId,
    },
}

/// Checks frames against replica keys learned through attestation.
pub struct Verifier {
    chain: ChainId,
    keys: BTreeMap<u16, PublicKey>,
}

impl Verifier {
    pub fn new(chain: ChainId, keys: BTreeMap<u16, PublicKey>) -> Self {
        Verifier { chain, keys }
    }

    pub fn set_key(&mut self, replica: u16, key: PublicKey) {
        self.keys.insert(replica, key);
    }

    pub fn verify(&self, f: &Frame) -> Result<MarketData, FeedError> {
        let key = self.keys.get(&f.replica).ok_or(FeedError::UnknownReplica(f.replica))?;
        let c = &f.commitment;
        if !crypto::sig::verify(key, &c.commitment.signing_message(&self.chain), &c.sig) {
            return Err(FeedError::BadSignature);
        }
        if hash_parts(Domain::MarketData, &[&f.data]) != c.commitment.market_data_hash {
            return Err(FeedError::HashMismatch);
        }
        types::decode::<MarketData>(&f.data).map_err(|_| FeedError::Decode)
    }
}

/// Both sides of a book, best first, as `(price, qty, count)`.
pub type Depth = (Vec<(u64, u128, u32)>, Vec<(u64, u128, u32)>);

/// One market's depth: price to `(qty, count)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct L2Book {
    pub bids: BTreeMap<u64, (u128, u32)>,
    pub asks: BTreeMap<u64, (u128, u32)>,
}

impl L2Book {
    fn from_image(img: &BookImage) -> Self {
        let side = |v: &[types::market_data::Level]| v.iter().map(|l| (l.price_ticks, (l.qty_lots, l.count))).collect();
        L2Book {
            bids: side(&img.bids),
            asks: side(&img.asks),
        }
    }

    /// Both sides best first, as `(price, qty, count)`.
    pub fn depth(&self) -> Depth {
        (
            self.bids.iter().rev().map(|(p, (q, n))| (*p, *q, *n)).collect(),
            self.asks.iter().map(|(p, (q, n))| (*p, *q, *n)).collect(),
        )
    }

    pub fn best(&self) -> (Option<u64>, Option<u64>) {
        (self.bids.keys().next_back().copied(), self.asks.keys().next().copied())
    }
}

/// A subscriber's view: every market's depth, rebuilt from the feed.
#[derive(Clone, Debug, Default)]
pub struct L2Client {
    books: BTreeMap<MarketId, L2Book>,
    /// The last height applied, once started from an image.
    height: Option<Height>,
    pub trades: u64,
    pub last_trades: BTreeMap<MarketId, Trade>,
}

impl L2Client {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn height(&self) -> Option<Height> {
        self.height
    }

    pub fn book(&self, market: MarketId) -> Option<&L2Book> {
        self.books.get(&market)
    }

    pub fn markets(&self) -> impl Iterator<Item = (&MarketId, &L2Book)> {
        self.books.iter()
    }

    /// Whether a message is an image message: one a client can start from.
    pub fn is_image(md: &MarketData) -> bool {
        !md.markets.is_empty() && md.markets.iter().all(|m| m.image.is_some())
    }

    /// Applies the message for `height`. Before the first image the client
    /// ignores deltas and returns `Ok(false)`; it returns `Ok(true)` once the
    /// message is applied.
    pub fn apply(&mut self, height: Height, md: &MarketData) -> Result<bool, FeedError> {
        match self.height {
            None if !Self::is_image(md) => return Ok(false),
            None => {}
            Some(h) if height <= h => return Ok(true),
            Some(h) if height != h + 1 => {
                return Err(FeedError::Gap {
                    expected: h + 1,
                    got: height,
                });
            }
            Some(_) => {}
        }
        let starting = self.height.is_none();
        for m in &md.markets {
            let book = self.books.entry(m.market).or_default();
            if starting {
                *book = L2Book::from_image(m.image.as_ref().expect("image message"));
            } else {
                for l in &m.levels {
                    let side = if l.side == ASK { &mut book.asks } else { &mut book.bids };
                    if l.count == 0 {
                        side.remove(&l.price_ticks);
                    } else {
                        side.insert(l.price_ticks, (l.qty_lots, l.count));
                    }
                }
                if let Some(img) = &m.image
                    && *book != L2Book::from_image(img)
                {
                    return Err(FeedError::ImageMismatch { market: m.market });
                }
            }
            if let Some(t) = m.trades.last() {
                self.last_trades.insert(m.market, *t);
            }
            self.trades += m.trades.len() as u64;
        }
        self.height = Some(height);
        Ok(true)
    }

    /// Forgets everything; the next image restarts the client.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// An untrusted relay: recent frames by height, for fan-out and gap fill.
pub struct Relay {
    frames: VecDeque<Arc<Frame>>,
    keep: usize,
    /// The newest frame a client can start from, kept even once pruned
    /// from `frames`.
    last_image: Option<Arc<Frame>>,
}

impl Relay {
    /// Keeps the last `keep` frames.
    pub fn new(keep: usize) -> Self {
        Relay {
            frames: VecDeque::new(),
            keep: keep.max(1),
            last_image: None,
        }
    }

    /// Accepts the next frame. Frames must arrive in height order; anything
    /// else is refused (the source re-sends).
    pub fn ingest(&mut self, f: Frame, is_image: bool) -> Result<Arc<Frame>, FeedError> {
        if let Some(last) = self.frames.back()
            && f.height() != last.height() + 1
        {
            return Err(FeedError::Gap {
                expected: last.height() + 1,
                got: f.height(),
            });
        }
        let f = Arc::new(f);
        if is_image {
            self.last_image = Some(f.clone());
        }
        self.frames.push_back(f.clone());
        while self.frames.len() > self.keep {
            self.frames.pop_front();
        }
        Ok(f)
    }

    pub fn latest(&self) -> Option<Height> {
        self.frames.back().map(|f| f.height())
    }

    /// Frames for heights `from..=to` that are still held.
    pub fn range(&self, from: Height, to: Height) -> Vec<Arc<Frame>> {
        let Some(first) = self.frames.front().map(|f| f.height()) else {
            return Vec::new();
        };
        let lo = from.saturating_sub(first) as usize;
        let hi = (to.saturating_sub(first) as usize + 1).min(self.frames.len());
        if from < first || lo >= hi {
            return Vec::new();
        }
        self.frames.range(lo..hi).cloned().collect()
    }

    /// Where a new subscriber starts: the latest image frame and everything
    /// after it that is still held.
    pub fn start(&self) -> Vec<Arc<Frame>> {
        let Some(img) = &self.last_image else { return Vec::new() };
        let mut out = vec![img.clone()];
        if let Some(latest) = self.latest() {
            out.extend(self.range(img.height() + 1, latest));
        }
        out
    }
}

/// A subscriber: verifies frames, keeps its client in sync, and says what
/// to fetch when it falls behind.
pub struct Subscriber {
    pub verifier: Verifier,
    pub client: L2Client,
    pub rejected: u64,
    pub gaps: u64,
    /// Times history was gone and the client restarted from an image.
    pub restarts: u64,
}

/// What a subscriber needs after a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Need {
    Nothing,
    /// Fetch heights `from..=to` and offer them again.
    Range {
        from: Height,
        to: Height,
    },
    /// History is gone: restart from the latest image.
    Restart,
    /// The frame failed verification; get this height from elsewhere.
    Refetch(Height),
}

impl Subscriber {
    pub fn new(verifier: Verifier) -> Self {
        Subscriber {
            verifier,
            client: L2Client::new(),
            rejected: 0,
            gaps: 0,
            restarts: 0,
        }
    }

    pub fn offer(&mut self, f: &Frame) -> Need {
        let md = match self.verifier.verify(f) {
            Ok(md) => md,
            Err(_) => {
                self.rejected += 1;
                return Need::Refetch(f.height());
            }
        };
        match self.client.apply(f.height(), &md) {
            Ok(_) => Need::Nothing,
            Err(FeedError::Gap { expected, got }) => {
                self.gaps += 1;
                Need::Range {
                    from: expected,
                    to: got,
                }
            }
            Err(_) => {
                self.client.reset();
                Need::Restart
            }
        }
    }

    /// Follows `need` against a relay until satisfied or impossible.
    pub fn repair(&mut self, relay: &Relay, mut need: Need) -> Need {
        for _ in 0..4 {
            need = match need {
                Need::Nothing => return Need::Nothing,
                Need::Range { from, to } => {
                    let frames = relay.range(from, to);
                    if frames.first().map(|f| f.height()) != Some(from) {
                        Need::Restart
                    } else {
                        let mut n = Need::Nothing;
                        for f in frames {
                            n = self.offer(&f);
                            if n != Need::Nothing {
                                break;
                            }
                        }
                        n
                    }
                }
                Need::Restart => {
                    self.restarts += 1;
                    self.client.reset();
                    let mut n = Need::Nothing;
                    for f in relay.start() {
                        n = self.offer(&f);
                        if n != Need::Nothing {
                            break;
                        }
                    }
                    n
                }
                r @ Need::Refetch(_) => return r,
            };
        }
        need
    }
}
