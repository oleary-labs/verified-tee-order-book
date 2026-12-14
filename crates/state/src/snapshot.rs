//! State images for snapshots (implementation plan, chunk 7).
//!
//! An [`Image`] is the state in committed form: every leaf's namespace,
//! entity ID, encoded value and the version (height) it was last written
//! at, plus the two things the tree doesn't commit to: channel keys, and the
//! full notary set (only its hash is committed). It is maintained from each
//! block's [`StateChanges`] alone, so a snapshot worker can keep one on its
//! own thread and serialize it without pausing `apply`.
//!
//! [`restore`] rebuilds the [`State`] and the [`Committer`] from an image,
//! recomputing every blinded value hash and all four subtree roots. It
//! accepts the image only if the result matches the expected `state_root`,
//! and only if re-encoding the rebuilt state gives back exactly the image's
//! leaves. So everything but the secrets is checked against the commitment
//! rather than trusted.

use std::collections::{BTreeMap, BTreeSet};

use book::{Book, Fees, OrderRef, Resting};
use borsh::{BorshDeserialize, BorshSerialize};
use merkle::{Blinding, Namespace, Tree, state_key};
use types::hash::{Hash32, ProtocolHash};
use types::order::{OrderId, Side};
use types::system::{
    ChannelPolicy, CollateralConfig, CollateralPrice, FundingConfig, KeySchedule, MarketConfig, NotarySetChange,
    OracleConfig, PerpRisk,
};
use types::{AccountId, AssetId, ChannelId, Height, MarketId, PublicKey};

use crate::commit::{Committer, StateChanges, namespace, subtree};
use crate::oracle::Oracle;
use crate::perp::{MAX_PERP_LOTS, MAX_PERP_PRICE_TICKS, Perp, Slot};
use crate::{
    Account, Balance, Channel, DEFAULT_LIQUIDATION_CAP, DEFAULT_SCHEDULED_CAP, Leaf, Lock, Market, OrderKey, State,
    Window, open_lots,
};

/// One committed leaf.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct ImageLeaf {
    pub ns: u8,
    pub id: Vec<u8>,
    pub value: Vec<u8>,
    /// The height it was last written at: the blinding version.
    pub version: Height,
}

/// The serialized form of an [`Image`]: leaves in `(namespace, id)` order.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct StateImage {
    pub height: Height,
    pub leaves: Vec<ImageLeaf>,
    pub channel_keys: Vec<(ChannelId, [u8; 32])>,
    pub notary_set: Option<NotarySetChange>,
    pub key_schedule: Option<KeySchedule>,
}

/// The state in committed form, maintained from change sets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Image {
    height: Height,
    leaves: BTreeMap<(u8, Vec<u8>), (Vec<u8>, Height)>,
    channel_keys: BTreeMap<ChannelId, [u8; 32]>,
    notary_set: Option<NotarySetChange>,
    key_schedule: Option<KeySchedule>,
}

impl Image {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn height(&self) -> Height {
        self.height
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Applies one block's changes. Blocks must arrive in height order.
    pub fn apply(&mut self, height: Height, changes: &StateChanges) {
        assert!(height > self.height, "image updates must arrive in height order");
        self.height = height;
        for (ns, id, value) in changes.iter() {
            match value {
                Some(v) => {
                    self.leaves.insert((ns, id.to_vec()), (v.to_vec(), height));
                }
                None => {
                    self.leaves.remove(&(ns, id.to_vec()));
                }
            }
        }
        for (c, k) in &changes.channel_keys {
            match k {
                Some(k) => self.channel_keys.insert(*c, *k),
                None => self.channel_keys.remove(c),
            };
        }
        if let Some(n) = &changes.notary_set {
            self.notary_set = Some(n.clone());
        }
        if let Some(k) = &changes.key_schedule {
            self.key_schedule = Some(k.clone());
        }
    }

    pub fn to_state_image(&self) -> StateImage {
        StateImage {
            height: self.height,
            leaves: self
                .leaves
                .iter()
                .map(|((ns, id), (value, version))| ImageLeaf {
                    ns: *ns,
                    id: id.clone(),
                    value: value.clone(),
                    version: *version,
                })
                .collect(),
            channel_keys: self.channel_keys.iter().map(|(c, k)| (*c, *k)).collect(),
            notary_set: self.notary_set.clone(),
            key_schedule: self.key_schedule.clone(),
        }
    }

    /// Appends the borsh encoding of [`Image::to_state_image`] to `out`
    /// without building it: one buffer instead of an allocation per leaf,
    /// so a snapshot worker doesn't contend with `apply` for the allocator.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        fn bytes(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        let leaf_bytes: usize = self
            .leaves
            .iter()
            .map(|((_, id), (v, _))| 17 + id.len() + v.len())
            .sum();
        out.reserve(leaf_bytes + 64 + self.channel_keys.len() * 36);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for ((ns, id), (value, version)) in &self.leaves {
            out.push(*ns);
            bytes(out, id);
            bytes(out, value);
            out.extend_from_slice(&version.to_le_bytes());
        }
        out.extend_from_slice(&(self.channel_keys.len() as u32).to_le_bytes());
        for (c, k) in &self.channel_keys {
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(k);
        }
        borsh::to_writer(&mut *out, &self.notary_set).expect("encodable");
        borsh::to_writer(out, &self.key_schedule).expect("encodable");
    }

    fn from_state_image(img: &StateImage) -> Self {
        Image {
            height: img.height,
            leaves: img
                .leaves
                .iter()
                .map(|l| ((l.ns, l.id.clone()), (l.value.clone(), l.version)))
                .collect(),
            channel_keys: img.channel_keys.iter().copied().collect(),
            notary_set: img.notary_set.clone(),
            key_schedule: img.key_schedule.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreError {
    /// The image can't be a state `apply` produced.
    Malformed(&'static str),
    /// The rebuilt tree's root isn't the one the image was expected to have.
    RootMismatch { expected: Hash32, got: Hash32 },
}

fn malformed(why: &'static str) -> RestoreError {
    RestoreError::Malformed(why)
}

fn de<T: BorshDeserialize>(bytes: &[u8], why: &'static str) -> Result<T, RestoreError> {
    borsh::from_slice(bytes).map_err(|_| malformed(why))
}

/// What [`restore`] rebuilds.
pub struct Restored {
    pub state: State,
    pub committer: Committer,
    pub image: Image,
}

/// Rebuilds state, tree and image from a state image, and checks them
/// against `expected_root`. `threads` only changes speed.
pub fn restore(
    blinding: Blinding,
    img: &StateImage,
    expected_root: &Hash32,
    threads: usize,
) -> Result<Restored, RestoreError> {
    check_shape(img)?;
    let committer = rebuild_tree(blinding, &img.leaves, threads);
    let got = committer.roots().state_root;
    if got != *expected_root {
        return Err(RestoreError::RootMismatch {
            expected: *expected_root,
            got,
        });
    }
    let state = rebuild_state(img)?;
    check_encoding(&state, img, threads)?;
    Ok(Restored {
        state,
        committer,
        image: Image::from_state_image(img),
    })
}

/// The phases of [`restore`], public for benchmarks: leaves sorted, unique,
/// in known namespaces and with versions inside the image's history.
pub fn check_shape(img: &StateImage) -> Result<(), RestoreError> {
    if img
        .leaves
        .windows(2)
        .any(|w| (w[0].ns, &w[0].id) >= (w[1].ns, &w[1].id))
    {
        return Err(malformed("leaves not sorted or not unique"));
    }
    if img.leaves.iter().any(|l| !(1..=16).contains(&l.ns)) {
        return Err(malformed("unknown namespace"));
    }
    if img.leaves.iter().any(|l| l.version == 0 || l.version > img.height) {
        return Err(malformed("leaf version outside the image's history"));
    }
    Ok(())
}

/// Every leaf of `state` must re-encode to exactly what `img` committed,
/// and the state must hold no entity the image doesn't.
pub fn check_encoding(state: &State, img: &StateImage, threads: usize) -> Result<(), RestoreError> {
    let all = state.leaf_list();
    // Each present leaf must be in the image with the same bytes. State
    // entities are distinct, so equal counts make this a bijection.
    let check = |chunk: &[Leaf]| -> Result<usize, RestoreError> {
        let mut present = 0;
        for leaf in chunk {
            let (ns, id, value) = state.leaf_value(*leaf);
            let Some(value) = value else { continue };
            let i = img
                .leaves
                .binary_search_by(|l| (l.ns, l.id.as_slice()).cmp(&(ns as u8, id.as_slice())))
                .map_err(|_| malformed("state has a leaf the image lacks"))?;
            if img.leaves[i].value != value {
                return Err(malformed("leaf doesn't re-encode to its committed value"));
            }
            present += 1;
        }
        Ok(present)
    };
    let threads = threads.clamp(1, all.len().max(1));
    let per = all.len().div_ceil(threads).max(1);
    let counts: Vec<Result<usize, RestoreError>> = std::thread::scope(|s| {
        let handles: Vec<_> = all.chunks(per).map(|c| s.spawn(move || check(c))).collect();
        handles.into_iter().map(|h| h.join().expect("check thread")).collect()
    });
    let mut present = 0;
    for c in counts {
        present += c?;
    }
    if present != img.leaves.len() {
        return Err(malformed("image has leaves the state can't represent"));
    }
    Ok(())
}

/// Hashes every leaf (in parallel) and builds the four subtrees.
pub fn rebuild_tree(blinding: Blinding, leaves: &[ImageLeaf], threads: usize) -> Committer {
    let hash = |chunk: &[ImageLeaf]| -> Vec<(usize, [u8; 32], Hash32)> {
        chunk
            .iter()
            .map(|l| {
                let key = state_key::<ProtocolHash>(namespace(l.ns), &l.id);
                (
                    subtree(l.ns),
                    key,
                    blinding.value_hash::<ProtocolHash>(&key, l.version, &l.value),
                )
            })
            .collect()
    };
    let threads = threads.clamp(1, leaves.len().max(1));
    let hashed: Vec<(usize, [u8; 32], Hash32)> = if threads == 1 {
        hash(leaves)
    } else {
        let per = leaves.len().div_ceil(threads);
        std::thread::scope(|s| {
            let handles: Vec<_> = leaves.chunks(per).map(|c| s.spawn(move || hash(c))).collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("hashing thread"))
                .collect()
        })
    };
    let mut parts: [Vec<([u8; 32], Hash32)>; 4] = Default::default();
    for (t, k, v) in hashed {
        parts[t].push((k, v));
    }
    let trees = std::thread::scope(|s| {
        let handles: Vec<_> = parts
            .iter_mut()
            .map(|p| {
                s.spawn(move || {
                    p.sort_unstable_by_key(|a| a.0);
                    Tree::from_sorted(p)
                })
            })
            .collect();
        let mut out = handles.into_iter().map(|h| h.join().expect("tree thread"));
        std::array::from_fn(|_| out.next().expect("four subtrees"))
    });
    Committer { trees, blinding }
}

/// Rebuilds the state from leaves, with cross-checks the root can't make.
pub fn rebuild_state(img: &StateImage) -> Result<State, RestoreError> {
    let mut s = State::new();
    s.dirty.clear();
    s.height = img.height;
    let by_ns = |ns: Namespace| img.leaves.iter().filter(move |l| l.ns == ns as u8);

    for l in by_ns(Namespace::Global) {
        if !l.id.is_empty() {
            return Err(malformed("global leaf with an ID"));
        }
        // Four encodings, told apart by length: without a key schedule, with
        // one, with a liquidation cap other than the default, and with a
        // scheduled-order cap other than the default.
        type Global = (u64, ChannelId, ChannelPolicy, Option<Hash32>);
        type WithCap = (u64, ChannelId, ChannelPolicy, Option<Hash32>, Option<Hash32>, u32);
        if let Ok((_, _, cap, scheduled)) = borsh::from_slice::<(Global, Option<Hash32>, u32, u32)>(&l.value) {
            if scheduled < 2 || scheduled == DEFAULT_SCHEDULED_CAP || cap == 0 {
                return Err(malformed(
                    "scheduled-order cap encoded without need, or a cap out of range",
                ));
            }
            s.scheduled_cap = scheduled;
        }
        let ((admin_seq, next_channel, policy, notary_hash), schedule_hash, cap): (Global, Option<Hash32>, u32) =
            if let Ok((g, k, cap, _)) = borsh::from_slice::<(Global, Option<Hash32>, u32, u32)>(&l.value) {
                (g, k, cap)
            } else if let Ok((a, b, c, d, k, cap)) = borsh::from_slice::<WithCap>(&l.value) {
                if cap == DEFAULT_LIQUIDATION_CAP || cap == 0 {
                    return Err(malformed("liquidation cap encoded without need"));
                }
                ((a, b, c, d), k, cap)
            } else {
                match borsh::from_slice::<(u64, ChannelId, ChannelPolicy, Option<Hash32>, Hash32)>(&l.value) {
                    Ok((a, b, c, d, k)) => ((a, b, c, d), Some(k), DEFAULT_LIQUIDATION_CAP),
                    Err(_) => (de(&l.value, "global leaf")?, None, DEFAULT_LIQUIDATION_CAP),
                }
            };
        if notary_hash != img.notary_set.as_ref().map(|n| n.set_hash()) {
            return Err(malformed("notary set doesn't match its committed hash"));
        }
        if schedule_hash != img.key_schedule.as_ref().map(|k| k.hash()) {
            return Err(malformed("key schedule doesn't match its committed hash"));
        }
        s.key_schedule = img.key_schedule.clone();
        s.admin_seq = admin_seq;
        s.next_channel = next_channel;
        s.policy = policy;
        s.notary_set = img.notary_set.clone();
        s.liquidation_cap = cap;
    }

    // IDs are little-endian, so leaves aren't in numeric order.
    let mut accounts = BTreeMap::new();
    for l in by_ns(Namespace::Account) {
        let id: AccountId = de(&l.id, "account ID")?;
        let (pubkey, high, used, channels): (PublicKey, u64, u64, u16) = de(&l.value, "account leaf")?;
        let account = Account {
            pubkey,
            nonces: Window { high, used },
            channels,
        };
        accounts.insert(id, account);
    }
    for (i, (id, a)) in accounts.into_iter().enumerate() {
        if id as usize != i {
            return Err(malformed("account IDs not contiguous"));
        }
        s.accounts.push(a);
    }

    for l in by_ns(Namespace::Balance) {
        let k: (AccountId, AssetId) = de(&l.id, "balance ID")?;
        let (free, locked): (u128, u128) = de(&l.value, "balance leaf")?;
        s.balances.insert(k, Balance { free, locked });
    }

    for l in by_ns(Namespace::Collateral) {
        let asset: AssetId = de(&l.id, "collateral ID")?;
        let (haircut_bps, price): (u16, CollateralPrice) = de(&l.value, "collateral leaf")?;
        if haircut_bps >= 10_000 {
            return Err(malformed("collateral haircut"));
        }
        if price == CollateralPrice::Settlement && (haircut_bps != 0 || s.settlement.replace(asset).is_some()) {
            return Err(malformed("settlement asset with a haircut, or more than one"));
        }
        s.collateral.insert(
            asset,
            CollateralConfig {
                asset,
                haircut_bps,
                price,
            },
        );
    }

    let mut next_seqs = BTreeMap::new();
    for l in by_ns(Namespace::Market) {
        let id: MarketId = de(&l.id, "market ID")?;
        // A spot market's leaf, or a perp market's with its risk state
        // appended; either with its speed bump last, once it's nonzero.
        type Spot = (MarketConfig, Option<u64>, u64);
        type PerpLeaf = (MarketConfig, Option<u64>, u64, PerpRisk, u64);
        let (spot, bump): (Option<Spot>, u8) = match borsh::from_slice::<Spot>(&l.value) {
            Ok(v) => (Some(v), 0),
            Err(_) => match borsh::from_slice::<(MarketConfig, Option<u64>, u64, u8)>(&l.value) {
                Ok((c, o, n, b)) if b > 0 => (Some((c, o, n)), b),
                _ => (None, 0),
            },
        };
        let (perp_leaf, bump) = match spot {
            Some(_) => (None, bump),
            None => match borsh::from_slice::<PerpLeaf>(&l.value) {
                Ok(v) => (Some(v), 0),
                Err(_) => {
                    let (c, o, n, r, oi, b): (MarketConfig, Option<u64>, u64, PerpRisk, u64, u8) =
                        de(&l.value, "market leaf")?;
                    if b == 0 {
                        return Err(malformed("market leaf with a zero speed bump"));
                    }
                    (Some((c, o, n, r, oi)), b)
                }
            },
        };
        if bump > crate::speed::MAX_SPEED_BUMP {
            return Err(malformed("speed bump out of range"));
        }
        let (config, oracle_price, next_seq, perp) = match (spot, perp_leaf) {
            (Some((c, o, n)), _) => (c, o, n, None),
            (None, leaf) => {
                let (c, o, n, risk, open_interest) = leaf.expect("decoded");
                risk.validate().map_err(malformed)?;
                if Some(c.quote_asset) != s.settlement || o.is_some_and(|p| !(1..=MAX_PERP_PRICE_TICKS).contains(&p)) {
                    return Err(malformed("perp market off the settlement asset, or mark out of range"));
                }
                (
                    c,
                    o,
                    n,
                    Some(Perp {
                        risk,
                        open_interest,
                        funding: None,
                    }),
                )
            }
        };
        if config.market != id {
            return Err(malformed("market leaf under the wrong ID"));
        }
        let fees = Fees {
            maker_bps: config.maker_fee_bps,
            taker_bps: config.taker_fee_bps,
        };
        fees.validate().map_err(malformed)?;
        next_seqs.insert(id, next_seq);
        s.markets.insert(
            id,
            Market {
                config,
                book: Book::new(id, fees),
                oracle_price,
                perp,
                oracle: None,
                speed_bump: bump,
            },
        );
    }

    for l in by_ns(Namespace::Oracle) {
        let id: MarketId = de(&l.id, "oracle ID")?;
        type OracleLeaf = (OracleConfig, Vec<(u16, u64, u64)>, Option<u64>, bool, i128, Option<u64>);
        let (config, quotes, index, stale, ema, mark): OracleLeaf = de(&l.value, "oracle leaf")?;
        let m = s
            .markets
            .get_mut(&id)
            .ok_or(malformed("oracle for an unknown market"))?;
        config.validate().map_err(malformed)?;
        let in_range = |p: u64| (1..=MAX_PERP_PRICE_TICKS).contains(&p);
        if config.market != id
            || m.oracle_price.is_some()
            || quotes.windows(2).any(|w| w[0].0 >= w[1].0)
            || quotes
                .iter()
                .any(|q| config.sources.binary_search(&q.0).is_err() || !in_range(q.1))
            || index.is_some_and(|p| !in_range(p))
            || mark.is_some_and(|p| !in_range(p))
            || mark.is_some() != index.is_some()
        {
            return Err(malformed("oracle leaf inconsistent with its market or config"));
        }
        m.oracle = Some(Oracle {
            config,
            quotes: quotes.into_iter().map(|(src, p, t)| (src, (p, t))).collect(),
            index,
            stale,
            ema,
            mark,
        });
    }

    for l in by_ns(Namespace::Funding) {
        let id: MarketId = de(&l.id, "funding ID")?;
        type FundingLeaf = (FundingConfig, i128, i128, u64, Option<u64>, i64);
        let (config, index, premium_sum, samples, last_interval, rate): FundingLeaf = de(&l.value, "funding leaf")?;
        let p = s
            .markets
            .get_mut(&id)
            .and_then(|m| m.perp.as_mut())
            .ok_or(malformed("funding for an unknown perp market"))?;
        config.validate().map_err(malformed)?;
        if config.market != id || rate.unsigned_abs() > config.cap_ppb {
            return Err(malformed("funding leaf inconsistent with its market or config"));
        }
        p.funding = Some(crate::funding::Funding {
            config,
            index,
            premium_sum,
            samples,
            last_interval,
            rate,
        });
    }

    let mut resting: BTreeMap<MarketId, Vec<Resting>> = BTreeMap::new();
    for l in by_ns(Namespace::Order) {
        let (market, k): (MarketId, OrderKey) = de(&l.id, "order ID")?;
        let (side, price_ticks, qty_lots, expiry_height, seq, lock): (u8, u64, u64, u32, u64, u128) =
            de(&l.value, "order leaf")?;
        let mk = s.markets.get(&market).ok_or(malformed("order in an unknown market"))?;
        let (cfg, is_perp) = (&mk.config, mk.perp.is_some());
        let (side, asset) = match side {
            0 => (Side::Bid, cfg.quote_asset),
            1 => (Side::Ask, cfg.base_asset),
            _ => return Err(malformed("order side")),
        };
        if k.account as usize >= s.accounts.len() || s.resting.insert(k, market).is_some() {
            return Err(malformed("order for an unknown account, or in two markets"));
        }
        // Perp orders lock nothing.
        if is_perp {
            if lock != 0 {
                return Err(malformed("perp order with a lock"));
            }
        } else {
            s.locks.insert(k, Lock { asset, amount: lock });
        }
        resting.entry(market).or_default().push(Resting {
            order: OrderRef {
                account: k.account,
                id: k.id,
            },
            side,
            price_ticks,
            qty_lots,
            expiry_height,
            seq,
        });
    }
    for (id, m) in s.markets.iter_mut() {
        let orders = resting.remove(id).unwrap_or_default();
        m.book = Book::restore(*id, m.book.fees(), next_seqs[id], orders).map_err(malformed)?;
    }

    let keys: BTreeMap<ChannelId, [u8; 32]> = img.channel_keys.iter().copied().collect();
    if keys.len() != img.channel_keys.len() {
        return Err(malformed("duplicate channel key"));
    }
    for l in by_ns(Namespace::Channel) {
        let id: ChannelId = de(&l.id, "channel ID")?;
        let (account, active_from, expires_at, last_used, high, used): (AccountId, Height, Height, Height, u64, u64) =
            de(&l.value, "channel leaf")?;
        let key = *keys.get(&id).ok_or(malformed("channel without its key"))?;
        if account as usize >= s.accounts.len() || id >= s.next_channel {
            return Err(malformed("channel for an unknown account, or past next_channel"));
        }
        s.channels.insert(
            id,
            Channel {
                account,
                key,
                active_from,
                expires_at,
                last_used,
                seqs: Window { high, used },
            },
        );
        s.channel_expiry.insert((expires_at, id));
    }
    if keys.len() != s.channels.len() {
        return Err(malformed("key for a channel that isn't open"));
    }

    for l in by_ns(Namespace::Position) {
        let (account, market): (AccountId, MarketId) = de(&l.id, "position ID")?;
        // The funding entry is encoded once it's nonzero.
        let (size, cost, funding_entry): (i64, i128, i128) = match de::<(i64, i128, i128)>(&l.value, "position leaf") {
            Ok((size, cost, e)) if e != 0 => (size, cost, e),
            Ok(_) => return Err(malformed("position leaf with a zero funding entry")),
            Err(_) => {
                let (size, cost): (i64, i128) = de(&l.value, "position leaf")?;
                (size, cost, 0)
            }
        };
        let perp = s.markets.get(&market).is_some_and(|m| m.perp.is_some());
        if !perp || account as usize >= s.accounts.len() || size == 0 || size.unsigned_abs() > MAX_PERP_LOTS {
            return Err(malformed(
                "position in an unknown perp market or account, flat, or too large",
            ));
        }
        s.slots.insert(
            (account, market),
            Slot {
                size,
                cost,
                funding_entry,
                ..Slot::default()
            },
        );
    }
    for l in by_ns(Namespace::Trigger) {
        let (account, id): (AccountId, u64) = de(&l.id, "trigger ID")?;
        let t: types::account::TriggerOrder = de(&l.value, "trigger leaf")?;
        let perp = s.markets.get(&t.market).is_some_and(|m| m.perp.is_some());
        let ok_kind = matches!(
            t.side_kind.kind(),
            types::order::OrderKind::Ioc | types::order::OrderKind::Market
        );
        if !perp || !ok_kind || account as usize >= s.accounts.len() || t.qty_lots == 0 || t.qty_lots > MAX_PERP_LOTS {
            return Err(malformed("trigger for an unknown account or market, or malformed"));
        }
        s.triggers.insert((account, id), t);
        s.trigger_book.insert(crate::trigger::book_key(&t, account, id));
    }
    for l in by_ns(Namespace::TriggerDue) {
        let k: (MarketId, types::account::TriggerDirection) = de(&l.id, "trigger backlog ID")?;
        let reached: u64 = de(&l.value, "trigger backlog")?;
        if s.markets.get(&k.0).is_none_or(|m| m.perp.is_none()) {
            return Err(malformed("trigger backlog outside a perp market"));
        }
        s.trigger_due.insert(k, reached);
    }
    let owners: Vec<AccountId> = s.triggers.keys().map(|k| k.0).collect();
    if owners
        .chunk_by(|a, b| a == b)
        .any(|c| c.len() > crate::trigger::MAX_TRIGGERS_PER_ACCOUNT)
    {
        return Err(malformed("an account past its trigger limit"));
    }
    for l in by_ns(Namespace::Twap) {
        let (account, id): (AccountId, u64) = de(&l.id, "TWAP ID")?;
        let t: crate::twap::Twap = de(&l.value, "TWAP leaf")?;
        let o = &t.order;
        let in_progress = t.done < o.slices && t.filled < o.total_lots && t.failures < crate::twap::TWAP_MAX_FAILURES;
        if !s.markets.contains_key(&o.market)
            || account as usize >= s.accounts.len()
            || !crate::twap::Twap::valid(o)
            || !in_progress
        {
            return Err(malformed(
                "TWAP for an unknown account or market, malformed, or finished",
            ));
        }
        s.twaps.insert((account, id), t);
        s.twap_schedule.insert((t.next, account, id));
    }
    let owners: Vec<AccountId> = s.twaps.keys().map(|k| k.0).collect();
    if owners
        .chunk_by(|a, b| a == b)
        .any(|c| c.len() > crate::twap::MAX_TWAPS_PER_ACCOUNT)
    {
        return Err(malformed("an account past its TWAP limit"));
    }
    for l in by_ns(Namespace::Margin) {
        let account: AccountId = de(&l.id, "margin ID")?;
        let cash: i128 = de(&l.value, "margin leaf")?;
        // The insurance fund can owe what it took on with seized collateral,
        // and the protocol account funding it has paid before collecting.
        let unknown = account as usize >= s.accounts.len()
            && account != crate::INSURANCE_ACCOUNT
            && account != crate::PROTOCOL_ACCOUNT;
        if unknown || cash >= 0 {
            return Err(malformed("cash for an unknown account, or not a debt"));
        }
        s.cash.insert(account, cash);
    }
    // Collateral priced by a market needs a spot market quoting it in the
    // settlement asset.
    for c in s.collateral.values() {
        if let CollateralPrice::Market(m) = c.price {
            let ok = s.markets.get(&m).is_some_and(|mk| {
                mk.perp.is_none() && mk.config.base_asset == c.asset && Some(mk.config.quote_asset) == s.settlement
            });
            if !ok || s.settlement.is_none() {
                return Err(malformed("collateral priced by an unsuitable market"));
            }
        }
    }
    // Resting perp orders, and what each account's slot counts of them.
    for (&id, m) in &s.markets {
        if m.perp.is_none() {
            continue;
        }
        for r in m.book.orders() {
            let k = OrderKey {
                account: r.order.account,
                id: r.order.id,
            };
            s.perp_orders.insert(k, (r.side, r.qty_lots));
            let slot = s.slots.entry((k.account, id)).or_default();
            let open = open_lots(slot, r.side);
            *open = open
                .checked_add(r.qty_lots)
                .ok_or(malformed("resting perp lots overflow"))?;
        }
    }
    // Orders waiting out a speed bump, and what each reserves: a perp
    // order's lots as if resting, a spot order's lock.
    for l in by_ns(Namespace::Queued) {
        let pos: crate::speed::QueuePos = de(&l.id, "queue position")?;
        let q: crate::speed::Queued = de(&l.value, "queued order")?;
        let known = s.markets.contains_key(&q.market) && (q.key.account as usize) < s.accounts.len();
        if !known
            || pos.0 <= img.height
            || pos.1 > img.height
            || s.resting.contains_key(&q.key)
            || s.queued.insert(q.key, pos).is_some()
        {
            return Err(malformed("queued order unknown, due already, or duplicated"));
        }
        if s.markets[&q.market].perp.is_some() {
            s.perp_orders.insert(q.key, (q.side_kind.side(), q.qty_lots));
            let slot = s.slots.entry((q.key.account, q.market)).or_default();
            let open = open_lots(slot, q.side_kind.side());
            *open = open
                .checked_add(q.qty_lots)
                .ok_or(malformed("queued perp lots overflow"))?;
        } else {
            let lock = s.queued_lock(&q).ok_or(malformed("queued spot order out of range"))?;
            s.locks.insert(q.key, lock);
        }
        s.queue.insert(pos, q);
    }
    // A TWAP waits for a child exactly when one is queued for it.
    let children: BTreeSet<OrderKey> = s
        .queue
        .values()
        .filter(|q| q.source == crate::speed::Source::Twap)
        .map(|q| q.key)
        .collect();
    let waiting: BTreeSet<OrderKey> = s
        .twaps
        .iter()
        .filter(|(_, t)| t.in_flight)
        .map(|(&(account, id), _)| OrderKey {
            account,
            id: OrderId::Nonce(id),
        })
        .collect();
    let resolved_in_time = s.twaps.iter().filter(|(_, t)| t.in_flight).all(|(&(account, id), t)| {
        let child = OrderKey {
            account,
            id: OrderId::Nonce(id),
        };
        s.queued.get(&child).is_some_and(|p| t.next >= p.0)
    });
    if children != waiting || !resolved_in_time {
        return Err(malformed("a TWAP and its queued child disagree"));
    }
    // Open interest as recorded: long lots, which must equal short lots.
    for (&id, m) in &s.markets {
        let Some(p) = &m.perp else { continue };
        let (mut long, mut short) = (0u128, 0u128);
        for (&(_, mid), slot) in &s.slots {
            if mid == id {
                if slot.size > 0 {
                    long += slot.size as u128;
                } else {
                    short += slot.size.unsigned_abs() as u128;
                }
            }
        }
        if long != short || long != p.open_interest as u128 {
            return Err(malformed("open interest doesn't match positions"));
        }
    }

    for l in by_ns(Namespace::Deposit) {
        let id: u64 = de(&l.id, "deposit ID")?;
        if !l.value.is_empty() {
            return Err(malformed("deposit leaf value"));
        }
        s.deposits.insert(id);
    }

    // Cross-checks the root can't catch on its own: derived indexes agree.
    let mut locked: BTreeMap<(AccountId, AssetId), u128> = BTreeMap::new();
    for (k, l) in &s.locks {
        let sum = locked.entry((k.account, l.asset)).or_default();
        *sum = sum.checked_add(l.amount).ok_or(malformed("order locks overflow"))?;
    }
    let balance_locks: BTreeMap<(AccountId, AssetId), u128> = s
        .balances
        .iter()
        .filter(|(_, b)| b.locked > 0)
        .map(|(k, b)| (*k, b.locked))
        .collect();
    locked.retain(|_, v| *v > 0);
    if locked != balance_locks {
        return Err(malformed("locked balances don't match order locks"));
    }
    let mut per_account: BTreeMap<AccountId, usize> = BTreeMap::new();
    for c in s.channels.values() {
        *per_account.entry(c.account).or_default() += 1;
    }
    if s.accounts
        .iter()
        .enumerate()
        .any(|(i, a)| a.channels as usize != per_account.get(&(i as AccountId)).copied().unwrap_or(0))
    {
        return Err(malformed("channel counts don't match open channels"));
    }
    // What the vault holds of each token, by the conservation identity:
    // balances, plus cash less entry cost for the settlement asset. It can
    // never be negative (see `State::net_deposits`).
    let overflow = || malformed("token totals overflow");
    let mut net: BTreeMap<AssetId, i128> = BTreeMap::new();
    for (&(_, asset), b) in &s.balances {
        let held = b.free.checked_add(b.locked).ok_or_else(overflow)?;
        let e = net.entry(asset).or_default();
        *e = e
            .checked_add(i128::try_from(held).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
    }
    if let Some(a) = s.settlement {
        let mut adjust = 0i128;
        for c in s.cash.values() {
            adjust = adjust.checked_add(*c).ok_or_else(overflow)?;
        }
        for slot in s.slots.values() {
            adjust = adjust.checked_sub(slot.cost).ok_or_else(overflow)?;
        }
        let e = net.entry(a).or_default();
        *e = e.checked_add(adjust).ok_or_else(overflow)?;
    }
    for (asset, n) in net {
        if n < 0 {
            return Err(malformed("more of a token owed than the vault holds"));
        }
        s.net_deposits.insert(asset, n as u128);
    }
    Ok(s)
}

impl State {
    /// Every leaf the state could hold, in no particular order.
    fn leaf_list(&self) -> Vec<Leaf> {
        let mut all: Vec<Leaf> = Vec::new();
        all.extend(self.balances.keys().map(|(a, asset)| Leaf::Balance(*a, *asset)));
        all.extend((0..self.accounts.len()).map(|a| Leaf::Account(a as AccountId)));
        all.extend(self.resting.iter().map(|(k, m)| Leaf::Order(*m, *k)));
        all.extend(self.markets.keys().map(|m| Leaf::Market(*m)));
        all.extend(self.channels.keys().map(|c| Leaf::Channel(*c)));
        all.push(Leaf::Global);
        all.extend(self.deposits.iter().map(|d| Leaf::Deposit(*d)));
        all.extend(self.slots.keys().map(|(a, m)| Leaf::Position(*a, *m)));
        all.extend(self.cash.keys().map(|a| Leaf::Margin(*a)));
        all.extend(self.triggers.keys().map(|(a, id)| Leaf::Trigger(*a, *id)));
        all.extend(self.twaps.keys().map(|(a, id)| Leaf::Twap(*a, *id)));
        all.extend(self.trigger_due.keys().map(|&(m, d)| Leaf::TriggerDue(m, d)));
        all.extend(self.queue.keys().map(|&(t, q, p)| Leaf::Queued(t, q, p)));
        all.extend(self.collateral.keys().map(|a| Leaf::Collateral(*a)));
        all.extend(
            self.markets
                .iter()
                .filter(|(_, m)| m.oracle.is_some())
                .map(|(id, _)| Leaf::Oracle(*id)),
        );
        all.extend(
            self.markets
                .iter()
                .filter(|(_, m)| m.perp.as_ref().is_some_and(|p| p.funding.is_some()))
                .map(|(id, _)| Leaf::Funding(*id)),
        );
        all
    }
}
