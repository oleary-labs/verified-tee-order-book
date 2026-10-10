//! TD node (implementation plan, chunk 7), running outside TDX.
//!
//! A [`Replica`] turns finalized blocks into signed [`BlockCommitment`]s:
//! verify the block and its batches with the light client, pre-validate
//! the transactions, `apply`, commit the leaf changes into `state_root`,
//! and sign. It also keeps a snapshot [`Image`] up to date from each
//! block's change set, seals it into encrypted snapshots, and recovers from
//! the newest snapshot that verifies.
//!
//! It is sans-IO and single-threaded, so the simulator can drive it under a
//! virtual clock. A production node splits the same steps across a
//! pre-validation pool, the apply thread, the commit worker and a snapshot
//! worker; outputs are identical either way.
//!
//! Heights: chain block `h` is applied at state height `h + 1`, because
//! genesis is state height 1. Commitments carry the chain height; the
//! genesis commitment has height 0.

pub mod divergence;
pub mod snapshot;
pub mod store;
pub mod testkit;

use std::collections::BTreeMap;
use std::sync::Arc;

use crypto::envelope::EpochSecret;
use crypto::sig::Keypair;
use faults::Injector;
use ingress::{KeyContext, Pinned};
use lightclient::{Checkpoint, LightClient, Rejection, Verdict};
use merkle::Blinding;
use state::snapshot::{Image, RestoreError, Restored, restore};
use state::{BlockOutput, Committer, Effect, Input, InputBlock, State, Status, outcomes_root};
use types::batch::Batch;
use types::block::FinalizedBlock;
use types::commitment::{BlockCommitment, SignedCommitment};
use types::hash::Hash32;
use types::system::{NotaryInfo, NotarySetChange};
use types::tx::Tx;
use types::{ChainId, Height, KeyEpoch, ProducerId, PublicKey};

use crate::snapshot::OpenError;
use crate::store::SnapshotStore;

/// Turns a block's transactions into state machine inputs.
pub trait Prevalidate {
    /// `state` is the state after the previous block; `height` is the state
    /// height the inputs will be applied at, and `time_ns` the block's BFT
    /// time. Errs with an epoch the block needs a key for that this replica
    /// doesn't hold yet: the replica waits for it rather than reject
    /// envelopes other replicas would accept.
    fn prevalidate(&self, state: &State, height: Height, time_ns: u64, txs: &[Tx]) -> Result<Vec<Input>, KeyEpoch>;
}

/// Real pre-validation: decryption and signature checks (chunk 5).
pub struct Crypto {
    pub chain: ChainId,
    pub epochs: BTreeMap<KeyEpoch, EpochSecret>,
    pub pinned: Pinned,
    pub threads: usize,
    /// The custody set (chunk 13); `None` with the single KMS.
    pub custody: Option<ingress::Custody>,
}

impl Prevalidate for Crypto {
    fn prevalidate(&self, state: &State, height: Height, time_ns: u64, txs: &[Tx]) -> Result<Vec<Input>, KeyEpoch> {
        if let Some(c) = &self.custody {
            let allowed = c.allowed(state.key_schedule(), time_ns);
            for tx in txs {
                let e = match tx {
                    Tx::Order(env) => env.key_epoch,
                    Tx::AccountOp(env) => env.key_epoch,
                    _ => continue,
                };
                if allowed.contains(&e) && !self.epochs.contains_key(&e) {
                    return Err(e);
                }
            }
        }
        let ctx = KeyContext {
            chain: self.chain,
            height,
            time_ns,
            epochs: &self.epochs,
            custody: self.custody.as_ref(),
            pinned: &self.pinned,
            keys: state,
        };
        Ok(ingress::prevalidate(&ctx, txs, self.threads))
    }
}

/// Deployment configuration every replica shares.
#[derive(Clone, Debug)]
pub struct Config {
    pub chain: ChainId,
    pub genesis_notaries: Vec<NotaryInfo>,
    pub producer_keys: BTreeMap<ProducerId, PublicKey>,
    /// Threads for snapshot sealing, opening and tree rebuilds.
    pub threads: usize,
}

/// Keys a TD holds.
pub struct Keys {
    /// Generated at boot and bound to the attestation quote.
    pub output: Keypair,
    /// Released by the KMS; identical across replicas.
    pub blinding: [u8; 32],
    /// Released by the KMS; seals snapshots.
    pub snapshot: [u8; 32],
    /// The measurement the TD attested to.
    pub measurement: [u8; 48],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Halt {
    /// Two valid certificates for one height.
    Equivocation { height: Height, a: Hash32, b: Hash32 },
    /// Replicas disagree from this height (see [`divergence`]).
    Divergence { height: Height },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepError {
    /// The block or its batches failed verification; wait for a valid one.
    Rejected(Rejection),
    Halted(Halt),
    /// The block needs this key epoch's secret, which the replica doesn't
    /// hold yet: fetch it, then apply the block again.
    MissingKey(KeyEpoch),
}

/// What applying one block produced.
#[derive(Clone, Debug)]
pub struct Applied {
    pub commitment: SignedCommitment,
    pub output: BlockOutput,
    /// What happened to each order and account operation this block, by
    /// account: the private results a session returns to their owner.
    pub orders: Vec<OrderOutcome>,
}

/// One order's (or account operation's) result in a block.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderOutcome {
    pub account: types::AccountId,
    pub id: types::order::OrderId,
    pub kind: OutcomeKind,
    pub status: Status,
    /// Lots filled as taker on arrival.
    pub filled: u64,
    /// Lots left resting on the book.
    pub rested: u64,
    /// Lots removed without filling, and why.
    pub cancelled: Option<(u64, state::CancelReason)>,
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeKind {
    Place,
    Cancel,
    CancelAll,
    AccountOp,
}

/// Each attributable input's outcome. Inputs that failed to decrypt name no
/// account, so they can't be returned to anyone.
fn order_outcomes(block: &InputBlock, out: &BlockOutput) -> Vec<OrderOutcome> {
    use types::order::{OrderBody, OrderId};
    let mut v = Vec::new();
    for rec in out.outcomes.iter().filter(|o| o.index != state::BLOCK_LEVEL) {
        let Some(input) = block.inputs.get(rec.index as usize) else {
            continue;
        };
        let (account, id, body) = match input {
            Input::Order(o) => (Some(o.account), OrderId::Nonce(o.nonce), Some(o.body)),
            Input::ChannelOrder { channel, seq, order } => {
                // The channel's account appears in the order's effects.
                let account = rec.effects.iter().find_map(|e| match e {
                    Effect::Fill { taker, .. } => Some(taker.account),
                    Effect::Rested { order, .. } | Effect::Cancelled { order, .. } => Some(order.account),
                    _ => None,
                });
                (
                    account,
                    OrderId::Channel {
                        channel: *channel,
                        seq: *seq,
                    },
                    Some(order.body),
                )
            }
            Input::AccountOp { op, .. } => (Some(op.account), OrderId::Nonce(op.nonce), None),
            _ => continue,
        };
        let Some(account) = account else { continue };
        let kind = match body {
            Some(OrderBody::Place { .. }) => OutcomeKind::Place,
            Some(OrderBody::Cancel { .. }) => OutcomeKind::Cancel,
            Some(OrderBody::CancelAll { .. }) => OutcomeKind::CancelAll,
            None => OutcomeKind::AccountOp,
        };
        let me = state::OrderKey { account, id };
        let mut o = OrderOutcome {
            account,
            id,
            kind,
            status: rec.status,
            filled: 0,
            rested: 0,
            cancelled: None,
        };
        for e in &rec.effects {
            match *e {
                Effect::Fill { taker, qty_lots, .. } if taker == me => o.filled += qty_lots,
                Effect::Rested { order, qty_lots, .. } if order == me => o.rested = qty_lots,
                Effect::Cancelled {
                    order,
                    qty_lots,
                    reason,
                    ..
                } if order == me => o.cancelled = Some((qty_lots, reason)),
                _ => {}
            }
        }
        v.push(o);
    }
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoverError {
    Open(OpenError),
    WrongChain,
    /// The snapshot doesn't name the commitment the caller trusts.
    Untrusted,
    /// The light client checkpoint doesn't match the commitment.
    Checkpoint,
    Restore(RestoreError),
    Io(String),
}

/// Fault points: `td.apply` (after `apply`, before the commit) and
/// `td.commit` (after the commit, before signing).
pub struct Replica<P: Prevalidate> {
    cfg: Config,
    keys: Keys,
    pre: P,
    lc: LightClient,
    state: State,
    committer: Committer,
    image: Image,
    last: BlockCommitment,
    halted: Option<Halt>,
    faults: Arc<Injector>,
}

impl<P: Prevalidate> Replica<P> {
    /// Starts from genesis.
    pub fn genesis(cfg: Config, keys: Keys, pre: P, genesis: Vec<Input>) -> Self {
        let mut state = State::new();
        let mut committer = Committer::new(Blinding::new(keys.blinding));
        let mut image = Image::new();
        let out = state
            .apply(&InputBlock {
                height: 1,
                time_ns: 0,
                inputs: genesis,
            })
            .expect("genesis is height 1");
        let roots = committer.commit(1, &out.changes);
        image.apply(1, &out.changes);
        let last = BlockCommitment {
            height: 0,
            block_hash: [0; 32],
            prev_commitment: [0; 32],
            outcomes_root: outcomes_root(&out.outcomes),
            state_root: roots.state_root,
            market_data_hash: [0; 32],
            code_measurement: keys.measurement,
        };
        Replica {
            lc: LightClient::new(cfg.chain, &cfg.genesis_notaries, cfg.producer_keys.clone()),
            cfg,
            keys,
            pre,
            state,
            committer,
            image,
            last,
            halted: None,
            faults: Arc::new(Injector::disabled()),
        }
    }

    pub fn with_faults(mut self, faults: Arc<Injector>) -> Self {
        self.faults = faults;
        self
    }

    /// The last applied chain height.
    pub fn height(&self) -> Height {
        self.lc.height()
    }

    /// The commitment for the last applied height.
    pub fn last_commitment(&self) -> &BlockCommitment {
        &self.last
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// The pre-validator, to add key epochs as they're released.
    pub fn prevalidator_mut(&mut self) -> &mut P {
        &mut self.pre
    }

    pub fn output_key(&self) -> PublicKey {
        self.keys.output.public()
    }

    pub fn halted(&self) -> Option<&Halt> {
        self.halted.as_ref()
    }

    /// Stops signing (on divergence, or on operator request).
    pub fn halt(&mut self, why: Halt) {
        self.halted.get_or_insert(why);
    }

    /// Whether the replica may answer client queries: it must not be
    /// halted, and must have applied every block certified so far. A
    /// replica restored from a stale snapshot refuses until it catches up.
    pub fn can_serve(&self, latest_certified: Height) -> bool {
        self.halted.is_none() && self.height() >= latest_certified
    }

    /// Checks a block's header and certificate before its batches are
    /// fetched, so an invalid block costs no fetches. Halts on equivocation.
    pub fn precheck(&mut self, fb: &FinalizedBlock) -> Result<(), StepError> {
        if let Some(h) = &self.halted {
            return Err(StepError::Halted(h.clone()));
        }
        match self.lc.verify(fb) {
            Verdict::Accept => Ok(()),
            Verdict::Reject(r) => Err(StepError::Rejected(r)),
            Verdict::Halt { height, a, b } => {
                let h = Halt::Equivocation { height, a, b };
                self.halted = Some(h.clone());
                Err(StepError::Halted(h))
            }
        }
    }

    /// Applies the next finalized block. `batches` are the block's batches in
    /// reference order, `None` where missing.
    pub fn apply_block(&mut self, fb: &FinalizedBlock, batches: &[Option<&Batch>]) -> Result<Applied, StepError> {
        self.precheck(fb)?;
        self.lc
            .verify_batches(&fb.block, batches)
            .map_err(StepError::Rejected)?;
        let h = fb.block.height;
        let txs: Vec<Tx> = batches
            .iter()
            .flat_map(|b| b.expect("verified").txs.iter().cloned())
            .collect();
        let inputs = self
            .pre
            .prevalidate(&self.state, h + 1, fb.block.time_ns, &txs)
            .map_err(StepError::MissingKey)?;
        let block = InputBlock {
            height: h + 1,
            time_ns: fb.block.time_ns,
            inputs,
        };
        let output = self.state.apply(&block).expect("light client checked the height");
        self.faults.crash_point("td.apply");
        let roots = self.committer.commit(h + 1, &output.changes);
        self.image.apply(h + 1, &output.changes);
        self.faults.crash_point("td.commit");
        self.lc
            .advance(&fb.block, accepted_set_change(&block, &output).as_ref());
        let commitment = BlockCommitment {
            height: h,
            block_hash: fb.block.hash(),
            prev_commitment: self.last.hash(),
            outcomes_root: outcomes_root(&output.outcomes),
            state_root: roots.state_root,
            market_data_hash: output.market_data.hash(),
            code_measurement: self.keys.measurement,
        };
        self.last = commitment;
        let sig = self.keys.output.sign(&commitment.signing_message(&self.cfg.chain));
        Ok(Applied {
            commitment: SignedCommitment { commitment, sig },
            orders: order_outcomes(&block, &output),
            output,
        })
    }

    /// Seals a snapshot of the state after the last applied block.
    /// `nonce` must be fresh: 16 random bytes.
    pub fn snapshot(&self, nonce: [u8; 16]) -> Vec<u8> {
        // The encoding of a `Body`, written field by field.
        let mut pt = borsh::to_vec(&self.lc.checkpoint()).expect("encodable");
        self.image.encode_into(&mut pt);
        snapshot::seal_encoded(
            &self.keys.snapshot,
            self.cfg.chain,
            self.last,
            pt,
            nonce,
            self.cfg.threads,
        )
    }

    /// Restores from a sealed snapshot. If `trusted` is given (a commitment
    /// whose signature the caller checked), the snapshot must match it.
    pub fn from_snapshot(
        cfg: Config,
        keys: Keys,
        pre: P,
        bytes: &[u8],
        trusted: Option<&BlockCommitment>,
    ) -> Result<Self, RecoverError> {
        let opened = open_and_restore(&cfg, &keys, bytes, trusted)?;
        Ok(Self::resume(cfg, keys, pre, opened))
    }

    fn resume(cfg: Config, keys: Keys, pre: P, (last, cp, r): Opened) -> Self {
        Replica {
            lc: LightClient::from_checkpoint(cfg.chain, &cp, cfg.producer_keys.clone()),
            cfg,
            keys,
            pre,
            state: r.state,
            committer: r.committer,
            image: r.image,
            last,
            halted: None,
            faults: Arc::new(Injector::disabled()),
        }
    }

    /// Restores from the newest snapshot in `store` that opens and verifies,
    /// falling back to older ones, then to genesis. Returns the replica and
    /// the snapshots it skipped, with why.
    pub fn recover(
        cfg: Config,
        keys: Keys,
        pre: P,
        store: &dyn SnapshotStore,
        genesis: impl FnOnce() -> Vec<Input>,
    ) -> (Self, Vec<(Height, RecoverError)>) {
        let mut skipped = Vec::new();
        let heights = store.heights().unwrap_or_else(|e| {
            skipped.push((0, RecoverError::Io(e.to_string())));
            Vec::new()
        });
        for h in heights {
            let opened = store
                .get(h)
                .map_err(|e| RecoverError::Io(e.to_string()))
                .and_then(|bytes| open_and_restore(&cfg, &keys, &bytes, None));
            match opened {
                Ok(o) => return (Self::resume(cfg, keys, pre, o), skipped),
                Err(e) => skipped.push((h, e)),
            }
        }
        (Self::genesis(cfg, keys, pre, genesis()), skipped)
    }
}

type Opened = (BlockCommitment, Checkpoint, Restored);

fn open_and_restore(
    cfg: &Config,
    keys: &Keys,
    bytes: &[u8],
    trusted: Option<&BlockCommitment>,
) -> Result<Opened, RecoverError> {
    let (header, body) = snapshot::open(&keys.snapshot, bytes, cfg.threads).map_err(RecoverError::Open)?;
    if header.chain != cfg.chain {
        return Err(RecoverError::WrongChain);
    }
    let c = header.commitment;
    if trusted.is_some_and(|t| *t != c) {
        return Err(RecoverError::Untrusted);
    }
    let cp = body.checkpoint;
    if cp.height != c.height || (c.height > 0 && cp.last_hash != c.block_hash) || body.state.height != c.height + 1 {
        return Err(RecoverError::Checkpoint);
    }
    let r = restore(Blinding::new(keys.blinding), &body.state, &c.state_root, cfg.threads)
        .map_err(RecoverError::Restore)?;
    Ok((c, cp, r))
}

/// A notary-set change the block carried and the state machine accepted.
fn accepted_set_change(block: &InputBlock, out: &BlockOutput) -> Option<NotarySetChange> {
    out.outcomes
        .iter()
        .filter(|o| o.status == Status::Accepted && o.effects.contains(&Effect::NotarySetChanged))
        .filter_map(|o| match block.inputs.get(o.index as usize) {
            Some(Input::NotarySetChange(n)) => Some(n.clone()),
            _ => None,
        })
        .next_back()
}
