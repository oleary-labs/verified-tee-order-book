//! Pre-validation (implementation plan, chunk 5).
//!
//! Turns a block's transactions into state machine [`Input`]s: decrypts
//! envelopes, decodes them, and verifies every signature. It reads only the
//! transactions and a [`KeyContext`] fixed at the start of the block, never
//! book, balance or nonce state, so it can run in parallel: the block is
//! split into contiguous slices, one per thread, and results are reassembled
//! by position. Each slice batch-verifies its signatures; a failed batch
//! falls back to checking each one. Under ZIP-215 both give the same answer
//! for every signature, so the output is identical for any thread count.

use std::collections::BTreeMap;

use crypto::channel;
use crypto::envelope::{EpochSecret, open_account_op, open_order};
use crypto::sig::Batch;
use state::{Code, Input};
use types::account::AccountOpBody;
use types::tx::Tx;
use types::{AccountId, ChainId, ChannelId, Height, KeyEpoch, PublicKey};

/// Keys pre-validation reads, as of the start of the block.
pub trait KeyLookup: Sync {
    fn account_key(&self, account: AccountId) -> Option<PublicKey>;
    /// The key and owner of a channel usable at `height`.
    fn channel(&self, channel: ChannelId, height: Height) -> Option<([u8; 32], AccountId)>;
}

impl KeyLookup for state::State {
    fn account_key(&self, account: AccountId) -> Option<PublicKey> {
        state::State::account_key(self, account)
    }

    fn channel(&self, channel: ChannelId, height: Height) -> Option<([u8; 32], AccountId)> {
        self.channel_key(channel, height)
    }
}

/// Keys pinned by configuration: who may sign admin, deposit and oracle
/// transactions.
#[derive(Clone, Debug, Default)]
pub struct Pinned {
    pub admin: Option<PublicKey>,
    pub attestors: Vec<PublicKey>,
    /// Attestations needed for a deposit.
    pub quorum: usize,
    pub oracles: Vec<PublicKey>,
}

pub struct KeyContext<'a, K: KeyLookup> {
    pub chain: ChainId,
    /// The block being pre-validated.
    pub height: Height,
    /// Accepted key epochs (current, plus any grace epoch).
    pub epochs: &'a BTreeMap<KeyEpoch, EpochSecret>,
    pub pinned: &'a Pinned,
    pub keys: &'a K,
}

/// Pre-validates a block. `threads` only changes speed, never the result.
pub fn prevalidate<K: KeyLookup>(ctx: &KeyContext<'_, K>, txs: &[Tx], threads: usize) -> Vec<Input> {
    let threads = threads.clamp(1, txs.len().max(1));
    if threads == 1 {
        return slice(ctx, txs);
    }
    let per = txs.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = txs.chunks(per).map(|c| s.spawn(move || slice(ctx, c))).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("pre-validation thread"))
            .collect()
    })
}

/// A decoded transaction waiting on its signature checks.
struct Pending {
    input: Input,
    checks: Vec<usize>,
}

fn slice<K: KeyLookup>(ctx: &KeyContext<'_, K>, txs: &[Tx]) -> Vec<Input> {
    let mut batch = Batch::new();
    let pending: Vec<Result<Pending, Code>> = txs.iter().map(|tx| decode(ctx, tx, &mut batch)).collect();
    let valid = batch.verify();
    pending
        .into_iter()
        .map(|p| match p {
            Ok(p) if p.checks.iter().all(|&i| valid[i]) => p.input,
            Ok(_) => Input::Rejected(Code::Sig),
            Err(code) => Input::Rejected(code),
        })
        .collect()
}

fn decode<K: KeyLookup>(ctx: &KeyContext<'_, K>, tx: &Tx, batch: &mut Batch) -> Result<Pending, Code> {
    let chain = &ctx.chain;
    let account_key = |a| ctx.keys.account_key(a).ok_or(Code::Context);
    match tx {
        Tx::Order(env) => {
            let epoch = ctx.epochs.get(&env.key_epoch).ok_or(Code::Context)?;
            let so = open_order(chain, epoch, env).map_err(|_| Code::Decrypt)?;
            let pk = account_key(so.order.account)?;
            let check = batch.push(&pk, &so.order.signing_message(chain), &so.sig);
            Ok(Pending {
                input: Input::Order(so.order),
                checks: vec![check],
            })
        }
        Tx::ChannelOrder(env) => {
            let (key, account) = ctx.keys.channel(env.channel, ctx.height).ok_or(Code::Channel)?;
            let order = channel::open(&key, chain, env).map_err(|_| Code::Decrypt)?;
            let pk = account_key(account)?;
            let check = batch.push(&pk, &order.signing_message(chain, env.channel, env.seq), &order.sig);
            Ok(Pending {
                input: Input::ChannelOrder {
                    channel: env.channel,
                    seq: env.seq,
                    order,
                },
                checks: vec![check],
            })
        }
        Tx::AccountOp(env) => {
            let epoch = ctx.epochs.get(&env.key_epoch).ok_or(Code::Context)?;
            let (op, channel_key) = open_account_op(chain, epoch, env).map_err(|_| Code::Decrypt)?;
            let pk = account_key(op.account)?;
            let mut checks = vec![batch.push(&pk, &op.signing_message(chain, env.key_epoch, &env.enc), &op.sig)];
            if let AccountOpBody::RotateKey { new_pubkey, possession } = op.body {
                let msg = op.rotate_possession_message(chain).expect("rotate");
                checks.push(batch.push(&new_pubkey, &msg, &possession));
            }
            let channel_key = matches!(op.body, AccountOpBody::OpenChannel { .. }).then_some(channel_key);
            Ok(Pending {
                input: Input::AccountOp { op, channel_key },
                checks,
            })
        }
        Tx::RegisterAccount(r) => {
            let check = batch.push(&r.pubkey, &r.possession_message(chain), &r.possession);
            Ok(Pending {
                input: Input::RegisterAccount(*r),
                checks: vec![check],
            })
        }
        Tx::Deposit(d) => {
            if d.attestations.len() < ctx.pinned.quorum.max(1) {
                return Err(Code::Sig);
            }
            let msg = d.signing_message(chain);
            let mut checks = Vec::with_capacity(d.attestations.len());
            for a in &d.attestations {
                let pk = ctx.pinned.attestors.get(a.attestor as usize).ok_or(Code::Sig)?;
                checks.push(batch.push(pk, &msg, &a.sig));
            }
            Ok(Pending {
                input: Input::Deposit(d.clone()),
                checks,
            })
        }
        Tx::Admin(a) => {
            let pk = ctx.pinned.admin.ok_or(Code::Context)?;
            let check = batch.push(&pk, &a.signing_message(chain), &a.sig);
            Ok(Pending {
                input: Input::Admin(*a),
                checks: vec![check],
            })
        }
        Tx::OracleUpdate(o) => {
            let pk = ctx.pinned.oracles.get(o.oracle as usize).ok_or(Code::Context)?;
            let check = batch.push(pk, &o.signing_message(chain), &o.sig);
            Ok(Pending {
                input: Input::Oracle(*o),
                checks: vec![check],
            })
        }
        // Authorized by the commit certificate of the block that carries it.
        Tx::NotarySetChange(n) => Ok(Pending {
            input: Input::NotarySetChange(n.clone()),
            checks: vec![],
        }),
    }
}
