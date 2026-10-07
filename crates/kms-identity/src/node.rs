//! A node's identity key and the rule that keeps each one-time leaf from
//! signing two different messages.
//!
//! **The chain is the counter.** The registry records, per node, the last
//! leaf it accepted, and accepts only strictly greater leaves. Before
//! signing, the node takes the next leaf after the greater of that and its
//! own high-water mark, and records the leaf (and the message) durably
//! *before* it signs. So:
//!
//! - a crash after recording, before the transaction lands, leaves a gap,
//!   which is allowed;
//! - asking again to sign the *same* message reuses the recorded leaf, so a
//!   retried transaction carries an identical signature;
//! - a node restored from an old backup reads the registry's last leaf and
//!   starts above it.
//!
//! **What the chain can't see: pending transactions.** A node whose state
//! was rolled back (restored from backup, or, in a TEE, deliberately by the
//! host, which controls the disk) may sign a *different* message with a
//! leaf whose earlier signature is still pending. Both are then public, and
//! until one lands an observer can grind a forgery at that leaf and
//! front-run them: for LMOTS W4 we estimate about 22% of such reuses are
//! forgeable with under 2^40 hash evaluations, and 2% under 2^32 (see
//! docs/research-kms-identity-spike.md). The registry's increasing-leaf rule
//! only helps after the first of them lands.
//!
//! So every [`NodeKey::open`] skips [`START_MARGIN`] leaves past everything
//! known: a rolled-back state can't make the next signature land on a leaf
//! from the previous run. That covers honest restores. It doesn't cover a
//! host that rolls back repeatedly while a post is pending; that needs either
//! messages that are deterministic per epoch (so a retry re-signs identical
//! bytes) or a counter the host can't roll back, such as peer KMS nodes
//! witnessing each leaf before it signs. Both are design work, not this
//! module.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::lms::PrivateKey;

/// Leaves skipped at every start. Posts are once per epoch, so a node has at
/// most a few signatures in flight; 4 per restart is cheap against 32,768
/// leaves (H15).
pub const START_MARGIN: u64 = 4;

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
struct State {
    /// The highest leaf this node has ever committed to signing with.
    high_water: Option<u64>,
    /// The message that leaf signed (hex), for idempotent retries.
    last_message: Option<String>,
    /// Leaves to skip before the next signature (set on restore).
    skip: u64,
}

pub struct NodeKey {
    key: PrivateKey,
    path: PathBuf,
    state: State,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignError {
    /// No leaves left: register a new key (rotation) before this happens.
    Exhausted,
    /// The signing state couldn't be made durable, so nothing was signed.
    State(String),
}

impl NodeKey {
    /// Opens a node's key with its signing state file (created if missing).
    /// The next signature skips [`START_MARGIN`] leaves past everything
    /// known, whether or not the state was rolled back: the node can't tell.
    pub fn open(key: PrivateKey, path: &Path) -> io::Result<NodeKey> {
        let mut state: State = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        // A fresh key with no history has nothing to protect.
        if state.high_water.is_some() {
            state.skip = state.skip.max(START_MARGIN);
            state.last_message = None;
        }
        let n = NodeKey {
            key,
            path: path.to_path_buf(),
            state,
        };
        n.persist()?;
        Ok(n)
    }

    pub fn public_key(&self) -> [u8; crate::lms::PUBLIC_KEY_LEN] {
        self.key.public_key()
    }

    /// Leaves left after the next one this node would use.
    pub fn remaining(&self, chain_last: Option<u64>) -> u64 {
        self.key.lms.leaves().saturating_sub(self.next_leaf(chain_last))
    }

    fn next_leaf(&self, chain_last: Option<u64>) -> u64 {
        let after = |x: Option<u64>| x.map_or(0, |v| v + 1);
        after(chain_last).max(after(self.state.high_water)) + self.state.skip
    }

    /// Signs `message`, given the last leaf the registry has accepted for
    /// this key (`None` if it has accepted none). Returns (leaf, signature).
    pub fn sign(&mut self, message: &[u8], chain_last: Option<u64>) -> Result<(u64, Vec<u8>), SignError> {
        let msg_hex = crate::hex(message);
        // A retry of the message last committed to, if the chain hasn't
        // moved past its leaf: the same leaf, so the same signature.
        if let Some(hw) = self.state.high_water
            && self.state.last_message.as_deref() == Some(&msg_hex)
            && chain_last.is_none_or(|c| hw > c)
        {
            return Ok((
                hw,
                self.key.sign_at(hw, message, None).map_err(|_| SignError::Exhausted)?,
            ));
        }
        let q = self.next_leaf(chain_last);
        if q >= self.key.lms.leaves() {
            return Err(SignError::Exhausted);
        }
        // Record the leaf before the signature exists anywhere.
        self.state = State {
            high_water: Some(q),
            last_message: Some(msg_hex),
            skip: 0,
        };
        self.persist().map_err(|e| SignError::State(e.to_string()))?;
        Ok((q, self.key.sign_at(q, message, None).map_err(|_| SignError::Exhausted)?))
    }

    fn persist(&self) -> io::Result<()> {
        use std::io::Write;
        let tmp = self.path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec(&self.state).map_err(io::Error::other)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}
