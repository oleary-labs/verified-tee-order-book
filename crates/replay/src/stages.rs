//! Reference stages for exercising the runner.

use std::collections::HashMap;

use borsh::BorshSerialize;
use sha2::{Digest, Sha256};

use crate::Stage;
use crate::blocks::Block;

/// Commits to every input byte and a running hash of all prior blocks.
/// Deterministic: two runs over the same log always agree.
#[derive(Default)]
pub struct EchoStage {
    chain: [u8; 32],
}

impl Stage<Block> for EchoStage {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn step(&mut self, _height: u64, block: &Block, out: &mut Sha256) {
        let bytes = borsh::to_vec(block).expect("encodable");
        let mut h = Sha256::new();
        h.update(self.chain);
        h.update(&bytes);
        self.chain = h.finalize().into();
        out.update(self.chain);
    }
}

/// Deliberately nondeterministic: its output depends on `HashMap` iteration
/// order, which is randomized per process. Used to show that replay across
/// processes catches this class of bug at the first affected height.
#[derive(Default)]
pub struct NondeterministicStage {
    per_account: HashMap<u32, u64>,
}

impl Stage<Block> for NondeterministicStage {
    fn name(&self) -> &'static str {
        "nondeterministic"
    }

    fn step(&mut self, _height: u64, block: &Block, out: &mut Sha256) {
        for e in &block.entries {
            *self.per_account.entry(e.entry.account).or_default() += 1;
        }
        // Bug on purpose: iteration order is not defined.
        for (account, count) in &self.per_account {
            (account, count)
                .serialize(&mut HashWriter(out))
                .expect("hashing cannot fail");
        }
    }
}

struct HashWriter<'a>(&'a mut Sha256);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
