//! Adapted workloads as state machine inputs, for chunk 3.
//!
//! A stand-in for pre-validation (chunk 5): orders arrive as plaintext, and
//! crypto faults become the rejections real pre-validation would record.

use std::collections::BTreeMap;

use merkle::Blinding;
use replay::Stage;
use replay::blocks::Block;
use state::{Code, Committer, Input, InputBlock, State, outcomes_root};
use types::AssetId;
use types::hash::Hash32;
use types::tx::Tx;
use workload::Workload;

use crate::{Adapted, EnvelopeFault};

/// What pre-validation would produce for an adapted entry.
pub fn order_input(a: &Adapted) -> Input {
    match a.envelope {
        EnvelopeFault::None | EnvelopeFault::Replay { .. } => Input::Order(a.order),
        EnvelopeFault::BadSignature => Input::Rejected(Code::Sig),
        EnvelopeFault::Undecryptable => Input::Rejected(Code::Decrypt),
        EnvelopeFault::WrongEpoch => Input::Rejected(Code::Context),
    }
}

/// Genesis transactions as inputs.
pub fn genesis_inputs(w: &Workload) -> Vec<Input> {
    crate::genesis(w)
        .into_iter()
        .map(|tx| match tx {
            Tx::RegisterAccount(r) => Input::RegisterAccount(r),
            Tx::Deposit(d) => Input::Deposit(d),
            Tx::Admin(a) => Input::Admin(a),
            Tx::OracleUpdate(o) => Input::Oracle(o),
            other => panic!("unexpected genesis tx {other:?}"),
        })
        .collect()
}

/// Total deposited per asset at genesis: the supply `State::audit` checks.
pub fn genesis_supply(w: &Workload) -> BTreeMap<AssetId, u128> {
    let mut s = BTreeMap::new();
    for a in &w.header.genesis.accounts {
        for &(asset, amount) in &a.balances {
            *s.entry(asset).or_default() += amount as u128;
        }
    }
    s
}

/// A fixed test blinding key. Real deployments get theirs from the KMS.
pub const TEST_BLINDING_KEY: [u8; 32] = [0x5a; 32];

/// The state machine as a replay stage. Genesis is applied as state height
/// 1, so replay height `h` is state height `h + 1`. Each height's output is
/// its `outcomes_root` and `state_root`.
pub struct StateStage {
    pub state: State,
    pub committer: Committer,
    inputs: Vec<Input>,
    pub last_roots: (Hash32, Hash32),
}

impl StateStage {
    pub fn new(w: &Workload) -> Result<Self, String> {
        let adapted = crate::adapt(w)?;
        let mut state = State::new();
        let mut committer = Committer::new(Blinding::new(TEST_BLINDING_KEY));
        let genesis = InputBlock {
            height: 1,
            time_ns: 0,
            inputs: genesis_inputs(w),
        };
        let out = state.apply(&genesis).map_err(|e| format!("{e:?}"))?;
        let roots = committer.commit(1, &out.changes);
        Ok(StateStage {
            state,
            committer,
            inputs: adapted.iter().map(order_input).collect(),
            last_roots: (outcomes_root(&out.outcomes), roots.state_root),
        })
    }

    /// The input block for a replay block.
    pub fn input_block(&self, height: u64, block: &Block) -> InputBlock {
        InputBlock {
            height: height + 1,
            time_ns: block.time_ns,
            inputs: block
                .entries
                .iter()
                .map(|e| self.inputs[e.index as usize].clone())
                .collect(),
        }
    }
}

impl Stage<Block> for StateStage {
    fn name(&self) -> &'static str {
        "state"
    }

    fn step(&mut self, height: u64, block: &Block, out: &mut replay::Hasher) {
        let input = self.input_block(height, block);
        let output = self.state.apply(&input).expect("consecutive heights");
        let roots = self.committer.commit(input.height, &output.changes);
        self.last_roots = (outcomes_root(&output.outcomes), roots.state_root);
        sha2::Digest::update(out, self.last_roots.0);
        sha2::Digest::update(out, self.last_roots.1);
        sha2::Digest::update(out, output.market_data.hash());
    }
}
