//! The fixed transaction corpus every simulation run submits.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use ingress::{KeyContext, Pinned, prevalidate};
use state::{Input, InputBlock, State};
use types::AccountId;
use types::hash::Hash32;
use types::tx::Tx;
use workload::{Profile, Workload, WorkloadConfig, generate};

pub struct Corpus {
    pub workload: Workload,
    pub txs: Vec<Tx>,
    /// Arrival time of each transaction, from the workload.
    pub arrivals: Vec<u64>,
    pub accounts: Vec<AccountId>,
    /// Pre-validation result per transaction, keyed by its data leaf hash.
    /// Every key in the corpus is fixed at genesis, so pre-validation can't
    /// depend on block boundaries; chunk 5 checked real crypto against these.
    pub memo: BTreeMap<Hash32, Input>,
    pub genesis: Vec<Input>,
}

pub fn corpus() -> &'static Corpus {
    static C: OnceLock<Corpus> = OnceLock::new();
    C.get_or_init(|| {
        let cfg = WorkloadConfig {
            profile: Profile::Adversarial,
            seed: 11,
            duration_ns: 1_500_000_000,
            rate_per_sec: 200,
            markets: 2,
            accounts: 40,
        };
        let workload = generate(&cfg).expect("valid config");
        let adapted = adapter::adapt(&workload).expect("adapts");
        let txs = adapter::envelopes::build(&workload, &adapted);
        let genesis = adapter::inputs::genesis_inputs(&workload);
        let mut s = State::new();
        s.apply(&InputBlock {
            height: 1,
            time_ns: 0,
            inputs: genesis.clone(),
        })
        .expect("genesis");
        let epochs = [(1, adapter::epoch_secret())].into_iter().collect();
        let pinned = Pinned::default();
        let ctx = KeyContext {
            chain: adapter::TEST_CHAIN,
            height: 2,
            time_ns: 0,
            epochs: &epochs,
            custody: None,
            pinned: &pinned,
            keys: &s,
        };
        let inputs = prevalidate(&ctx, &txs, 4);
        let memo = txs.iter().zip(inputs).map(|(t, i)| (t.leaf_hash(), i)).collect();
        Corpus {
            arrivals: adapted.iter().map(|a| a.t_ns).collect(),
            accounts: adapted.iter().map(|a| a.order.account).collect(),
            workload,
            txs,
            memo,
            genesis,
        }
    })
}
