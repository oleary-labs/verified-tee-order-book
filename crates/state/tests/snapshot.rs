//! Gates (chunk 7): a state restored from its image is indistinguishable
//! from the original, and an image that doesn't match its root is refused.

mod common;

use adapter::inputs::{StateStage, TEST_BLINDING_KEY};
use common::input;
use detrand::Rng;
use merkle::Blinding;
use replay::blocks::{BlockRule, LogBlocks};
use state::snapshot::{Image, RestoreError, StateImage, rebuild_state, restore};
use state::{Committer, Input, InputBlock, State};
use workload::log::{LogReader, encode_log};
use workload::{Profile, WorkloadConfig, generate};

fn blinding() -> Blinding {
    Blinding::new(TEST_BLINDING_KEY)
}

struct Replica {
    state: State,
    committer: Committer,
    image: Image,
}

impl Replica {
    fn new() -> Self {
        Replica {
            state: State::new(),
            committer: Committer::new(blinding()),
            image: Image::new(),
        }
    }

    fn apply(&mut self, block: &InputBlock) -> (state::BlockOutput, [u8; 32]) {
        let out = self.state.apply(block).unwrap();
        let roots = self.committer.commit(block.height, &out.changes);
        self.image.apply(block.height, &out.changes);
        (out, roots.state_root)
    }

    fn restored(&self) -> Replica {
        let img = self.image.to_state_image();
        // The direct encoding is the borsh encoding.
        let mut direct = Vec::new();
        self.image.encode_into(&mut direct);
        assert_eq!(direct, borsh::to_vec(&img).unwrap());
        // Through the wire format, as a snapshot would go.
        let img: StateImage = borsh::from_slice(&direct).unwrap();
        let root = self.committer.roots().state_root;
        let r = restore(blinding(), &img, &root, 3).unwrap();
        assert_eq!(r.committer.roots(), self.committer.roots());
        assert_eq!(r.image, self.image);
        Replica {
            state: r.state,
            committer: r.committer,
            image: r.image,
        }
    }
}

fn random_blocks(seed: u64, heights: u64) -> Vec<InputBlock> {
    let mut r = Rng::new(seed);
    let mut s = State::new();
    let mut admin_seq = 0u64;
    let mut accounts = 0u32;
    let mut out = Vec::new();
    for h in 1..=heights {
        let n = r.below(60) as usize;
        let inputs: Vec<Input> = (0..n)
            .map(|_| input(&mut r, h, &mut admin_seq, &mut accounts))
            .collect();
        let block = InputBlock {
            height: h,
            time_ns: 0,
            inputs,
        };
        let o = s.apply(&block).unwrap();
        accounts = s.account_count() as u32;
        for rec in o.outcomes.iter().filter(|o| o.index != state::BLOCK_LEVEL) {
            if rec.status == state::Status::Accepted
                && let Input::Admin(a) = &block.inputs[rec.index as usize]
            {
                admin_seq = a.seq;
            }
        }
        out.push(block);
    }
    out
}

/// Restores at many heights, then runs the restored copy alongside the
/// original: every output and root must match.
#[test]
fn restored_state_matches_original_on_random_blocks() {
    let blocks = random_blocks(17, 1_200);
    let mut a = Replica::new();
    let mut b: Option<Replica> = None;
    let mut restores = 0;
    for block in &blocks {
        let (out_a, root_a) = a.apply(block);
        if let Some(b) = b.as_mut() {
            let (out_b, root_b) = b.apply(block);
            assert_eq!(out_a, out_b, "outputs diverge at height {}", block.height);
            assert_eq!(root_a, root_b, "roots diverge at height {}", block.height);
        }
        let h = block.height;
        if h < 60 || h % 37 == 0 {
            b = Some(a.restored());
            restores += 1;
        }
    }
    println!(
        "{restores} restores; final state: {} leaves, {} resting orders, {} channels",
        a.image.len(),
        a.state.resting_orders(),
        a.state.open_channels()
    );
    assert!(
        a.state.resting_orders() > 0 && a.state.open_channels() > 0,
        "uninteresting state"
    );
}

#[test]
fn restored_state_matches_original_on_workload() {
    let cfg = WorkloadConfig {
        profile: Profile::MarketMaker,
        seed: 5,
        duration_ns: 8_000_000_000,
        rate_per_sec: 4_000,
        markets: 4,
        accounts: 200,
    };
    let w = generate(&cfg).unwrap();
    let mut stage = StateStage::new(&w).unwrap();
    let (bytes, _) = encode_log(&w);
    let rule = BlockRule {
        interval_ns: 200_000_000,
        max_entries: 60_000,
    };
    let blocks: Vec<_> = LogBlocks::new(LogReader::open(bytes.as_slice()).unwrap(), rule)
        .map(|b| b.unwrap())
        .collect();
    // The original: genesis, then every block, with an image alongside.
    let mut image = Image::new();
    let mut fresh = State::new();
    let genesis = InputBlock {
        height: 1,
        time_ns: 0,
        inputs: adapter::inputs::genesis_inputs(&w),
    };
    let g = fresh.apply(&genesis).unwrap();
    image.apply(1, &g.changes);
    let mut restored: Option<(State, Committer)> = None;
    for (i, (h, block)) in blocks.iter().enumerate() {
        let input = stage.input_block(*h, block);
        let out = stage.state.apply(&input).unwrap();
        let roots = stage.committer.commit(input.height, &out.changes);
        image.apply(input.height, &out.changes);
        if let Some((s, c)) = restored.as_mut() {
            let o = s.apply(&input).unwrap();
            assert_eq!(o, out, "outputs diverge at height {}", input.height);
            assert_eq!(c.commit(input.height, &o.changes), roots);
        }
        if i == blocks.len() / 3 {
            let r = restore(blinding(), &image.to_state_image(), &roots.state_root, 4).unwrap();
            restored = Some((r.state, r.committer));
        }
    }
    assert!(restored.is_some());
    println!(
        "{} blocks, {} leaves, {} resting orders at the end",
        blocks.len(),
        image.len(),
        stage.state.resting_orders()
    );
}

fn image_at(heights: u64) -> (StateImage, [u8; 32]) {
    let mut a = Replica::new();
    for block in random_blocks(23, heights) {
        a.apply(&block);
    }
    (a.image.to_state_image(), a.committer.roots().state_root)
}

#[test]
fn tampered_images_are_refused() {
    let (img, root) = image_at(400);
    assert!(restore(blinding(), &img, &root, 1).is_ok());

    let wrong_root = [7u8; 32];
    assert!(matches!(
        restore(blinding(), &img, &wrong_root, 1),
        Err(RestoreError::RootMismatch { .. })
    ));

    type Mutation = Box<dyn Fn(&mut StateImage)>;
    let mutations: Vec<(&str, Mutation)> = vec![
        ("value byte", Box::new(|i| i.leaves[5].value[0] ^= 1)),
        ("version", Box::new(|i| i.leaves[3].version -= 1)),
        (
            "dropped leaf",
            Box::new(|i| {
                i.leaves.remove(10);
            }),
        ),
        (
            "duplicated leaf",
            Box::new(|i| i.leaves.insert(10, i.leaves[10].clone())),
        ),
        ("trailing byte", Box::new(|i| i.leaves[2].value.push(0))),
        ("wrong blinding", Box::new(|_| {})),
        (
            "missing channel key",
            Box::new(|i| {
                i.channel_keys.pop();
            }),
        ),
        (
            "extra channel key",
            Box::new(|i| i.channel_keys.push((u32::MAX, [0; 32]))),
        ),
        ("wrong notary set", Box::new(|i| i.notary_set = None)),
        ("future version", Box::new(|i| i.leaves[0].version = i.height + 1)),
        ("unknown namespace", Box::new(|i| i.leaves[0].ns = 9)),
    ];
    for (what, m) in mutations {
        let mut bad = img.clone();
        m(&mut bad);
        let b = if what == "wrong blinding" {
            Blinding::new([9; 32])
        } else {
            blinding()
        };
        assert!(restore(b, &bad, &root, 2).is_err(), "{what}: accepted");
    }
    assert!(
        !img.channel_keys.is_empty() && img.notary_set.is_some(),
        "image lacks secrets to test"
    );
}

/// Regression (fuzz): lock amounts large enough to overflow when summed per
/// account are refused, not a panic.
#[test]
fn overflowing_locks_are_refused() {
    let (mut img, _) = image_at(400);
    let mut orders = 0;
    for l in img.leaves.iter_mut().filter(|l| l.ns == 3) {
        let n = l.value.len();
        l.value[n - 16..].copy_from_slice(&u128::MAX.to_le_bytes());
        orders += 1;
    }
    assert!(orders >= 2);
    assert!(rebuild_state(&img).is_err());
}
