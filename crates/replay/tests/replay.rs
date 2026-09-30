use detrand::Rng;
use replay::blocks::{Batcher, BlockRule, LogBlocks};
use replay::stages::{EchoStage, NondeterministicStage};
use replay::{DivergenceKind, Trace, first_divergence, run};
use workload::log::{LogReader, encode_log};
use workload::{Profile, WorkloadConfig, generate};

const RULE: BlockRule = BlockRule {
    interval_ns: 50_000_000,
    max_entries: 200,
};

fn workload_bytes() -> Vec<u8> {
    let cfg = WorkloadConfig {
        profile: Profile::Adversarial,
        seed: 7,
        duration_ns: 3_000_000_000,
        rate_per_sec: 5_000,
        markets: 8,
        accounts: 200,
    };
    encode_log(&generate(&cfg).unwrap()).0
}

fn replay(bytes: &[u8]) -> Trace {
    match LogReader::open(bytes) {
        Ok(reader) => {
            let source = reader.header_digest();
            run(&mut EchoStage::default(), source, LogBlocks::new(reader, RULE))
        }
        Err(e) => panic!("header unreadable: {e}"),
    }
}

/// Test-local block cutting, written independently of `Batcher`: the height
/// of each entry given arrival times.
fn naive_heights(times: &[u64], rule: BlockRule) -> Vec<u64> {
    let mut heights = Vec::with_capacity(times.len());
    let (mut height, mut window, mut count) = (0u64, None, 0usize);
    for &t in times {
        let w = t / rule.interval_ns;
        if window != Some(w) || count == rule.max_entries {
            height += 1;
            count = 0;
            window = Some(w);
        }
        count += 1;
        heights.push(height);
    }
    heights
}

struct Layout {
    offsets: Vec<u64>,
    times: Vec<u64>,
    heights: Vec<u64>,
    entries_end: u64,
}

fn layout(bytes: &[u8]) -> Layout {
    let mut r = LogReader::open(bytes).unwrap();
    let (mut offsets, mut times) = (Vec::new(), Vec::new());
    while let Some(e) = r.next_entry() {
        let e = e.unwrap();
        offsets.push(e.offset);
        times.push(e.t_ns);
    }
    let heights = naive_heights(&times, RULE);
    Layout {
        offsets,
        times,
        heights,
        entries_end: bytes.len() as u64 - 32,
    }
}

/// The first height whose contents change when `bit` of the log is flipped.
fn expected_height(bytes: &[u8], l: &Layout, bit: u64) -> u64 {
    let byte = bit / 8;
    let k = l.offsets.partition_point(|&o| o <= byte) - 1;
    let orig = l.heights[k];
    let delta_at = l.offsets[k] as usize;
    let mut delta = [0u8; 8];
    delta.copy_from_slice(&bytes[delta_at..delta_at + 8]);
    let prev_t = if k == 0 { 0 } else { l.times[k - 1] };
    let mut delta = u64::from_le_bytes(delta);
    if byte < l.offsets[k] + 8 {
        delta ^= 1 << (bit - l.offsets[k] * 8);
    }
    let new_t = prev_t.saturating_add(delta);
    let mut times = l.times[..k].to_vec();
    times.push(new_t);
    orig.min(naive_heights(&times, RULE)[k])
}

/// Gate (chunk 0): the replay runner detects a single injected bit flip at
/// the correct height.
#[test]
fn bit_flip_is_detected_at_the_correct_height() {
    let bytes = workload_bytes();
    let l = layout(&bytes);
    let reference = replay(&bytes);
    assert!(reference.error.is_none());
    assert_eq!(reference.last_height(), *l.heights.last().unwrap());
    assert!(
        reference.records.len() > 50,
        "want many blocks, got {}",
        reference.records.len()
    );

    let entries_start = l.offsets[0] * 8;
    let entries_end = l.entries_end * 8;
    let mut bits: Vec<u64> = Vec::new();
    // Targeted: every bit of the first entry of a few blocks (delta, account,
    // op tag, fields, fault tag), and the last entry.
    for &k in &[0usize, l.offsets.len() / 3, l.offsets.len() - 1] {
        let start = l.offsets[k] * 8;
        let end = l.offsets.get(k + 1).map_or(entries_end, |&o| o * 8);
        bits.extend(start..end);
    }
    let block_starts: Vec<usize> = (1..l.heights.len())
        .filter(|&i| l.heights[i] != l.heights[i - 1])
        .collect();
    // Every bit of a sample of block-starting entries: decode failures there
    // must still close the previous block before reporting.
    for &k in block_starts.iter().step_by(block_starts.len() / 8) {
        bits.extend(l.offsets[k] * 8..l.offsets[k + 1] * 8);
    }
    // Random: anywhere in the entry region.
    let mut rng = Rng::new(99);
    bits.extend((0..1_000).map(|_| rng.range(entries_start, entries_end - 1)));

    let mut moved_earlier = 0;
    for bit in bits {
        let mut flipped = bytes.clone();
        flipped[(bit / 8) as usize] ^= 1 << (bit % 8);
        let expected = expected_height(&bytes, &l, bit);
        let trace = replay(&flipped);
        let d = first_divergence(&reference, &trace).unwrap_or_else(|| panic!("bit {bit}: flip not detected"));
        assert_eq!(
            d.height, expected,
            "bit {bit}: {d} (kind {:?}, error {:?})",
            d.kind, trace.error
        );
        assert!(
            matches!(d.kind, DivergenceKind::Input | DivergenceKind::MissingRight),
            "bit {bit}: {:?}",
            d.kind
        );
        if expected < l.heights[l.offsets.partition_point(|&o| o <= bit / 8) - 1] {
            moved_earlier += 1;
        }
    }
    assert!(
        moved_earlier > 0,
        "no flip exercised an entry moving into the previous block"
    );
}

#[test]
fn header_flip_is_reported_as_a_different_source() {
    let bytes = workload_bytes();
    let reference = replay(&bytes);
    // Seed field: still a valid header, but a different source.
    let seed_offset = 8 + 2 + 2 + 1;
    let mut flipped = bytes.clone();
    flipped[seed_offset] ^= 1;
    let trace = replay(&flipped);
    let d = first_divergence(&reference, &trace).unwrap();
    assert_eq!((d.height, d.kind), (0, DivergenceKind::Source));
}

#[test]
fn trailer_corruption_is_reported_after_the_last_block() {
    let bytes = workload_bytes();
    let reference = replay(&bytes);
    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 0x80;
    let trace = replay(&flipped);
    assert_eq!(trace.records, reference.records);
    assert_eq!(trace.error.as_ref().unwrap().height, reference.last_height() + 1);
    let d = first_divergence(&reference, &trace).unwrap();
    assert_eq!(
        (d.height, d.kind),
        (reference.last_height() + 1, DivergenceKind::MissingRight)
    );
}

#[test]
fn deterministic_stage_replays_identically() {
    let bytes = workload_bytes();
    assert_eq!(first_divergence(&replay(&bytes), &replay(&bytes)), None);
}

#[test]
fn nondeterministic_stage_is_caught() {
    let bytes = workload_bytes();
    let trace = || {
        let reader = LogReader::open(bytes.as_slice()).unwrap();
        let source = reader.header_digest();
        run(
            &mut NondeterministicStage::default(),
            source,
            LogBlocks::new(reader, RULE),
        )
    };
    let d = first_divergence(&trace(), &trace()).expect("HashMap iteration order should differ between instances");
    assert_eq!(d.kind, DivergenceKind::Output);
}

#[test]
fn batcher_respects_window_and_size_cap() {
    let times = [0, 1, 2, 49_999_999, 50_000_000, 50_000_001, 200_000_000];
    let rule = BlockRule {
        interval_ns: 50_000_000,
        max_entries: 3,
    };
    let mut b = Batcher::new(rule);
    let mut blocks = Vec::new();
    for (i, &t) in times.iter().enumerate() {
        let e = workload::log::TimedEntry {
            index: i as u64,
            offset: 0,
            t_ns: t,
            entry: workload::Entry {
                delta_ns: 0,
                account: 0,
                op: workload::Op::CancelAll { market: 0 },
                fault: workload::Fault::None,
            },
        };
        assert_eq!(b.height_for(t), naive_heights(&times[..=i], rule)[i]);
        blocks.extend(b.push(e));
    }
    blocks.extend(b.finish());
    let sizes: Vec<usize> = blocks.iter().map(|b| b.entries.len()).collect();
    assert_eq!(sizes, [3, 1, 2, 1]);
    let heights: Vec<u64> = blocks.iter().map(|b| b.height).collect();
    assert_eq!(heights, [1, 2, 3, 4]);
}

#[test]
fn trace_round_trips() {
    let t = replay(&workload_bytes());
    let mut buf = Vec::new();
    t.write_to(&mut buf).unwrap();
    assert_eq!(Trace::read_from(buf.as_slice()).unwrap(), t);
}
