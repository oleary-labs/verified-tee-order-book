//! Perps plan, P6: where `apply`'s time goes on each perps workload. Every
//! timed block is split by stage, with its commit and change set; the state
//! can also be restored from a snapshot at the end. The whole workload is
//! replayed `runs` times, and each block's times are its medians.

use std::collections::BTreeSet;
use std::time::Instant;

use adapter::perps::Blocks;
use merkle::Blinding;
use state::snapshot::{Image, restore};
use state::{Committer, Deferral, Effect, Stage, State, Status};
use types::order::Side;
use workload::perps::{PerpsConfig, PerpsWorkload, generate_perps};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const STAGES: usize = Stage::ALL.len();

/// One timed block. Everything but the times is the same in every run.
#[derive(Clone, Default)]
struct Row {
    height: u64,
    inputs: usize,
    accepted: usize,
    stages: [f64; STAGES],
    commit: f64,
    leaves: usize,
    triggers: usize,
    closes: usize,
    adl: usize,
    /// Accounts liquidated, deleveraged as bankrupt, or left waiting.
    liquidatable: usize,
    /// Of those, left waiting because the block's cap ran out.
    capped: usize,
}

impl Row {
    fn apply_ms(&self) -> f64 {
        self.stages.iter().sum()
    }
}

struct Restore {
    leaves: usize,
    secs: f64,
}

struct Run {
    rows: Vec<Row>,
    setup_secs: f64,
    positions: usize,
    holders: usize,
    /// Resting lots within 10% of the mark, both sides, over open interest,
    /// across the perps.
    depth: f64,
    restore: Option<Restore>,
    /// The last block's state root: the same on every machine, and at every
    /// thread count.
    root: String,
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn run(w: &PerpsWorkload, block_ms: u64, walk_threads: usize, restore_threads: Option<usize>) -> Result<Run> {
    let cfg = &w.config;
    let blinding = || Blinding::new([7; 32]);
    let mut state = State::new();
    state.set_walk_threads(walk_threads);
    let mut committer: Committer = Committer::new(blinding());
    let mut image = restore_threads.map(|_| Image::new());
    let mut out_run = Run {
        rows: Vec::new(),
        setup_secs: 0.0,
        positions: 0,
        holders: 0,
        depth: 0.0,
        restore: None,
        root: String::new(),
    };
    let started = Instant::now();
    let mut blocks = Blocks::new(w, block_ms, vec![]);
    let mut root = None;
    loop {
        let timed = blocks.timed();
        if timed && out_run.rows.is_empty() {
            out_run.setup_secs = started.elapsed().as_secs_f64();
            for a in 0..cfg.accounts {
                let n = (cfg.spots..cfg.markets())
                    .filter(|&m| state.position(a, m).0 != 0)
                    .count();
                out_run.positions += n;
                out_run.holders += usize::from(n > 0);
            }
            out_run.depth = depth(&state, cfg);
        }
        let Some(block) = blocks.next() else { break };
        let mut row = Row {
            height: block.height,
            inputs: block.inputs.len(),
            ..Row::default()
        };
        let mut last = Instant::now();
        let out = state
            .apply_observed(&block, |stage, _, _| {
                let now = Instant::now();
                row.stages[stage as usize] = (now - last).as_secs_f64() * 1e3;
                last = now;
            })
            .map_err(|e| format!("height {}: {e:?}", block.height))?;
        let t = Instant::now();
        root = Some(committer.commit(block.height, &out.changes));
        row.commit = ms(t);
        if let Some(image) = &mut image {
            image.apply(block.height, &out.changes);
        }
        if !timed {
            continue;
        }
        row.leaves = out.changes.len();
        let mut hit = BTreeSet::new();
        for o in &out.outcomes {
            if o.index != state::BLOCK_LEVEL {
                row.accepted += usize::from(o.status == Status::Accepted);
            }
            for e in &o.effects {
                match *e {
                    Effect::TriggerFired { .. } => row.triggers += 1,
                    Effect::Liquidation { account, .. } => {
                        row.closes += 1;
                        hit.insert(account);
                    }
                    Effect::Adl { bankrupt, .. } => {
                        row.adl += 1;
                        hit.insert(bankrupt);
                    }
                    Effect::LiquidationDeferred { account, reason } => {
                        hit.insert(account);
                        row.capped += usize::from(reason == Deferral::Cap);
                    }
                    _ => {}
                }
            }
        }
        row.liquidatable = hit.len();
        out_run.rows.push(row);
    }
    if let Some(root) = &root {
        out_run.root = workload::log::hex(&root.state_root);
    }
    if let (Some(threads), Some(image), Some(root)) = (restore_threads, image, root) {
        let image = image.to_state_image();
        // The original goes first: a restoring machine doesn't hold both.
        drop(state);
        let t = Instant::now();
        let r = restore(blinding(), &image, &root.state_root, threads).map_err(|e| format!("restore: {e:?}"))?;
        out_run.restore = Some(Restore {
            secs: t.elapsed().as_secs_f64(),
            leaves: r.committer.leaves(),
        });
    }
    Ok(out_run)
}

fn depth(state: &State, cfg: &PerpsConfig) -> f64 {
    let (mut resting, mut open) = (0.0, 0.0);
    for m in cfg.spots..cfg.markets() {
        let (Some(book), Some(mark)) = (state.book(m), state.mark(m)) else {
            continue;
        };
        for side in [Side::Bid, Side::Ask] {
            resting += book
                .depth(side, usize::MAX)
                .into_iter()
                .filter(|l| l.0.abs_diff(mark) <= mark / 10)
                .map(|l| l.1 as f64 * mark as f64)
                .sum::<f64>();
        }
        let lots: f64 = (0..cfg.accounts)
            .map(|a| state.position(a, m).0.unsigned_abs() as f64)
            .sum();
        open += lots / 2.0 * mark as f64;
    }
    resting / open
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn pct(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * q).round() as usize]
}

/// One number of a block's row.
type Column<'a> = &'a dyn Fn(&Row) -> f64;

pub struct Options {
    pub block_ms: u64,
    pub runs: usize,
    /// Threads for the liquidation pass's walks over every account.
    pub walk_threads: usize,
    /// Restore from a snapshot at the end, on this many threads.
    pub restore: Option<usize>,
    /// Print every block.
    pub blocks: bool,
}

pub fn bench(cfg: &PerpsConfig, o: &Options) -> Result<()> {
    let w = generate_perps(cfg)?;
    let mut runs = (0..o.runs.max(1))
        .map(|i| run(&w, o.block_ms, o.walk_threads, o.restore.filter(|_| i == 0)))
        .collect::<Result<Vec<_>>>()?;
    let mut rows = runs[0].rows.clone();
    for (i, r) in rows.iter_mut().enumerate() {
        for s in 0..STAGES {
            r.stages[s] = median(runs.iter().map(|x| x.rows[i].stages[s]).collect());
        }
        r.commit = median(runs.iter().map(|x| x.rows[i].commit).collect());
    }
    let first = runs.swap_remove(0);
    if rows.is_empty() {
        return Err("no timed blocks".into());
    }

    println!(
        "== {}: {} accounts, {} holding {} positions, {} perps, {} sources, {}/s, {} ms blocks, {} walk threads, {} runs (setup {:.1} s)",
        cfg.profile,
        cfg.accounts,
        first.holders,
        first.positions,
        cfg.perps,
        cfg.params.sources,
        cfg.rate_per_sec,
        o.block_ms,
        o.walk_threads,
        o.runs.max(1),
        first.setup_secs
    );
    println!(
        "   depth within 10% of the mark: {:.3}% of open interest",
        100.0 * first.depth
    );
    for ((name, value), (_, default)) in cfg.params.fields().into_iter().zip(cfg.profile.params().fields()) {
        if value != default {
            println!("   {name} = {value}");
        }
    }
    let total: Vec<f64> = rows.iter().map(Row::apply_ms).collect();
    let inputs: usize = rows.iter().map(|r| r.inputs).sum();
    let accepted: usize = rows.iter().map(|r| r.accepted).sum();
    let input_ms: f64 = rows.iter().map(|r| r.stages[Stage::Inputs as usize]).sum();
    let apply_ms: f64 = total.iter().sum();
    println!(
        "   inputs {inputs} ({:.1}% accepted): {:.0}/s in the input stage, {:.0}/s over all of apply",
        100.0 * accepted as f64 / inputs.max(1) as f64,
        inputs as f64 / input_ms * 1e3,
        inputs as f64 / apply_ms * 1e3,
    );
    print!("   {:<10}", "ms");
    for s in Stage::ALL {
        print!(" {:>11}", format!("{s:?}"));
    }
    println!(" {:>8} {:>8} {:>8}", "apply", "commit", "leaves");
    let line = |name: &str, f: &dyn Fn(Column) -> f64| {
        print!("   {name:<10}");
        for s in 0..STAGES {
            print!(" {:>11.2}", f(&|r: &Row| r.stages[s]));
        }
        println!(
            " {:>8.2} {:>8.2} {:>8.0}",
            f(&Row::apply_ms),
            f(&|r: &Row| r.commit),
            f(&|r: &Row| r.leaves as f64)
        );
    };
    for (name, q) in [("p50", 0.5), ("p99", 0.99)] {
        line(name, &|get| pct(&rows.iter().map(get).collect::<Vec<_>>(), q));
    }
    let worst = rows
        .iter()
        .max_by(|a, b| a.apply_ms().total_cmp(&b.apply_ms()))
        .expect("rows");
    line("worst block", &|get| get(worst));
    let describe = |r: &Row| {
        format!(
            "height {}: {} inputs, {} triggers, {} closes, {} ADL, {} accounts liquidatable ({:.2}% of holders), {} past the cap",
            r.height,
            r.inputs,
            r.triggers,
            r.closes,
            r.adl,
            r.liquidatable,
            100.0 * r.liquidatable as f64 / first.holders.max(1) as f64,
            r.capped
        )
    };
    println!("   worst: {}", describe(worst));
    if o.blocks {
        for r in &rows {
            println!(
                "   {:>7.2} ms, inputs {:>6.2}, liquidation {:>6.2}; {}",
                r.apply_ms(),
                r.stages[Stage::Inputs as usize],
                r.stages[Stage::Liquidation as usize],
                describe(r)
            );
        }
    }
    println!("   final state root {}", first.root);
    if let Some(r) = first.restore {
        println!("   restore: {} leaves in {:.2} s", r.leaves, r.secs);
    }
    Ok(())
}
