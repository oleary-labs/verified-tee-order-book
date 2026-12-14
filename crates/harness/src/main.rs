use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};

mod feedbench;
mod perpsbench;
mod recovery;
use faults::{FaultPlan, FaultyWriter, Injector};
use loadgen::{MockConfig, MockTarget, NullTarget, RunOptions, Schedule, Stall};
use replay::blocks::{BlockRule, LogBlocks};
use replay::stages::{EchoStage, NondeterministicStage};
use replay::{Trace, first_divergence};
use stagetrace::{MonotonicClock, Stage, Tracer};
use workload::log::{LogReader, hex, write_log};
use workload::perps::{PerpsConfig, PerpsProfile, PerpsWorkload, generate_perps};
use workload::{Profile, WorkloadConfig, generate};

#[derive(Parser)]
#[command(name = "vtob", about = "Verified TEE order book: test and measurement harness")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a workload log.
    Gen {
        #[arg(long, default_value = "mixed")]
        profile: Profile,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        /// Arrivals per second.
        #[arg(long, default_value_t = 10_000)]
        rate: u64,
        #[arg(long, default_value_t = 8)]
        markets: u16,
        #[arg(long, default_value_t = 1_000)]
        accounts: u32,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Generate a perps workload log.
    GenPerps {
        #[command(flatten)]
        perps: PerpsArgs,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Summarize a workload log and verify its checksum.
    Info { log: PathBuf },
    /// Replay a workload log through a stage and write a per-height trace.
    Replay {
        log: PathBuf,
        #[arg(long, value_enum, default_value = "echo")]
        stage: StageKind,
        #[arg(long, default_value_t = 100)]
        interval_ms: u64,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Compare two traces and report the first divergent height. Exits 1 if they differ.
    Diff { left: PathBuf, right: PathBuf },
    /// Flip one bit of a file (for corruption drills).
    Flip {
        input: PathBuf,
        #[arg(long)]
        bit: u64,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Run the open-loop load generator against a built-in target.
    Loadgen {
        /// Replay arrival times from this workload log instead of a constant rate.
        #[arg(long)]
        log: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        speedup: u64,
        #[arg(long, default_value_t = 10_000)]
        rate: u64,
        #[arg(long, default_value_t = 10)]
        duration_secs: u64,
        #[arg(long, value_enum, default_value = "null")]
        target: TargetKind,
        /// Mock target: service time per request.
        #[arg(long, default_value_t = 20)]
        service_us: u64,
        /// Mock target: stall start, from the beginning of the run.
        #[arg(long)]
        stall_at_ms: Option<u64>,
        #[arg(long, default_value_t = 1_000)]
        stall_ms: u64,
    },
    /// Compare SHA-256 and BLAKE3 on the shapes the protocol hashes.
    HashSpike,
    /// Measure the state tree: per-leaf update cost, CPU share at given change rates, bulk builds.
    MerkleBench {
        /// Include 10M-leaf bulk builds (needs a few GB of memory).
        #[arg(long)]
        large: bool,
    },
    /// Measure ordering-path CPU costs: batch production, durable logging,
    /// batch verification, the availability check, certificate verification.
    OrderingBench,
    /// Modeled latency from the simulator across batch intervals, block
    /// targets, round trips and propose timeouts.
    SimLatency,
    /// Measure crypto primitives and parallel pre-validation throughput.
    IngressBench {
        /// Transactions per block for the pre-validation runs.
        #[arg(long, default_value_t = 60_000)]
        block: usize,
    },
    /// Replay a workload profile through the state machine: apply and commit cost per block.
    StateBench {
        #[arg(long, default_value = "mixed")]
        profile: Profile,
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        #[arg(long, default_value_t = 20_000)]
        rate: u64,
        #[arg(long, default_value_t = 500)]
        block_ms: u64,
    },
    /// Time each stage of `apply` per block on a perps workload.
    PerpsBench {
        #[command(flatten)]
        perps: PerpsArgs,
        #[arg(long, default_value_t = 200)]
        block_ms: u64,
        /// Replays of the whole workload; each block reports its medians.
        #[arg(long, default_value_t = 3)]
        runs: usize,
        /// Threads for the liquidation pass's walks over every account.
        #[arg(long, default_value_t = 4)]
        walk_threads: usize,
        /// Also time a snapshot restore, on this many threads.
        #[arg(long)]
        restore: Option<usize>,
        /// Print every timed block.
        #[arg(long)]
        blocks: bool,
    },
    /// Replay a workload profile through the matching core, timing every operation.
    BookBench {
        #[arg(long, default_value = "mixed")]
        profile: Profile,
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        #[arg(long, default_value_t = 20_000)]
        rate: u64,
        #[arg(long, default_value_t = 4)]
        markets: u16,
        #[arg(long, default_value_t = 1_000)]
        accounts: u32,
    },
    /// Snapshot size and cost, recovery time by phase, replay cost per
    /// block, and apply slowdown under a concurrent snapshot.
    RecoveryBench {
        /// Live order counts, comma-separated.
        #[arg(long, value_delimiter = ',', default_value = "100000,1000000")]
        orders: Vec<usize>,
        #[arg(long, default_value_t = 8)]
        threads: usize,
        /// Inputs per steady-state block (half cancels, half places).
        #[arg(long, default_value_t = 20_000)]
        block: usize,
    },
    /// Feed size per block per profile, relay fan-out over TCP, and
    /// subscriber verification cost.
    FeedBench {
        #[arg(long, default_value_t = 20_000)]
        rate: u64,
        #[arg(long, default_value_t = 20)]
        secs: u64,
        /// Subscriber counts for the fan-out runs, comma-separated.
        #[arg(long, value_delimiter = ',', default_value = "10,100,500")]
        subscribers: Vec<usize>,
    },
    /// Session handshake and query latency, idle and while blocks apply.
    SessionBench {
        #[arg(long, value_delimiter = ',', default_value = "1,8,64")]
        clients: Vec<usize>,
    },
    /// Thin-market leakage: how often the feed reveals a single order, under each mitigation.
    Leakage {
        #[arg(long, value_delimiter = ',', default_value = "20,200,2000")]
        rates: Vec<u64>,
        #[arg(long, default_value_t = 120)]
        secs: u64,
        #[arg(long, default_value_t = 4)]
        markets: u16,
    },
    /// Measure the cost of recording one stage-trace event.
    TraceBench {
        #[arg(long, default_value_t = 10_000_000)]
        events: u64,
    },
}

/// What a perps workload is generated from.
#[derive(clap::Args)]
struct PerpsArgs {
    #[arg(long, default_value = "realistic")]
    profile: PerpsProfile,
    /// Overrides the profile's parameters: one `name = value` a line.
    #[arg(long)]
    profile_file: Option<PathBuf>,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long, default_value_t = 5_000)]
    duration_ms: u64,
    /// Arrivals per second, oracle quotes aside.
    #[arg(long, default_value_t = 20_000)]
    rate: u64,
    #[arg(long, default_value_t = 8)]
    perps: u16,
    #[arg(long, default_value_t = 2)]
    spots: u16,
    #[arg(long, default_value_t = 10_000)]
    accounts: u32,
    /// Overrides one parameter, as `name=value`; repeatable, after the file.
    #[arg(long = "set")]
    set: Vec<String>,
}

impl PerpsArgs {
    fn config(&self) -> Result<PerpsConfig> {
        let mut params = self.profile.params();
        if let Some(path) = &self.profile_file {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            params.apply_file(&text)?;
        }
        for s in &self.set {
            params.apply_file(s).map_err(|e| format!("--set {s}: {e}"))?;
        }
        Ok(PerpsConfig {
            profile: self.profile,
            seed: self.seed,
            duration_ms: self.duration_ms,
            rate_per_sec: self.rate,
            spots: self.spots,
            perps: self.perps,
            accounts: self.accounts,
            params,
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum StageKind {
    Echo,
    Nondeterministic,
    /// The state machine: per-height outcomes_root and state_root.
    State,
}

#[derive(Clone, Copy, ValueEnum)]
enum TargetKind {
    Null,
    Mock,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn print_perps(w: &PerpsWorkload, digest: &[u8; 32]) {
    let c = &w.config;
    println!(
        "perps profile {} seed {} rate {}/s duration {} ms spots {} perps {} accounts {} (generator v{})",
        c.profile, c.seed, c.rate_per_sec, c.duration_ms, c.spots, c.perps, c.accounts, w.generator_version
    );
    for ((name, value), (_, default)) in c.params.fields().into_iter().zip(c.profile.params().fields()) {
        if value != default {
            println!("  {name} = {value} (the profile's own: {default})");
        }
    }
    println!("{} setup operations, {} timed entries", w.setup.len(), w.entries.len());
    println!("log    {}", hex(digest));
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.cmd {
        Cmd::Gen {
            profile,
            seed,
            duration_secs,
            rate,
            markets,
            accounts,
            out,
        } => {
            let cfg = WorkloadConfig {
                profile,
                seed,
                duration_ns: duration_secs * 1_000_000_000,
                rate_per_sec: rate,
                markets,
                accounts,
            };
            let started = Instant::now();
            let w = generate(&cfg)?;
            let gen_time = started.elapsed();
            let injector = Injector::new(FaultPlan::from_env()?);
            let file = FaultyWriter::new(BufWriter::new(File::create(&out)?), &injector, "log.write");
            let digests = write_log(file, &w)?;
            println!("{}", w.stats());
            println!(
                "generated in {:.2?} ({:.0} entries/s)",
                gen_time,
                w.entries.len() as f64 / gen_time.as_secs_f64()
            );
            println!("header {}", hex(&digests.header));
            println!("log    {}", hex(&digests.log));
        }
        Cmd::GenPerps { perps, out } => {
            let cfg = perps.config()?;
            let started = Instant::now();
            let w = generate_perps(&cfg)?;
            println!("generated in {:.2?}", started.elapsed());
            let (bytes, digest) = w.encode();
            std::fs::write(&out, bytes)?;
            print_perps(&w, &digest);
        }
        Cmd::Info { log } => {
            let bytes = std::fs::read(&log)?;
            if bytes.starts_with(&workload::perps::PERPS_LOG_MAGIC) {
                let w = PerpsWorkload::decode(&bytes)?;
                print_perps(&w, &w.encode().1);
                return Ok(ExitCode::SUCCESS);
            }
            let w = workload::log::decode_log(&bytes)?;
            let (_, digests) = workload::log::encode_log(&w);
            let c = &w.header.config;
            println!(
                "profile {} seed {} rate {}/s duration {} s markets {} accounts {} (generator v{})",
                c.profile,
                c.seed,
                c.rate_per_sec,
                c.duration_ns / 1_000_000_000,
                c.markets,
                c.accounts,
                w.header.generator_version
            );
            println!("{}", w.stats());
            println!("header {}", hex(&digests.header));
            println!("log    {}  (checksum ok)", hex(&digests.log));
        }
        Cmd::Replay {
            log,
            stage,
            interval_ms,
            max_entries,
            out,
        } => {
            let reader = LogReader::open(BufReader::new(File::open(&log)?))?;
            let source = reader.header_digest();
            let rule = BlockRule {
                interval_ns: interval_ms * 1_000_000,
                max_entries,
            };
            let blocks = LogBlocks::new(reader, rule);
            let started = Instant::now();
            let trace = match stage {
                StageKind::Echo => replay::run(&mut EchoStage::default(), source, blocks),
                StageKind::Nondeterministic => replay::run(&mut NondeterministicStage::default(), source, blocks),
                StageKind::State => {
                    let w = workload::log::decode_log(&std::fs::read(&log)?)?;
                    replay::run(&mut adapter::inputs::StateStage::new(&w)?, source, blocks)
                }
            };
            trace.write_to(BufWriter::new(File::create(&out)?))?;
            println!(
                "{} heights in {:.2?} (stage {})",
                trace.records.len(),
                started.elapsed(),
                trace.stage
            );
            if let Some(e) = &trace.error {
                println!("stopped: {e}");
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Diff { left, right } => {
            let a = Trace::read_from(BufReader::new(File::open(&left)?))?;
            let b = Trace::read_from(BufReader::new(File::open(&right)?))?;
            for (name, t) in [("left", &a), ("right", &b)] {
                if let Some(e) = &t.error {
                    println!("{name} trace stopped: {e}");
                }
            }
            match first_divergence(&a, &b) {
                None => println!("identical: {} heights", a.records.len()),
                Some(d) => {
                    println!("{d}");
                    return Ok(ExitCode::from(1));
                }
            }
        }
        Cmd::Flip { input, bit, out } => {
            let mut bytes = std::fs::read(&input)?;
            let byte = (bit / 8) as usize;
            if byte >= bytes.len() {
                return Err(format!("bit {bit} is past the end of a {}-byte file", bytes.len()).into());
            }
            bytes[byte] ^= 1 << (bit % 8);
            std::fs::write(&out, bytes)?;
            println!("flipped bit {bit} (byte {byte})");
        }
        Cmd::Loadgen {
            log,
            speedup,
            rate,
            duration_secs,
            target,
            service_us,
            stall_at_ms,
            stall_ms,
        } => {
            let schedule = match log {
                Some(path) => {
                    let w = workload::log::decode_log(&std::fs::read(path)?)?;
                    Schedule::from_times(w.arrival_times(), speedup)
                }
                None => Schedule::constant(rate, duration_secs * 1_000_000_000),
            };
            println!(
                "{} requests over {:.1} s",
                schedule.len(),
                schedule.span_ns() as f64 / 1e9
            );
            let report = match target {
                TargetKind::Null => loadgen::run(&schedule, NullTarget::new, RunOptions::default()),
                TargetKind::Mock => {
                    let cfg = MockConfig {
                        service_ns: service_us * 1_000,
                        stalls: stall_at_ms
                            .map(|at| Stall {
                                at_ns: at * 1_000_000,
                                len_ns: stall_ms * 1_000_000,
                            })
                            .into_iter()
                            .collect(),
                    };
                    loadgen::run(&schedule, |ctx| MockTarget::spawn(cfg, ctx), RunOptions::default())
                }
            };
            println!("{report}");
        }
        Cmd::HashSpike => hash_spike(),
        Cmd::RecoveryBench { orders, threads, block } => recovery::run(&orders, threads, block)?,
        Cmd::FeedBench {
            rate,
            secs,
            subscribers,
        } => {
            feedbench::sizes(rate, secs)?;
            feedbench::verify_cost()?;
            feedbench::fanout(rate, &subscribers)?;
        }
        Cmd::SessionBench { clients } => feedbench::sessions(&clients)?,
        Cmd::Leakage { rates, secs, markets } => {
            for r in rates {
                feedbench::leakage(r, secs, markets)?;
            }
        }
        Cmd::OrderingBench => ordering_bench()?,
        Cmd::SimLatency => sim_latency(),
        Cmd::IngressBench { block } => ingress_bench(block)?,
        Cmd::StateBench {
            profile,
            duration_secs,
            rate,
            block_ms,
        } => {
            let cfg = WorkloadConfig {
                profile,
                seed: 1,
                duration_ns: duration_secs * 1_000_000_000,
                rate_per_sec: rate,
                markets: 8,
                accounts: 1_000,
            };
            state_bench(&cfg, block_ms)?;
        }
        Cmd::PerpsBench {
            perps,
            block_ms,
            runs,
            walk_threads,
            restore,
            blocks,
        } => {
            let o = perpsbench::Options {
                block_ms,
                runs,
                walk_threads,
                restore,
                blocks,
            };
            perpsbench::bench(&perps.config()?, &o)?;
        }
        Cmd::MerkleBench { large } => {
            merkle_bench::<types::hash::Sha256>(large);
            merkle_bench::<types::hash::Blake3>(large);
        }
        Cmd::BookBench {
            profile,
            duration_secs,
            rate,
            markets,
            accounts,
        } => {
            let cfg = WorkloadConfig {
                profile,
                seed: 1,
                duration_ns: duration_secs * 1_000_000_000,
                rate_per_sec: rate,
                markets,
                accounts,
            };
            book_bench(&cfg)?;
        }
        Cmd::TraceBench { events } => {
            let mut t = Tracer::with_capacity(MonotonicClock::new(), events as usize);
            let started = Instant::now();
            for id in 0..events {
                t.record(Stage::Applied, id);
            }
            let elapsed = started.elapsed();
            std::hint::black_box(t.drain());
            println!(
                "{events} events in {elapsed:.2?}: {:.1} ns/event",
                elapsed.as_nanos() as f64 / events as f64
            );
            std::io::stdout().flush()?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn hash_spike() {
    use types::hash::{Blake3, Domain, Hash32, HashFunction, Sha256, hash_parts_with};
    use types::merkle::{DATA, node_hash_with, root_with};

    fn per_op<F: FnMut(u64)>(iters: u64, mut f: F) -> f64 {
        let t = Instant::now();
        for i in 0..iters {
            f(i);
        }
        t.elapsed().as_nanos() as f64 / iters as f64
    }

    fn run<H: HashFunction>(leaves_60k: &[Hash32], leaves_1m: &[Hash32]) {
        let (mut l, r) = ([1u8; 32], [2u8; 32]);
        let node = per_op(2_000_000, |_| l = node_hash_with::<H>(DATA, &l, &r));
        let mut tx = [7u8; 113];
        let leaf = per_op(2_000_000, |i| {
            tx[0] = i as u8;
            std::hint::black_box(hash_parts_with::<H>(Domain::DataLeaf, &[&tx]));
        });
        let ms = |leaves: &[Hash32]| {
            let t = Instant::now();
            std::hint::black_box(root_with::<H>(DATA, leaves));
            t.elapsed().as_secs_f64() * 1e3
        };
        let (r60k, r1m) = (ms(leaves_60k), ms(leaves_1m));
        println!(
            "{:<7} node(64B) {node:6.1} ns   leaf(113B) {leaf:6.1} ns   root(60k) {r60k:6.2} ms   root(1M) {r1m:7.1} ms",
            H::NAME
        );
    }

    println!("arch {} ({})", std::env::consts::ARCH, cpu_features());
    let leaves = |n: u64| -> Vec<Hash32> {
        (0..n)
            .map(|i| hash_parts_with::<Sha256>(Domain::DataLeaf, &[&i.to_le_bytes()]))
            .collect()
    };
    let (l60k, l1m) = (leaves(60_000), leaves(1_000_000));
    for _ in 0..2 {
        // Second pass is the one to read; the first warms caches and clocks.
        run::<Sha256>(&l60k, &l1m);
        run::<Blake3>(&l60k, &l1m);
    }
}

fn cpu_features() -> String {
    #[allow(unused_mut)]
    let mut f: Vec<&str> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sha") {
            f.push("sha-ni");
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            f.push("avx2");
        }
        if std::arch::is_x86_feature_detected!("avx512f") {
            f.push("avx512f");
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            f.push("sha2");
        }
        if std::arch::is_aarch64_feature_detected!("neon") {
            f.push("neon");
        }
    }
    f.join(", ")
}

fn book_bench(cfg: &WorkloadConfig) -> Result<()> {
    use std::collections::BTreeMap;

    use adapter::book_ops::{BookOp, book_ops};
    use book::{Book, Event, Fees};
    use stagetrace::{new_histogram, summarize};

    let w = generate(cfg)?;
    let adapted = adapter::adapt(&w)?;
    let faults: Vec<_> = w.entries.iter().map(|e| e.fault).collect();
    let ops = book_ops(&adapted, &faults);
    let fees = Fees {
        maker_bps: -1,
        taker_bps: 4,
    };

    let names = [
        "place (rests)",
        "place (fills)",
        "place (no fill, no rest)",
        "cancel",
        "cancel-all",
    ];
    let mut hists: Vec<_> = names.iter().map(|_| new_histogram()).collect();
    let mut all = new_histogram();
    let mut books: BTreeMap<u16, Book> = BTreeMap::new();
    let mut events: Vec<Event> = Vec::with_capacity(1024);
    let (mut fills, mut peak) = (0usize, 0usize);
    let total = Instant::now();
    for m in &ops {
        let book = books.entry(m.market).or_insert_with(|| Book::new(m.market, fees));
        events.clear();
        let t = Instant::now();
        match m.op {
            BookOp::Place(o) => book.place(o, m.height, &mut events),
            BookOp::Cancel(r) => book.cancel(r, &mut events),
            BookOp::CancelAll(a) => book.cancel_all(a, &mut events),
        }
        let ns = t.elapsed().as_nanos() as u64;
        let n_fills = events.iter().filter(|e| matches!(e, Event::Fill { .. })).count();
        fills += n_fills;
        peak = peak.max(book.len());
        let kind = match m.op {
            BookOp::Place(_) if n_fills > 0 => 1,
            BookOp::Place(_) if events.iter().any(|e| matches!(e, Event::Rested { .. })) => 0,
            BookOp::Place(_) => 2,
            BookOp::Cancel(_) => 3,
            BookOp::CancelAll(_) => 4,
        };
        hists[kind].saturating_record(ns.max(1));
        all.saturating_record(ns.max(1));
    }
    let elapsed = total.elapsed();
    println!(
        "{} profile: {} ops, {fills} fills, peak book {peak} orders; {:.2?} total ({:.2}M ops/s, timing included)",
        cfg.profile,
        ops.len(),
        elapsed,
        ops.len() as f64 / elapsed.as_secs_f64() / 1e6
    );
    println!("{:<26} {}", "all", summarize(&all));
    for (name, h) in names.iter().zip(&hists) {
        if !h.is_empty() {
            println!("{name:<26} {}", summarize(h));
        }
    }
    Ok(())
}

fn merkle_bench<H: types::hash::HashFunction + Send + 'static>(large: bool) {
    use detrand::Rng;
    use merkle::{Change, CommitWorker, Key, Tree, root_of_sorted};
    use types::hash::Hash32;

    fn key(r: &mut Rng) -> Key {
        std::array::from_fn(|_| r.next_u64() as u8)
    }
    fn leaves(n: usize, r: &mut Rng) -> Vec<(Key, Hash32)> {
        let mut v: Vec<(Key, Hash32)> = (0..n).map(|_| (key(r), key(r))).collect();
        v.sort_unstable_by_key(|x| x.0);
        v.dedup_by_key(|x| x.0);
        v
    }
    /// A block's changes: a third updates, a third inserts, a third deletes.
    fn block(base: &[(Key, Hash32)], n: usize, r: &mut Rng) -> Vec<Change> {
        let mut c: Vec<Change> = (0..n)
            .map(|i| match i % 3 {
                0 => (base[r.below(base.len() as u64) as usize].0, Some(key(r))),
                1 => (key(r), Some(key(r))),
                _ => (base[r.below(base.len() as u64) as usize].0, None),
            })
            .collect();
        c.sort_unstable_by_key(|x| x.0);
        c.dedup_by_key(|x| x.0);
        c
    }

    let name = H::NAME;
    let mut r = Rng::new(1);
    println!("== {name}");
    // Cost per changed leaf, by tree size and batch size.
    for n in [10_000usize, 100_000, 1_000_000] {
        let base = leaves(n, &mut r);
        let mut tree = Tree::<H>::from_sorted(&base);
        let mut row = format!("{name} tree {n:>9} leaves: per changed leaf");
        for batch in [100usize, 5_000, 50_000, 500_000] {
            let changes = block(&base, batch, &mut r);
            let t = Instant::now();
            tree.apply(&changes);
            let ns = t.elapsed().as_nanos() as f64 / changes.len() as f64;
            row += &format!("  {batch}/block: {ns:5.0} ns");
        }
        println!("{row}");
    }

    // CPU share at a sustained change rate, with 500 ms blocks on a 1M-leaf tree.
    let base = leaves(1_000_000, &mut r);
    let mut tree = Tree::<H>::from_sorted(&base);
    for rate in [10_000usize, 100_000, 275_000, 1_000_000] {
        let per_block = rate / 2;
        let mut total = 0f64;
        let blocks = 6;
        for _ in 0..blocks {
            let changes = block(&base, per_block, &mut r);
            let t = Instant::now();
            tree.apply(&changes);
            total += t.elapsed().as_secs_f64();
        }
        let per_block_ms = total / blocks as f64 * 1e3;
        println!(
            "{name} {rate:>9} changes/s ({per_block} per 500 ms block): {per_block_ms:6.1} ms per block = {:.3} of a core",
            per_block_ms / 500.0
        );
    }

    // Pipeline: the worker applies block h while the caller prepares h+1. Lag is
    // the time from submitting a block's changes to its root being ready.
    let worker = CommitWorker::spawn(Tree::<H>::from_sorted(&base));
    let mut lags = Vec::new();
    for h in 1..=8u64 {
        let changes = block(&base, 137_500, &mut r);
        let t = Instant::now();
        worker.submit(h, changes);
        let c = worker.recv();
        lags.push((t.elapsed().as_secs_f64() * 1e3, c.apply_ns as f64 / 1e6));
    }
    let worst = lags.iter().map(|l| l.0).fold(0f64, f64::max);
    println!("{name} pipeline at 275k changes/s (137.5k per block, 1M leaves): worst submit-to-root {worst:.1} ms");

    // Bulk builds.
    let sizes: &[usize] = if large { &[1_000_000, 10_000_000] } else { &[1_000_000] };
    for &n in sizes {
        let base = leaves(n, &mut r);
        let t = Instant::now();
        let tree = Tree::<H>::from_sorted(&base);
        let build = t.elapsed();
        let t = Instant::now();
        let root = root_of_sorted::<H>(&base, 8);
        let par = t.elapsed();
        assert_eq!(root, tree.root());
        println!("{name} bulk build {n:>9} leaves: tree {build:.2?}, root only on 8 threads {par:.2?}");
    }
}

fn state_bench(cfg: &WorkloadConfig, block_ms: u64) -> Result<()> {
    use replay::blocks::LogBlocks;

    let w = generate(cfg)?;
    let (bytes, _) = workload::log::encode_log(&w);
    let mut stage = adapter::inputs::StateStage::new(&w)?;
    let rule = BlockRule {
        interval_ns: block_ms * 1_000_000,
        max_entries: 200_000,
    };
    let (mut apply_ns, mut commit_ns, mut inputs) = (0u128, 0u128, 0usize);
    let (mut accepted, mut fills) = (0usize, 0usize);
    let mut per_block: Vec<(usize, usize, f64, f64)> = Vec::new();
    for item in LogBlocks::new(LogReader::open(bytes.as_slice())?, rule) {
        let (h, block) = item.map_err(|e| e.to_string())?;
        let input = stage.input_block(h, &block);
        let t = Instant::now();
        let out = stage.state.apply(&input).map_err(|e| format!("{e:?}"))?;
        let a = t.elapsed();
        let t = Instant::now();
        stage.committer.commit(input.height, &out.changes);
        let c = t.elapsed();
        apply_ns += a.as_nanos();
        commit_ns += c.as_nanos();
        for o in out.outcomes.iter().filter(|o| o.index != state::BLOCK_LEVEL) {
            accepted += usize::from(o.status == state::Status::Accepted);
            fills += o
                .effects
                .iter()
                .filter(|e| matches!(e, state::Effect::Fill { .. }))
                .count();
        }
        inputs += input.inputs.len();
        per_block.push((
            input.inputs.len(),
            out.changes.len(),
            a.as_secs_f64() * 1e3,
            c.as_secs_f64() * 1e3,
        ));
    }
    let n = per_block.len().max(1);
    let mut changes: Vec<usize> = per_block.iter().map(|b| b.1).collect();
    changes.sort_unstable();
    let ratio: f64 = per_block.iter().map(|b| b.1 as f64).sum::<f64>() / inputs.max(1) as f64;
    let worst_apply = per_block.iter().map(|b| b.2).fold(0f64, f64::max);
    let worst_commit = per_block.iter().map(|b| b.3).fold(0f64, f64::max);
    println!(
        "{} profile: {inputs} inputs in {n} blocks of {block_ms} ms ({:.0} per block); final state {} leaves",
        cfg.profile,
        inputs as f64 / n as f64,
        stage.committer.leaves()
    );
    println!(
        "apply only:  {:.2}M inputs/s ({:.0} ns/input), worst block {worst_apply:.1} ms",
        inputs as f64 / (apply_ns as f64 / 1e9) / 1e6,
        apply_ns as f64 / inputs.max(1) as f64
    );
    println!(
        "commit:      {:.2}M inputs/s, worst block {worst_commit:.1} ms",
        inputs as f64 / (commit_ns as f64 / 1e9) / 1e6
    );
    println!(
        "change set:  {ratio:.2} leaves per input; per block p50 {} max {}",
        changes[changes.len() / 2],
        changes[changes.len() - 1]
    );
    println!(
        "outcomes:    {:.1}% accepted, {fills} fills",
        accepted as f64 * 100.0 / inputs.max(1) as f64
    );
    Ok(())
}

fn ingress_bench(block: usize) -> Result<()> {
    use std::collections::BTreeMap;

    use crypto::client::{Account, OrderChannel};
    use crypto::envelope::open_order;
    use crypto::rng::TestRng;
    use crypto::sig::{Batch, Keypair, verify};
    use ingress::{KeyContext, Pinned, prevalidate};
    use state::{Effect, Input, InputBlock, State};
    use types::account::AccountOpBody;
    use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};
    use types::tx::Tx;

    let chain = adapter::TEST_CHAIN;
    let epoch = adapter::epoch_secret();
    let mut rng = TestRng::new(b"bench");
    let place = |i: u64| OrderBody::Place {
        market: (i % 4) as u16,
        side_kind: SideKind::new(
            if i.is_multiple_of(2) { Side::Bid } else { Side::Ask },
            OrderKind::Limit,
            Stp::CancelTaker,
        ),
        price_ticks: 1_000 + i % 50,
        qty_lots: 1 + i % 20,
    };
    let time = |n: usize, f: &mut dyn FnMut(usize)| {
        let t = Instant::now();
        for i in 0..n {
            f(i);
        }
        t.elapsed().as_nanos() as f64 / n as f64
    };

    println!("== primitives, one core");
    let mut acct = Account::new(0, adapter::account_keypair(0));
    let n = 20_000;
    let envs: Vec<_> = (0..n)
        .map(|i| acct.order(&chain, &epoch.public(), u32::MAX, place(i as u64), &mut rng))
        .collect();
    let seal = time(n, &mut |i| {
        std::hint::black_box(acct.order(&chain, &epoch.public(), u32::MAX, place(i as u64), &mut rng));
    });
    let open = time(n, &mut |i| {
        let Tx::Order(e) = &envs[i] else { unreachable!() };
        std::hint::black_box(open_order(&chain, &epoch, e).unwrap());
    });
    let key = Keypair::from_seed([1; 32]);
    let msgs: Vec<Vec<u8>> = (0..n).map(|i| format!("order {i}").into_bytes()).collect();
    let sigs: Vec<_> = msgs.iter().map(|m| key.sign(m)).collect();
    let sign = time(n, &mut |i| {
        std::hint::black_box(key.sign(&msgs[i]));
    });
    let single = time(n, &mut |i| assert!(verify(&key.public(), &msgs[i], &sigs[i])));
    let mut ch = OrderChannel::new(1, [7; 32]);
    let cenvs: Vec<_> = (0..n)
        .map(|i| ch.order(&chain, &key, u32::MAX, place(i as u64)))
        .collect();
    let copen = time(n, &mut |i| {
        let Tx::ChannelOrder(e) = &cenvs[i] else { unreachable!() };
        std::hint::black_box(crypto::channel::open(&[7; 32], &chain, e).unwrap());
    });
    println!("client: seal order (sign + HPKE)   {:7.1} us", seal / 1e3);
    println!("client: sign                       {:7.1} us", sign / 1e3);
    println!("TD: HPKE open order envelope       {:7.1} us", open / 1e3);
    println!("TD: channel AEAD open              {:7.1} us", copen / 1e3);
    println!("TD: Ed25519 verify, single         {:7.1} us", single / 1e3);
    for size in [8usize, 32, 128, 512] {
        let batches = n / size;
        let per = time(batches, &mut |b| {
            let mut batch = Batch::new();
            for i in b * size..(b + 1) * size {
                batch.push(&key.public(), &msgs[i], &sigs[i]);
            }
            assert!(batch.verify().iter().all(|v| *v));
        }) / size as f64;
        println!(
            "TD: Ed25519 verify, batch of {size:<4}  {:7.1} us per signature ({:.1}x)",
            per / 1e3,
            single / per
        );
    }

    // Full pre-validation on blocks, both paths, across thread counts.
    let accounts = 1_000u32;
    let w = generate(&WorkloadConfig {
        profile: Profile::Mixed,
        seed: 1,
        duration_ns: 1_000_000_000,
        rate_per_sec: 10,
        markets: 4,
        accounts,
    })?;
    let mut s = State::new();
    s.apply(&InputBlock {
        height: 1,
        time_ns: 0,
        inputs: adapter::inputs::genesis_inputs(&w),
    })
    .map_err(|e| format!("{e:?}"))?;
    let pinned = Pinned::default();
    let epochs: BTreeMap<u16, _> = [(1, epoch.clone())].into_iter().collect();
    // Open one channel per account.
    let mut clients: Vec<Account> = (0..accounts)
        .map(|a| Account::new(a, adapter::account_keypair(a)))
        .collect();
    let mut keys = Vec::new();
    let opens: Vec<Tx> = clients
        .iter_mut()
        .map(|c| {
            let (tx, k) = c.account_op(
                &chain,
                &epoch.public(),
                AccountOpBody::OpenChannel {
                    ingress_pk: [0; 32],
                    expires_at: 1_000_000,
                },
                None,
                &mut rng,
            );
            keys.push(k);
            tx
        })
        .collect();
    let ctx2 = KeyContext {
        chain,
        height: 2,
        time_ns: 0,
        epochs: &epochs,
        custody: None,
        pinned: &pinned,
        keys: &s,
    };
    let inputs = prevalidate(&ctx2, &opens, 8);
    let out = s
        .apply(&InputBlock {
            height: 2,
            time_ns: 0,
            inputs,
        })
        .map_err(|e| format!("{e:?}"))?;
    let ids: Vec<u32> = out
        .outcomes
        .iter()
        .flat_map(|o| &o.effects)
        .filter_map(|e| {
            if let Effect::ChannelOpened { channel, .. } = e {
                Some(*channel)
            } else {
                None
            }
        })
        .collect();
    let mut channels: Vec<OrderChannel> = ids
        .iter()
        .zip(&keys)
        .map(|(id, k)| OrderChannel::new(*id, *k))
        .collect();
    let hpke_block: Vec<Tx> = (0..block)
        .map(|i| {
            let c = &mut clients[i % accounts as usize];
            c.order(&chain, &epoch.public(), u32::MAX, place(i as u64), &mut rng)
        })
        .collect();
    let chan_block: Vec<Tx> = (0..block)
        .map(|i| {
            let a = i % accounts as usize;
            channels[a].order(&chain, &clients[a].key, u32::MAX, place(i as u64))
        })
        .collect();
    let ctx = KeyContext {
        chain,
        height: 3,
        time_ns: 0,
        epochs: &epochs,
        custody: None,
        pinned: &pinned,
        keys: &s,
    };
    println!(
        "== pre-validation of a {block}-transaction block ({} cores available)",
        std::thread::available_parallelism().map_or(0, |n| n.get())
    );
    for (name, txs) in [("per-order HPKE", &hpke_block), ("order channel", &chan_block)] {
        let mut row = format!("{name:<15}");
        for threads in [1usize, 2, 4, 8, 10] {
            let t = Instant::now();
            let out = prevalidate(&ctx, txs, threads);
            let secs = t.elapsed().as_secs_f64();
            assert!(out.iter().all(|i| !matches!(i, Input::Rejected(_))), "all valid");
            row += &format!(
                "  {threads:>2}t: {:6.0}k tx/s ({:5.1} ms)",
                txs.len() as f64 / secs / 1e3,
                secs * 1e3
            );
        }
        println!("{row}");
    }
    Ok(())
}

fn ordering_bench() -> Result<()> {
    use std::collections::{BTreeMap, BTreeSet};

    use crypto::client::OrderChannel;
    use crypto::sig::Keypair;
    use lightclient::LightClient;
    use notary::Store;
    use sequencer::{Config as PCfg, FileLog, MemLog, Producer, RateLimit};
    use types::block::{BatchRef, Block, CommitCertificate, FinalizedBlock, Vote};
    use types::order::{OrderBody, OrderKind, Side, SideKind, Stp};
    use types::system::NotaryInfo;

    let chain = adapter::TEST_CHAIN;
    let cfg = |p: u16| PCfg {
        producer: p,
        chain,
        interval_ns: 20_000_000,
        max_txs: 5_000,
        epochs: BTreeSet::from([1]),
        per_source: RateLimit {
            capacity: u64::MAX / 2_000,
            per_sec: u64::MAX / 2_000,
        },
    };
    // 113-byte channel envelopes, the primary path.
    let key = Keypair::from_seed([1; 32]);
    let mut ch = OrderChannel::new(1, [7; 32]);
    let body = OrderBody::Place {
        market: 0,
        side_kind: SideKind::new(Side::Bid, OrderKind::Limit, Stp::CancelTaker),
        price_ticks: 100,
        qty_lots: 1,
    };
    let txs: Vec<_> = (0..60_000).map(|_| ch.order(&chain, &key, u32::MAX, body)).collect();

    println!("== sequencer: admit + cut + sign + data_root, 3,000-tx batches (113-byte channel orders), one core");
    let mut p = Producer::recover(cfg(0), Keypair::from_seed([2; 32]), MemLog::default())?;
    p.authorize_channel(1, 1);
    let t = Instant::now();
    let mut batches = Vec::new();
    for (i, tx) in txs.iter().enumerate() {
        p.submit(tx.clone(), 1, i as u64).map_err(|e| format!("{e:?}"))?;
        if (i + 1) % 3_000 == 0 {
            batches.push(p.poll(u64::MAX / 2)?.expect("cut").batch);
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "{:.0}k tx/s ({:.1} ms per 3,000-tx batch)",
        txs.len() as f64 / secs / 1e3,
        secs * 1e3 / batches.len() as f64
    );

    let dir = std::env::temp_dir().join(format!("vtob-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let mut lat = stagetrace::new_histogram();
    let mut log = FileLog::open(&dir.join("batches.log"))?;
    for b in &batches {
        let t = Instant::now();
        sequencer::BatchLog::append(&mut log, b)?;
        lat.saturating_record(t.elapsed().as_nanos() as u64);
    }
    std::fs::remove_dir_all(&dir)?;
    println!(
        "durable log append + fsync, ~340 KB batch: {}",
        stagetrace::summarize(&lat)
    );

    println!("== notary");
    let producers = BTreeMap::from([(0u16, p.public_key())]);
    let mut store = Store::new(chain, producers, 16);
    let t = Instant::now();
    for b in &batches {
        store.insert(b.clone()).map_err(|e| format!("{e:?}"))?;
    }
    println!(
        "verify + store a 3,000-tx batch: {:.2} ms",
        t.elapsed().as_secs_f64() * 1e3 / batches.len() as f64
    );
    let refs: Vec<BatchRef> = batches.iter().take(11).map(|b| BatchRef::of(&b.header)).collect();
    let n = 10_000;
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(store.check(&refs));
    }
    println!(
        "availability check, 11-batch proposal: {:.1} us",
        t.elapsed().as_nanos() as f64 / n as f64 / 1e3
    );

    println!("== light client: certificate verification (2/3 + 1 signatures, batch-verified)");
    for size in [1usize, 4, 16, 100] {
        let keys: Vec<Keypair> = (0..size)
            .map(|i| Keypair::from_seed([(i % 250) as u8 + 3; 32]))
            .collect();
        let infos: Vec<NotaryInfo> = keys
            .iter()
            .map(|k| NotaryInfo {
                pubkey: k.public(),
                power: 1,
            })
            .collect();
        let lc = LightClient::new(chain, &infos, BTreeMap::new());
        let block = Block {
            height: 1,
            prev_hash: [0; 32],
            time_ns: 1,
            notary_set_hash: lc.notary_set_hash(),
            batches: refs.clone(),
        };
        let vote = Vote {
            height: 1,
            round: 0,
            block_hash: block.hash(),
        };
        let msg = vote.signing_message(&chain);
        let signers = size * 2 / 3 + 1;
        let sigs = (0..signers).map(|i| (i as u16, keys[i].sign(&msg))).collect();
        let fb = FinalizedBlock {
            cert: CommitCertificate {
                height: 1,
                round: 0,
                block_hash: block.hash(),
                sigs,
            },
            block,
        };
        let reps = 200;
        let t = Instant::now();
        for _ in 0..reps {
            assert_eq!(lc.verify(&fb), lightclient::Verdict::Accept);
        }
        println!(
            "{size:>3} notaries ({signers} signatures): {:.2} ms",
            t.elapsed().as_secs_f64() * 1e3 / reps as f64
        );
    }
    Ok(())
}

fn sim_latency() {
    use sim::{Config, Faults, MS, run};

    fn pct(mut v: Vec<u64>, q: f64) -> f64 {
        v.sort_unstable();
        v[((v.len() - 1) as f64 * q) as usize] as f64 / 1e6
    }
    fn latencies(cfg: Config, seeds: u64) -> (Vec<u64>, Vec<u64>) {
        let (mut rec, mut fin) = (vec![], vec![]);
        for seed in 0..seeds {
            let r = run(Config { seed, ..cfg.clone() });
            for t in &r.txs {
                if let Some(a) = t.receipt_at {
                    rec.push(a - t.submitted_at);
                }
                if let Some(a) = t.finalized_at {
                    fin.push(a - t.submitted_at);
                }
            }
        }
        (rec, fin)
    }
    let row = |label: &str, (rec, fin): (Vec<u64>, Vec<u64>)| {
        println!(
            "{label:<44} receipt p50 {:6.1} p99 {:6.1} | final p50 {:6.1} p99 {:6.1} p99.9 {:6.1} ms",
            pct(rec.clone(), 0.5),
            pct(rec, 0.99),
            pct(fin.clone(), 0.5),
            pct(fin.clone(), 0.99),
            pct(fin, 0.999)
        )
    };
    println!("Modeled latency (simulation; 4 notaries; submit to receipt and to decision). 20 seeds each.");
    for interval in [10u64, 20, 50] {
        row(
            &format!("batch {interval} ms, block 200 ms, RTT 2 ms"),
            latencies(
                Config {
                    batch_interval_ns: interval * MS,
                    ..Config::default()
                },
                20,
            ),
        );
    }
    for (target, one_way) in [(200u64, 1u64), (200, 25), (500, 1), (500, 25)] {
        let cfg = Config {
            block_target_ns: target * MS,
            one_way_ns: one_way * MS,
            receipt_timeout_ns: (150 + 4 * one_way) * MS,
            ..Config::default()
        };
        row(
            &format!("batch 20 ms, block {target} ms, RTT {} ms", 2 * one_way),
            latencies(cfg, 20),
        );
    }
    for timeout in [300u64, 500, 3_000] {
        let faults = Faults {
            notary_down: vec![(1, 0, u64::MAX)],
            ..Faults::default()
        };
        let cfg = Config {
            propose_timeout_ns: timeout * MS,
            faults,
            finality_timeout_ns: (timeout + 2_000) * MS,
            ..Config::default()
        };
        row(
            &format!("one notary offline, propose timeout {timeout} ms"),
            latencies(cfg, 20),
        );
    }
}
