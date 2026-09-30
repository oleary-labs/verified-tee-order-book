use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use faults::{FaultPlan, FaultyWriter, Injector};
use loadgen::{MockConfig, MockTarget, NullTarget, RunOptions, Schedule, Stall};
use replay::blocks::{BlockRule, LogBlocks};
use replay::stages::{EchoStage, NondeterministicStage};
use replay::{Trace, first_divergence};
use stagetrace::{MonotonicClock, Stage, Tracer};
use workload::log::{LogReader, hex, write_log};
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
    /// Measure the cost of recording one stage-trace event.
    TraceBench {
        #[arg(long, default_value_t = 10_000_000)]
        events: u64,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum StageKind {
    Echo,
    Nondeterministic,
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
        Cmd::Info { log } => {
            let bytes = std::fs::read(&log)?;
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
