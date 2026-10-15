//! The simulation soak: random scenarios through the custody set's state
//! machine, each checked for safety, the announcement chain, liveness within
//! the fault budget and releases to TDs (`kms_node::soak`).
//!
//! `cargo run --release -p kms-node --example soak -- [from] [to]`
//! (seeds `from..to`, default 0..200). A failing seed reproduces exactly.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

fn main() {
    // `-- log SEED`: run one seed and print its log.
    if std::env::args().nth(1).as_deref() == Some("log") {
        let seed: u64 = std::env::args().nth(2).and_then(|a| a.parse().ok()).expect("a seed");
        let cfg = kms_node::soak::scenario(seed);
        let r = kms_node::sim::run(&cfg);
        for l in &r.log {
            println!("{l}");
        }
        println!("{:?}", kms_node::soak::evaluate(&cfg, &r).map(|_| "ok"));
        return;
    }
    let args: Vec<u64> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let (from, to) = match args.as_slice() {
        [a, b, ..] => (*a, *b),
        [b] => (0, *b),
        [] => (0, 200),
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let next = AtomicU64::new(from);
    let totals = Mutex::new(kms_node::soak::Stats::default());
    let failures = Mutex::new(Vec::new());
    let done = AtomicU64::new(0);
    let start = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= to {
                        break;
                    }
                    match kms_node::soak::run(seed) {
                        Ok(st) => {
                            let mut t = totals.lock().unwrap();
                            t.epochs += st.epochs;
                            t.required += st.required;
                            t.ready += st.ready;
                            t.releases_required += st.releases_required;
                            t.releases_ok += st.releases_ok;
                            t.messages += st.messages;
                        }
                        Err(failed) => {
                            let (cfg, why) = *failed;
                            eprintln!(
                                "seed {seed}: FAILED: {why}\n  n {} epochs {} behaviours {:?}\n  crashes {:?}\n  emergencies {:?}",
                                cfg.n, cfg.epochs, cfg.behaviours, cfg.crashes, cfg.emergencies
                            );
                            failures.lock().unwrap().push(seed);
                        }
                    }
                    let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                    if d.is_multiple_of(50) {
                        eprintln!("{d} seeds, {:.0} s", start.elapsed().as_secs_f64());
                    }
                }
            });
        }
    });
    let t = totals.into_inner().unwrap();
    let f = failures.into_inner().unwrap();
    println!(
        "seeds {from}..{to} in {:.0} s on {threads} threads: {} epochs simulated; {} required a key, all {} got one ({} ready in all); {} releases required, {} ok; {} messages; {} failures {:?}",
        start.elapsed().as_secs_f64(),
        t.epochs,
        t.required,
        t.required,
        t.ready,
        t.releases_required,
        t.releases_ok,
        t.messages,
        f.len(),
        f
    );
    if !f.is_empty() {
        std::process::exit(1);
    }
}
