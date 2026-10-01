//! Chunk 0 gates for the load generator. These are timing tests: they run
//! one at a time, and CI runs them in release mode.

use std::sync::{Arc, Mutex};

use loadgen::{MockConfig, MockObserved, MockTarget, NullTarget, RunOptions, Schedule, Stall, run};

static SERIAL: Mutex<()> = Mutex::new(());

const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

fn gate_secs() -> u64 {
    std::env::var("LOADGEN_GATE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5)
}

/// Gate: reproduces a target arrival rate within 1%. The plan asks for 10
/// minutes; CI runs `LOADGEN_GATE_SECS` (default 5), and the full run is
/// `LOADGEN_GATE_SECS=600 cargo test --release -p loadgen --test gates`.
#[test]
fn reproduces_target_rate_within_one_percent() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let schedule = Schedule::constant(20_000, gate_secs() * SEC);
    let report = run(&schedule, NullTarget::new, RunOptions::default());
    println!("{report}");
    assert_eq!(report.completed, schedule.len());
    assert!(
        report.rate_error().abs() < 0.01,
        "rate error {:+.3}%",
        100.0 * report.rate_error()
    );
    // Sends stay on schedule, not merely on average. Shared CI VMs
    // deschedule spinning threads for ~10 ms at a time, so the default bound
    // is loose; dedicated benchmark machines should set
    // LOADGEN_MAX_P99_LAG_NS=1000000.
    let max_p99: u64 = std::env::var("LOADGEN_MAX_P99_LAG_NS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(50 * MS);
    let p50_lag = report.send_lag.value_at_quantile(0.5);
    let p99_lag = report.send_lag.value_at_quantile(0.99);
    assert!(
        p50_lag < 100_000,
        "p50 send lag {p50_lag} ns: the generator itself is falling behind"
    );
    assert!(p99_lag < max_p99, "p99 send lag {p99_lag} ns (limit {max_p99})");
}

/// Gate: latencies are recorded correctly under a deliberate stall.
///
/// 5k requests/s (one every `g` = 200 us) for 4 s against a FIFO server
/// that stalls at t = 2 s. The check uses what the server actually did:
/// its stall lasted `d` (configured as 1 s, but sleeps overshoot on loaded
/// machines), and it then drained the backlog at `s` per request (about
/// 20 us of work plus overhead, measured by the server while hot). The
/// i-th request queued behind the stall waits about
/// `d - i * (g - s)`, which predicts:
///
/// - p99 (i = 1% of requests) and p90 (i = 10%)
/// - the number of requests waiting over 0.5 s: (d - 0.5 s) / (g - s)
///
/// A closed-loop generator would record one slow request instead.
#[test]
fn stall_is_not_hidden_by_coordinated_omission() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let schedule = Schedule::constant(5_000, 4 * SEC);
    let cfg = MockConfig {
        service_ns: 20_000,
        stalls: vec![Stall {
            at_ns: 2 * SEC,
            len_ns: SEC,
        }],
    };
    let observed = Arc::new(MockObserved::default());
    let obs = observed.clone();
    let report = run(
        &schedule,
        |ctx| MockTarget::spawn_observed(cfg, ctx, obs),
        RunOptions::default(),
    );
    println!("{report}");
    assert_eq!(report.completed, schedule.len());

    let stalls = observed.stalls.lock().unwrap().clone();
    assert_eq!(stalls.len(), 1, "the stall should take effect exactly once");
    let d = (stalls[0].1 - stalls[0].0) as f64;
    assert!((SEC as f64..1.5 * SEC as f64).contains(&d), "stall lasted {d} ns");
    let p50 = report.latency.value_at_quantile(0.5);
    assert!(p50 < 2 * MS, "p50 {p50} ns: requests outside the stall should be fast");
    let (drained, drain_ns) = observed.drain.lock().unwrap().expect("the backlog should drain");
    let s = drain_ns as f64 / drained as f64;
    let g = 200_000.0;
    let n = schedule.len() as f64;
    println!("observed stall {:.1} ms, service {:.1} us", d / 1e6, s / 1e3);

    let within = |got: u64, want: f64, tol: f64, what: &str| {
        let err = (got as f64 - want).abs() / want;
        assert!(
            err < tol,
            "{what}: got {got}, model {want:.0} ({:+.1}%)",
            100.0 * (got as f64 / want - 1.0)
        );
    };
    within(
        report.latency.value_at_quantile(0.99),
        d - 0.01 * n * (g - s),
        0.03,
        "p99",
    );
    within(
        report.latency.value_at_quantile(0.90),
        d - 0.10 * n * (g - s),
        0.05,
        "p90",
    );
    let over_half_second = report.latency.count_between(500 * MS, u64::MAX);
    within(
        over_half_second,
        (d - 0.5 * SEC as f64) / (g - s),
        0.05,
        "requests over 0.5 s",
    );
}

#[test]
fn schedule_from_times_scales_and_orders() {
    let s = Schedule::from_times([0, 10, 20, 40], 2);
    assert_eq!(s.len(), 4);
    assert_eq!(s.span_ns(), 20);
    let c = Schedule::constant(1_000, SEC);
    assert_eq!(c.len(), 1_000);
    assert!((c.nominal_rate() - 1_000.0).abs() < 1e-6);
}
