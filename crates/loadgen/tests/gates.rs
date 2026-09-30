//! Chunk 0 gates for the load generator. These are timing tests: they run
//! one at a time, and CI runs them in release mode.

use std::sync::Mutex;

use loadgen::{MockConfig, MockTarget, NullTarget, RunOptions, Schedule, Stall, run};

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
    // Sends stay on schedule, not merely on average.
    let p99_lag = report.send_lag.value_at_quantile(0.99);
    assert!(p99_lag < MS, "p99 send lag {p99_lag} ns");
}

/// Gate: latencies are recorded correctly under a deliberate stall.
///
/// 5k requests/s (one every 200 us) for 4 s against a server with service
/// time `s` of about 20 us, which stalls for 1 s at t = 2 s. The i-th request
/// queued behind the stall arrives at 2 s + i * 200 us and completes at
/// 3 s + i * s, so its latency is 1 s - i * (200 us - s). For s between
/// 20 and 50 us that gives:
///
/// - p99 (i = 200): 0.960 to 0.970 s
/// - p90 (i = 2000): 0.640 to 0.700 s
/// - requests over 0.5 s: 0.5 s / (200 us - s) = 2,778 to 3,333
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
    let report = run(&schedule, |ctx| MockTarget::spawn(cfg, ctx), RunOptions::default());
    println!("{report}");
    assert_eq!(report.completed, schedule.len());

    let q = |p: f64| report.latency.value_at_quantile(p);
    assert!(
        q(0.5) < 2 * MS,
        "p50 {} ns: requests outside the stall should be fast",
        q(0.5)
    );
    assert!((940 * MS..1_010 * MS).contains(&q(0.99)), "p99 {} ns", q(0.99));
    assert!((620 * MS..720 * MS).contains(&q(0.90)), "p90 {} ns", q(0.90));
    let over_half_second = report.latency.count_between(500 * MS, u64::MAX);
    assert!(
        (2_700..3_400).contains(&over_half_second),
        "{over_half_second} requests over 0.5 s"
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
