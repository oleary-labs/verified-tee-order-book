//! Open-loop load generation (implementation plan, chunk 0).
//!
//! Requests are sent at their scheduled times regardless of how the system
//! under test is responding, and latency is measured from the *intended*
//! send time. A closed-loop generator that waits for each response before
//! sending the next hides stalls: it simply stops sending, so the slow
//! period contributes one bad sample instead of thousands. That error is
//! known as coordinated omission.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use stagetrace::{Clock, MonotonicClock, new_histogram, summarize};

/// Intended send times, in nanoseconds from the start of the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    intended_ns: Vec<u64>,
}

impl Schedule {
    /// Evenly spaced requests at `rate_per_sec` for `duration_ns`.
    pub fn constant(rate_per_sec: u64, duration_ns: u64) -> Self {
        assert!(rate_per_sec > 0);
        let n = (duration_ns as u128 * rate_per_sec as u128 / 1_000_000_000) as u64;
        let intended_ns = (0..n)
            .map(|i| (i as u128 * 1_000_000_000 / rate_per_sec as u128) as u64)
            .collect();
        Schedule { intended_ns }
    }

    /// Arrival times from a workload, sped up by `speedup` (1 = real time).
    pub fn from_times(times: impl IntoIterator<Item = u64>, speedup: u64) -> Self {
        assert!(speedup > 0);
        let intended_ns: Vec<u64> = times.into_iter().map(|t| t / speedup).collect();
        assert!(
            intended_ns.windows(2).all(|w| w[0] <= w[1]),
            "arrival times must be non-decreasing"
        );
        Schedule { intended_ns }
    }

    pub fn len(&self) -> usize {
        self.intended_ns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.intended_ns.is_empty()
    }

    pub fn span_ns(&self) -> u64 {
        match (self.intended_ns.first(), self.intended_ns.last()) {
            (Some(a), Some(b)) => b - a,
            _ => 0,
        }
    }

    /// Requests per second implied by the schedule.
    pub fn nominal_rate(&self) -> f64 {
        rate(self.len(), self.span_ns())
    }
}

fn rate(n: usize, span_ns: u64) -> f64 {
    if n < 2 || span_ns == 0 {
        0.0
    } else {
        (n - 1) as f64 * 1e9 / span_ns as f64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Index into the schedule.
    pub id: u64,
    /// Absolute intended send time on the run's clock.
    pub intended_ns: u64,
    /// Absolute actual send time on the run's clock.
    pub sent_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub id: u64,
    /// Absolute completion time on the run's clock.
    pub done_ns: u64,
}

/// What a target is given when a run starts.
#[derive(Clone, Debug)]
pub struct RunContext {
    pub clock: MonotonicClock,
    /// Absolute time of schedule offset zero.
    pub start_ns: u64,
    pub done: Sender<Completion>,
}

/// The system under test. `submit` must hand the request off without waiting
/// for it to be processed, or the generator stops being open-loop.
pub trait Target {
    fn submit(&mut self, req: Request);
}

#[derive(Clone, Copy, Debug)]
pub struct RunOptions {
    /// How long to wait for outstanding completions after the last send.
    pub drain_timeout: Duration,
    /// Delay between setup and the first scheduled send.
    pub lead_in: Duration,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions {
            drain_timeout: Duration::from_secs(30),
            lead_in: Duration::from_millis(5),
        }
    }
}

pub struct Report {
    pub scheduled: usize,
    pub sent: usize,
    pub completed: usize,
    pub nominal_rate: f64,
    /// Sends per second between the intended first send and the last actual send.
    pub achieved_rate: f64,
    /// Actual send time minus intended send time.
    pub send_lag: Histogram<u64>,
    /// Completion minus *intended* send time. This is the latency to report.
    pub latency: Histogram<u64>,
    /// Completion minus *actual* send time. Understates latency whenever the
    /// generator falls behind; kept for comparison.
    pub service: Histogram<u64>,
}

impl Report {
    pub fn rate_error(&self) -> f64 {
        if self.nominal_rate == 0.0 {
            0.0
        } else {
            self.achieved_rate / self.nominal_rate - 1.0
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "requests  scheduled={} sent={} completed={}",
            self.scheduled, self.sent, self.completed
        )?;
        writeln!(
            f,
            "rate      nominal={:.1}/s achieved={:.1}/s error={:+.3}%",
            self.nominal_rate,
            self.achieved_rate,
            100.0 * self.rate_error()
        )?;
        writeln!(f, "send lag  {}", summarize(&self.send_lag))?;
        writeln!(f, "latency   {}", summarize(&self.latency))?;
        write!(f, "service   {}", summarize(&self.service))
    }
}

/// Runs `schedule` against the target built by `make_target`.
pub fn run<T, F>(schedule: &Schedule, make_target: F, opts: RunOptions) -> Report
where
    T: Target,
    F: FnOnce(RunContext) -> T,
{
    let clock = MonotonicClock::new();
    let (done_tx, done_rx) = mpsc::channel();
    let start_ns = clock.now_ns() + opts.lead_in.as_nanos() as u64;
    let mut target = make_target(RunContext {
        clock,
        start_ns,
        done: done_tx,
    });

    let mut sent_ns = Vec::with_capacity(schedule.len());
    let mut send_lag = new_histogram();
    for (id, &offset) in schedule.intended_ns.iter().enumerate() {
        let intended_ns = start_ns + offset;
        wait_until(&clock, intended_ns);
        let now = clock.now_ns();
        target.submit(Request {
            id: id as u64,
            intended_ns,
            sent_ns: now,
        });
        sent_ns.push(now);
        send_lag.saturating_record(now - intended_ns + 1);
    }
    drop(target);

    let completions = collect(&done_rx, schedule.len(), opts.drain_timeout);
    let mut latency = new_histogram();
    let mut service = new_histogram();
    for c in &completions {
        let i = c.id as usize;
        latency.saturating_record(c.done_ns.saturating_sub(start_ns + schedule.intended_ns[i]).max(1));
        service.saturating_record(c.done_ns.saturating_sub(sent_ns[i]).max(1));
    }
    // Measured from the intended first send, so a late start can't inflate the rate.
    let span = match (schedule.intended_ns.first(), sent_ns.last()) {
        (Some(&first), Some(&last)) => last.saturating_sub(start_ns + first),
        _ => 0,
    };
    Report {
        scheduled: schedule.len(),
        sent: sent_ns.len(),
        completed: completions.len(),
        nominal_rate: schedule.nominal_rate(),
        achieved_rate: rate(sent_ns.len(), span),
        send_lag,
        latency,
        service,
    }
}

fn collect(rx: &Receiver<Completion>, expected: usize, timeout: Duration) -> Vec<Completion> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::with_capacity(expected);
    while out.len() < expected {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(c) => out.push(c),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    out
}

/// Waits until `clock` reaches `t_ns`: sleeps while far away, then spins for
/// the last few milliseconds. Sleep alone overshoots by tens of microseconds
/// to over a millisecond.
pub fn wait_until(clock: &impl Clock, t_ns: u64) {
    loop {
        let now = clock.now_ns();
        if now >= t_ns {
            return;
        }
        let remaining = t_ns - now;
        if remaining > 5_000_000 {
            thread::sleep(Duration::from_nanos(remaining - 3_000_000));
        } else {
            std::hint::spin_loop();
        }
    }
}

/// Completes every request the moment it is submitted. Measures the
/// generator itself.
pub struct NullTarget {
    done: Sender<Completion>,
}

impl NullTarget {
    pub fn new(ctx: RunContext) -> Self {
        NullTarget { done: ctx.done }
    }
}

impl Target for NullTarget {
    fn submit(&mut self, req: Request) {
        let _ = self.done.send(Completion {
            id: req.id,
            done_ns: req.sent_ns,
        });
    }
}

/// A pause in service, relative to the start of the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stall {
    pub at_ns: u64,
    pub len_ns: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MockConfig {
    /// Busy time per request.
    pub service_ns: u64,
    pub stalls: Vec<Stall>,
}

/// What a mock target actually did, as opposed to what it was configured to
/// do. Sleeps overshoot on loaded machines, so tests should check the load
/// generator against this ground truth.
#[derive(Debug, Default)]
pub struct MockObserved {
    /// For each stall that took effect: (configured start, actual resume),
    /// both relative to the start of the run.
    pub stalls: Mutex<Vec<(u64, u64)>>,
    /// After a stall: requests served until the queue first emptied, and the
    /// time that took. Their ratio is the service time while the server is hot.
    pub drain: Mutex<Option<(u64, u64)>>,
}

/// A single FIFO server on its own thread, with a fixed service time and
/// optional stalls. Requests queue while it is busy or stalled.
pub struct MockTarget {
    tx: Option<Sender<Request>>,
    submitted: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl MockTarget {
    pub fn spawn(cfg: MockConfig, ctx: RunContext) -> Self {
        Self::spawn_observed(cfg, ctx, Arc::default())
    }

    pub fn spawn_observed(cfg: MockConfig, ctx: RunContext, observed: Arc<MockObserved>) -> Self {
        let (tx, rx) = mpsc::channel::<Request>();
        let submitted = Arc::new(AtomicU64::new(0));
        let queued = submitted.clone();
        let handle = thread::spawn(move || {
            let clock = ctx.clock;
            let mut served = 0u64;
            // While draining the backlog after a stall: (resumed at, served at resume).
            let mut draining: Option<(u64, u64)> = None;
            while let Ok(req) = rx.recv() {
                let now = clock.now_ns();
                for s in &cfg.stalls {
                    let (from, to) = (ctx.start_ns + s.at_ns, ctx.start_ns + s.at_ns + s.len_ns);
                    if (from..to).contains(&now) {
                        wait_until(&clock, to);
                        let resumed = clock.now_ns();
                        let mut stalls = observed.stalls.lock().unwrap_or_else(|e| e.into_inner());
                        stalls.push((s.at_ns, resumed - ctx.start_ns));
                        draining = Some((resumed, served));
                    }
                }
                let busy_until = clock.now_ns() + cfg.service_ns;
                while clock.now_ns() < busy_until {
                    std::hint::spin_loop();
                }
                let _ = ctx.done.send(Completion {
                    id: req.id,
                    done_ns: clock.now_ns(),
                });
                served += 1;
                if let Some((resumed, at_resume)) = draining
                    && served == queued.load(Ordering::Acquire)
                {
                    let drain = (served - at_resume, clock.now_ns() - resumed);
                    *observed.drain.lock().unwrap_or_else(|e| e.into_inner()) = Some(drain);
                    draining = None;
                }
            }
        });
        MockTarget {
            tx: Some(tx),
            submitted,
            handle: Some(handle),
        }
    }
}

impl Target for MockTarget {
    fn submit(&mut self, req: Request) {
        if let Some(tx) = &self.tx {
            self.submitted.fetch_add(1, Ordering::Release);
            let _ = tx.send(req);
        }
    }
}

impl Drop for MockTarget {
    fn drop(&mut self) {
        // Close the queue; the server drains what is left and exits.
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
