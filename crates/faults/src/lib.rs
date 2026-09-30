//! Fault injection (implementation plan, chunk 0).
//!
//! Code under test names its fault points (`"snapshot.write"`,
//! `"net.send"`) and asks an [`Injector`] at each one whether to fail. A
//! [`FaultPlan`] decides, per point, when to fire (the nth hit, every nth
//! hit, or with a probability) and what to do (crash, delay, drop, corrupt).
//! Probabilistic triggers draw from a seeded `detrand::Rng`, so a plan fires
//! at exactly the same hits every time it runs over the same sequence of
//! hits. In deterministic simulation that makes every failure reproducible
//! from its seed.
//!
//! A plan can be given in code or parsed from a string, for example in the
//! `VTOB_FAULTS` environment variable of a process under a kill test:
//!
//! ```text
//! seed=7;mode=abort;snapshot.write:nth=3:crash;net.send:ppm=1000:drop;disk.write:every=100:delay_us=500
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use detrand::Rng;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// Only the nth hit (1-based).
    Nth(u64),
    /// Every nth hit.
    Every(u64),
    /// Each hit independently, with probability ppm / 1,000,000.
    Ppm(u32),
    Always,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Crash,
    Delay(Duration),
    /// Silently lose the operation (writes report success).
    Drop,
    /// Flip one bit of the data.
    Corrupt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub point: String,
    pub trigger: Trigger,
    pub action: Action,
}

/// How a `Crash` action ends the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CrashMode {
    /// Panic with a [`Crashed`] payload. In-process tests catch it.
    #[default]
    Panic,
    /// `std::process::abort()`: no unwinding, no destructors, no flushing.
    Abort,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultPlan {
    pub seed: u64,
    pub crash_mode: CrashMode,
    pub rules: Vec<Rule>,
}

impl FaultPlan {
    pub fn rule(mut self, point: &str, trigger: Trigger, action: Action) -> Self {
        self.rules.push(Rule {
            point: point.to_owned(),
            trigger,
            action,
        });
        self
    }

    /// Reads a plan from `VTOB_FAULTS`, or an empty plan if it is unset.
    pub fn from_env() -> Result<FaultPlan, String> {
        match std::env::var("VTOB_FAULTS") {
            Ok(s) => s.parse(),
            Err(_) => Ok(FaultPlan::default()),
        }
    }
}

impl FromStr for FaultPlan {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut plan = FaultPlan::default();
        for part in s.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            if let Some(v) = part.strip_prefix("seed=") {
                plan.seed = v.parse().map_err(|e| format!("seed {v:?}: {e}"))?;
                continue;
            }
            if let Some(v) = part.strip_prefix("mode=") {
                plan.crash_mode = match v {
                    "panic" => CrashMode::Panic,
                    "abort" => CrashMode::Abort,
                    _ => return Err(format!("mode {v:?}: expected panic or abort")),
                };
                continue;
            }
            let fields: Vec<&str> = part.split(':').collect();
            let [point, trigger, action] = fields[..] else {
                return Err(format!("rule {part:?}: expected point:trigger:action"));
            };
            let num = |v: &str| v.parse::<u64>().map_err(|e| format!("rule {part:?}: {e}"));
            let trigger = match trigger.split_once('=') {
                Some(("nth", v)) => Trigger::Nth(num(v)?),
                Some(("every", v)) => Trigger::Every(num(v)?.max(1)),
                Some(("ppm", v)) => Trigger::Ppm(num(v)?.min(1_000_000) as u32),
                None if trigger == "always" => Trigger::Always,
                _ => {
                    return Err(format!(
                        "rule {part:?}: trigger must be nth=N, every=N, ppm=N or always"
                    ));
                }
            };
            let action = match action.split_once('=') {
                Some(("delay_us", v)) => Action::Delay(Duration::from_micros(num(v)?)),
                None if action == "crash" => Action::Crash,
                None if action == "drop" => Action::Drop,
                None if action == "corrupt" => Action::Corrupt,
                _ => {
                    return Err(format!(
                        "rule {part:?}: action must be crash, drop, corrupt or delay_us=N"
                    ));
                }
            };
            plan.rules.push(Rule {
                point: point.to_owned(),
                trigger,
                action,
            });
        }
        Ok(plan)
    }
}

/// Panic payload for [`CrashMode::Panic`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crashed(pub String);

impl fmt::Display for Crashed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "injected crash at {}", self.0)
    }
}

/// A fault that fired: which point, on which hit, and what it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fired {
    pub point: String,
    pub hit: u64,
    pub action: Action,
}

#[derive(Debug)]
struct State {
    hits: BTreeMap<String, u64>,
    rng: Rng,
    fired: Vec<Fired>,
}

/// Evaluates a plan. Shared across threads by reference or `Arc`.
#[derive(Debug)]
pub struct Injector {
    plan: FaultPlan,
    state: Mutex<State>,
}

impl Injector {
    pub fn new(plan: FaultPlan) -> Self {
        let rng = Rng::new(plan.seed);
        Injector {
            plan,
            state: Mutex::new(State {
                hits: BTreeMap::new(),
                rng,
                fired: Vec::new(),
            }),
        }
    }

    /// An injector that never fires.
    pub fn disabled() -> Self {
        Self::new(FaultPlan::default())
    }

    pub fn is_enabled(&self) -> bool {
        !self.plan.rules.is_empty()
    }

    /// Records a hit at `point` and returns the action to take, if any. The
    /// first matching rule that triggers wins.
    pub fn hit(&self, point: &str) -> Option<Action> {
        if !self.is_enabled() {
            return None;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let n = {
            let n = st.hits.entry(point.to_owned()).or_insert(0);
            *n += 1;
            *n
        };
        for rule in self.plan.rules.iter().filter(|r| r.point == point) {
            let fire = match rule.trigger {
                Trigger::Nth(k) => n == k,
                Trigger::Every(k) => n % k == 0,
                Trigger::Ppm(p) => st.rng.chance_ppm(p),
                Trigger::Always => true,
            };
            if fire {
                st.fired.push(Fired {
                    point: point.to_owned(),
                    hit: n,
                    action: rule.action,
                });
                return Some(rule.action);
            }
        }
        None
    }

    /// Everything that has fired so far, in order.
    pub fn fired(&self) -> Vec<Fired> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).fired.clone()
    }

    /// A value from the plan's RNG, for choosing which bit to corrupt.
    fn draw_below(&self, n: u64) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).rng.below(n)
    }

    /// A crash point: ends the process (or panics) if a `Crash` rule fires.
    /// Other actions are ignored here, except `Delay`, which sleeps.
    pub fn crash_point(&self, point: &str) {
        match self.hit(point) {
            Some(Action::Crash) => self.crash(point),
            Some(Action::Delay(d)) => std::thread::sleep(d),
            _ => {}
        }
    }

    fn crash(&self, point: &str) -> ! {
        match self.plan.crash_mode {
            CrashMode::Panic => std::panic::panic_any(Crashed(point.to_owned())),
            CrashMode::Abort => std::process::abort(),
        }
    }

    /// Flips one bit of `buf`, chosen by the plan's RNG.
    fn corrupt(&self, buf: &mut [u8]) {
        if !buf.is_empty() {
            let bit = self.draw_below(buf.len() as u64 * 8);
            buf[(bit / 8) as usize] ^= 1 << (bit % 8);
        }
    }
}

/// A writer whose writes pass through fault point `point`.
pub struct FaultyWriter<'a, W> {
    inner: W,
    injector: &'a Injector,
    point: String,
}

impl<'a, W: Write> FaultyWriter<'a, W> {
    pub fn new(inner: W, injector: &'a Injector, point: &str) -> Self {
        FaultyWriter {
            inner,
            injector,
            point: point.to_owned(),
        }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for FaultyWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.injector.hit(&self.point) {
            None => self.inner.write(buf),
            Some(Action::Crash) => self.injector.crash(&self.point),
            Some(Action::Delay(d)) => {
                std::thread::sleep(d);
                self.inner.write(buf)
            }
            Some(Action::Drop) => Ok(buf.len()),
            Some(Action::Corrupt) => {
                let mut copy = buf.to_vec();
                self.injector.corrupt(&mut copy);
                self.inner.write_all(&copy)?;
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A reader whose reads pass through fault point `point`. `Drop` surfaces as
/// a connection-reset error.
pub struct FaultyReader<'a, R> {
    inner: R,
    injector: &'a Injector,
    point: String,
}

impl<'a, R: Read> FaultyReader<'a, R> {
    pub fn new(inner: R, injector: &'a Injector, point: &str) -> Self {
        FaultyReader {
            inner,
            injector,
            point: point.to_owned(),
        }
    }
}

impl<R: Read> Read for FaultyReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.injector.hit(&self.point) {
            None => self.inner.read(buf),
            Some(Action::Crash) => self.injector.crash(&self.point),
            Some(Action::Delay(d)) => {
                std::thread::sleep(d);
                self.inner.read(buf)
            }
            Some(Action::Drop) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("injected drop at {}", self.point),
            )),
            Some(Action::Corrupt) => {
                let n = self.inner.read(buf)?;
                self.injector.corrupt(&mut buf[..n]);
                Ok(n)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nth_and_every_fire_on_exact_hits() {
        let inj = Injector::new(FaultPlan::default().rule("a", Trigger::Nth(3), Action::Drop).rule(
            "b",
            Trigger::Every(4),
            Action::Corrupt,
        ));
        let a: Vec<bool> = (0..6).map(|_| inj.hit("a").is_some()).collect();
        assert_eq!(a, [false, false, true, false, false, false]);
        let b: Vec<u64> = (1..=12).filter(|_| inj.hit("b").is_some()).collect();
        assert_eq!(b.len(), 3);
        let hits: Vec<u64> = inj.fired().iter().filter(|f| f.point == "b").map(|f| f.hit).collect();
        assert_eq!(hits, [4, 8, 12]);
        assert_eq!(inj.hit("unlisted"), None);
    }

    #[test]
    fn same_seed_same_firings() {
        let plan = || {
            FaultPlan {
                seed: 5,
                ..Default::default()
            }
            .rule("p", Trigger::Ppm(100_000), Action::Drop)
        };
        let run = |plan: FaultPlan| {
            let inj = Injector::new(plan);
            (0..10_000).filter(|_| inj.hit("p").is_some()).count();
            inj.fired().into_iter().map(|f| f.hit).collect::<Vec<_>>()
        };
        let (a, b) = (run(plan()), run(plan()));
        assert_eq!(a, b);
        assert!((800..1200).contains(&a.len()), "{} firings", a.len());
        let c = run(FaultPlan { seed: 6, ..plan() });
        assert_ne!(a, c);
    }

    #[test]
    fn corrupt_write_flips_exactly_one_bit() {
        let inj = Injector::new(FaultPlan::default().rule("w", Trigger::Nth(2), Action::Corrupt));
        let mut w = FaultyWriter::new(Vec::new(), &inj, "w");
        let data = [0xAAu8; 64];
        w.write_all(&data).unwrap();
        w.write_all(&data).unwrap();
        let out = w.into_inner();
        assert_eq!(&out[..64], &data);
        let flipped: u32 = out[64..].iter().zip(&data).map(|(a, b)| (a ^ b).count_ones()).sum();
        assert_eq!(flipped, 1);
    }

    #[test]
    fn dropped_write_reports_success_but_loses_data() {
        let inj = Injector::new(FaultPlan::default().rule("w", Trigger::Always, Action::Drop));
        let mut w = FaultyWriter::new(Vec::new(), &inj, "w");
        assert_eq!(w.write(b"hello").unwrap(), 5);
        assert!(w.into_inner().is_empty());
    }

    #[test]
    fn dropped_read_is_an_error() {
        let inj = Injector::new(FaultPlan::default().rule("r", Trigger::Nth(1), Action::Drop));
        let mut r = FaultyReader::new(&b"abc"[..], &inj, "r");
        let mut buf = [0u8; 3];
        assert_eq!(r.read(&mut buf).unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(r.read(&mut buf).unwrap(), 3);
    }

    #[test]
    fn crash_point_panics_with_payload_on_the_nth_hit() {
        let inj = Injector::new(FaultPlan::default().rule("apply.mid", Trigger::Nth(2), Action::Crash));
        inj.crash_point("apply.mid");
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inj.crash_point("apply.mid"))).unwrap_err();
        assert_eq!(err.downcast_ref::<Crashed>(), Some(&Crashed("apply.mid".into())));
    }

    #[test]
    fn parses_plan_strings() {
        let plan: FaultPlan =
            "seed=7; mode=abort; snapshot.write:nth=3:crash; net.send:ppm=1000:drop; disk:every=100:delay_us=500; x:always:corrupt"
                .parse()
                .unwrap();
        assert_eq!(plan.seed, 7);
        assert_eq!(plan.crash_mode, CrashMode::Abort);
        assert_eq!(
            plan.rules,
            vec![
                Rule {
                    point: "snapshot.write".into(),
                    trigger: Trigger::Nth(3),
                    action: Action::Crash
                },
                Rule {
                    point: "net.send".into(),
                    trigger: Trigger::Ppm(1000),
                    action: Action::Drop
                },
                Rule {
                    point: "disk".into(),
                    trigger: Trigger::Every(100),
                    action: Action::Delay(Duration::from_micros(500))
                },
                Rule {
                    point: "x".into(),
                    trigger: Trigger::Always,
                    action: Action::Corrupt
                },
            ]
        );
        assert!("p:sometimes:crash".parse::<FaultPlan>().is_err());
        assert!("p:nth=1".parse::<FaultPlan>().is_err());
        assert!(Injector::disabled().hit("anything").is_none());
    }
}
