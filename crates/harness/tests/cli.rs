//! End-to-end checks of the `vtob` binary, including a real-process crash
//! injected through `VTOB_FAULTS`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn vtob(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_vtob"));
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().expect("vtob runs")
}

fn tmp(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    dir.join(name)
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn generate_replay_diff_and_flip() {
    let log = tmp("cli.wlog");
    let gen_args = [
        "gen",
        "--profile",
        "adversarial",
        "--seed",
        "3",
        "--duration-secs",
        "2",
        "--rate",
        "2000",
        "-o",
        s(&log),
    ];
    assert!(vtob(&gen_args, &[]).status.success());
    let info = vtob(&["info", s(&log)], &[]);
    assert!(String::from_utf8_lossy(&info.stdout).contains("checksum ok"));

    let (a, b) = (tmp("cli-a.trace"), tmp("cli-b.trace"));
    let replay = |log: &Path, out: &Path, stage: &str| {
        vtob(
            &["replay", s(log), "--stage", stage, "--interval-ms", "50", "-o", s(out)],
            &[],
        )
    };
    // Two separate processes agree.
    assert!(replay(&log, &a, "echo").status.success());
    assert!(replay(&log, &b, "echo").status.success());
    let diff = vtob(&["diff", s(&a), s(&b)], &[]);
    assert!(diff.status.success(), "{}", String::from_utf8_lossy(&diff.stdout));

    // A nondeterministic stage disagrees with itself across processes.
    assert!(replay(&log, &a, "nondeterministic").status.success());
    assert!(replay(&log, &b, "nondeterministic").status.success());
    let diff = vtob(&["diff", s(&a), s(&b)], &[]);
    assert_eq!(diff.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&diff.stdout).contains("same input, outputs differ"));

    // A flipped bit near the end of the log diverges late, not at height 1.
    let len_bits = std::fs::metadata(&log).unwrap().len() * 8;
    let flipped = tmp("cli-flipped.wlog");
    let bit = (len_bits - 32 * 8 - 40).to_string();
    assert!(
        vtob(&["flip", s(&log), "--bit", &bit, "-o", s(&flipped)], &[])
            .status
            .success()
    );
    assert!(replay(&log, &a, "echo").status.success());
    assert_eq!(replay(&flipped, &b, "echo").status.code(), Some(1));
    let out = String::from_utf8_lossy(&vtob(&["diff", s(&a), s(&b)], &[]).stdout).to_string();
    let height: u64 = out
        .split("height ")
        .nth(1)
        .unwrap()
        .split(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(height > 10, "{out}");
}

#[test]
fn injected_crash_kills_a_real_process() {
    let log = tmp("crash.wlog");
    let args = ["gen", "--duration-secs", "1", "--rate", "1000", "-o", s(&log)];
    let out = vtob(&args, &[("VTOB_FAULTS", "mode=abort;log.write:nth=3:crash")]);
    assert!(!out.status.success(), "process should have aborted");
    // The partial log never gained a trailer, so it fails verification.
    let info = vtob(&["info", s(&log)], &[]);
    assert_eq!(info.status.code(), Some(2));

    let out = vtob(&args, &[("VTOB_FAULTS", "log.write:nth=3:corrupt")]);
    assert!(out.status.success());
    let info = vtob(&["info", s(&log)], &[]);
    assert_eq!(info.status.code(), Some(2), "a corrupted write must fail the checksum");
}
