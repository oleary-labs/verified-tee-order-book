#!/usr/bin/env python3
"""Fail if any criterion benchmark regressed beyond a noise threshold.

Run after `cargo bench -- --save-baseline base` on the base commit and
`cargo bench -- --baseline base` on the head commit, on the same machine.
Criterion writes each comparison to target/criterion/**/change/estimates.json.

A benchmark counts as regressed only if the *lower* bound of the 95%
confidence interval of its mean change exceeds the threshold, so ordinary
run-to-run noise on shared CI runners does not fail the build.
"""

import json
import pathlib
import sys

threshold = float(sys.argv[1]) if len(sys.argv) > 1 else 0.10
root = pathlib.Path("target/criterion")
rows, regressed = [], []
for path in sorted(root.glob("**/change/estimates.json")):
    mean = json.loads(path.read_text())["mean"]
    name = str(path.parent.parent.relative_to(root))
    lo, point = mean["confidence_interval"]["lower_bound"], mean["point_estimate"]
    rows.append(f"{name:50s} {point:+8.2%}  (95% CI lower bound {lo:+.2%})")
    if lo > threshold:
        regressed.append(name)

print("\n".join(rows) or "no comparisons found")
if regressed:
    print(f"\nregressed beyond {threshold:.0%}: {', '.join(regressed)}")
    sys.exit(1)
