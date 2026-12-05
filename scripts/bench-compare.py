#!/usr/bin/env python3
"""Fail if any criterion benchmark got more than THRESHOLD slower.

Run after `cargo bench -- --save-baseline main` on the base commit and
`cargo bench -- --baseline main` on the PR. Reads criterion's change
estimates and fails only when the whole confidence interval is above the
threshold, so noise alone doesn't fail a build.
"""
import json
import pathlib
import sys

THRESHOLD = float(sys.argv[1]) if len(sys.argv) > 1 else 0.10
root = pathlib.Path("target/criterion")
worse = []
rows = []
for est in sorted(root.glob("**/change/estimates.json")):
    name = str(est.parent.parent.relative_to(root))
    mean = json.loads(est.read_text())["mean"]
    point = mean["point_estimate"]
    low = mean["confidence_interval"]["lower_bound"]
    rows.append(f"{name:45s} {point:+7.1%}  (CI low {low:+.1%})")
    if low > THRESHOLD:
        worse.append(name)
print("\n".join(rows) or "no comparisons found")
if not rows:
    sys.exit("no benchmark comparisons were produced")
if worse:
    sys.exit(f"slower than main by more than {THRESHOLD:.0%}: {', '.join(worse)}")
print(f"all benchmarks within {THRESHOLD:.0%} of main")
