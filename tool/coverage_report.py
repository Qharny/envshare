#!/usr/bin/env python3
"""Summarises lcov coverage per package and enforces a minimum.

    python3 tool/coverage_report.py packages/envshare_core/coverage/lcov.info:90 ...

Each argument is <lcov.info>[:<minimum percent>]. Prints a Markdown table
(also appended to $GITHUB_STEP_SUMMARY in CI) and exits non-zero if a
package is below its minimum. Generate lcov.info with:

    dart pub global run coverage:test_with_coverage --out coverage
"""

import os
import sys
from pathlib import Path


def summarise(lcov: Path):
    files, current = {}, None
    for line in lcov.read_text().splitlines():
        if line.startswith("SF:"):
            current = line[3:]
            files[current] = [0, 0]
        elif line.startswith("DA:") and current:
            hits = int(line[3:].split(",")[1])
            files[current][1] += 1
            files[current][0] += hits > 0
    hit = sum(h for h, _ in files.values())
    total = sum(n for _, n in files.values())
    worst = sorted(
        ((h / n if n else 1.0, Path(f).name) for f, (h, n) in files.items()),
    )[:3]
    return hit, total, worst


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    rows, failed = [], []
    for arg in sys.argv[1:]:
        path, _, minimum = arg.partition(":")
        lcov = Path(path)
        package = lcov.parent.parent.name
        hit, total, worst = summarise(lcov)
        pct = 100 * hit / total if total else 0.0
        floor = float(minimum) if minimum else 0.0
        ok = total > 0 and pct >= floor
        if total == 0:
            failed.append(f"{package}: no lines measured in {lcov}")
        elif not ok:
            failed.append(f"{package} {pct:.1f}% < {floor:.0f}%")
        lowest = ", ".join(f"{name} {100 * r:.0f}%" for r, name in worst)
        rows.append(
            f"| {package} | {pct:.1f}% | {hit}/{total} | {floor:.0f}% | "
            f"{'✓' if ok else '✗'} | {lowest} |"
        )
    table = "\n".join(
        [
            "| Package | Lines | Covered | Minimum | | Lowest files |",
            "|---|---|---|---|---|---|",
            *rows,
        ]
    )
    print(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("### Test coverage\n\n" + table + "\n")
    if failed:
        print("\nBelow the minimum: " + "; ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
