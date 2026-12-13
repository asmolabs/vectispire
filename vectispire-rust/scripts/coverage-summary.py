#!/usr/bin/env python3
"""The coverage per crate, as a Markdown table, from `cargo llvm-cov report --json --summary-only`.

    scripts/coverage-summary.py coverage/summary.json

The `coverage` job of .github/workflows/rust.yml writes its output into the job's summary; run by hand, it
prints the same table. **It judges nothing**: no threshold, exit 0 whatever the figures — only a report it
cannot read fails it (2), since a missing table would otherwise pass for a measurement. Lines and functions
are counted per crate from the files under `crates/<crate>/`; a file outside them (none today) is "other".
"""

import json
import re
import sys

CRATE = re.compile(r"(?:^|/)crates/([^/]+)/")


def main(path):
    try:
        with open(path, encoding="utf-8") as report:
            files = json.load(report)["data"][0]["files"]
    except (OSError, ValueError, KeyError, IndexError) as error:
        print(f"coverage-summary.py: {path} is not a cargo llvm-cov JSON summary: {error}", file=sys.stderr)
        return 2
    crates = {}
    for entry in files:
        match = CRATE.search(entry["filename"])
        name = match.group(1) if match else "other"
        totals = crates.setdefault(name, {"lines": [0, 0], "functions": [0, 0]})
        for kind in totals:
            totals[kind][0] += entry["summary"][kind]["covered"]
            totals[kind][1] += entry["summary"][kind]["count"]
    if not crates:
        print(f"coverage-summary.py: {path} measured no file", file=sys.stderr)
        return 2

    def percent(covered, count):
        return f"{100 * covered / count:.1f} %" if count else "—"

    print("| Crate | Lines | Covered | Lines % | Functions % |")
    print("|---|---:|---:|---:|---:|")
    total = {"lines": [0, 0], "functions": [0, 0]}
    for name in sorted(crates):
        lines, functions = crates[name]["lines"], crates[name]["functions"]
        for kind in total:
            total[kind][0] += crates[name][kind][0]
            total[kind][1] += crates[name][kind][1]
        print(f"| `{name}` | {lines[1]} | {lines[0]} | {percent(*lines)} | {percent(*functions)} |")
    lines, functions = total["lines"], total["functions"]
    print(f"| **all** | {lines[1]} | {lines[0]} | **{percent(*lines)}** | {percent(*functions)} |")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
