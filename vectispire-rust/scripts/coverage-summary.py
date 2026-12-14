#!/usr/bin/env python3
"""The coverage per crate, as a Markdown table, from `cargo llvm-cov report --json --summary-only` — and, given the
floors, whether each crate keeps to its own.

    scripts/coverage-summary.py coverage/summary.json
    scripts/coverage-summary.py coverage/summary.json --floors coverage-floors.txt
    scripts/coverage-summary.py --floors coverage-floors.txt --previous <the floors file before the change>

The `coverage` job of .github/workflows/rust.yml writes the table into the job's summary and runs the other two.
Lines and functions are counted per crate from the files under `crates/<crate>/`; a file outside them (none today)
is "other", shown and held to no floor. The rules — a floor per crate, which only rises unless its line says why —
are `coverage_floors.py`'s.

Exit: 0, every floor kept (or none given); 1, a crate below its floor, a crate without one, a floor of a crate not
measured, or a floor lowered or removed without its reason; 2, a report or a floors file it cannot read — a missing
table must never pass for a measurement.
"""

import argparse
import json
import sys

from coverage_floors import FloorsError, below, per_crate, percent, ratchet, read_floors


def lines_of(path):
    with open(path, encoding="utf-8") as text:
        return text.readlines()


def table(crates, floors):
    def shown(covered, count):
        share = percent(covered, count)
        return "—" if share is None else f"{share:.1f} %"

    def floor_of(name):
        return f"{floors[name][0]:.1f} %" if name in floors else "—"

    head = "| Crate | Lines | Covered | Lines % | Functions % |"
    rule = "|---|---:|---:|---:|---:|"
    if floors:
        head, rule = head + " Floor |", rule + "---:|"
    out = [head, rule]
    total = {"lines": [0, 0], "functions": [0, 0]}
    for name in sorted(crates):
        lines, functions = crates[name]["lines"], crates[name]["functions"]
        for kind in total:
            total[kind][0] += crates[name][kind][0]
            total[kind][1] += crates[name][kind][1]
        row = f"| `{name}` | {lines[1]} | {lines[0]} | {shown(*lines)} | {shown(*functions)} |"
        out.append(row + (f" {floor_of(name)} |" if floors else ""))
    lines, functions = total["lines"], total["functions"]
    row = f"| **all** | {lines[1]} | {lines[0]} | **{shown(*lines)}** | {shown(*functions)} |"
    out.append(row + (" |" if floors else ""))
    return "\n".join(out)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("summary", nargs="?", help="cargo llvm-cov's JSON summary")
    parser.add_argument("--floors", help="the floors file: `<crate> <percent> [# comment]` per line")
    parser.add_argument("--previous", help="the floors file before the change: a floor only rises")
    args = parser.parse_args(argv)
    if not args.summary and not (args.floors and args.previous):
        parser.print_usage(sys.stderr)
        return 2

    problems = []
    floors = {}
    try:
        if args.floors:
            current = lines_of(args.floors)
            floors, _ = read_floors(current)
            if args.previous:
                problems += ratchet(current, lines_of(args.previous))
    except (OSError, FloorsError) as error:
        print(f"coverage-summary.py: the floors cannot be read: {error}", file=sys.stderr)
        return 2

    if args.summary:
        try:
            with open(args.summary, encoding="utf-8") as report:
                files = json.load(report)["data"][0]["files"]
        except (OSError, ValueError, KeyError, IndexError) as error:
            print(f"coverage-summary.py: {args.summary} is not a cargo llvm-cov JSON summary: {error}", file=sys.stderr)
            return 2
        crates = per_crate(files)
        if not crates:
            print(f"coverage-summary.py: {args.summary} measured no file", file=sys.stderr)
            return 2
        print(table(crates, floors))
        if args.floors:
            problems += below(crates, floors)

    if problems:
        print("\n**Coverage floors not kept:**\n")
        for problem in problems:
            print(f"- {problem}")
        return 1
    if args.floors:
        print(f"\nEvery floor kept ({len(floors)} crates).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
