"""The coverage floors: a line-coverage percentage per crate below which rust.yml's `coverage` job fails, and the
rule that keeps them from sliding — **a floor only rises**, unless the line that lowers it says why.

The floors live in `vectispire-rust/coverage-floors.txt`, one crate a line:

    vectispire-kernel  95.5
    vectispire-ui      41.5  # lowered: the checklist screens moved to their own crate (2027-01-04)
    # retired: vectispire-domain  split into vectispire-model and vectispire-rules (2027-01-10)

Why a ratchet and not one global figure: a global percentage lets a well-covered crate pay for a neglected one, and
a fixed threshold set once is either too low to notice a slide or too high to pass. A floor per crate, raised as
tests are added, turns any drop into a decision someone has to write down. Raising one is a one-line commit; lowering
one is refused (`ratchet`) unless that line carries `# lowered: <why>`, a reason **new to that line** — a reason left
from an earlier lowering would otherwise excuse every later one. A crate that leaves the workspace (a split, a
removal) leaves its floor behind only with a `# retired: <crate> <why>` line.

Used by `coverage-summary.py`; tested by `test_coverage_floors.py` (python3 -m unittest test_coverage_floors).
"""

import re

# Where a measured file belongs: the crate it sits under.
CRATE = re.compile(r"(?:^|/)crates/([^/]+)/")
# `<crate> <percent> [# comment]`: a percent with at most one decimal, as the table prints it.
FLOOR = re.compile(
    r"^(?P<crate>[a-z0-9][a-z0-9_-]*)\s+(?P<floor>\d{1,3}(?:\.\d)?)\s*(?:#\s*(?P<comment>.*?))?\s*$"
)
RETIRED = re.compile(r"^#\s*retired:\s*(?P<crate>[a-z0-9][a-z0-9_-]*)\s+(?P<reason>\S.*?)\s*$")
LOWERED = re.compile(r"\blowered:\s*(?P<reason>\S.*)$")
# Files under no crate: none today. Measured and shown, never held to a floor — there is no crate to name.
OUTSIDE = "other"


class FloorsError(ValueError):
    """A floors file that cannot be read: a malformed line, a crate named twice, a percentage over 100."""


def per_crate(files):
    """`cargo llvm-cov report --json`'s files, summed per crate: {crate: {"lines": [covered, count],
    "functions": [covered, count]}}."""
    crates = {}
    for entry in files:
        match = CRATE.search(entry["filename"])
        name = match.group(1) if match else OUTSIDE
        totals = crates.setdefault(name, {"lines": [0, 0], "functions": [0, 0]})
        for kind in totals:
            totals[kind][0] += entry["summary"][kind]["covered"]
            totals[kind][1] += entry["summary"][kind]["count"]
    return crates


def percent(covered, count):
    """The share covered, in percent; `None` for a crate with no line at all, which no floor can judge."""
    return 100 * covered / count if count else None


def read_floors(lines):
    """The floors and the retired crates of a floors file's lines: ({crate: (floor, comment)}, {crate: reason})."""
    floors, retired = {}, {}
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            gone = RETIRED.match(line)
            if gone:
                retired[gone.group("crate")] = gone.group("reason")
            elif line.lstrip("#").strip().startswith("retired:"):
                raise FloorsError(f"line {number}: a retired crate is `# retired: <crate> <why>`: {line}")
            continue
        match = FLOOR.match(line)
        if not match:
            raise FloorsError(f"line {number}: expected `<crate> <percent> [# comment]`, got: {line}")
        crate, floor = match.group("crate"), float(match.group("floor"))
        if floor > 100:
            raise FloorsError(f"line {number}: {crate}'s floor {floor} is over 100")
        if crate in floors:
            raise FloorsError(f"line {number}: {crate} has a floor already")
        floors[crate] = (floor, (match.group("comment") or "").strip())
    return floors, retired


def below(crates, floors):
    """What the measurement breaks: a crate under its floor, a measured crate with no floor (a new crate starts
    with one, or nothing holds it), a floor naming a crate that was not measured (its tests did not run, or it
    is gone without its `# retired:` line). Empty when the measurement passes."""
    problems = []
    for crate in sorted(crates):
        if crate == OUTSIDE:
            continue
        covered, count = crates[crate]["lines"]
        measured = percent(covered, count)
        if crate not in floors:
            problems.append(
                f"{crate}: measured {measured:.1f} % but has no floor — add `{crate} <percent>` to the floors"
                if measured is not None
                else f"{crate}: no line measured and no floor"
            )
            continue
        floor = floors[crate][0]
        if measured is None:
            problems.append(f"{crate}: no line measured, against a floor of {floor:.1f} %")
        elif measured < floor:
            problems.append(f"{crate}: {measured:.1f} % of lines covered, below its floor of {floor:.1f} %")
    for crate in sorted(set(floors) - set(crates)):
        problems.append(f"{crate}: has a floor of {floors[crate][0]:.1f} % but nothing of it was measured")
    return problems


def ratchet(current, previous):
    """What a change of the floors file breaks, from `previous` (its lines before the change) to `current`: a
    floor lowered without a new `# lowered: <why>` on its line, a crate's floor dropped without a new
    `# retired: <crate> <why>` line. Empty when every floor kept or rose, or says why not."""
    now, now_retired = read_floors(current)
    before, _ = read_floors(previous)
    problems = []
    for crate, (floor, comment) in sorted(before.items()):
        if crate not in now:
            if crate not in now_retired:
                problems.append(
                    f"{crate}: its floor of {floor:.1f} % was removed — say why on a `# retired: {crate} <why>` line"
                )
            continue
        lowered_to, reason = now[crate]
        if lowered_to >= floor:
            continue
        said = LOWERED.search(reason)
        if not said or reason == comment:
            problems.append(
                f"{crate}: its floor went from {floor:.1f} % down to {lowered_to:.1f} % — a floor only rises, unless "
                f"its line says why with a new `# lowered: <why>`"
            )
    return problems
