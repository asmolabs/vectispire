"""The upgrade drill's verdict: what the previous control plane returned, read back by this commit's.

    python3 upgrade_drill_compare.py <before.json> <after.json> <accepted-rewrites.txt> <from>

Every value the previous release returned must come back the same. Lists are matched by their elements' identity
(`id`, else `key`, `username`, `name`… `issueId`), so an element this commit adds — a seeded row, an audit entry written by the
upgrade itself — is allowed, and one that disappeared is not. A member this commit adds to an object is allowed too:
the API is additive. A difference a migration makes on purpose is declared in the rewrites file, for the release (or
fallback commit) the drill starts from; a line for another starting point, or one no difference used, fails the run —
once the next release carries the migration there is nothing left to accept.

Kept apart from the shell script so that the rules have tests (`test_upgrade_drill_compare.py`).
"""

from __future__ import annotations

import json
import sys

# Members that legitimately differ between two reads with nothing written in between, each with its reason. Every
# name here is a field the drill does not check: the list is short on purpose.
VOLATILE = {
    # Computed against the clock at each read.
    "isExpired",
    "expired",
    "reviewOverdue",
    "overdue",
    "ageDays",
    "daysOpen",
    "daysLeft",
    "daysUntilExpiry",
    "slaRemainingDays",
    "remainingDays",
    # The caller's own sessions: the drill's reads happen in a session, and the upgrade's restart is not a sign-in.
    "activeSessions",
}

# `issueId` last: the exceptions register lists one entry per issue and carries no `id` of its own. Without it an
# entry's identity was its whole JSON, so a member the new release adds (2.1's `approval`, `requestedBy`…) made the
# entry read as gone — the additive rule broken by the matching, not by the data — and nothing of it was compared.
IDENTITY = ("id", "key", "username", "slug", "name", "code", "issueId")


def read_rewrites(path: str, origin: str) -> tuple[dict[str, int], list[str]]:
    rewrites: dict[str, int] = {}
    problems: list[str] = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = [x.strip() for x in line.rstrip("\n").split(" | ")]
            if len(parts) != 4 or not all(parts):
                problems.append(f"{path}:{n}: expected `from | field path | migration | reason`")
                continue
            if parts[0] != origin:
                problems.append(f"{path}:{n}: accepted against {parts[0]}, the drill now starts from {origin} — remove the line")
                continue
            rewrites[parts[1]] = n
    return rewrites, problems


def ident(element: object) -> str:
    if isinstance(element, dict):
        for k in IDENTITY:
            if k in element and not isinstance(element[k], (dict, list)):
                return str(element[k])
    return json.dumps(element, sort_keys=True)


class Verdict:
    def __init__(self, rewrites: dict[str, int], rewrites_file: str) -> None:
        self.rewrites = rewrites
        self.rewrites_file = rewrites_file
        self.used: set[str] = set()
        self.problems: list[str] = []
        self.accepted: list[str] = []
        self.compared = 0

    def compare(self, path: str, b: object, a: object) -> None:
        if isinstance(b, dict):
            if not isinstance(a, dict):
                self.differ(path, b, a)
                return
            for k, bv in b.items():
                if k in VOLATILE:
                    continue
                if k not in a:
                    self.differ(f"{path}.{k}", bv, "<absent>")
                    continue
                self.compare(f"{path}.{k}", bv, a[k])
        elif isinstance(b, list):
            if not isinstance(a, list):
                self.differ(path, b, a)
                return
            keyed_after: dict[str, object] = {}
            for x in a:
                keyed_after.setdefault(ident(x), x)
            seen: set[str] = set()
            for x in b:
                k = ident(x)
                if k in seen:
                    # Two elements with one identity: compared in order instead, the list's shape kept.
                    continue
                seen.add(k)
                if k not in keyed_after:
                    self.differ(f"{path}[{k}]", x, "<absent>")
                    continue
                self.compare(f"{path}[{k}]", x, keyed_after[k])
        else:
            self.compared += 1
            if b != a:
                self.differ(path, b, a)

    def differ(self, path: str, b: object, a: object) -> None:
        if path in self.rewrites:
            self.used.add(path)
            self.accepted.append(f"rewritten, as {self.rewrites_file}:{self.rewrites[path]} accepts: {path}: {b!r} → {a!r}")
        else:
            self.problems.append(f"{path}: {short(b)} became {short(a)}")

    def close(self) -> None:
        for path, n in self.rewrites.items():
            if path not in self.used:
                self.problems.append(f"{self.rewrites_file}:{n}: accepts a rewrite of {path}, which did not happen — remove the line")
        if self.compared == 0:
            self.problems.append("no field was compared")


def short(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 160 else text[:157] + "..."


def verdict(before: dict, after: dict, rewrites_file: str, origin: str) -> Verdict:
    rewrites, problems = read_rewrites(rewrites_file, origin)
    v = Verdict(rewrites, rewrites_file)
    v.problems.extend(problems)
    for section, value in before.items():
        if section not in after:
            v.problems.append(f"{section}: read before the upgrade, not after")
            continue
        start = v.compared
        v.compare(section, value, after[section])
        print(f"  {section:<15} {v.compared - start:>5} value(s) compared")
    v.close()
    return v


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        before = json.load(f)
    with open(argv[2], encoding="utf-8") as f:
        after = json.load(f)
    v = verdict(before, after, argv[3], argv[4])
    for line in v.accepted:
        print(f"  {line}")
    for p in v.problems:
        print(f"  MISMATCH {p}")
    if v.problems:
        print("upgrade-drill: FAILED: the data written before the upgrade does not read back the same", file=sys.stderr)
        return 1
    print(f"  {v.compared} field values identical")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
