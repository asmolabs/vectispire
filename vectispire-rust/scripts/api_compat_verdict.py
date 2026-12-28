"""The verdict of `api-compat.sh`: oasdiff's breaking changes against the accepted ones.

Kept apart from the shell script so it is tested (`test_api_compat_verdict.py`): the line that decides whether a
break fails the run is the one a regression would silently open.

Usage: api_compat_verdict.py <oasdiff breaks.json> <accepted-breaks.txt> <base tag>
"""

import json
import sys

# oasdiff's level for an error: what fails the run.
ERR = 3


def key(change):
    """A break as the accepted-breaks file names it: rule id, `METHOD /path`, oasdiff's text."""
    where = f'{change.get("operation", "")} {change.get("path", "")}'.strip()
    return (change["id"], where, change["text"])


def read_accepted(lines, base, source="accepted-breaks.txt"):
    """The accepted breaks against `base`, each with its line number, and the lines refused."""
    accepted, problems = {}, []
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p.strip() for p in line.split(" | ")]
        if len(parts) != 5 or not all(parts):
            problems.append(
                f"{source}:{n}: expected `tag | rule id | METHOD /path | text | reason`, five non-empty fields"
            )
            continue
        tag, rule, where, said, _reason = parts
        if tag != base:
            problems.append(
                f"{source}:{n}: accepted against {tag}, the base is now {base} — "
                "the break shipped in a release; remove the line"
            )
            continue
        accepted[(rule, where, said)] = n
    return accepted, problems


def verdict(breaks, accepted_lines, base, source="accepted-breaks.txt"):
    """(the breaks no line accepts, the problems with the file): the run passes when both are empty."""
    accepted, problems = read_accepted(accepted_lines, base, source)
    errors = [b for b in breaks if b.get("level", 0) >= ERR]
    unaccepted = [b for b in errors if key(b) not in accepted]
    used = {accepted[key(b)] for b in errors if key(b) in accepted}
    for k, n in accepted.items():
        if n not in used:
            problems.append(f"{source}:{n}: accepts `{k[0]}` on {k[1]}, which no longer happens — remove the line")
    return unaccepted, problems


def main(breaks_file, accepted_file, base):
    with open(breaks_file) as f:
        text = f.read().strip()
    breaks = json.loads(text) if text else []
    if not isinstance(breaks, list):
        sys.exit(f"FAILED: oasdiff answered something that is not a list of changes: {text[:200]}")
    with open(accepted_file) as f:
        lines = f.readlines()
    unaccepted, problems = verdict(breaks, lines, base, accepted_file)
    errors = sum(1 for b in breaks if b.get("level", 0) >= ERR)
    print(
        f"\n  against {base}: {len(breaks)} change(s) reported, {errors} breaking, "
        f"{errors - len(unaccepted)} accepted in {accepted_file}"
    )
    for b in unaccepted:
        rule, where, said = key(b)
        print(f"  BREAKING [{rule}] {where}: {said}")
        print(f"    to accept it, after review: {base} | {rule} | {where} | {said} | <why>")
    for p in problems:
        print(f"  {p}")
    if unaccepted or problems:
        sys.exit("FAILED: the Rust API breaks its clients against the last v2.* release")
    print("  no unaccepted break")


if __name__ == "__main__":
    main(*sys.argv[1:4])
