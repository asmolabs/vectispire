#!/usr/bin/env python3
"""The verdict of the `vulnerabilities` job of ci.yml, with the acceptances of accepted-advisories.txt.

Reads, in the working directory, for each SBOM named on the command line:
  <sbom>.highs  every fixable high or critical, "<advisory> <package>" per line
  <sbom>.new    those this run judges — on a pull request, the ones the base branch does not have

Fails on a judged finding no line accepts, on a line whose review date has passed, on a line that
matched no finding of any SBOM, and on a line it cannot read. An acceptance that outlives its reason is
how a list like this turns into a place where advisories go to be forgotten; failing on it is the point.

`ACCEPTED_TODAY=YYYY-MM-DD` overrides the date, for the tests of this script only.
"""
import datetime
import os
import sys


def main(accepted_path, sboms):
    today = datetime.date.fromisoformat(os.environ.get("ACCEPTED_TODAY") or datetime.date.today().isoformat())
    failed = False
    accepted = {}
    with open(accepted_path, encoding="utf-8") as f:
        for number, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            fields = [x.strip() for x in line.split(" | ")]
            if len(fields) != 5 or not all(fields):
                print(f"::error::{accepted_path}:{number}: five non-empty fields separated by ' | ' expected")
                failed = True
                continue
            advisory, package, sbom, review, reason = fields
            if sbom not in sboms:
                print(f"::error::{accepted_path}:{number}: unknown SBOM {sbom!r}, expected one of {', '.join(sboms)}")
                failed = True
                continue
            try:
                review_by = datetime.date.fromisoformat(review)
            except ValueError:
                print(f"::error::{accepted_path}:{number}: review date {review!r} is not YYYY-MM-DD")
                failed = True
                continue
            if review_by < today:
                print(f"::error::{accepted_path}:{number}: {advisory} {package} was to be reviewed by {review}; "
                      "fix it, or renew the acceptance with a reason that still holds")
                failed = True
            accepted[(sbom, advisory, package)] = number

    matched = set()
    for sbom in sboms:
        for finding in read(f"{sbom}.highs"):
            key = (sbom, *finding)
            if key in accepted:
                matched.add(key)
        for finding in read(f"{sbom}.new"):
            key = (sbom, *finding)
            if key in accepted:
                print(f"::warning::{sbom}: {finding[0]} {finding[1]} accepted until its review "
                      f"({accepted_path}:{accepted[key]})")
            else:
                print(f"::error::{sbom}: {finding[0]} {finding[1]} (fixable, high or critical)")
                failed = True

    for key, number in accepted.items():
        if key not in matched:
            print(f"::error::{accepted_path}:{number}: {key[1]} {key[2]} is no longer found in {key[0]}; "
                  "remove the line")
            failed = True
    return 1 if failed else 0


def read(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [tuple(line.split(None, 1)) for line in (x.strip() for x in f) if line]


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: gate.py <accepted-advisories.txt> <sbom>...")
    sys.exit(main(sys.argv[1], sys.argv[2:]))
