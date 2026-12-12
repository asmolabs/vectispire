#!/usr/bin/env python3
"""The load test's backlog, written as SQL on standard output: `seed.py | mysql vectispire`.

An estate the size the 2.0 load test promises to hold — **100,000 issues** — spread as a real one is: a long
tail of targets with a few hundred issues each, and one monorepo whose backlog passes `MAX_EXPORTED`
(50,000), so that every per-target export is measured at its ceiling rather than below it.

What it writes, with the defaults:

- one solution and ten projects; `--repositories` (240) repositories and `--containers` (60) images, a
  project each;
- `--scans` (3) completed scans a target, the last one a week ago;
- `--issues` (100,000) issues, `--monorepo` (52,000) of them on the first repository, the rest drawn
  over the other targets by a Zipf-like weight; four in five open; a severity, type, triage status, EPSS,
  KEV and tool mix taken from the Java load test's seed (load/seed/seed.py), which drew it from real scans;
- one finding a sighting — the open issues seen by the last scan, a resolved one by the scan before;
- a manual triage event for every issue that left `under_review`, and a reopening for one in fifty.

No row is written through the server: rows are what the routes read, and the API's own writes — the
ingest, the triage — are not what this test measures. The fingerprint is a SHA-256 of the issue's identity,
as the ingest's is; the same `--seed` writes the same rows.

Plain standard library, multi-row inserts of 1,000 rows: 100,000 issues load in well under a minute.
"""
import argparse
import hashlib
import random
from datetime import datetime, timedelta

SEVERITIES = [("critical", 4), ("high", 18), ("medium", 40), ("low", 26), ("negligible", 5), ("unknown", 7)]
TYPES = [("vulnerability", 62), ("sast", 14), ("iac", 8), ("secret", 3), ("license", 6), ("eol", 4), ("quality", 3)]
TRIAGE = [("under_review", 75), ("affected", 10), ("not_affected", 6), ("will_not_fix", 4),
          ("fixed", 3), ("pending_approval", 2)]
TOOLS = {"vulnerability": "grype", "sast": "semgrep", "iac": "checkov", "secret": "gitleaks",
         "license": "syft", "eol": "endoflife", "quality": "semgrep"}
OWASP = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]
ECOSYSTEMS = ["npm", "maven", "pypi", "golang", "cargo", "nuget", "gem"]
NOW = datetime(2026, 12, 1, 12, 0, 0)
BATCH = 1000


def weighted(rng, table):
    total = sum(w for _, w in table)
    pick = rng.uniform(0, total)
    for value, weight in table:
        pick -= weight
        if pick <= 0:
            return value
    return table[-1][0]


def q(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, datetime):
        return "'" + value.strftime("%Y-%m-%d %H:%M:%S.%f") + "'"
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


class Inserts:
    """Rows to one table, flushed a thousand at a time."""

    def __init__(self, out, table, columns):
        self.out, self.table, self.columns, self.rows = out, table, columns, []

    def add(self, *values):
        self.rows.append("(" + ", ".join(q(v) for v in values) + ")")
        if len(self.rows) >= BATCH:
            self.flush()

    def flush(self):
        if self.rows:
            self.out.write(f"insert into {self.table} ({', '.join(self.columns)}) values\n")
            self.out.write(",\n".join(self.rows) + ";\n")
            self.rows = []


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--issues", type=int, default=100_000)
    parser.add_argument("--monorepo", type=int, default=52_000, help="issues on repository 1 (MAX_EXPORTED is 50,000)")
    parser.add_argument("--repositories", type=int, default=240)
    parser.add_argument("--containers", type=int, default=60)
    parser.add_argument("--scans", type=int, default=3)
    parser.add_argument("--seed", type=int, default=20261212)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    import sys
    out = sys.stdout

    out.write("set autocommit = 0; set unique_checks = 0; set foreign_key_checks = 0;\n")
    out.write("insert into t_solution (id, name, description, created_at) values (1, 'Load estate', NULL, %s);\n" % q(NOW))
    projects = Inserts(out, "t_project", ["id", "solution_id", "name", "created_at"])
    for p in range(1, 11):
        projects.add(p, 1, f"project-{p:02d}", NOW)
    projects.flush()

    repos = Inserts(out, "t_repository", ["id", "url", "branch", "name", "project_id", "scan_manual_only", "url_identity"])
    for r in range(1, args.repositories + 1):
        name = "monorepo" if r == 1 else f"service-{r:03d}"
        url = f"https://git.example.test/load/{name}.git"
        repos.add(r, url, "main", name, 1 + r % 10, 1, f"git.example.test/load/{name}")
    repos.flush()
    containers = Inserts(out, "t_container", ["id", "registry", "image_name", "tag", "project_id", "scan_manual_only"])
    for c in range(1, args.containers + 1):
        containers.add(c, "registry.example.test", f"load/image-{c:03d}", "latest", 1 + c % 10, 1)
    containers.flush()

    # Targets as (kind, id); the scans of each, oldest first.
    targets = [("repo", r) for r in range(1, args.repositories + 1)] + [("container", c) for c in range(1, args.containers + 1)]
    scans = Inserts(out, "t_scan", ["id", "branch", "status", "summary", "duration_ms", "findings_count",
                                    "created_at", "repo_id", "container_id", "examined_types"])
    scan_of = {}
    next_scan = 1
    for kind, tid in targets:
        ids = []
        for n in range(args.scans):
            at = NOW - timedelta(days=7 + 14 * (args.scans - 1 - n), minutes=rng.randint(0, 600))
            scans.add(next_scan, "main", "completed", "{}", rng.randint(20_000, 400_000), 0, at,
                      tid if kind == "repo" else None, tid if kind == "container" else None,
                      "vulnerability,sast,iac,secret,license,eol" if kind == "repo" else "vulnerability,license,eol")
            ids.append((next_scan, at))
            next_scan += 1
        scan_of[(kind, tid)] = ids
    scans.flush()

    # How many issues each target holds: the monorepo its share, the rest by a Zipf-like weight.
    rest = targets[1:]
    weights = [1.0 / (i + 1) ** 0.8 for i in range(len(rest))]
    rng.shuffle(weights)
    remaining = args.issues - args.monorepo
    counts = [int(remaining * w / sum(weights)) for w in weights]
    counts[0] += remaining - sum(counts)
    plan = [(targets[0], args.monorepo)] + list(zip(rest, counts))

    issues = Inserts(out, "t_issue", [
        "id", "repo_id", "container_id", "fingerprint", "type", "identifier", "package_name", "package_version",
        "purl", "file_path", "source", "severity", "epss_score", "is_kev", "cvss_score", "fix_state",
        "fix_versions", "description", "state", "first_seen_at", "last_seen_at", "resolved_at",
        "first_seen_scan_id", "last_seen_scan_id", "times_seen", "triage_status", "triage_justification",
        "triaged_by", "triaged_at", "is_direct_dependency", "line", "resolution_seconds", "owasp_category",
        "tool", "tool_name"])
    findings = Inserts(out, "t_finding", [
        "scan_id", "type", "severity", "identifier", "package_name", "package_version", "purl", "file_path",
        "source", "epss_score", "is_kev", "created_at", "cvss_score", "fix_state", "issue_id",
        "is_direct_dependency", "line", "owasp_category", "tool", "tool_name"])
    events = Inserts(out, "t_issue_triage_event", [
        "issue_id", "from_status", "to_status", "justification", "comment", "actor", "origin", "occurred_at",
        "previous_resolved_at"])

    issue_id = 0
    for (kind, tid), count in plan:
        history = scan_of[(kind, tid)]
        first_scan, first_at = history[0]
        last_scan, last_at = history[-1]
        for n in range(count):
            issue_id += 1
            ftype = "vulnerability" if kind == "container" and rng.random() < 0.9 else weighted(rng, TYPES)
            if kind == "container" and ftype in ("sast", "iac", "secret", "quality"):
                ftype = "vulnerability"
            severity = weighted(rng, SEVERITIES)
            eco = rng.choice(ECOSYSTEMS)
            package = f"{eco}-lib-{rng.randint(1, 4000):04d}"
            version = f"{rng.randint(0, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 20)}"
            identifier = file_path = purl = line = owasp = None
            if ftype == "vulnerability":
                identifier = f"CVE-{rng.randint(2015, 2026)}-{rng.randint(1000, 59999)}"
                purl = f"pkg:{eco}/{package}@{version}"
            elif ftype in ("sast", "quality"):
                identifier = f"rule.{rng.choice(['injection', 'xss', 'crypto', 'path', 'deserialize', 'style'])}.{rng.randint(1, 300)}"
                file_path = f"src/module{rng.randint(1, 200)}/File{rng.randint(1, 500)}.java"
                line = rng.randint(1, 900)
                owasp = rng.choice(OWASP)
                package = version = None
            elif ftype == "iac":
                identifier = f"CKV_K8S_{rng.randint(1, 160)}"
                file_path = f"deploy/chart/templates/t{rng.randint(1, 80)}.yaml"
                package = version = None
            elif ftype == "secret":
                identifier = rng.choice(["generic-api-key", "aws-access-token", "private-key", "jwt"])
                file_path = f"config/env{rng.randint(1, 50)}.properties"
                line = rng.randint(1, 120)
                package = version = None
            elif ftype == "license":
                identifier = rng.choice(["GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "unknown"])
                purl = f"pkg:{eco}/{package}@{version}"
            else:
                identifier = f"eol:{package}"
            fingerprint = hashlib.sha256(f"{kind}:{tid}:{ftype}:{identifier}:{package}:{version}:{file_path}:{line}:{n}".encode()).hexdigest()
            first_seen = first_at - timedelta(days=rng.randint(0, 300))
            is_open = rng.random() < 0.8
            triage = weighted(rng, TRIAGE)
            if not is_open and triage == "under_review" and rng.random() < 0.5:
                triage = "fixed"
            resolved_at = None if is_open else last_at
            last_seen_scan, last_seen = (last_scan, last_at) if is_open else (history[-2][0] if len(history) > 1 else first_scan, history[-2][1] if len(history) > 1 else first_at)
            epss = round(rng.betavariate(0.4, 6), 5) if ftype == "vulnerability" else None
            kev = ftype == "vulnerability" and rng.random() < 0.015
            cvss = round(rng.uniform(2, 10), 1) if ftype == "vulnerability" else None
            fix_state = rng.choice(["fixed", "not-fixed", "unknown"]) if ftype == "vulnerability" else None
            direct = rng.random() < 0.3 if purl else None
            tool = TOOLS[ftype]
            triaged_at = first_seen + timedelta(days=rng.randint(1, 30)) if triage != "under_review" else None
            issues.add(issue_id, tid if kind == "repo" else None, tid if kind == "container" else None, fingerprint,
                       ftype, identifier, package, version, purl, file_path, tool, severity, epss, kev, cvss,
                       fix_state, "9.9.9" if fix_state == "fixed" else None,
                       f"Synthetic {ftype} {identifier} for the load test.", "open" if is_open else "resolved",
                       first_seen, last_seen, resolved_at, first_scan, last_seen_scan, len(history) if is_open else max(1, len(history) - 1),
                       triage, "code_not_reachable" if triage == "not_affected" else None,
                       "load.lead" if triaged_at else None, triaged_at, direct, line,
                       int((resolved_at - first_seen).total_seconds()) if resolved_at else None, owasp, tool, tool)
            findings.add(last_seen_scan, ftype, severity, identifier, package, version, purl, file_path, tool, epss,
                         kev, last_seen, cvss, fix_state, issue_id, direct, line, owasp, tool, tool)
            if triaged_at:
                events.add(issue_id, "under_review", triage, None, "Decided during the load seed.", "load.lead",
                           "manual", triaged_at, None)
            if is_open and rng.random() < 0.02:
                events.add(issue_id, triage, triage, None, None, None, "reopen",
                           first_seen + timedelta(days=40), first_seen + timedelta(days=20))
    issues.flush()
    findings.flush()
    events.flush()
    out.write("update t_scan s set findings_count = (select count(*) from t_finding f where f.scan_id = s.id);\n")
    out.write("set unique_checks = 1; set foreign_key_checks = 1; commit;\n")


if __name__ == "__main__":
    main()
