#!/usr/bin/env python3
"""Run cargo-audit offline across every Cargo.lock in /repo/source and emit merged OWASP-tagged SARIF."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SOURCE = Path("/repo/source")
OUTPUT = Path("/repo/output/results.sarif")
ADVISORY_DB = "/opt/advisory-db"
SKIP_DIRS = {".git", "target", "node_modules"}


def lockfiles() -> list[Path]:
    found: list[Path] = []
    for root, dirs, files in os.walk(SOURCE, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if "Cargo.lock" in files:
            found.append(Path(root) / "Cargo.lock")
    return found


def owasp_for_rule(rule_id: str) -> tuple[str, str]:
    if "yanked" in rule_id.lower() or "unsound" in rule_id.lower():
        return ("OWASP-A08:2021 - Software and Data Integrity Failures", "CWE-829")
    return ("OWASP-A06:2021 - Vulnerable and Outdated Components", "CWE-1104")


def main() -> int:
    locks = lockfiles()
    runs: list[dict] = []
    if not locks:
        OUTPUT.write_text(
            json.dumps(
                {
                    "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "cargo-audit", "rules": []}},
                            "invocations": [{"executionSuccessful": True}],
                            "results": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return 0

    for lock in locks:
        proc = subprocess.run(
            [
                "cargo-audit",
                "audit",
                "--no-fetch",
                "--db",
                ADVISORY_DB,
                "--file",
                str(lock),
                "--format",
                "sarif",
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode not in (0, 1):
            sys.stderr.write(proc.stderr)
            return proc.returncode or 1
        report = json.loads(proc.stdout)
        for run in report.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            for rule in driver.get("rules", []):
                owasp, cwe = owasp_for_rule(rule.get("id", ""))
                props = rule.setdefault("properties", {})
                tags = list(props.get("tags", []))
                for tag in (owasp, cwe):
                    if tag not in tags:
                        tags.append(tag)
                props["tags"] = tags
            for result in run.get("results", []):
                owasp, cwe = owasp_for_rule(result.get("ruleId", ""))
                props = result.setdefault("properties", {})
                tags = list(props.get("tags", []))
                for tag in (owasp, cwe):
                    if tag not in tags:
                        tags.append(tag)
                props["tags"] = tags
            runs.append(run)

    OUTPUT.write_text(
        json.dumps(
            {
                "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
                "version": "2.1.0",
                "runs": runs,
            }
        ),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
