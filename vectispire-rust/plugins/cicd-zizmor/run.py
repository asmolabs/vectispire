#!/usr/bin/env python3
"""Run zizmor offline on /repo/source and enrich SARIF rules with OWASP 2021 / CWE tags."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SOURCE = Path("/repo/source")
OUTPUT = Path("/repo/output/results.sarif")

# Explicit mapping from zizmor audit ids to (OWASP 2021 tag, CWE id).
RULE_TAGS: dict[str, tuple[str, str]] = {
    "zizmor/unpinned-uses": ("OWASP-A08:2021 - Software and Data Integrity Failures", "CWE-829"),
    "zizmor/template-injection": ("OWASP-A03:2021 - Injection", "CWE-94"),
    "zizmor/excessive-permissions": ("OWASP-A01:2021 - Broken Access Control", "CWE-269"),
    "zizmor/dangerous-triggers": ("OWASP-A01:2021 - Broken Access Control", "CWE-284"),
    "zizmor/artipacked": ("OWASP-A07:2021 - Identification and Authentication Failures", "CWE-522"),
    "zizmor/hardcoded-container-credentials": ("OWASP-A07:2021 - Identification and Authentication Failures", "CWE-798"),
    "zizmor/secrets-inherit": ("OWASP-A01:2021 - Broken Access Control", "CWE-200"),
    "zizmor/github-env": ("OWASP-A03:2021 - Injection", "CWE-94"),
    "zizmor/cache-poisoning": ("OWASP-A08:2021 - Software and Data Integrity Failures", "CWE-494"),
    "zizmor/impostor-commit": ("OWASP-A08:2021 - Software and Data Integrity Failures", "CWE-345"),
    "zizmor/ref-confusion": ("OWASP-A08:2021 - Software and Data Integrity Failures", "CWE-829"),
    "zizmor/use-trusted-publishing": ("OWASP-A07:2021 - Identification and Authentication Failures", "CWE-522"),
    "zizmor/insecure-commands": ("OWASP-A05:2021 - Security Misconfiguration", "CWE-16"),
    "zizmor/obfuscation": ("OWASP-A08:2021 - Software and Data Integrity Failures", "CWE-506"),
}


def empty_sarif() -> dict:
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "zizmor", "rules": []}},
                "invocations": [{"executionSuccessful": True}],
                "results": [],
            }
        ],
    }


def main() -> int:
    has_workflows = (SOURCE / ".github").is_dir() or (SOURCE / ".gitlab-ci.yml").is_file()
    if not has_workflows:
        OUTPUT.write_text(json.dumps(empty_sarif()), encoding="utf-8")
        return 0

    proc = subprocess.run(
        ["zizmor", "--offline", "--format", "sarif", str(SOURCE)],
        capture_output=True,
        text=True,
    )
    if proc.returncode not in (0, 10, 11, 12, 13, 14):
        sys.stderr.write(proc.stderr)
        return proc.returncode or 1

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"zizmor produced unreadable JSON: {exc}\n{proc.stderr}\n")
        return 1

    for run in report.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for rule in rules:
            rid = rule.get("id", "")
            if rid in RULE_TAGS:
                owasp, cwe = RULE_TAGS[rid]
                props = rule.setdefault("properties", {})
                tags = list(props.get("tags", []))
                for tag in (owasp, cwe):
                    if tag not in tags:
                        tags.append(tag)
                props["tags"] = tags

    OUTPUT.write_text(json.dumps(report), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
