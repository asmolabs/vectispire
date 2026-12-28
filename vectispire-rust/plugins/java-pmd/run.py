#!/usr/bin/env python3
"""Run PMD 7 Java security analysis offline and tag SARIF rules with OWASP 2021 / CWE metadata."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SOURCE = Path("/repo/source")
OUTPUT = Path("/repo/output/results.sarif")
RAW = Path("/tmp/pmd-raw.sarif")

PMD_RULE_MAP: dict[str, tuple[str, str]] = {
    "HardCodedCryptoKey": ("OWASP-A02:2021 - Cryptographic Failures", "CWE-321"),
    "InsecureCryptoIv": ("OWASP-A02:2021 - Cryptographic Failures", "CWE-329"),
    "BrokenCrypto": ("OWASP-A02:2021 - Cryptographic Failures", "CWE-327"),
}


def main() -> int:
    proc = subprocess.run(
        [
            "pmd",
            "check",
            "--no-cache",
            "-d",
            str(SOURCE),
            "-R",
            "category/java/security.xml,category/java/errorprone.xml/AvoidDecimalLiteralsInBigDecimalConstructor",
            "-f",
            "sarif",
            "-r",
            str(RAW),
            "--no-fail-on-violation",
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode not in (0, 4):
        sys.stderr.write(proc.stderr)
        return proc.returncode or 1

    if not RAW.is_file():
        sys.stderr.write("PMD exited cleanly without writing SARIF output\n")
        return 1

    report = json.loads(RAW.read_text(encoding="utf-8"))
    for run in report.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for rule in rules:
            rid = rule.get("id", "")
            props = rule.setdefault("properties", {})
            tags = list(props.get("tags", []))
            if rid in PMD_RULE_MAP:
                owasp, cwe = PMD_RULE_MAP[rid]
                for tag in (owasp, cwe):
                    if tag not in tags:
                        tags.append(tag)
            props["tags"] = tags
    OUTPUT.write_text(json.dumps(report), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
