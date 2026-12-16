#!/usr/bin/env python3
"""The database images pinned across scripts, workflows and compose agree with `test-databases.sh`.

Every pinned `<repository>:<tag>@sha256:<64 hex>` for MySQL and PostgreSQL in:
- `vectispire-rust/scripts/{test-databases,test-image,restore-drill,upgrade-drill,previous-agent,zap-scan}.sh`
- `docker-compose.yml`
- `.github/workflows/rust.yml`
must name a repository and version line declared by the integration campaign in
`vectispire-rust/scripts/test-databases.sh` (`mysql:9.4.0`, `mysql:8.4.13`, `postgres:17.6-alpine`,
`postgres:19.0-alpine`), carried by index digest.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAMPAIGN = ROOT / "vectispire-rust" / "scripts" / "test-databases.sh"
COMPOSE = ROOT / "docker-compose.yml"
RUST_WORKFLOW = ROOT / ".github" / "workflows" / "rust.yml"
RUST_SCRIPTS = [
    ROOT / "vectispire-rust" / "scripts" / name
    for name in (
        "test-image.sh",
        "restore-drill.sh",
        "upgrade-drill.sh",
        "previous-agent.sh",
        "zap-scan.sh",
    )
]

PIN = re.compile(r"^(?P<repository>[a-z0-9./-]+):(?P<tag>[A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}$")
IMAGE_REF = re.compile(r"(?:mysql|postgres)(?:ql)?(?:/[a-z0-9._-]+)?(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}")


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise SystemExit(
            f"check-db-pins: cannot read {path.relative_to(ROOT)}: {error.strerror}."
        )


def campaign() -> dict[str, set[str]]:
    """Repository -> set of pinned images (`tag@sha256:...`) from `test-databases.sh`."""
    text = read(CAMPAIGN)
    found: dict[str, set[str]] = {}
    for line in text.splitlines():
        m = re.search(r'image="((?:mysql|postgres):[A-Za-z0-9._-]+@sha256:[0-9a-f]{64})"', line)
        if not m:
            continue
        pin = m.group(1)
        repo = pin.split(":", 1)[0]
        found.setdefault(repo, set()).add(pin)
    if set(found) != {"mysql", "postgres"}:
        raise SystemExit(
            f"check-db-pins: expected mysql and postgres pins in {CAMPAIGN.relative_to(ROOT)}, found {sorted(found)}"
        )
    for repo, pins in sorted(found.items()):
        for p in sorted(pins):
            print(f"  campaign {p}")
    return found


def collect_pins() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    composed = re.findall(r"^\s*image:\s*(mysql:\S+)\s*$", read(COMPOSE), re.MULTILINE)
    if len(composed) != 1:
        raise SystemExit(
            f"check-db-pins: expected one mysql image in docker-compose.yml, found {len(composed)}."
        )
    found.append(("docker-compose.yml db", composed[0]))

    for script in RUST_SCRIPTS:
        text = read(script)
        rel = str(script.relative_to(ROOT))
        matches = IMAGE_REF.findall(text)
        if not matches:
            raise SystemExit(f"check-db-pins: no mysql/postgres pin found in {rel}.")
        for pin in dict.fromkeys(matches):
            found.append((rel, pin))

    wf_text = read(RUST_WORKFLOW)
    wf_matches = IMAGE_REF.findall(wf_text)
    if not wf_matches:
        raise SystemExit("check-db-pins: no mysql/postgres digest pin found in .github/workflows/rust.yml.")
    for pin in dict.fromkeys(wf_matches):
        found.append((".github/workflows/rust.yml", pin))

    return found


def main() -> int:
    print("check-db-pins: the Rust campaign's images")
    by_repo = campaign()
    all_campaign_pins = {p for pins in by_repo.values() for p in pins}
    # Workflow `pull-pinned-image.sh` pulls `mysql@sha256:...` (digest without tag).
    all_campaign_digests = {
        (p.split(":", 1)[0], p.split("@", 1)[1]) for p in all_campaign_pins
    }

    failures: list[str] = []
    print("check-db-pins: the hand-maintained pins")
    for where, ref in collect_pins():
        if ":" not in ref.split("@", 1)[0]:
            repo, digest = ref.split("@", 1)
            if (repo, digest) in all_campaign_digests:
                print(f"  {where:<42} {ref} matches campaign digest")
            else:
                failures.append(f"{where}: {ref} digest does not match test-databases.sh")
            continue
        match = PIN.match(ref)
        if not match:
            failures.append(f"{where}: {ref} is not <repository>:<tag>@sha256:<digest>")
            continue
        if ref in all_campaign_pins:
            print(f"  {where:<42} {ref}")
        else:
            failures.append(f"{where}: {ref} is not one of test-databases.sh's pinned images")

    if failures:
        print("\nThe database pins disagree with test-databases.sh:\n", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("check-db-pins: every pin matches the Rust campaign.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
