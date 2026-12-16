#!/usr/bin/env python3
"""Check or update Vectispire's pinned scanner digests across Rust, CI, parity fixtures, and scripts.

Usage:
  python3 vectispire-rust/scripts/update-scanner-pins.py --check
  python3 vectispire-rust/scripts/update-scanner-pins.py --apply

Design principles:
- Never switch to moving tags (`:latest`). Always resolve exact multi-arch index digests
  (`repository@sha256:<64 lowercase hex>`) via `docker buildx imagetools inspect`.
- Keep `images.rs`, `.github/workflows/{rust,release-rust}.yml`, `scripts/release-image.sh`,
  `parity/ScanPods.java`, `tests/fixtures/scan-pods.jvm.txt`, and `tests/kubernetes_parity.rs`
  synchronised atomically so CI parity checks never drift.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
IMAGES_RS = ROOT / "vectispire-rust" / "crates" / "vectispire-scanning" / "src" / "images.rs"
RUST_YML = ROOT / ".github" / "workflows" / "rust.yml"
RELEASE_YML = ROOT / ".github" / "workflows" / "release-rust.yml"
RELEASE_IMAGE_SH = ROOT / "scripts" / "release-image.sh"
SCAN_PODS_JAVA = ROOT / "vectispire-rust" / "parity" / "ScanPods.java"
SCAN_PODS_JVM = (
    ROOT
    / "vectispire-rust"
    / "crates"
    / "vectispire-scanning"
    / "tests"
    / "fixtures"
    / "scan-pods.jvm.txt"
)
K8S_PARITY_RS = (
    ROOT
    / "vectispire-rust"
    / "crates"
    / "vectispire-scanning"
    / "tests"
    / "kubernetes_parity.rs"
)

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PINNED_CONST_RE = re.compile(
    r'pub const (?P<name>SYFT|GRYPE|GITLEAKS|CHECKOV|SEMGREP|COSIGN): &str =\s*"(?P<repo>[^"@]+)@(?P<digest>sha256:[0-9a-f]{64})";'
)


@dataclass(frozen=True)
class ScannerSpec:
    const_name: str
    image_repo: str
    github_repo: str
    tag_mode: str  # "github_tag" or "docker_latest"


SCANNERS: tuple[ScannerSpec, ...] = (
    ScannerSpec("SYFT", "anchore/syft", "anchore/syft", "github_tag"),
    ScannerSpec("GRYPE", "anchore/grype", "anchore/grype", "github_tag"),
    ScannerSpec("GITLEAKS", "zricethezav/gitleaks", "gitleaks/gitleaks", "github_tag"),
    ScannerSpec("CHECKOV", "bridgecrew/checkov", "bridgecrewio/checkov", "docker_latest"),
    ScannerSpec("SEMGREP", "semgrep/semgrep", "semgrep/semgrep", "github_tag_no_v"),
    ScannerSpec("COSIGN", "ghcr.io/sigstore/cosign/cosign", "sigstore/cosign", "github_tag"),
)


def read_current_pins() -> dict[str, tuple[str, str]]:
    text = IMAGES_RS.read_text(encoding="utf-8")
    pins: dict[str, tuple[str, str]] = {}
    for match in PINNED_CONST_RE.finditer(text):
        pins[match.group("name")] = (match.group("repo"), match.group("digest"))
    expected = {spec.const_name for spec in SCANNERS}
    if set(pins) != expected:
        raise SystemExit(
            f"images.rs mismatch: expected {sorted(expected)}, found {sorted(pins)}"
        )
    return pins


def verify_sync(pins: dict[str, tuple[str, str]]) -> list[str]:
    problems: list[str] = []

    def require_pin(path: Path, const_name: str) -> None:
        repo, digest = pins[const_name]
        needle = f"{repo}@{digest}"
        if needle not in path.read_text(encoding="utf-8"):
            problems.append(f"{path.relative_to(ROOT)} does not pin {const_name} ({needle})")

    require_pin(RUST_YML, "GITLEAKS")
    require_pin(RUST_YML, "GRYPE")
    require_pin(RELEASE_YML, "SYFT")
    require_pin(RELEASE_IMAGE_SH, "COSIGN")
    for parity in (SCAN_PODS_JAVA, SCAN_PODS_JVM, K8S_PARITY_RS):
        require_pin(parity, "SYFT")
        require_pin(parity, "GRYPE")
    return problems


def latest_github_release(repo: str) -> str:
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "vectispire-scanner-pin-updater",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as err:
        raise RuntimeError(f"failed to query {url}: {err}") from err
    tag = payload.get("tag_name")
    if not isinstance(tag, str) or not tag.strip():
        raise RuntimeError(f"missing tag_name in {url}")
    return tag.strip()


def resolve_index_digest(repo: str, tag: str) -> str:
    ref = f"{repo}:{tag}"
    out = subprocess.check_output(
        ["docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"],
        text=True,
    )
    manifest = json.loads(out)
    digest = manifest.get("digest", "")
    if not DIGEST_RE.match(digest):
        raise RuntimeError(f"{ref} returned invalid digest: {digest!r}")
    return digest


def resolve_latest(spec: ScannerSpec) -> tuple[str, str]:
    if spec.tag_mode == "docker_latest":
        tag = "latest"
        version_label = latest_github_release(spec.github_repo)
    elif spec.tag_mode == "github_tag_no_v":
        version_label = latest_github_release(spec.github_repo)
        tag = version_label.lstrip("v")
    else:
        version_label = latest_github_release(spec.github_repo)
        tag = version_label
    digest = resolve_index_digest(spec.image_repo, tag)
    return version_label, digest


def replace_digest_everywhere(repo: str, old_digest: str, new_digest: str, paths: list[Path]) -> None:
    old = f"{repo}@{old_digest}"
    new = f"{repo}@{new_digest}"
    for path in paths:
        content = path.read_text(encoding="utf-8")
        updated = content.replace(old, new)
        if updated != content:
            path.write_text(updated, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify all files share identical pins")
    mode.add_argument("--apply", action="store_true", help="Resolve latest digests and update files")
    args = parser.parse_args()

    current = read_current_pins()
    problems = verify_sync(current)
    if args.check:
        if problems:
            for problem in problems:
                print(f"ERROR: {problem}", file=sys.stderr)
            return 1
        print(f"OK: {len(current)} scanner image pins are synchronized across CI, scripts, and parity tests.")
        return 0

    all_targets = [
        IMAGES_RS,
        RUST_YML,
        RELEASE_YML,
        RELEASE_IMAGE_SH,
        SCAN_PODS_JAVA,
        SCAN_PODS_JVM,
        K8S_PARITY_RS,
    ]
    changed = 0
    for spec in SCANNERS:
        repo, old_digest = current[spec.const_name]
        version_label, new_digest = resolve_latest(spec)
        if new_digest == old_digest:
            print(f"{spec.const_name}: up to date ({version_label} -> {old_digest})")
            continue
        print(f"{spec.const_name}: {old_digest} -> {new_digest} ({version_label})")
        replace_digest_everywhere(repo, old_digest, new_digest, all_targets)
        if spec.const_name == "COSIGN":
            for path in (IMAGES_RS, RELEASE_IMAGE_SH):
                text = path.read_text(encoding="utf-8")
                updated = re.sub(r"cosign v[0-9]+\.[0-9]+\.[0-9]+", f"cosign {version_label}", text)
                updated = re.sub(
                    r"ImageSignatureVerifier\.COSIGN`: v[0-9]+\.[0-9]+\.[0-9]+",
                    f"ImageSignatureVerifier.COSIGN`: {version_label}",
                    updated,
                )
                path.write_text(updated, encoding="utf-8")
        changed += 1

    if changed == 0:
        print("No scanner digest changes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
