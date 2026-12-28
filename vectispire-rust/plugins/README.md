# Vectispire Multi-Arch Language Plugin Scaffolds & CI SARIF Templates

This directory provides ready-to-build, multi-architecture (`linux/amd64`, `linux/arm64`), non-root, `--network none` container plugins matching Vectispire's sandbox contract (`PluginManifest` v1.0), plus CI/CD SARIF import recipes for compiler-dependent analyzers.

All SARIF results emitted by these plugins carry explicit `OWASP-A0X:2021` / `CWE-NNN` metadata so Vectispire places them directly into `/owasp` and the `owasp_category` backlog filter without AI.

## 1. Included offline container plugins (no build/network required)

| Folder | Languages | Analyzer | Primary OWASP 2021 categories |
| :--- | :--- | :--- | :--- |
| `cicd-zizmor/` | `yaml` | Zizmor (GitHub Actions / workflows) | `A08`, `A03`, `A01`, `A07`, `A05` |
| `rust-rustsec/` | `rust` | `cargo-audit --no-fetch` + baked `rustsec/advisory-db` | `A06`, `A08` |
| `java-pmd/` | `java` | PMD 7 (`security` + high-signal `errorprone`) | `A02`, `A03`, `A05`, `A07`, `A08` |
| `csharp-devskim/` | `csharp` | Microsoft DevSkim CLI | `A02`, `A03`, `A05`, `A07`, `A08` |

### Build, push by digest, sign with Cosign, and test under sandbox

```bash
PLUGIN=rust-rustsec
IMAGE="ghcr.io/your-org/vectispire-plugin-${PLUGIN}"

docker buildx build --platform linux/amd64,linux/arm64 \
  -t "${IMAGE}:1.0.0" --push "vectispire-rust/plugins/${PLUGIN}"

DIGEST="$(docker buildx imagetools inspect "${IMAGE}:1.0.0" --format '{{json .Manifest}}' | jq -r .digest)"
cosign sign "${IMAGE}@${DIGEST}"

# Local confinement smoke test identical to Vectispire's executor:
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid --user "$(id -u):$(id -g)" \
  --tmpfs "/repo/output:rw,noexec,nosuid,size=64m,uid=$(id -u),gid=$(id -g)" \
  -v "$PWD:/repo/source:ro" "${IMAGE}@${DIGEST}"
```

Update `image` (`repository@sha256:...`) and `signature` in `manifest.json`, register the plugin in Vectispire, and enable it on the target projects.

---

## 2. Compiler-dependent analyzers via CI/CD SARIF import (`POST /api/v1/repositories/{id}/sarif-imports`)

Analyzers that require compiling dependencies (`Maven`/`Gradle`, `NuGet`/MSBuild, `cargo clippy`) belong in the project's own CI build job rather than an offline `--network none` scan container. Because Vectispire's SARIF importer maps `owasp` and `cwe` properties directly into `/owasp`, these pipelines populate the dashboard with zero agent overhead:

- **Java (SpotBugs + FindSecBugs)**: run `mvn spotbugs:check` (or Gradle `spotbugsMain`) with `com.h3xstream.findsecbugs:findsecbugs-plugin`, convert XML/export SARIF (`spotbugsXmlToSarif` or `sarif-multitool`), and upload via `sarif-imports`.
- **.NET C# (SecurityCodeScan)**: install `SecurityCodeScan.VS2019` NuGet analyzer or `dotnet build /p:ErrorLog=scs.sarif,version=2.1`, then upload `scs.sarif` via `sarif-imports`.
- **Rust (`cargo-clippy` + `cargo-audit`)**:
  ```bash
  cargo clippy --all-targets --message-format=json -- \
    -W clippy::unwrap_used -W clippy::indexing_slicing \
    | clippy-sarif > clippy.sarif
  ```
  Upload `clippy.sarif` (and/or `cargo audit --format sarif`) via `sarif-imports`.
