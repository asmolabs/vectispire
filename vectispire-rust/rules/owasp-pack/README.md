# Vectispire OWASP Top 10:2021 Semgrep Rule Pack (Java, .NET C#, Python, Rust)

This optional rule pack is written natively for Vectispire (no third-party Commons Clause licence) so operators can populate `/owasp` across **Java / Spring Boot**, **.NET C# / ASP.NET Core**, **Python**, and **Rust** deterministically without AI.

It is kept separate from `rules/semgrep/python/dangerous-eval.yaml` (`BUNDLED`) so a fresh installation stays in `CoverageState::Unconfigured` until an operator chooses to activate it.

## Layout & why folder names matter

```text
owasp-pack/
  java/owasp-java-2021.yaml
  csharp/owasp-csharp-2021.yaml
  python/owasp-python-2021.yaml
  rust/owasp-rust-2021.yaml
```

Vectispire credits language coverage on `/owasp` when uploaded files keep their `<language>/...` relative path (`StoredFile::rule_tree_path()` -> `semgrep/<language>/...`), and places findings when rules declare `metadata.category: security` and `A01:2021`..`A10:2021` (or an OWASP 2021-mapped CWE).

## Activation options

1. **Upload via UI / API (`POST /api/v1/rule-sets`)**: upload the 4 YAML files preserving their `<language>/owasp-<language>-2021.yaml` `originalName` (or select the `owasp-pack/` folder in the browser uploader), then activate the rule set.
2. **Executor directory (`VECTISPIRE_SEMGREP_RULES_DIR`)**: point the agent/worker at `/path/to/rules/owasp-pack` when no database rule set is active (note: for language credit on `/owasp` coverage accounting, activating a rule set in the control plane is recommended because the control plane inspects `t_semgrep_rule_set`).

## Complementary non-SAST / SARIF tools

SAST alone is strongest on `A01, A02, A03, A05, A07, A08, A10` and weaker on `A04` (design) and `A09` (monitoring). Vectispire ingests OWASP 2021 tags (`owasp`, `owaspCategory`, `tags`) and CWE mappings (`cwe`, `cwes`, `taxa`, `rule.relationships`) from both **Plugins** (`FindingType::Plugin`) and **CI SARIF imports** (`FindingType::Imported`), allowing tools such as **SpotBugs + FindSecBugs** (Java), **SecurityCodeScan / DevSkim** (.NET), **Bandit / Ruff** (Python), **cargo-audit / cargo-deny** (Rust), **Zizmor** (CI/CD `A08`), and **OWASP ZAP** (DAST) to light up `/owasp` directly without AI.
