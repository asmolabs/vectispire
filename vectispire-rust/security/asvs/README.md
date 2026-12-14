# OWASP ASVS register of the Rust rewrite

The register itself is generated, in two languages:
[`docs/architecture/security/en/ASVS_RUST.en.md`](../../../docs/architecture/security/en/ASVS_RUST.en.md) ·
[`docs/architecture/security/fr/ASVS_RUST.fr.md`](../../../docs/architecture/security/fr/ASVS_RUST.fr.md).

| File | What it is |
|---|---|
| `asvs-5.0.0.en.json`, `asvs-5.0.0.fr.json` | OWASP's official flat export of ASVS 5.0.0, English and French, copied unchanged from [OWASP/ASVS at `v5.0.0`](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0) |
| `assessment.py` | how each level 1 and 2 requirement is met — status, text in both languages, proof |
| `annexes.en.md`, `annexes.fr.md` | the documents ASVS asks for (inventories, sessions, authorization, logging…) |
| `register.py` | writes the two registers; `--check` fails if a requirement is unassessed, a rule matches nothing, a proof names a file or a test that does not exist, or the registers are stale |

```bash
python3 vectispire-rust/security/asvs/register.py          # after changing an input
python3 vectispire-rust/security/asvs/register.py --check  # in the quality gate
python3 scripts/check-asvs-published.py --write            # then republish the auditors' copy
```

**The user-guide site publishes the register for auditors**, as `docs-site/reference/asvs-register{,.fr}.md`:
the generated register unchanged under a header giving the ASVS version, the product version and the day
the published register last changed. `scripts/check-asvs-published.py` (no argument) fails when the copy
and the register differ; `docs-consistency` in `ci.yml` and `checks` in `rust.yml` run it.

**A change that adds, removes or moves a control updates `assessment.py` in the same commit**, and a
new test that proves a requirement is named as its proof. A new ASVS release is a new pair of JSON
files: `--check` then lists every requirement the assessment does not cover yet.

## Licence of the ASVS files

The OWASP Application Security Verification Standard 5.0.0 is © OWASP Foundation and licensed under
[Creative Commons Attribution-ShareAlike 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The two
JSON files are redistributed unchanged under that licence; the registers quote their requirement texts
unchanged and attribute them.

| File | SHA-256 |
|---|---|
| `asvs-5.0.0.en.json` | `8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311` |
| `asvs-5.0.0.fr.json` | `c98ed9387bace9550d96cdfe87d7a7a0c85f566d9f5c830501a13f5f644a7b5f` |
