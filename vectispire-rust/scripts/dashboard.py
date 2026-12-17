#!/usr/bin/env python3
"""The Rust implementation's dashboard, DASHBOARD.md — its figures read from the code, never typed.

    python3 vectispire-rust/scripts/dashboard.py            # rewrites the generated sections
    python3 vectispire-rust/scripts/dashboard.py --record   # and adds this commit to the history

Generated sections sit between `<!-- generated:NAME -->` and `<!-- /generated:NAME -->`; everything
else (decisions waiting, next steps, points of attention) is written by hand and kept as it is.
A figure typed by hand is a figure nobody updates: the routes served are read from the router, the
contracts from contracts/external-routes.txt and Java's openapi.json, the ASVS counts from the
generated register, the module statuses from ARCHITECTURE.md, the history from git and history.csv.
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

RUST = Path(__file__).resolve().parent.parent
REPO = RUST.parent
DASHBOARD = RUST / "DASHBOARD.md"
HISTORY = RUST / "status" / "history.csv"
ROUTER = RUST / "crates/vectispire-server/src/routes.rs"
CONTRACTS = RUST / "contracts/external-routes.txt"
OPENAPI = RUST / "contracts/openapi.json"
ASVS = REPO / "docs/architecture/security/en/ASVS_RUST.en.md"
ARCHITECTURE = RUST / "ARCHITECTURE.md"
METHODS = ("get", "post", "put", "patch", "delete")
FAMILIES = {"agent": "Protocole agent", "ci": "API CI/CD et intégrations", "inbound": "Intégrations entrantes"}
FIELDS = ["date", "commit", "routes", "external", "asvs_done", "asvs_partial", "asvs_todo", "tests", "lines"]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()


def shape(path: str) -> str:
    """A path with its parameters unnamed: `{scan_id}` and `{scanId}` are one route. A last segment
    with a suffix (`{token}.svg`) is one parameter: axum takes no suffix after a capture, so the Rust
    router names `{file}` and reads the extension itself."""
    return re.sub(r"\{[^}]+\}", "{}", re.sub(r"\{[^}]+\}\.[a-z]+$", "{}", path))


def served() -> set[tuple[str, str]]:
    # Every module of the router: a module may declare its own routes and be merged (`posture::routes()`).
    routes_dir = RUST / "crates/vectispire-server/src/routes"
    text = "\n".join(p.read_text() for p in [ROUTER, *sorted(routes_dir.rglob("*.rs"))])
    routes = set()
    for match in re.finditer(r'\.route\(\s*"([^"]+)",\s*(.*?)\)\s*(?=\.route|\.with_state|\n\s*\.merge|//|\n\s*\})', text, re.S):
        path, handlers = match.groups()
        for method in re.findall(r"\b(get|post|put|patch|delete)\(", handlers):
            routes.add((method.upper(), shape(path)))
    return routes


def contracts() -> list[tuple[str, str, str]]:
    listed = []
    for line in CONTRACTS.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            method, path, family = line.split()
            listed.append((method, shape(path), family))
    return listed


def java_routes() -> set[tuple[str, str]]:
    paths = json.loads(OPENAPI.read_text())["paths"]
    return {(m.upper(), shape(p)) for p, ops in paths.items() for m in ops if m in METHODS}


def asvs() -> list[list[str]]:
    rows = []
    for line in ASVS.read_text().splitlines():
        if re.match(r"\| (V\d+ |\*\*Total)", line):
            rows.append([cell.strip().strip("*") for cell in line.strip("|").split("|")])
    return rows


def modules() -> list[tuple[str, str]]:
    text = ARCHITECTURE.read_text()
    table = text[text.index("| Java module |"):].split("\n\n", 1)[0].splitlines()[2:]
    found = []
    for row in table:
        cells = [c.strip() for c in row.strip("|").split("|")]
        status = cells[-1]
        bold = re.match(r"\*\*(.+?)\*\*:?\s*(.*)", status)
        headline, rest = (bold.group(1), bold.group(2)) if bold else (status, "")
        found.append((cells[0], headline, rest))
    return found


def tests() -> dict[str, int]:
    counts = {}
    for crate in sorted((RUST / "crates").iterdir()):
        n = sum(len(re.findall(r"#\[(?:tokio::)?test\]", f.read_text())) for f in crate.rglob("*.rs"))
        counts[crate.name.removeprefix("vectispire-")] = n
    return counts


def lines() -> dict[str, int]:
    return {
        crate.name.removeprefix("vectispire-"): sum(len(f.read_text().splitlines()) for f in (crate / "src").rglob("*.rs"))
        for crate in sorted((RUST / "crates").iterdir())
    }


def bar(part: int, whole: int, width: int = 20) -> str:
    filled = round(width * part / whole) if whole else 0
    return "█" * filled + "░" * (width - filled) + f" {100 * part / whole:.0f} %" if whole else "—"


def measure() -> dict:
    rust, java, listed = served(), java_routes(), contracts()
    total = next(r for r in asvs() if r[0] == "Total")
    return {
        "rust": rust,
        "java": java,
        "listed": listed,
        "asvs": asvs(),
        "asvs_total": total,
        "modules": modules(),
        "tests": tests(),
        "lines": lines(),
    }


def summary(m: dict) -> dict[str, str]:
    external_served = sum((meth, path) in m["rust"] for meth, path, _ in m["listed"])
    return {
        "routes": str(len(m["rust"] & m["java"])),
        "external": str(external_served),
        "asvs_done": m["asvs_total"][1],
        "asvs_partial": m["asvs_total"][2],
        "asvs_todo": m["asvs_total"][3],
        "tests": str(sum(m["tests"].values())),
        "lines": str(sum(m["lines"].values())),
    }


def section_overview(m: dict) -> str:
    s = summary(m)
    dirty = git("status", "--porcelain", "--", "vectispire-rust")
    head = f"`{git('rev-parse', '--short', 'HEAD')}` sur `{git('rev-parse', '--abbrev-ref', 'HEAD')}`"
    if dirty:
        head += f" + {len(dirty.splitlines())} fichier(s) non commités"
    applicable = int(m["asvs_total"][6]) - int(m["asvs_total"][5])
    done = int(s["asvs_done"])
    return "\n".join([
        f"État au {dt.date.today():%d/%m/%Y}, {head}.",
        "",
        "| Indicateur | Valeur | Progression |",
        "|---|---|---|",
        f"| Routes servies par Rust (OpenAPI) | {s['routes']} / {len(m['java'])} | {bar(int(s['routes']), len(m['java']))} |",
        f"| Contrats externes (agent, CI/CD, entrants) | {s['external']} / {len(m['listed'])} | {bar(int(s['external']), len(m['listed']))} |",
        f"| Exigences ASVS niveau 2 implémentées | {done} / {applicable} applicables | {bar(done, applicable)} |",
        f"| Exigences ASVS partielles / à faire | {s['asvs_partial']} / {s['asvs_todo']} | |",
        f"| Tests (déclarés) | {s['tests']} | |",
        f"| Lignes de Rust (`src/`) | {s['lines']} | |",
    ])


def section_contracts(m: dict) -> str:
    out = ["| Famille | Servies | Progression |", "|---|---|---|"]
    details = []
    for family, label in FAMILIES.items():
        routes = [(meth, path) for meth, path, fam in m["listed"] if fam == family]
        done = [r for r in routes if r in m["rust"]]
        out.append(f"| {label} | {len(done)} / {len(routes)} | {bar(len(done), len(routes))} |")
        details.append(f"**{label}**\n")
        details += [f"- {'✅' if r in m['rust'] else '⬜'} `{r[0]} {r[1]}`" for r in routes]
        details.append("")
    return "\n".join(out + ["", "<details><summary>Le détail, route par route</summary>", "", *details, "</details>"])


def section_modules(m: dict) -> str:
    icon = lambda headline: ("✅" if headline.startswith("done") else "⬜" if headline.startswith("to do") else "🟡")
    out = ["| Module Java | État | Détail |", "|---|---|---|"]
    for module, headline, rest in m["modules"]:
        out.append(f"| {module} | {icon(headline)} {headline} | {rest.replace('|', '/')} |")
    return "\n".join(out + ["", "_Lu dans le tableau des modules d'`ARCHITECTURE.md`: c'est là qu'un état se met à jour._"])


def section_asvs(m: dict) -> str:
    out = ["| Chapitre | ✅ | 🟡 | ❌ | ⚠️ | ➖ | Implémenté (sur l'applicable) |", "|---|---|---|---|---|---|---|"]
    for row in m["asvs"]:
        done, partial, todo, deviation, na, total = map(int, row[1:7])
        applicable = total - na
        out.append(f"| {row[0]} | {done} | {partial} | {todo} | {deviation} | {na} | {bar(done, applicable, 10)} |")
    return "\n".join(out)


def section_tests(m: dict) -> str:
    out = ["| Crate | Tests | Lignes (`src/`) |", "|---|---|---|"]
    out += [f"| `{c}` | {m['tests'][c]} | {m['lines'][c]} |" for c in m["tests"]]
    return "\n".join(out + ["", "_Déclarés, pas exécutés: les suites base de données tournent par `scripts/test-databases.sh` sur MySQL 9.4, PostgreSQL 17.6 et 19.0._"])


def section_history() -> str:
    if not HISTORY.exists():
        return "_Aucun relevé encore: `scripts/dashboard.py --record` en ajoute un par commit._"
    rows = list(csv.DictReader(HISTORY.open()))
    out = ["| Date | Commit | Routes | Contrats ext. | ASVS ✅ / 🟡 / ❌ | Tests | Lignes |", "|---|---|---|---|---|---|---|"]
    previous = None
    for row in rows:
        delta = lambda key: "" if previous is None else f" ({int(row[key]) - int(previous[key]):+d})"
        out.append(
            f"| {row['date']} | `{row['commit']}` | {row['routes']}{delta('routes')} | {row['external']}{delta('external')} "
            f"| {row['asvs_done']} / {row['asvs_partial']} / {row['asvs_todo']} | {row['tests']}{delta('tests')} | {row['lines']}{delta('lines')} |"
        )
        previous = row
    return "\n".join(out)


def section_commits() -> str:
    log = git("log", "--format=%ad|%h|%s", "--date=short", "-n", "30", "--", "vectispire-rust", ".claude", "docs/architecture/security")
    out = ["| Date | Commit | Sujet |", "|---|---|---|"]
    for line in log.splitlines():
        date, sha, subject = line.split("|", 2)
        out.append(f"| {date} | `{sha}` | {subject.replace('|', '/')} |")
    return "\n".join(out)


TEMPLATE = """# Tableau de bord — Vectispire en Rust

Le suivi de la réécriture Rust (`vectispire-rust/`). **Les sections marquées « généré » sont lues dans le
code** par `scripts/dashboard.py` — ne les modifiez pas à la main, elles seraient réécrites. Les autres
sections s'écrivent à la main.

```bash
python3 vectispire-rust/scripts/dashboard.py            # met à jour les chiffres
python3 vectispire-rust/scripts/dashboard.py --record   # et ajoute le commit courant à l'évolution
```

## En bref _(généré)_

<!-- generated:overview -->
<!-- /generated:overview -->

## Décisions en attente

_À la main: ce qui attend un arbitrage, avec la date où la question a été posée._

## Prochaines étapes

_À la main, dans l'ordre._

## Points d'attention

_À la main: risques, dettes acceptées, ce qui n'a pas pu être vérifié._

## Contrats externes _(généré)_

Ce qu'un autre programme appelle — l'agent de la version précédente, les pipelines CI/CD, les
intégrations — et qui doit répondre exactement comme Java.

<!-- generated:contracts -->
<!-- /generated:contracts -->

## Modules _(généré)_

<!-- generated:modules -->
<!-- /generated:modules -->

## OWASP ASVS 5.0 niveau 2 _(généré)_

Le registre complet: [`ASVS_RUST.fr.md`](../docs/architecture/security/fr/ASVS_RUST.fr.md).

<!-- generated:asvs -->
<!-- /generated:asvs -->

## Tests et taille _(généré)_

<!-- generated:tests -->
<!-- /generated:tests -->

## Évolution _(généré)_

Un relevé par commit, ajouté par `--record`; l'écart avec le relevé précédent entre parenthèses.

<!-- generated:history -->
<!-- /generated:history -->

## Commits _(généré)_

<!-- generated:commits -->
<!-- /generated:commits -->
"""


def render(text: str, sections: dict[str, str]) -> str:
    for name, body in sections.items():
        pattern = re.compile(rf"(<!-- generated:{name} -->\n).*?(<!-- /generated:{name} -->)", re.S)
        if not pattern.search(text):
            raise SystemExit(f"DASHBOARD.md has lost its markers for '{name}'")
        text = pattern.sub(lambda match: match.group(1) + body + "\n" + match.group(2), text)
    return text


def record(m: dict) -> None:
    # A reading of a tree with uncommitted changes is "after this commit", marked with a +: recorded
    # just before a commit, it describes what that commit adds.
    commit = git("rev-parse", "--short", "HEAD") + ("+" if git("status", "--porcelain", "--", "vectispire-rust") else "")
    rows = list(csv.DictReader(HISTORY.open())) if HISTORY.exists() else []
    if rows and rows[-1]["commit"] == commit:
        rows.pop()  # the same commit measured again: the newer reading replaces it
    rows.append({"date": f"{dt.date.today():%Y-%m-%d}", "commit": commit, **summary(m)})
    HISTORY.parent.mkdir(exist_ok=True)
    with HISTORY.open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    m = measure()
    if mode == "--record":
        record(m)
    current = DASHBOARD.read_text() if DASHBOARD.exists() else TEMPLATE
    sections = {
        "overview": section_overview(m),
        "contracts": section_contracts(m),
        "modules": section_modules(m),
        "asvs": section_asvs(m),
        "tests": section_tests(m),
        "history": section_history(),
        "commits": section_commits(),
    }
    updated = render(current, sections)
    DASHBOARD.write_text(updated)
    print(f"wrote {DASHBOARD.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
