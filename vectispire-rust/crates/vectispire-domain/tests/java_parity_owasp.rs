//! The OWASP module against the JVM: `java_parity_owasp/golden.rs` was printed by `parity/Owasp.java`, which
//! runs vectispire-common's and vectispire-core's own classes copied verbatim — the grid's rule, its English
//! and French sentences, the CSV, the bundle's section 15 as Java's bundle mapper writes it, the rules' OWASP
//! tagging, the week, the report's stored input and identifiers, its blocks, and the advisor's prompt.
//! Nothing here is derived from the Rust formula.

#![allow(clippy::expect_used, clippy::too_many_lines, clippy::type_complexity)]

use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::ai::{AdviceFacts, advice_messages};
use vectispire_domain::compliance::soa::{
    Applicability, Declaration, EvidenceSource, Implementation,
};
use vectispire_domain::gate::Observation;
use vectispire_domain::issue::FindingType;
use vectispire_domain::owasp::coverage::DeclaredGridExt;
use vectispire_domain::owasp::coverage::{
    self, DeclaredGrid, Evidence, Measurement, OwaspScope, Split, State, across_targets,
};
use vectispire_domain::owasp::{csv, markdown, review, weekly};
use vectispire_domain::owasp_tag;
use vectispire_domain::rules::Language;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::threat_intel::{Exploitation, KevListing};
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::jackson_json::to_jackson_pretty_vec as jackson_pretty;

#[derive(Debug)]
pub struct T {
    kind: &'static str,
    id: i64,
    observation: &'static str,
    examined: Option<&'static [&'static str]>,
    detected: Option<&'static [&'static str]>,
    rules: Option<&'static [&'static str]>,
}

#[derive(Debug)]
pub struct D {
    category: &'static str,
    applicability: &'static str,
    justification: Option<&'static str>,
    implementation: Option<&'static str>,
    source: &'static str,
    external: Option<&'static str>,
    owner: Option<&'static str>,
    by: &'static str,
    at: &'static str,
    due: Option<&'static str>,
}

#[derive(Debug)]
pub struct Case {
    eol: bool,
    code: bool,
    open_by_type: &'static [(&'static str, i64)],
    declared: &'static [&'static str],
    open_by_category: &'static [(&'static str, i64)],
    by_language: &'static [(&'static str, &'static [&'static str])],
    targets: &'static [T],
    declarations: &'static [D],
    scope: Option<(&'static str, i64, &'static str, bool, i64)>,
    unplaced: i64,
    grid: &'static str,
    target_grid: Option<&'static str>,
    csv_en: &'static str,
    csv_fr: &'static str,
    declared_grid: &'static str,
}

#[derive(Debug)]
pub struct E {
    kind: Option<&'static str>,
    severity: Option<&'static str>,
    identifier: Option<&'static str>,
    component: Option<&'static str>,
    location: Option<&'static str>,
    triage: Option<&'static str>,
    description: Option<&'static str>,
    declared: Option<&'static str>,
}

#[derive(Debug)]
pub struct Digest {
    name: &'static str,
    branch: Option<&'static str>,
    version: Option<&'static str>,
    open: usize,
    coverage: &'static [(&'static str, &'static str)],
    evidence: &'static [E],
    limit: usize,
    digest: &'static str,
    shown: &'static str,
}

include!("java_parity_owasp/golden.rs");

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn languages(names: &[&str]) -> BTreeSet<Language> {
    names
        .iter()
        .map(|n| Language::from_wire(n).expect("a language"))
        .collect()
}

fn owned(value: Option<&str>) -> Option<String> {
    value.map(str::to_owned)
}

fn measurement(case: &Case) -> Measurement {
    Measurement {
        end_of_life_enabled: case.eol,
        code_analysis_enabled: case.code,
        open_by_type: case
            .open_by_type
            .iter()
            .map(|(t, n)| (FindingType::from_wire(t).expect("a type"), *n))
            .collect(),
        declared_by_rules: case.declared.iter().map(|c| (*c).to_owned()).collect(),
        open_by_category: case
            .open_by_category
            .iter()
            .map(|(c, n)| ((*c).to_owned(), *n))
            .collect(),
        ..Measurement::default()
    }
}

fn evidence(case: &Case) -> Vec<Evidence> {
    let by_language: BTreeMap<Language, BTreeSet<String>> = case
        .by_language
        .iter()
        .map(|(l, cs)| {
            (
                Language::from_wire(l).expect("a language"),
                cs.iter().map(|c| (*c).to_owned()).collect(),
            )
        })
        .collect();
    case.targets
        .iter()
        .map(|t| {
            let target = if t.kind == "repository" {
                ScanTarget::Repository(RepositoryId(t.id))
            } else {
                ScanTarget::Container(ContainerId(t.id))
            };
            let observation = match t.observation {
                "OK" => Observation::Ok,
                "LAST_SCAN_FAILED" => Observation::LastScanFailed,
                _ => return Evidence::never_scanned(target),
            };
            Evidence::of(
                target,
                observation,
                t.examined.map(|types| {
                    types
                        .iter()
                        .map(|n| FindingType::from_wire(n).expect("a type"))
                        .collect()
                }),
                t.detected.map(languages).as_ref(),
                t.rules.map(languages).as_ref(),
                &by_language,
            )
        })
        .collect()
}

fn declarations(case: &Case) -> Vec<Declaration> {
    case.declarations
        .iter()
        .map(|d| Declaration {
            framework: coverage::FRAMEWORK.to_owned(),
            control_id: d.category.to_owned(),
            applicability: Applicability::from_wire(d.applicability).expect("applicability"),
            justification: owned(d.justification),
            implementation: d
                .implementation
                .map(|i| Implementation::from_wire(i).expect("implementation")),
            evidence_source: EvidenceSource::from_wire(d.source).expect("source"),
            external_evidence: owned(d.external),
            owner: owned(d.owner),
            decided_by: Some(d.by.to_owned()),
            decided_at: Instant::parse(d.at).expect("instant"),
            reviewed_at: Some(Instant::parse("2026-05-10T00:00:00Z").expect("instant")),
            review_due_at: d.due.map(|at| Instant::parse(at).expect("instant")),
        })
        .collect()
}

/// The one deliberate departure (`ARCHITECTURE.md`, "Differences with Java", Semgrep on a repository scan): code
/// analysis cannot be switched off in 2.0, so `CODE_ANALYSIS_OFF` and its sentences say only that the shipped rule
/// is installed. Put back into Java's words before comparing, so that every other byte is still the JVM's.
const JAVA_WORDS: [(&str, &str); 4] = [
    (
        "Only the rule this product ships is installed: code analysis runs, but reads almost nothing.",
        "Code analysis is off, or only the rule this product ships is installed.",
    ),
    (
        "and only the rule this product ships is installed,",
        "and code analysis is off, or only the rule this product ships is installed,",
    ),
    (
        "Seule la règle livrée avec ce produit est installée : l'analyse de code tourne, mais ne lit presque rien.",
        "L'analyse de code est désactivée, ou seule la règle livrée avec ce produit est installée.",
    ),
    (
        "et seule la règle livrée avec ce produit est installée : cette",
        "et l'analyse de code est désactivée ou seule la règle livrée avec ce produit est installée : cette",
    ),
];

fn as_java(text: &str) -> String {
    JAVA_WORDS
        .iter()
        .fold(text.to_owned(), |text, (rust, java)| {
            text.replace(rust, java)
        })
}

fn as_java_bytes(bytes: &[u8]) -> Vec<u8> {
    as_java(std::str::from_utf8(bytes).expect("utf-8")).into_bytes()
}

#[test]
fn every_grid_its_sentences_its_csv_and_section_15_are_the_jvms() {
    for (n, case) in GRIDS.iter().enumerate() {
        let measurement = measurement(case);
        let targets = evidence(case);
        let grid = coverage::assess(&measurement, &targets);
        let json = as_java_bytes(&jackson_pretty(&grid).expect("json"));
        assert_eq!(sha(&json), case.grid, "grid {n}");
        if let Some(expected) = case.target_grid {
            let own = coverage::assess_target(&measurement, &targets[0]);
            assert_eq!(
                sha(&as_java_bytes(&jackson_pretty(&own).expect("json"))),
                expected,
                "target grid {n}"
            );
        }
        let declared = declarations(case);
        let scope = case
            .scope
            .map(|(kind, id, name, partial, target_count)| OwaspScope {
                kind: kind.to_owned(),
                id,
                name: name.to_owned(),
                partial,
                target_count,
            });
        let find = |c: &str| declared.iter().find(|d| d.control_id == c);
        let en = as_java(&csv::render(
            &grid.lines,
            find,
            scope.as_ref(),
            AdviceLanguage::English,
        ));
        let fr = as_java(&csv::render(
            &grid.lines,
            find,
            scope.as_ref(),
            AdviceLanguage::French,
        ));
        assert_eq!(sha(en.as_bytes()), case.csv_en, "csv en {n}");
        assert_eq!(sha(fr.as_bytes()), case.csv_fr, "csv fr {n}");
        let full = DeclaredGrid::of(grid.clone(), &declared, scope.clone(), case.unplaced);
        let full_json = as_java_bytes(&jackson_pretty(&full).expect("json"));
        assert_eq!(sha(&full_json), case.declared_grid, "declared grid {n}");
        if json == FULL_GRID.as_bytes() {
            assert_eq!(en, FULL_CSV_EN);
            assert_eq!(fr, FULL_CSV_FR);
            assert_eq!(
                String::from_utf8(full_json).expect("utf-8"),
                FULL_DECLARED_GRID
            );
        }
    }
    let printed = GRIDS
        .iter()
        .filter(|c| {
            as_java_bytes(
                &jackson_pretty(&coverage::assess(&measurement(c), &evidence(c))).expect("json"),
            ) == FULL_GRID.as_bytes()
        })
        .count();
    assert!(printed >= 1, "the case printed in full is among the cases");
}

#[test]
fn a_fold_over_targets_is_the_jvms() {
    for (category, lines, expected) in FOLDS {
        let splits: Vec<Split> = lines
            .iter()
            .map(|(state, open, settled)| Split {
                id: (*category).to_owned(),
                state: State::from_wire(state).expect("state"),
                open: *open,
                settled: *settled,
            })
            .collect();
        let folded =
            across_targets(category, &splits).map(|s| (s.state.wire_name(), s.open, s.settled));
        assert_eq!(folded, *expected, "{category} {lines:?}");
    }
}

#[test]
fn the_rules_owasp_tagging_is_the_jvms() {
    for (content, declared, placed, reason, cwe) in TAGS {
        assert_eq!(
            owasp_tag::declared_in(content),
            *declared,
            "declared in {content:?}"
        );
        assert_eq!(
            owasp_tag::placed_in(content),
            *placed,
            "placed in {content:?}"
        );
        assert_eq!(
            owasp_tag::untagged_reason_of(content).map(|r| r.wire_name()),
            *reason,
            "reason of {content:?}"
        );
        assert_eq!(
            owasp_tag::category_of_cwe_declaration(content),
            *cwe,
            "cwe of {content:?}"
        );
    }
    let tally = owasp_tag::tally(TAGS.iter().map(|t| t.0));
    assert_eq!(serde_json::to_string(&tally).expect("json"), TALLY);
}

#[test]
fn a_week_starts_on_the_jvms_monday() {
    for (at, monday) in WEEKS {
        assert_eq!(
            weekly::week_of(Instant::parse(at).expect("instant")).java_string(),
            *monday,
            "{at}"
        );
    }
}

#[test]
fn the_reports_stored_input_and_identifiers_are_the_jvms() {
    for case in DIGESTS {
        let subject = review::Subject {
            target_name: case.name.to_owned(),
            branch: owned(case.branch),
            project_version: owned(case.version),
            open_issues: case.open,
            coverage: case
                .coverage
                .iter()
                .map(|(c, s)| ((*c).to_owned(), State::from_wire(s).expect("state")))
                .collect(),
        };
        let evidence: Vec<review::Evidence> = case
            .evidence
            .iter()
            .map(|e| review::Evidence {
                kind: owned(e.kind),
                severity: owned(e.severity),
                identifier: owned(e.identifier),
                component: owned(e.component),
                location: owned(e.location),
                triage: owned(e.triage),
                description: owned(e.description),
                declared_category: owned(e.declared),
            })
            .collect();
        assert_eq!(
            review::digest(&subject, &evidence, case.limit),
            case.digest,
            "{}",
            case.name
        );
        assert_eq!(
            review::write_identifiers(&review::identifiers_shown(&evidence, case.limit)),
            case.shown,
            "{}",
            case.name
        );
    }
    assert_eq!(review::PROMPT, PROMPT);
    assert_eq!(review::user_message("data\nline"), USER_MESSAGE);
    assert_eq!(
        review::write_identifiers(&[
            "a\"b\\c".to_owned(),
            "\u{1}\u{1f}\u{8}\t\n\u{c}\r".to_owned(),
            "é/𝄞".to_owned()
        ]),
        IDENTIFIERS_ESCAPED
    );
}

#[test]
fn the_reports_blocks_are_the_jvms() {
    for (text, blocks) in MARKDOWN {
        assert_eq!(
            serde_json::to_string(&markdown::parse(text)).expect("json"),
            *blocks,
            "{text:?}"
        );
    }
}

#[test]
fn what_the_advisor_sends_the_model_is_the_jvms() {
    for (id, package, version, fix, kev, epss, language, prompt) in ADVICE {
        let facts = AdviceFacts {
            id: (*id).to_owned(),
            package: owned(*package),
            version: owned(*version),
            fix: owned(*fix),
            exploitation: Exploitation {
                kev: match *kev {
                    "LISTED" => KevListing::Listed,
                    "NOT_LISTED" => KevListing::NotListed,
                    _ => KevListing::Unknown,
                },
                epss: *epss,
            },
        };
        let language = AdviceLanguage::from_wire(language).expect("language");
        let messages = advice_messages(&facts, language);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1].content, *prompt, "{id}");
    }
}
