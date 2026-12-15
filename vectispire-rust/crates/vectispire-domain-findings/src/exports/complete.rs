//! A target's issues, complete — what a person or an auditor reads in a spreadsheet or a document: the tool
//! that reported each one, what it is, where, how to remediate it, and everything that was decided about it.
//! Rust's own (2.0.0): Java's `issues.csv` and `posture.pdf` stay as they were, being read by pipelines.
//!
//! **The remediation is this product's, never a model's**: an export of fifty thousand issues does not ask a
//! model fifty thousand times, and a document handed to an auditor says only what was read — the component,
//! the version recorded as fixed, the rule, the place. A model's advice stays on the issue's screen, said to
//! be one.
//!
//! **Formulas neutralised**, as every CSV here ([`super::csv::neutralize`]): a triage comment or a path is
//! exactly the free text somebody would use to run a formula in the reader's spreadsheet.

use super::csv::cell;
use crate::advisor::{AdviceLanguage, upgrade};
use crate::issue::{FindingType, Severity};
use crate::issue_view::{IssueView, TriageDecision};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// One issue as the complete exports write it.
#[derive(Debug, Clone, PartialEq)]
pub struct CompleteIssue {
    pub issue: IssueView,
    /// Every triage transition, oldest first.
    pub decisions: Vec<TriageDecision>,
    pub remediation: Remediation,
}

impl CompleteIssue {
    #[must_use]
    pub fn of(issue: IssueView, decisions: Vec<TriageDecision>, language: AdviceLanguage) -> Self {
        let remediation = Remediation::of(&issue, language);
        Self {
            issue,
            decisions,
            remediation,
        }
    }

    /// The issue's severity, `unknown` when it has none or one this build does not know.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.issue
            .severity
            .as_ref()
            .and_then(Lenient::known)
            .unwrap_or(Severity::Unknown)
    }
}

/// How to remediate an issue: what to do, the version to reach when one is recorded, and the command that
/// does it when the component's ecosystem has one safe to paste.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remediation {
    pub action: String,
    pub version: Option<String>,
    pub command: Option<String>,
}

fn present(value: Option<&String>) -> Option<&str> {
    value.map(|v| v.trim()).filter(|v| !v.is_empty())
}

/// `english` or `french`, as the reader asked.
const fn say<'a>(language: AdviceLanguage, english: &'a str, french: &'a str) -> &'a str {
    match language {
        AdviceLanguage::English => english,
        AdviceLanguage::French => french,
    }
}

impl Remediation {
    /// The remediation of one issue, by what it is — a component to upgrade, a secret to revoke, a rule or a
    /// check to satisfy — built only from what the issue records.
    #[must_use]
    pub fn of(issue: &IssueView, language: AdviceLanguage) -> Self {
        let l = language;
        let package = present(issue.package_name.as_ref());
        let version = present(issue.package_version.as_ref());
        let fix = present(issue.fix_versions.as_ref());
        let rule = present(issue.identifier.as_ref());
        let place = present(issue.file_path.as_ref()).map(|path| match issue.line {
            Some(line) => format!("{path}:{line}"),
            None => path.to_owned(),
        });
        let at = place
            .as_ref()
            .map(|place| format!(" {} {place}", say(l, "at", "dans")))
            .unwrap_or_default();
        let action = match issue.kind.known() {
            Some(FindingType::Vulnerability) => match (fix, package) {
                (Some(fix), Some(package)) => match version {
                    Some(version) => say(l, "Upgrade {p} from version {v} to {f}.", "Mettre à jour {p} de la version {v} vers {f}.")
                        .replace("{p}", package)
                        .replace("{v}", version)
                        .replace("{f}", fix),
                    None => say(l, "Upgrade {p} to {f}.", "Mettre à jour {p} vers {f}.")
                        .replace("{p}", package)
                        .replace("{f}", fix),
                },
                (Some(fix), None) => say(
                    l,
                    "Upgrade the affected component to {f}.",
                    "Mettre à jour le composant concerné vers {f}.",
                )
                .replace("{f}", fix),
                (None, _) => say(
                    l,
                    "No fixed version is published: apply the advisory's mitigation, or record the accepted risk \
                     with its justification and a review date.",
                    "Aucune version corrigée n'est publiée : appliquer la mesure d'atténuation de l'avis, ou \
                     consigner le risque accepté avec sa justification et une date de revue.",
                )
                .to_owned(),
            },
            Some(FindingType::Eol) => say(
                l,
                "{c} is no longer supported: move to a supported version.",
                "{c} n'est plus maintenu : passer à une version maintenue.",
            )
            .replace("{c}", &component(package, version, l)),
            Some(FindingType::License) => say(
                l,
                "Check the licence of {c} against the licence policy: replace the component, or record an \
                 exception with its justification.",
                "Vérifier la licence de {c} au regard de la politique de licences : remplacer le composant, ou \
                 consigner une exception avec sa justification.",
            )
            .replace("{c}", &component(package, version, l)),
            Some(FindingType::Secret) => format!(
                "{}{at}. {}",
                say(l, "Revoke this secret and issue a new one", "Révoquer ce secret et en émettre un nouveau"),
                say(
                    l,
                    "Then remove it from the code and from the history: a committed secret stays readable in \
                     every clone.",
                    "Puis le retirer du code et de l'historique : un secret commité reste lisible dans chaque \
                     clone.",
                )
            ),
            Some(FindingType::Iac) => format!(
                "{}{}{at}.",
                say(l, "Correct the configuration flagged by check", "Corriger la configuration signalée par le contrôle"),
                rule.map(|rule| format!(" {rule}")).unwrap_or_default()
            ),
            Some(FindingType::Sast) => format!(
                "{}{at}{}: {}",
                say(l, "Review the code", "Revoir le code"),
                rule.map(|rule| format!(" ({} {rule})", say(l, "rule", "règle")))
                    .unwrap_or_default(),
                say(
                    l,
                    "fix it, or record why it cannot be exploited.",
                    "le corriger, ou consigner pourquoi il n'est pas exploitable.",
                )
            ),
            Some(FindingType::AiReview) => format!(
                "{}{at}: {}",
                say(l, "Review the model's finding", "Examiner le constat du modèle"),
                say(
                    l,
                    "confirm and fix it, or dismiss it with a reason.",
                    "le confirmer et le corriger, ou l'écarter en donnant la raison.",
                )
            ),
            Some(FindingType::Plugin | FindingType::Imported | FindingType::Quality) | None => format!(
                "{}{at}{}.",
                say(l, "Follow the reporting tool's guidance", "Suivre les indications de l'outil qui l'a signalé"),
                present(issue.link.as_ref())
                    .map(|link| format!(" ({link})"))
                    .unwrap_or_default()
            ),
        };
        let upgrades = matches!(
            issue.kind.known(),
            Some(FindingType::Vulnerability | FindingType::Eol)
        );
        let command = upgrades
            .then(|| upgrade(issue.purl.as_deref(), fix))
            .flatten()
            .map(|(command, _)| command)
            .filter(|command| !command.is_empty());
        Self {
            action,
            version: fix.filter(|_| upgrades).map(str::to_owned),
            command,
        }
    }
}

/// `package version`, or the words for an unknown component.
fn component(package: Option<&str>, version: Option<&str>, l: AdviceLanguage) -> String {
    match (package, version) {
        (Some(package), Some(version)) => format!("{package} {version}"),
        (Some(package), None) => package.to_owned(),
        (None, _) => say(l, "the component", "le composant").to_owned(),
    }
}

/// `yyyy-MM-dd HH:mm UTC`, as the documents write an instant — written here rather than taken from `report`,
/// which reads this module: the domain's modules form no cycle.
fn stamp(instant: Instant) -> String {
    let seconds = instant.display_seconds();
    format!(
        "{} UTC",
        seconds
            .get(..seconds.len().saturating_sub(3))
            .unwrap_or(&seconds)
    )
}

/// One triage transition on a line: when, from what to what, why, by whom, until when — and the comment.
#[must_use]
pub fn decision_line(decision: &TriageDecision, l: AdviceLanguage) -> String {
    let status = |s: Option<&Lenient<crate::issue::TriageStatus>>| {
        s.map_or_else(|| "—".to_owned(), |s| s.as_str().to_owned())
    };
    let mut line = format!(
        "{}: {} → {}",
        decision.occurred_at.map(stamp).unwrap_or_default(),
        status(decision.from_status.as_ref()),
        status(decision.to_status.as_ref())
    );
    if let Some(justification) = present(decision.justification.as_ref()) {
        line.push_str(&format!(" ({justification})"));
    }
    if let Some(actor) = present(decision.actor.as_ref()) {
        line.push_str(&format!(" {} {actor}", say(l, "by", "par")));
    }
    if let Some(origin) = present(decision.origin.as_ref()) {
        line.push_str(&format!(" [{origin}]"));
    }
    if let Some(until) = decision.expires_at {
        line.push_str(&format!(
            ", {} {}",
            say(l, "until", "jusqu'au"),
            stamp(until)
        ));
    }
    if let Some(comment) = present(decision.comment.as_ref()) {
        line.push_str(&format!(" — {comment}"));
    }
    line
}

/// Canonical, so a file compared byte for byte does not depend on the zone of the machine that wrote it.
fn instant(value: Option<Instant>) -> String {
    value.map(Instant::canonical_millis).unwrap_or_default()
}

fn number(value: Option<f64>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

fn text(value: Option<&String>) -> String {
    value.cloned().unwrap_or_default()
}

/// One column: its header and its value, declared together so the two cannot drift apart.
struct Column {
    header: &'static str,
    value: fn(&CompleteIssue, AdviceLanguage) -> String,
}

/// The headers are the API's words, the same in both languages, so a pipeline reads either file; the
/// sentences — the remediation, the decisions — are in the reader's.
const COLUMNS: &[Column] = &[
    Column {
        header: "id",
        value: |c, _| c.issue.id.to_string(),
    },
    Column {
        header: "type",
        value: |c, _| c.issue.kind.as_str().to_owned(),
    },
    Column {
        header: "identifier",
        value: |c, _| text(c.issue.identifier.as_ref()),
    },
    Column {
        header: "severity",
        value: |c, _| c.severity().wire_name().to_owned(),
    },
    Column {
        header: "cvss_score",
        value: |c, _| number(c.issue.cvss_score),
    },
    Column {
        header: "cvss_vector",
        value: |c, _| text(c.issue.cvss_vector.as_ref()),
    },
    Column {
        header: "epss_score",
        value: |c, _| number(c.issue.epss_score),
    },
    Column {
        header: "is_kev",
        value: |c, _| c.issue.is_kev.to_string(),
    },
    Column {
        header: "owasp_category",
        value: |c, _| text(c.issue.owasp_category.as_ref()),
    },
    Column {
        header: "tool",
        value: |c, _| c.issue.detected_by().unwrap_or_default().to_owned(),
    },
    Column {
        header: "tool_version",
        value: |c, _| text(c.issue.tool_version.as_ref()),
    },
    Column {
        header: "package_name",
        value: |c, _| text(c.issue.package_name.as_ref()),
    },
    Column {
        header: "package_version",
        value: |c, _| text(c.issue.package_version.as_ref()),
    },
    Column {
        header: "purl",
        value: |c, _| text(c.issue.purl.as_ref()),
    },
    Column {
        header: "dependency",
        value: |c, _| match c.issue.is_direct_dependency {
            Some(true) => "direct".to_owned(),
            Some(false) => "transitive".to_owned(),
            None => String::new(),
        },
    },
    Column {
        header: "file_path",
        value: |c, _| text(c.issue.file_path.as_ref()),
    },
    Column {
        header: "line",
        value: |c, _| c.issue.line.map(|l| l.to_string()).unwrap_or_default(),
    },
    Column {
        header: "description",
        value: |c, _| text(c.issue.description.as_ref()),
    },
    Column {
        header: "link",
        value: |c, _| text(c.issue.link.as_ref()),
    },
    Column {
        header: "state",
        value: |c, _| c.issue.state.as_str().to_owned(),
    },
    Column {
        header: "first_seen_at",
        value: |c, _| instant(Some(c.issue.first_seen_at)),
    },
    Column {
        header: "last_seen_at",
        value: |c, _| instant(Some(c.issue.last_seen_at)),
    },
    Column {
        header: "resolved_at",
        value: |c, _| instant(c.issue.resolved_at),
    },
    Column {
        header: "times_seen",
        value: |c, _| c.issue.times_seen.to_string(),
    },
    Column {
        header: "fix_state",
        value: |c, _| text(c.issue.fix_state.as_ref()),
    },
    Column {
        header: "fix_versions",
        value: |c, _| text(c.issue.fix_versions.as_ref()),
    },
    Column {
        header: "remediation",
        value: |c, _| c.remediation.action.clone(),
    },
    Column {
        header: "remediation_version",
        value: |c, _| text(c.remediation.version.as_ref()),
    },
    Column {
        header: "remediation_command",
        value: |c, _| text(c.remediation.command.as_ref()),
    },
    Column {
        header: "triage_status",
        value: |c, _| c.issue.triage_status.as_str().to_owned(),
    },
    Column {
        header: "triage_justification",
        value: |c, _| text(c.issue.triage_justification.as_ref()),
    },
    Column {
        header: "triage_comment",
        value: |c, _| text(c.issue.triage_comment.as_ref()),
    },
    Column {
        header: "triaged_by",
        value: |c, _| text(c.issue.triaged_by.as_ref()),
    },
    Column {
        header: "triaged_at",
        value: |c, _| instant(c.issue.triaged_at),
    },
    Column {
        header: "triage_expires_at",
        value: |c, _| instant(c.issue.triage_expires_at),
    },
    // Who asked for the exception and who approved it (lot I §4): `four_eyes`, or `legacy` for an acceptance
    // from before 2.1 that names no second person — the sample an auditor tests reads both.
    Column {
        header: "triage_requested_by",
        value: |c, _| text(c.issue.triage_requested_by.as_ref()),
    },
    Column {
        header: "triage_approved_by",
        value: |c, _| text(c.issue.triage_approved_by.as_ref()),
    },
    Column {
        header: "triage_approved_at",
        value: |c, _| instant(c.issue.triage_approved_at),
    },
    Column {
        header: "triage_approval",
        value: |c, _| text(c.issue.triage_approval.as_ref()),
    },
    Column {
        header: "triage_history",
        value: |c, l| {
            c.decisions
                .iter()
                .map(|decision| decision_line(decision, l))
                .collect::<Vec<_>>()
                .join(" | ")
        },
    },
];

/// RFC 4180, as the other CSVs here.
const ROW_TERMINATOR: &str = "\r\n";

/// The header row, then one row per issue, every row ending in CRLF, every value neutralised.
#[must_use]
pub fn csv(issues: &[CompleteIssue], language: AdviceLanguage) -> String {
    let mut out = COLUMNS
        .iter()
        .map(|column| column.header)
        .collect::<Vec<_>>()
        .join(",");
    out.push_str(ROW_TERMINATOR);
    for issue in issues {
        let row: Vec<String> = COLUMNS
            .iter()
            .map(|column| cell(&(column.value)(issue, language)))
            .collect();
        out.push_str(&row.join(","));
        out.push_str(ROW_TERMINATOR);
    }
    out
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::unwrap_used)]
pub mod fixture;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
