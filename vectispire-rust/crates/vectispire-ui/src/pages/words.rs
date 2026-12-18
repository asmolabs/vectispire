//! The backlog's and the scans' vocabularies in the reader's language. **An open table**: a value this
//! interface does not know — a type added on the server and wired to no screen — is shown as sent,
//! never hidden behind a reassuring word.

use crate::i18n::{Lang, Text, fill};
use vectispire_contracts::exports::disposition::VexJustification;
use vectispire_contracts::issue::{FindingType, Severity, TriageStatus};
use vectispire_contracts::sla::SlaState;
use vectispire_kernel::instant::Instant;

pub(crate) fn severity(lang: Lang, value: Option<&str>) -> String {
    let text = match value.and_then(Severity::from_wire) {
        Some(Severity::Critical) => Text::SeveritiesCritical,
        Some(Severity::High) => Text::SeveritiesHigh,
        Some(Severity::Medium) => Text::SeveritiesMedium,
        Some(Severity::Low) => Text::SeveritiesLow,
        Some(Severity::Negligible) => Text::SeveritiesNegligible,
        Some(Severity::Unknown) => Text::SeveritiesUnknown,
        None => {
            return value.map_or_else(
                || Text::SeveritiesUnknown.get(lang).to_owned(),
                str::to_owned,
            );
        }
    };
    text.get(lang).to_owned()
}

pub(crate) fn finding_type(lang: Lang, value: &str) -> String {
    let text = match FindingType::from_wire(value) {
        Some(FindingType::Vulnerability) => Text::IssuesTypesVulnerability,
        Some(FindingType::Secret) => Text::IssuesTypesSecret,
        Some(FindingType::Iac) => Text::IssuesTypesIac,
        Some(FindingType::License) => Text::IssuesTypesLicense,
        Some(FindingType::Eol) => Text::IssuesTypesEol,
        Some(FindingType::Sast) => Text::IssuesTypesSast,
        Some(FindingType::Quality) => Text::IssuesTypesQuality,
        Some(FindingType::Plugin) => Text::IssuesTypesPlugin,
        Some(FindingType::Imported) => Text::IssuesTypesImported,
        Some(FindingType::AiReview) => Text::IssuesTypesAiReview,
        None => return value.to_owned(),
    };
    text.get(lang).to_owned()
}

pub(crate) fn triage_status(lang: Lang, value: &str) -> String {
    let text = match TriageStatus::from_wire(value) {
        Some(TriageStatus::UnderReview) => Text::IssuesTriageStatusUnderReview,
        Some(TriageStatus::PendingApproval) => Text::IssuesTriageStatusPendingApproval,
        Some(TriageStatus::Affected) => Text::IssuesTriageStatusAffected,
        Some(TriageStatus::NotAffected) => Text::IssuesTriageStatusNotAffected,
        Some(TriageStatus::WillNotFix) => Text::IssuesTriageStatusWillNotFix,
        Some(TriageStatus::Fixed) => Text::IssuesTriageStatusFixed,
        None => return value.to_owned(),
    };
    text.get(lang).to_owned()
}

pub(crate) fn justification(lang: Lang, value: VexJustification) -> &'static str {
    match value {
        VexJustification::ComponentNotPresent => Text::IssuesVexComponentNotPresent,
        VexJustification::VulnerableCodeNotPresent => Text::IssuesVexVulnerableCodeNotPresent,
        VexJustification::VulnerableCodeNotInExecutePath => {
            Text::IssuesVexVulnerableCodeNotInExecutePath
        }
        VexJustification::VulnerableCodeCannotBeControlledByAdversary => {
            Text::IssuesVexVulnerableCodeCannotBeControlledByAdversary
        }
        VexJustification::InlineMitigationsAlreadyExist => {
            Text::IssuesVexInlineMitigationsAlreadyExist
        }
    }
    .get(lang)
}

pub(crate) fn issue_state(lang: Lang, value: &str) -> String {
    match value {
        "open" => Text::IssuesStatesOpen.get(lang).to_owned(),
        "resolved" => Text::IssuesStatesResolved.get(lang).to_owned(),
        other => other.to_owned(),
    }
}

/// The column's values, not the words one would expect: `pending` and `scanning`.
pub(crate) fn scan_status(lang: Lang, value: &str) -> String {
    let text = match value {
        "pending" => Text::ScansStatusQueued,
        "scanning" => Text::ScansStatusRunning,
        "completed" => Text::ScansStatusCompleted,
        "failed" => Text::ScansStatusFailed,
        "cancelled" => Text::ScansStatusCancelled,
        other => return other.to_owned(),
    };
    text.get(lang).to_owned()
}

/// The deadline in words. The state is the server's; this only phrases it — a screen computing
/// lateness would be a second implementation of the policy.
pub(crate) fn deadline(lang: Lang, state: Option<SlaState>, days: Option<i64>) -> Option<String> {
    let (state, days) = (state?, days?);
    let count = |template: Text, n: i64| fill(template.get(lang), &[("count", &n.to_string())]);
    Some(if state == SlaState::Overdue {
        match days.abs() {
            0 => Text::IssuesSlaLateToday.get(lang).to_owned(),
            1 => count(Text::IssuesSlaLateOne, 1),
            late => count(Text::IssuesSlaLateMany, late),
        }
    } else {
        match days {
            0 => Text::IssuesSlaDueToday.get(lang).to_owned(),
            1 => count(Text::IssuesSlaDueOne, 1),
            due => count(Text::IssuesSlaDueMany, due),
        }
    })
}

/// `YYYY-MM-DD`, in UTC.
pub(crate) fn day(at: Instant) -> String {
    at.display_seconds().chars().take(10).collect()
}

/// `YYYY-MM-DD HH:MM`, in UTC.
pub(crate) fn minute(at: Instant) -> String {
    at.display_seconds().chars().take(16).collect()
}

/// A link the API handed over, kept only when it is http or https: an `href` is not escaped by being
/// an attribute, and `javascript:` in one is a script the reader runs by clicking.
pub(crate) fn safe_href(url: Option<&str>) -> Option<String> {
    let url = url?.trim();
    let scheme = url.split_once(':')?.0.to_ascii_lowercase();
    matches!(scheme.as_str(), "http" | "https").then(|| url.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_links_are_followed() {
        assert_eq!(
            safe_href(Some(" https://nvd.nist.gov/x ")).as_deref(),
            Some("https://nvd.nist.gov/x")
        );
        assert_eq!(safe_href(Some("HTTP://a")).as_deref(), Some("HTTP://a"));
        assert_eq!(safe_href(Some("javascript:alert(1)")), None);
        assert_eq!(safe_href(Some("JaVaScRiPt:alert(1)")), None);
        assert_eq!(safe_href(Some("data:text/html,x")), None);
        assert_eq!(safe_href(Some("//evil.example")), None);
        assert_eq!(safe_href(None), None);
    }

    #[test]
    fn unknown_values_are_shown_as_sent() {
        assert_eq!(severity(Lang::Fr, Some("high")), "Élevée");
        assert_eq!(severity(Lang::En, Some("severe")), "severe");
        assert_eq!(finding_type(Lang::En, "quantum"), "quantum");
        assert_eq!(triage_status(Lang::En, "dismissed"), "dismissed");
        assert_eq!(scan_status(Lang::En, "pending"), "Queued");
    }

    #[test]
    fn the_deadline_reads_the_server_s_state() {
        assert_eq!(
            deadline(Lang::En, Some(SlaState::Overdue), Some(-3)).as_deref(),
            Some("3 days late")
        );
        assert_eq!(
            deadline(Lang::En, Some(SlaState::Overdue), Some(0)).as_deref(),
            Some("late today")
        );
        assert_eq!(
            deadline(Lang::En, Some(SlaState::DueSoon), Some(1)).as_deref(),
            Some("due in 1 day")
        );
        assert_eq!(deadline(Lang::En, None, Some(1)), None);
    }
}

/// What the queue stored when it took over a scan too many times — `vectispire_domain::queue::LEASE_EXHAUSTED`,
/// which a test holds equal (the interface does not link the domain).
pub(crate) const LEASE_EXHAUSTED: &str = "The scan was taken over too many times without completing: its worker stops \
     responding before the end. Check the agent's logs, then run the scan again.";

/// A scan's stored failure in the reader's language. The queue writes it in English, as one of a few shapes —
/// `Abandoned::sentence` and [`LEASE_EXHAUSTED`]; those are said here, and what follows the shape's colon (git's,
/// the registry's, the scanner's own words) is shown as it came. A message of any other shape is shown as sent:
/// rewording a sentence this screen does not recognise would put words in the server's mouth.
pub(crate) fn scan_error(lang: Lang, error: &str) -> String {
    if lang == Lang::En {
        return error.to_owned();
    }
    if error == LEASE_EXHAUSTED {
        return "L'analyse a été reprise trop de fois sans aboutir : son exécuteur cesse de répondre avant la fin. \
                Consultez les journaux de l'agent, puis relancez l'analyse."
            .to_owned();
    }
    attempt_sentence(error).unwrap_or_else(|| error.to_owned())
}

/// `Attempt {n} of {m} could not run {place}{next}{reason}`, said in French; `None` for any other shape.
fn attempt_sentence(error: &str) -> Option<String> {
    let rest = error.strip_prefix("Attempt ")?;
    let (attempt, rest) = rest.split_once(" of ")?;
    let (max, rest) = rest.split_once(" could not run ")?;
    if attempt.parse::<u32>().is_err() || max.parse::<u32>().is_err() {
        return None;
    }
    const LAST: &str = ", and it was the last: ";
    const REFUSED: &str = ", and another attempt would meet the same refusal: ";
    const BACK: &str = "; the scan is back in the queue, not before ";
    let (place, next, reason) = if let Some((place, reason)) = rest.split_once(LAST) {
        (place, ", c'était la dernière : ".to_owned(), reason)
    } else if let Some((place, reason)) = rest.split_once(REFUSED) {
        (
            place,
            ", et une nouvelle tentative rencontrerait le même refus : ".to_owned(),
            reason,
        )
    } else {
        let (place, rest) = rest.split_once(BACK)?;
        let (at, reason) = rest.split_once(": ")?;
        (
            place,
            format!(" ; l'analyse est remise en file, pas avant {at} : "),
            reason,
        )
    };
    let agent = |prefix: &str| {
        place
            .strip_prefix(prefix)
            .and_then(|p| p.strip_prefix('"'))
            .and_then(|p| p.strip_suffix('"'))
    };
    let place = if let Some(name) = agent("on agent ") {
        format!("sur l'agent « {name} »")
    } else if let Some(name) = agent("for agent ") {
        format!("pour l'agent « {name} »")
    } else if place == "on the built-in worker" {
        "sur l'exécuteur intégré".to_owned()
    } else {
        place.to_owned()
    };
    let reason = match reason {
        "no reason was given." => "aucune raison n'a été donnée.",
        "the agent gave no reason." => "l'agent n'a donné aucune raison.",
        other => other,
    };
    Some(format!(
        "Tentative {attempt} sur {max} impossible {place}{next}{reason}"
    ))
}

#[cfg(test)]
mod queue_failures {
    use super::{LEASE_EXHAUSTED, scan_error};
    use crate::i18n::Lang;
    use vectispire_domain::queue::{Abandoned, LEASE_EXHAUSTED as STORED, Next};
    use vectispire_kernel::instant::Instant;

    /// Every shape the queue stores is said in French, its technical tail kept; a shape it never wrote stays as sent.
    #[test]
    fn the_queue_s_failures_read_in_french_their_detail_untouched() {
        assert_eq!(
            LEASE_EXHAUSTED, STORED,
            "the queue's sentence moved: say it here again"
        );
        assert!(scan_error(Lang::Fr, STORED).starts_with("L'analyse a été reprise trop de fois"));
        let at = Instant::utc(2026, 6, 1, 12, 1, 0).expect("instant");
        let shapes = [
            (
                Next::Fail { permanent: false },
                "on agent \"k8s-demo\"",
                "The clone of https://git.example failed",
                "Tentative 3 sur 3 impossible sur l'agent « k8s-demo », c'était la dernière : The clone of https://git.example failed",
            ),
            (
                Next::Fail { permanent: true },
                "on the built-in worker",
                "no reason was given.",
                "Tentative 3 sur 3 impossible sur l'exécuteur intégré, et une nouvelle tentative rencontrerait le même refus : aucune raison n'a été donnée.",
            ),
            (
                Next::Retry { not_before: at },
                "for agent \"edge\"",
                "no space left",
                "Tentative 3 sur 3 impossible pour l'agent « edge » ; l'analyse est remise en file, pas avant 2026-06-01T12:01:00Z : no space left",
            ),
        ];
        for (next, place, reason, french) in shapes {
            let stored = Abandoned {
                next,
                attempt: 3,
                max_attempts: 3,
            }
            .sentence(place, reason);
            assert_eq!(scan_error(Lang::Fr, &stored), french);
            assert_eq!(scan_error(Lang::En, &stored), stored);
        }
        assert_eq!(
            scan_error(Lang::Fr, "gitleaks step exited with status 2"),
            "gitleaks step exited with status 2"
        );
    }
}
