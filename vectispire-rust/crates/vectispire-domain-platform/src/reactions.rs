//! What reacts to new evidence about a repository — Java's two ports below the modules that react:
//! `scanning.RepositoryScanned` (a repository's scan completed) and `plugins.RepositoryReported` (a
//! SARIF, coverage or test report was accepted for it).
//!
//! **Only queued, in the evidence's transaction** (decision 0033): an outbox message that commits with
//! the scan or the import or not at all, so a stop in between loses nothing and a rollback asks for
//! nothing. The work itself — answering a draft checklist's measured lines, asking a model for the
//! OWASP report — runs later, from the outbox, where a failure is retried.
//!
//! The message types and payloads are stored, and read by Java's relay as well as this one's: they are
//! Java's (`ChecklistAnswerDelivery.TYPE`, `OwaspReportDelivery.TYPE`, the payloads as `Map.of` writes
//! them, `message_id` appended by the outbox).

use crate::outbox::Outgoing;
use serde::Serialize;
use vectispire_kernel::ids::RepositoryId;

/// `checklist_auto_answer`, on by default (`Setting.CHECKLIST_AUTO_ANSWER`).
pub const CHECKLIST_AUTO_ANSWER: (&str, bool) = ("checklist_auto_answer", true);
/// `ai_review_owasp_after_scan`, off by default.
pub const OWASP_AFTER_SCAN: (&str, bool) = ("ai_review_owasp_after_scan", false);
/// `ai_review_enabled`, off by default: the report after a scan is inert while model review is off.
pub const MODEL_REVIEW: (&str, bool) = ("ai_review_enabled", false);

/// The draft checklist of the repository's project is answered again from it.
pub const CHECKLIST_ANSWER: &str = "checklist_answer";
/// The repository's OWASP report is asked of the model — `OwaspReportDelivery.TYPE`, stored on every row.
pub const OWASP_REPORT: &str = "owasp_report_after_scan";

/// New evidence about a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// A scan of the repository completed — never a failed scan, never an image's.
    Scanned {
        repository: RepositoryId,
        scan_id: i64,
    },
    /// A report was accepted for the repository: SARIF, coverage or tests.
    Reported { repository: RepositoryId },
}

/// The switches the reactions read — Java's `SettingsService.isEnabled`: exactly `"true"`, the
/// catalogue's default when there is no row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switches {
    pub checklist_auto_answer: bool,
    pub owasp_after_scan: bool,
    pub model_review: bool,
}

impl Switches {
    /// Read from stored values (`None`: no row).
    #[must_use]
    pub fn from_settings(stored: impl Fn(&str) -> Option<String>) -> Self {
        let enabled =
            |(key, default): (&str, bool)| stored(key).map_or(default, |value| value == "true");
        Self {
            checklist_auto_answer: enabled(CHECKLIST_AUTO_ANSWER),
            owasp_after_scan: enabled(OWASP_AFTER_SCAN),
            model_review: enabled(MODEL_REVIEW),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ChecklistAnswer {
    repository_id: i64,
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct OwaspReport {
    repository_id: i64,
    scan_id: i64,
}

impl Evidence {
    /// The messages this evidence queues. **Nothing is queued while a switch is off**: a message whose
    /// delivery would do nothing is a row an operator learns to ignore (the delivery reads the switch
    /// again, since it may change in between).
    ///
    /// # Errors
    /// A payload does not serialize — never, for two integers.
    pub fn reactions(self, switches: Switches) -> serde_json::Result<Vec<Outgoing>> {
        let repository = match self {
            Self::Scanned { repository, .. } | Self::Reported { repository } => repository,
        };
        let mut queued = Vec::new();
        if switches.checklist_auto_answer {
            queued.push(Outgoing::new(
                CHECKLIST_ANSWER,
                &ChecklistAnswer {
                    repository_id: repository.0,
                },
            )?);
        }
        if let Self::Scanned { scan_id, .. } = self
            && switches.owasp_after_scan
            && switches.model_review
        {
            queued.push(Outgoing::new(
                OWASP_REPORT,
                &OwaspReport {
                    repository_id: repository.0,
                    scan_id,
                },
            )?);
        }
        Ok(queued)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn switches(checklist: bool, after_scan: bool, review: bool) -> Switches {
        Switches {
            checklist_auto_answer: checklist,
            owasp_after_scan: after_scan,
            model_review: review,
        }
    }

    fn types(evidence: Evidence, s: Switches) -> Vec<&'static str> {
        evidence
            .reactions(s)
            .expect("serializes")
            .iter()
            .map(Outgoing::message_type)
            .collect()
    }

    #[test]
    fn a_scan_asks_both_when_both_are_on_and_a_report_only_the_checklist() {
        let scanned = Evidence::Scanned {
            repository: RepositoryId(7),
            scan_id: 3,
        };
        let reported = Evidence::Reported {
            repository: RepositoryId(7),
        };
        assert_eq!(
            types(scanned, switches(true, true, true)),
            [CHECKLIST_ANSWER, OWASP_REPORT]
        );
        assert_eq!(
            types(reported, switches(true, true, true)),
            [CHECKLIST_ANSWER]
        );
        // The report after a scan is inert while model review is off, and the reverse.
        assert_eq!(
            types(scanned, switches(true, true, false)),
            [CHECKLIST_ANSWER]
        );
        assert_eq!(
            types(scanned, switches(true, false, true)),
            [CHECKLIST_ANSWER]
        );
        assert!(types(scanned, switches(false, false, true)).is_empty());
        let stamped = scanned
            .reactions(switches(true, true, true))
            .expect("serializes");
        assert_eq!(
            stamped[0].stamped("m"),
            r#"{"repository_id":7,"message_id":"m"}"#
        );
        assert_eq!(
            stamped[1].stamped("m"),
            r#"{"repository_id":7,"scan_id":3,"message_id":"m"}"#
        );
    }

    #[test]
    fn a_switch_is_on_only_when_it_says_exactly_true() {
        let none = Switches::from_settings(|_| None);
        assert_eq!(none, switches(true, false, false));
        let written =
            |value: &'static str| Switches::from_settings(move |_| Some(value.to_owned()));
        assert_eq!(written("true"), switches(true, true, true));
        assert_eq!(written("TRUE"), switches(false, false, false));
        assert_eq!(written(""), switches(false, false, false));
    }
}
