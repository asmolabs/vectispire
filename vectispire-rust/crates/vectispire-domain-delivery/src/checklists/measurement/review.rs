//! Change-review rule evaluator for checklist measurement.

use super::super::rule::Ratio;
use super::collector::Collector;
use super::facts::{
    ChangeReviewEvidence, Facts, Look, Measurement, MergedChange, NoDataReason, ReviewFacts,
};
use super::rules::{days, percent};
use vectispire_kernel::instant::{Duration, Instant};

fn peers(count: i64) -> String {
    format!("{count} {}", if count == 1 { "peer" } else { "peers" })
}

#[allow(clippy::too_many_lines)]
pub(super) fn change_review(
    minimum_approvals: i64,
    window_days: i64,
    minimum_ratio: &Ratio,
    branch: Option<&str>,
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let mut collector = Collector::default();
    for repository in repositories {
        match facts.reviews.get(repository) {
            None => collector.missing(
                *repository,
                None,
                NoDataReason::NeverExamined,
                None,
                Some(
                    "no reading of its forge yet: the change-review measurement runs hourly"
                        .to_owned(),
                ),
            ),
            Some(ReviewFacts::Suspended { look, why }) => {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::ForgeIntegrationDisabled,
                    look.clone(),
                    Some(why.clone()),
                );
            }
            Some(ReviewFacts::Unlinked { look, why }) => {
                collector.missing(
                    *repository,
                    None,
                    NoDataReason::ForgeUnlinked,
                    Some(look.clone()),
                    Some(why.clone()),
                );
            }
            Some(ReviewFacts::Unreadable { look, why }) => {
                if look.at < since {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::Stale,
                        Some(look.clone()),
                        None,
                    );
                } else {
                    collector.missing(
                        *repository,
                        None,
                        NoDataReason::ForgeUnreadable,
                        Some(look.clone()),
                        Some(why.clone()),
                    );
                }
            }
            Some(ReviewFacts::Read { look, evidence }) => {
                reviewed(
                    minimum_approvals,
                    window_days,
                    minimum_ratio,
                    &mut collector,
                    *repository,
                    look,
                    evidence,
                    since,
                );
            }
        }
    }
    let what = format!(
        "merged changes approved by at least {}{}, in {}{}",
        peers(minimum_approvals),
        if minimum_ratio.is_one() {
            ", every one".to_owned()
        } else {
            format!(", {} of them", percent(minimum_ratio))
        },
        days(window_days),
        branch.map_or_else(
            || " on the default branch".to_owned(),
            |b| format!(" on {b}")
        )
    );
    collector.outcome(Vec::new(), Vec::new(), &what, true)
}

#[allow(clippy::too_many_arguments)]
fn reviewed(
    minimum_approvals: i64,
    window_days: i64,
    minimum_ratio: &Ratio,
    collector: &mut Collector,
    repository: i64,
    look: &Look,
    evidence: &ChangeReviewEvidence,
    since: Instant,
) {
    if look.at < since {
        collector.missing(
            repository,
            None,
            NoDataReason::Stale,
            Some(look.clone()),
            None,
        );
        return;
    }
    let place = format!("{} {}", evidence.project, evidence.branch);
    if let Some(settings) = evidence
        .settings
        .as_ref()
        .filter(|s| s.proves(minimum_approvals))
    {
        collector.examined(
            repository,
            look.clone(),
            Vec::new(),
            Some(format!("{place}: settings: {}", settings.described)),
        );
        return;
    }
    let settings_note = evidence.settings.as_ref().map_or_else(
        || {
            format!(
                "settings not read: {}",
                evidence.settings_unread.as_deref().unwrap_or("unknown")
            )
        },
        |s| format!("settings: {}, not enough on their own", s.described),
    );
    let Some(history) = &evidence.history else {
        collector.missing(
            repository,
            None,
            NoDataReason::ForgeUnreadable,
            Some(look.clone()),
            Some(format!(
                "{place}: history not read: {}; {settings_note}",
                evidence.history_unread.as_deref().unwrap_or("unknown")
            )),
        );
        return;
    };
    if !history.complete {
        collector.missing(
            repository,
            None,
            NoDataReason::ReviewIncomplete,
            Some(look.clone()),
            Some(format!(
                "{place}: more {} were merged in the window than one reading takes ({} read)",
                evidence.changes(),
                history.changes.len()
            )),
        );
        return;
    }
    if evidence.window_days < window_days {
        collector.missing(
            repository,
            None,
            NoDataReason::ReviewIncomplete,
            Some(look.clone()),
            Some(format!(
                "{place}: the reading covers {}, the rule {}; the next reading covers it",
                days(evidence.window_days),
                days(window_days)
            )),
        );
        return;
    }
    let from = look.at - Duration::days(window_days);
    let merged: Vec<&MergedChange> = history
        .changes
        .iter()
        .filter(|c| c.merged_at >= from)
        .collect();
    if merged.is_empty() {
        collector.missing(
            repository,
            None,
            NoDataReason::NoChangeMerged,
            Some(look.clone()),
            Some(format!(
                "{place}: no {} merged in {}",
                evidence.changes().replace("requests", "request"),
                days(window_days)
            )),
        );
        return;
    }
    let unapproved: Vec<&str> = merged
        .iter()
        .filter(|c| c.peer_approvals < minimum_approvals)
        .map(|c| c.reference.as_str())
        .collect();
    let approved = i64::try_from(merged.len() - unapproved.len()).unwrap_or(0);
    let self_approved = merged.iter().filter(|c| c.author_approved).count();
    let counted = format!(
        "{approved} of {} merged {} approved by {} in {}{}",
        merged.len(),
        evidence.changes(),
        if minimum_approvals == 1 {
            "a peer".to_owned()
        } else {
            peers(minimum_approvals)
        },
        days(window_days),
        if self_approved == 0 {
            String::new()
        } else {
            format!(" ({self_approved} approved by their author too, not counted)")
        }
    );
    let mut unmet = Vec::new();
    if !minimum_ratio.at_least(approved, i64::try_from(merged.len()).unwrap_or(0)) {
        unmet.push(format!(
            "{counted}, fewer than {}; without: {}{}",
            percent(minimum_ratio),
            unapproved[..unapproved.len().min(10)].join(", "),
            if unapproved.len() > 10 {
                format!(" and {} more", unapproved.len() - 10)
            } else {
                String::new()
            }
        ));
    }
    let detail = format!(
        "{place}: {}{settings_note}",
        if unmet.is_empty() {
            format!("{counted}; ")
        } else {
            String::new()
        }
    );
    collector.examined(repository, look.clone(), unmet, Some(detail));
}
