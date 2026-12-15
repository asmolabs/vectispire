//! How long what the control plane accumulates is kept — Java's `RetentionPolicy` (the scans' raw payloads)
//! and `EvidenceRetention` (the registers that prove a control ran), two questions with two dials.
//!
//! **A payload is bulky and reproducible, a verdict is tiny and is not.** Rescan a target and Syft says the
//! same thing again; nothing recreates the record that a pipeline was refused on a given day. Both were on
//! `retention_max_age_days` in Java until an auditor's calendar made the conflict plain: ninety days of
//! verdicts deletes the proof nine months before an annual assessment asks for it. So the payloads read
//! `retention_keep_per_target` and `retention_max_age_days`, the evidence `evidence_retention_days`.

use crate::target::ScanTarget;
use std::collections::HashMap;
use vectispire_kernel::instant::{Duration, Instant};

/// The scans' raw payloads (`sbom`, `cves`): which can be dropped. The summary, the findings and the
/// issues are kept whatever happens — the normalised projection is the durable record, so dropping a blob
/// costs no history, no triage, no delta.
///
/// **The two rules combine, they do not add up**: a scan is dropped only when it is outside its target's
/// newest `keep_per_target` **and** older than `max_age`. That lets a target scanned twice a year keep its
/// payloads while one scanned hourly stays bounded — neither rule alone does it. Zero on one axis is "no
/// limit on that axis"; zero on both disables the purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    keep_per_target: i64,
    max_age: Duration,
}

/// A scan carrying a payload, as the purge reads it — the deciding columns only, never the payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub scan_id: i64,
    pub target: ScanTarget,
    /// When the scan ran: the age, and the rank's order.
    pub created_at: Instant,
}

impl RetentionPolicy {
    /// From the two settings as `SettingsService.asInt` reads them.
    #[must_use]
    pub const fn of(keep_per_target: i64, max_age_days: i64) -> Self {
        Self {
            keep_per_target,
            max_age: Duration::days(max_age_days),
        }
    }

    /// A disabled policy drops nothing at all.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.keep_per_target != 0 || !self.max_age.is_zero()
    }

    #[must_use]
    pub const fn keep_per_target(&self) -> i64 {
        self.keep_per_target
    }

    #[must_use]
    pub const fn max_age_days(&self) -> i64 {
        self.max_age.whole_days()
    }

    /// The scans whose payloads can be dropped, in the candidates' order.
    ///
    /// Candidates must arrive **newest first** — the query's `order by created_at desc, id desc`: that order
    /// gives the rank its meaning, and any other would drop the newest scans, the very ones the payloads
    /// exist for. This cannot check it.
    #[must_use]
    pub fn prunable(&self, candidates: &[Candidate], now: Instant) -> Vec<i64> {
        if !self.is_enabled() {
            return Vec::new();
        }
        let cutoff = (!self.max_age.is_zero()).then(|| now - self.max_age);
        let mut rank: HashMap<ScanTarget, i64> = HashMap::new();
        candidates
            .iter()
            .filter(|candidate| {
                let seen = rank.entry(candidate.target).or_insert(0);
                let position = *seen;
                *seen += 1;
                let within_keep_window =
                    self.keep_per_target != 0 && position < self.keep_per_target;
                // With no age limit the age protects nothing and the keep window decides alone: reading an
                // absent cutoff as "everything is recent" would make "no limit on that axis" disable the purge.
                let recent_enough = cutoff.is_some_and(|cutoff| candidate.created_at > cutoff);
                !(within_keep_window || recent_enough)
            })
            .map(|candidate| candidate.scan_id)
            .collect()
    }
}

/// The instant before which evidence may be purged — a gate verdict, a build SBOM, a compliance capture —
/// or `None` when `evidence_retention_days` is zero or less: kept for ever, the safe direction for a
/// register nothing can recreate. Java's `EvidenceRetention.cutoff`.
#[must_use]
pub fn evidence_cutoff(days: i64, now: Instant) -> Option<Instant> {
    (days > 0).then(|| now - Duration::days(days))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::RepositoryId;

    fn at(day: u8) -> Instant {
        Instant::utc(2026, 6, day, 0, 0, 0).expect("instant")
    }

    #[test]
    fn both_rules_must_agree_before_a_payload_goes() {
        let target = ScanTarget::Repository(RepositoryId(1));
        let candidates: Vec<Candidate> = (1..=5)
            .rev()
            .map(|day| Candidate {
                scan_id: i64::from(day),
                target,
                created_at: at(day),
            })
            .collect();
        // Keep two, and anything younger than two days: 5 and 4 stay by rank; 3, exactly two days old, is
        // not after the cutoff and goes with 2 and 1.
        assert_eq!(
            RetentionPolicy::of(2, 2).prunable(&candidates, at(5)),
            [3, 2, 1]
        );
        assert_eq!(
            RetentionPolicy::of(2, 3).prunable(&candidates, at(5)),
            [2, 1]
        );
        assert!(
            RetentionPolicy::of(0, 0)
                .prunable(&candidates, at(5))
                .is_empty()
        );
        assert!(!RetentionPolicy::of(0, 0).is_enabled());
    }

    #[test]
    fn zero_days_of_evidence_keeps_it_for_ever() {
        assert_eq!(evidence_cutoff(0, at(5)), None);
        assert_eq!(evidence_cutoff(-1, at(5)), None);
        assert_eq!(evidence_cutoff(2, at(5)), Some(at(3)));
    }
}
