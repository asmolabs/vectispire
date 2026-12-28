//! Per-repository scope classification and evidence collection for checklist measurement.

use super::super::answers::MeasurementOutcome;
use super::super::rule::ToolScope;
use super::facts::{
    EvidenceStatus, Facts, Figure, Look, Measurement, NoDataReason, PluginRun, PluginState,
    RepositoryEvidence, ScanLanguages, ScopeFacts, Source,
};
use crate::issue::FindingType;
use crate::rules::Language;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::instant::Instant;

// ------------------------------------------------------------------ one scope on one repository

#[derive(Debug, Clone)]
pub(super) enum ScopeState {
    Examined(Look, Option<String>),
    NotApplicable(Look),
    Missing(NoDataReason, Option<Look>, Option<String>),
}

pub(super) fn missing(reason: NoDataReason, newest: Option<Look>) -> ScopeState {
    ScopeState::Missing(reason, newest, None)
}

pub(super) fn classify(facts: Option<&ScopeFacts>, since: Instant) -> ScopeState {
    match facts {
        None => missing(NoDataReason::NeverExamined, None),
        Some(ScopeFacts::Scanned {
            newest_producing,
            recorded_within_age,
            unrecorded_within_age,
            ..
        }) => {
            if let Some(newest) = newest_producing.as_ref().filter(|n| n.at >= since) {
                return ScopeState::Examined(newest.clone(), None);
            }
            if *recorded_within_age > 0 {
                return missing(NoDataReason::StepAbsent, newest_producing.clone());
            }
            if *unrecorded_within_age > 0 {
                return missing(
                    NoDataReason::ExaminationUnrecorded,
                    newest_producing.clone(),
                );
            }
            let reason = if newest_producing.is_some() {
                NoDataReason::Stale
            } else {
                NoDataReason::NeverExamined
            };
            missing(reason, newest_producing.clone())
        }
        Some(ScopeFacts::PluginRuns {
            within_age,
            scans_within_age,
            named_before,
        }) => {
            let mut within: Vec<&PluginRun> =
                within_age.iter().filter(|r| r.scan.at >= since).collect();
            // Newest first, a stable sort as Java's.
            within.sort_by_key(|r| std::cmp::Reverse(r.scan.at));
            if let Some(produced) = within.iter().find(|r| r.state == PluginState::Produced) {
                return ScopeState::Examined(produced.scan.clone(), None);
            }
            if let Some(failed) = within
                .iter()
                .find(|r| r.state != PluginState::NotApplicable)
            {
                let scan = Some(failed.scan.clone());
                let refused = |reason, why: &str| {
                    ScopeState::Missing(reason, scan.clone(), Some(why.to_owned()))
                };
                return match failed.state {
                    PluginState::RefusedUnsigned => refused(
                        NoDataReason::PluginUnsigned,
                        "the executor refused the plugin: its manifest declares no signer, a signer is required, and no waiver covers it",
                    ),
                    PluginState::RefusedSignatureUnverified => refused(
                        NoDataReason::PluginSignatureUnverified,
                        "the executor refused the plugin: the signer its manifest declares did not verify its image",
                    ),
                    PluginState::RefusedRegistryAuthenticationRequired => refused(
                        NoDataReason::PluginRegistryAuthenticationRequired,
                        "the executor refused the plugin: the registry of its image would not let the signature be read (authentication required)",
                    ),
                    _ => missing(NoDataReason::StepAbsent, scan.clone()),
                };
            }
            if let Some(first) = within.first() {
                return ScopeState::NotApplicable(first.scan.clone());
            }
            if *scans_within_age > 0 {
                return missing(NoDataReason::StepAbsent, None);
            }
            missing(
                if *named_before {
                    NoDataReason::Stale
                } else {
                    NoDataReason::NeverExamined
                },
                None,
            )
        }
        Some(ScopeFacts::Imported {
            newest_producing,
            unrecorded_within_age,
        }) => {
            if let Some(newest) = newest_producing.as_ref().filter(|n| n.at >= since) {
                return ScopeState::Examined(newest.clone(), None);
            }
            if *unrecorded_within_age {
                return missing(
                    NoDataReason::ExaminationUnrecorded,
                    newest_producing.clone(),
                );
            }
            let reason = if newest_producing.is_some() {
                NoDataReason::Stale
            } else {
                NoDataReason::NeverExamined
            };
            missing(reason, newest_producing.clone())
        }
    }
}

/// `SourceLanguages.isSource`: what a person writes code in, not a configuration or markup format.
#[must_use]
pub const fn is_source(language: Language) -> bool {
    !matches!(
        language,
        Language::Json
            | Language::Yaml
            | Language::Html
            | Language::Dockerfile
            | Language::Terraform
    )
}

fn language_names(languages: impl IntoIterator<Item = Language>) -> String {
    let mut names: Vec<&str> = languages.into_iter().map(Language::wire_name).collect();
    if names.is_empty() {
        return "none".to_owned();
    }
    names.sort_unstable();
    names.join(", ")
}

fn read(
    scope: &ToolScope,
    scoped: Option<&ScopeFacts>,
    state: ScopeState,
    languages: &BTreeMap<i64, ScanLanguages>,
) -> ScopeState {
    let ScopeState::Examined(look, _) = &state else {
        return state;
    };
    let recorded = (look.source == Source::Scan)
        .then(|| languages.get(&look.id))
        .flatten();
    match scope {
        ToolScope::BuiltIn(FindingType::Sast | FindingType::Quality) => semgrep(look, recorded),
        ToolScope::Plugin(_) => plugin(look, scoped, recorded),
        _ => state,
    }
}

fn semgrep(look: &Look, recorded: Option<&ScanLanguages>) -> ScopeState {
    let unrecorded = |why: String| {
        ScopeState::Missing(
            NoDataReason::LanguagesUnrecorded,
            Some(look.clone()),
            Some(why),
        )
    };
    let Some(detected) = recorded.and_then(|r| r.detected.as_ref()) else {
        return unrecorded(format!(
            "scan {} recorded no census of its tree: which languages it holds, and so whether its rules read any of them, is unknown",
            look.id
        ));
    };
    let Some(rules) = recorded.and_then(|r| r.sast_rules.as_ref()) else {
        return unrecorded(format!(
            "scan {} did not record which languages its SAST rules read",
            look.id
        ));
    };
    let source: BTreeSet<Language> = detected.iter().copied().filter(|l| is_source(*l)).collect();
    let read = format!(
        "its SAST rules read {}",
        language_names(rules.iter().copied())
    );
    if source.is_empty() {
        return ScopeState::Missing(
            NoDataReason::LanguageNotAnalysed,
            Some(look.clone()),
            Some(format!(
                "its tree holds no source language the census recognises (found: {}); {read} — nothing says its code was analysed",
                language_names(detected.iter().copied())
            )),
        );
    }
    let unread: Vec<Language> = source
        .iter()
        .copied()
        .filter(|l| !rules.contains(l))
        .collect();
    if !unread.is_empty() {
        return ScopeState::Missing(
            NoDataReason::LanguageNotAnalysed,
            Some(look.clone()),
            Some(format!(
                "not analysed: {} — source languages in its tree: {}; {read}",
                language_names(unread),
                language_names(source.iter().copied())
            )),
        );
    }
    ScopeState::Examined(
        look.clone(),
        Some(format!(
            "source languages analysed: {}",
            language_names(source)
        )),
    )
}

fn plugin(
    look: &Look,
    scoped: Option<&ScopeFacts>,
    recorded: Option<&ScanLanguages>,
) -> ScopeState {
    let Some(detected) = recorded.and_then(|r| r.detected.as_ref()) else {
        return ScopeState::Missing(
            NoDataReason::LanguagesUnrecorded,
            Some(look.clone()),
            Some(format!(
                "scan {} recorded no census of its tree: a plugin runs on such a tree whatever its languages, and may have read nothing",
                look.id
            )),
        );
    };
    let declared = match scoped {
        Some(ScopeFacts::PluginRuns { within_age, .. }) => within_age
            .iter()
            .find(|r| r.scan == *look)
            .and_then(|r| r.reads.as_ref()),
        _ => None,
    };
    let Some(reads) = declared else {
        return ScopeState::Missing(
            NoDataReason::LanguagesUnrecorded,
            Some(look.clone()),
            Some(format!(
                "the manifest scan {} ran the plugin with is no longer known: which languages it reads is unknown",
                look.id
            )),
        );
    };
    if !detected.iter().any(|l| reads.contains(l)) {
        return ScopeState::Missing(
            NoDataReason::LanguageNotAnalysed,
            Some(look.clone()),
            Some(format!(
                "it reads {}, and its tree holds none of them (found: {})",
                language_names(reads.iter().copied()),
                language_names(detected.iter().copied())
            )),
        );
    }
    let unread: Vec<Language> = detected
        .iter()
        .copied()
        .filter(|l| is_source(*l) && !reads.contains(l))
        .collect();
    ScopeState::Examined(
        look.clone(),
        Some(format!(
            "it reads {}{}",
            language_names(reads.iter().copied()),
            if unread.is_empty() {
                String::new()
            } else {
                format!(
                    "; source languages in its tree it does not read: {}",
                    language_names(unread)
                )
            }
        )),
    )
}

// ------------------------------------------------------------------ the collector

#[derive(Default)]
pub(super) struct Collector {
    pub(super) evidence: Vec<RepositoryEvidence>,
    pub(super) missing: Vec<NoDataReason>,
    pub(super) unmet: Vec<String>,
    pub(super) included: BTreeSet<i64>,
    pub(super) looks: Vec<Instant>,
}

const EXPLAINED: [NoDataReason; 11] = [
    NoDataReason::ForgeIntegrationDisabled,
    NoDataReason::ForgeUnlinked,
    NoDataReason::ForgeUnreadable,
    NoDataReason::ReviewIncomplete,
    NoDataReason::LanguageNotAnalysed,
    NoDataReason::LanguagesUnrecorded,
    NoDataReason::InventoryAbsent,
    NoDataReason::VersionUnrecorded,
    NoDataReason::PackagesUnrecorded,
    NoDataReason::PackagesNotKept,
    NoDataReason::ScopeMatchesNothing,
];

impl Collector {
    pub(super) fn scope(
        &mut self,
        scope: &ToolScope,
        facts: &Facts,
        repositories: &[i64],
        since: Instant,
    ) -> BTreeSet<i64> {
        let key = scope.key();
        let scoped = facts.scopes.get(&key);
        let mut examined = BTreeSet::new();
        let mut everywhere_not_applicable = true;
        for repository in repositories {
            let about = scoped.and_then(|s| s.get(repository));
            let state = read(scope, about, classify(about, since), &facts.languages);
            let is_examined = matches!(state, ScopeState::Examined(..));
            everywhere_not_applicable &= matches!(state, ScopeState::NotApplicable(_));
            self.add(*repository, Some(&key), state);
            if is_examined {
                examined.insert(*repository);
            }
        }
        if everywhere_not_applicable {
            self.missing.push(NoDataReason::NotApplicableAnywhere);
        }
        examined
    }

    pub(super) fn add(&mut self, repository: i64, scope: Option<&str>, state: ScopeState) {
        match state {
            ScopeState::Examined(look, note) => {
                self.looks.push(look.at);
                self.evidence.push(RepositoryEvidence {
                    repository_id: repository,
                    scope: scope.map(str::to_owned),
                    status: EvidenceStatus::Examined,
                    look: Some(look),
                    met: None,
                    detail: note,
                });
                self.included.insert(repository);
            }
            ScopeState::NotApplicable(look) => self.evidence.push(RepositoryEvidence {
                repository_id: repository,
                scope: scope.map(str::to_owned),
                status: EvidenceStatus::NotApplicable,
                look: Some(look),
                met: None,
                detail: Some(
                    "the plugin applies to none of its languages; left out of the figures"
                        .to_owned(),
                ),
            }),
            ScopeState::Missing(reason, newest, detail) => {
                self.missing(repository, scope, reason, newest, detail)
            }
        }
    }

    pub(super) fn missing(
        &mut self,
        repository: i64,
        scope: Option<&str>,
        reason: NoDataReason,
        newest: Option<Look>,
        detail: Option<String>,
    ) {
        self.evidence.push(RepositoryEvidence {
            repository_id: repository,
            scope: scope.map(str::to_owned),
            status: EvidenceStatus::Lacking(reason),
            look: newest,
            met: None,
            detail,
        });
        self.missing.push(reason);
    }

    pub(super) fn examined(
        &mut self,
        repository: i64,
        look: Look,
        failures: Vec<String>,
        detail: Option<String>,
    ) {
        let mut details: Vec<String> = detail
            .into_iter()
            .filter(|d| !d.trim().is_empty())
            .collect();
        details.extend(failures.iter().cloned());
        self.looks.push(look.at);
        self.evidence.push(RepositoryEvidence {
            repository_id: repository,
            scope: None,
            status: EvidenceStatus::Examined,
            look: Some(look),
            met: Some(failures.is_empty()),
            detail: (!details.is_empty()).then(|| details.join("; ")),
        });
        self.included.insert(repository);
        self.unmet.extend(
            failures
                .into_iter()
                .map(|f| format!("repository {repository}: {f}")),
        );
    }

    pub(super) fn examined_unjudged(&mut self, repository: i64, look: Look, detail: String) {
        self.looks.push(look.at);
        self.evidence.push(RepositoryEvidence {
            repository_id: repository,
            scope: None,
            status: EvidenceStatus::Examined,
            look: Some(look),
            met: None,
            detail: Some(detail),
        });
        self.included.insert(repository);
    }

    pub(super) fn complete(&self) -> bool {
        self.missing.is_empty()
    }

    fn first_reason(&self, headline: NoDataReason) -> String {
        if !EXPLAINED.contains(&headline) {
            return String::new();
        }
        self.evidence
            .iter()
            .find(|line| line.status == EvidenceStatus::Lacking(headline) && line.detail.is_some())
            .map_or_else(String::new, |line| {
                format!(
                    "; repository {}, {}",
                    line.repository_id,
                    line.detail.as_deref().unwrap_or("")
                )
            })
    }

    pub(super) fn outcome(
        self,
        project_unmet: Vec<String>,
        figures: Vec<Figure>,
        what: &str,
        pass_figures: bool,
    ) -> Measurement {
        let as_of = self.looks.iter().min().copied();
        let distinct = |lines: &mut dyn Iterator<Item = &RepositoryEvidence>| {
            let mut seen: Vec<i64> = Vec::new();
            for line in lines {
                if !seen.contains(&line.repository_id) {
                    seen.push(line.repository_id);
                }
            }
            seen.len()
        };
        if let Some(headline) = self.missing.iter().min().copied() {
            let lacking = distinct(
                &mut self
                    .evidence
                    .iter()
                    .filter(|l| matches!(l.status, EvidenceStatus::Lacking(_))),
            );
            let summary = if headline == NoDataReason::NotApplicableAnywhere && lacking == 0 {
                "No data (not_applicable_anywhere): the plugin applies to no repository of the project.".to_owned()
            } else {
                format!(
                    "No data ({headline}) for {what}: {lacking} of {} repositories without evidence{}.",
                    distinct(&mut self.evidence.iter()),
                    self.first_reason(headline)
                )
            };
            return Measurement {
                outcome: MeasurementOutcome::NoData,
                reason: Some(headline),
                as_of,
                repositories: self.evidence,
                figures,
                summary,
            };
        }
        let mut failures = self.unmet.clone();
        failures.extend(project_unmet);
        if !failures.is_empty() {
            let shown = failures[..failures.len().min(10)].join("; ");
            let summary = format!(
                "Fail, {what}: {shown}{}",
                if failures.len() > 10 {
                    format!("; and {} more.", failures.len() - 10)
                } else {
                    ".".to_owned()
                }
            );
            return Measurement {
                outcome: MeasurementOutcome::Fail,
                reason: None,
                as_of,
                repositories: self.evidence,
                figures,
                summary,
            };
        }
        let passed: Vec<String> = if pass_figures {
            self.evidence
                .iter()
                .filter_map(|l| {
                    l.detail
                        .as_ref()
                        .map(|d| format!("repository {}: {d}", l.repository_id))
                })
                .collect()
        } else {
            Vec::new()
        };
        let summary = format!(
            "Pass, {what}, on {} {}{}{}.",
            self.included.len(),
            if self.included.len() == 1 {
                "repository"
            } else {
                "repositories"
            },
            as_of.map_or_else(String::new, |at| format!(", as of {}", at.java_string())),
            if passed.is_empty() {
                String::new()
            } else {
                format!(
                    ": {}{}",
                    passed[..passed.len().min(10)].join("; "),
                    if passed.len() > 10 {
                        format!("; and {} more", passed.len() - 10)
                    } else {
                        String::new()
                    }
                )
            }
        );
        Measurement {
            outcome: MeasurementOutcome::Pass,
            reason: None,
            as_of,
            repositories: self.evidence,
            figures,
            summary,
        }
    }
}
