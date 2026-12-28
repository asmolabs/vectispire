//! Component version and presence rule evaluators for checklist measurement.

use super::super::rule::{AllowedComponent, names};
use super::collector::{Collector, ScopeState, classify};
use super::facts::{Component, Facts, Measurement, NoDataReason, ScopeFacts};
use super::rules::VULNERABILITY_SCOPE;
use std::collections::{BTreeMap, BTreeSet};
use vectispire_kernel::instant::Instant;

const INVENTORY_ABSENT: &str = "its newest analysed scan no longer holds its SBOM and its inventory lists nothing — scan it again";
const MANAGED_ELSEWHERE: &str = "version managed outside the SBOM (a parent POM or a BOM, for one) — import an SBOM produced by the build, which states it";
const LISTED_PACKAGES: usize = 20;

fn inventory_absent(listed: &[Component], facts: Option<&ScopeFacts>) -> bool {
    listed.is_empty()
        && !matches!(
            facts,
            Some(ScopeFacts::Scanned {
                sbom_stored: true,
                ..
            })
        )
}

/// The package a purl names: up to its first `@`, `?` or `#`.
fn package_of(purl: &str) -> &str {
    let end = ['@', '?', '#']
        .iter()
        .filter_map(|c| purl.find(*c))
        .min()
        .unwrap_or(purl.len());
    &purl[..end]
}

fn packages<'a>(occurrences: &[&'a Component]) -> BTreeMap<String, Vec<&'a Component>> {
    let mut by_package: BTreeMap<String, Vec<&Component>> = BTreeMap::new();
    for c in occurrences {
        by_package
            .entry(package_of(c.purl()).to_owned())
            .or_default()
            .push(c);
    }
    by_package
}

fn described(name: &str, components: &[&Component]) -> String {
    let stated: BTreeSet<&str> = components
        .iter()
        .filter_map(|c| c.stated_version())
        .collect();
    let unstated = components.iter().any(|c| c.stated_version().is_none());
    if stated.is_empty() {
        format!("{name} with no version stated")
    } else {
        format!(
            "{name} at {}{}",
            stated.into_iter().collect::<Vec<_>>().join(", "),
            if unstated {
                " and with none stated"
            } else {
                ""
            }
        )
    }
}

fn listing(prefix: &str, occurrences: &[&Component]) -> String {
    let by_package = packages(occurrences);
    if by_package.len() == 1 {
        let (name, list) = by_package
            .iter()
            .next()
            .map(|(n, l)| (n.clone(), l.clone()))
            .unwrap_or_default();
        return described(&name, &list);
    }
    let named: Vec<String> = by_package
        .iter()
        .take(LISTED_PACKAGES)
        .map(|(name, list)| described(name, list))
        .collect();
    let rest = by_package.len() - named.len();
    format!(
        "{prefix} matches {} packages: {}{}",
        by_package.len(),
        named.join(", "),
        if rest > 0 {
            format!(", and {rest} more")
        } else {
            String::new()
        }
    )
}

fn occurrences(count: usize) -> String {
    format!(
        "{count} {}",
        if count == 1 {
            "occurrence"
        } else {
            "occurrences"
        }
    )
}

fn separator_sentence(prefix: &str) -> String {
    format!(
        "{prefix} ends on its separator and names no package — bind it without the last character"
    )
}

pub(super) fn versions(
    components: &[AllowedComponent],
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let scoped = facts.scopes.get(VULNERABILITY_SCOPE);
    let mut collector = Collector::default();
    let empty = Vec::new();
    for repository in repositories {
        let about = scoped.and_then(|s| s.get(repository));
        let state = classify(about, since);
        let ScopeState::Examined(look, _) = state else {
            collector.add(*repository, None, state);
            continue;
        };
        let listed = facts.components.get(repository).unwrap_or(&empty);
        if inventory_absent(listed, about) {
            collector.missing(
                *repository,
                None,
                NoDataReason::InventoryAbsent,
                Some(look),
                Some(INVENTORY_ABSENT.to_owned()),
            );
            continue;
        }
        let (mut unmet, mut found, mut unrecorded) = (Vec::new(), Vec::new(), Vec::new());
        for allowed in components {
            let occurrences_of: Vec<&Component> = listed
                .iter()
                .filter(|c| names(&allowed.purl_prefix, c.purl()))
                .collect();
            if occurrences_of.is_empty() {
                unmet.push(if allowed.ends_on_separator() {
                    separator_sentence(&allowed.purl_prefix)
                } else {
                    format!("{} is not in its SBOM", allowed.purl_prefix)
                });
                continue;
            }
            let stated: BTreeSet<&str> = occurrences_of
                .iter()
                .filter_map(|c| c.stated_version())
                .collect();
            let unstated = occurrences_of
                .iter()
                .filter(|c| c.stated_version().is_none())
                .count();
            let several = packages(&occurrences_of).len() > 1;
            if stated.is_empty() {
                unrecorded.push(format!(
                    "{} is in its SBOM with no version stated ({}) — {MANAGED_ELSEWHERE}{}",
                    allowed.purl_prefix,
                    occurrences(unstated),
                    if several {
                        format!("; {}", listing(&allowed.purl_prefix, &occurrences_of))
                    } else {
                        String::new()
                    }
                ));
                continue;
            }
            found.push(if several {
                listing(&allowed.purl_prefix, &occurrences_of)
            } else {
                format!(
                    "{} at {}{}",
                    allowed.purl_prefix,
                    stated.iter().copied().collect::<Vec<_>>().join(", "),
                    if unstated > 0 {
                        format!(", and {} with no version stated", occurrences(unstated))
                    } else {
                        String::new()
                    }
                )
            });
            let refused: Vec<&str> = stated
                .iter()
                .copied()
                .filter(|v| !allowed.allows(v))
                .collect();
            if !refused.is_empty() {
                unmet.push(format!(
                    "{} at {}, not an allowed version",
                    allowed.purl_prefix,
                    refused.join(", ")
                ));
            }
        }
        if unmet.is_empty() && !unrecorded.is_empty() {
            let mut details = unrecorded;
            details.extend(found);
            collector.missing(
                *repository,
                None,
                NoDataReason::VersionUnrecorded,
                Some(look),
                Some(details.join("; ")),
            );
            continue;
        }
        found.extend(unrecorded);
        collector.examined(*repository, look, unmet, Some(found.join("; ")));
    }
    collector.outcome(
        Vec::new(),
        Vec::new(),
        &format!(
            "{} {} at allowed versions",
            components.len(),
            if components.len() == 1 {
                "declared package"
            } else {
                "declared packages"
            }
        ),
        false,
    )
}

pub(super) fn present(
    prefixes: &[String],
    facts: &Facts,
    repositories: &[i64],
    since: Instant,
) -> Measurement {
    let scoped = facts.scopes.get(VULNERABILITY_SCOPE);
    let mut collector = Collector::default();
    let empty = Vec::new();
    for repository in repositories {
        let about = scoped.and_then(|s| s.get(repository));
        let state = classify(about, since);
        let ScopeState::Examined(look, _) = state else {
            collector.add(*repository, None, state);
            continue;
        };
        let listed = facts.components.get(repository).unwrap_or(&empty);
        if inventory_absent(listed, about) {
            collector.missing(
                *repository,
                None,
                NoDataReason::InventoryAbsent,
                Some(look),
                Some(INVENTORY_ABSENT.to_owned()),
            );
            continue;
        }
        let (mut unmet, mut found) = (Vec::new(), Vec::new());
        for prefix in prefixes {
            let occurrences_of: Vec<&Component> =
                listed.iter().filter(|c| names(prefix, c.purl())).collect();
            if occurrences_of.is_empty() {
                unmet.push(if prefix.ends_with(['/', '?', '#']) {
                    separator_sentence(prefix)
                } else {
                    format!("{prefix} is not in its SBOM")
                });
                continue;
            }
            found.push(listing(prefix, &occurrences_of));
        }
        collector.examined(*repository, look, unmet, Some(found.join("; ")));
    }
    collector.outcome(
        Vec::new(),
        Vec::new(),
        &format!(
            "{} {} present, whatever the version",
            prefixes.len(),
            if prefixes.len() == 1 {
                "declared package"
            } else {
                "declared packages"
            }
        ),
        false,
    )
}
