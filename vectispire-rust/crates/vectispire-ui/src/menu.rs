//! The menu, as data: which screens a role is offered, grouped. The shell draws it; a test reads it.
//!
//! **A menu is not authorization** — the server refuses a route whatever the menu shows. It is the reader's
//! map: a screen that answers 403 to every role a menu offers it to is noise, so the governance and the
//! administration screens are offered by `Role`'s own methods, never by a list of role names.

use crate::api::BacklogFilter;
use crate::app::Route;
use crate::i18n::approvals::Words as ApprovalWords;
use crate::i18n::checklists::Words as ChecklistWords;
use crate::i18n::configuration::Words as ConfigurationWords;
use crate::i18n::coverage::Words as CoverageWords;
use crate::i18n::evidence::Words as EvidenceWords;
use crate::i18n::exploration::Words as ExplorationWords;
use crate::i18n::glossary::Words as GlossaryWords;
use crate::i18n::integrations::Words as IntegrationWords;
use crate::i18n::my_work::Words as MyWorkWords;
use crate::i18n::posture::Words as PostureWords;
use crate::i18n::release::Words as ReleaseWords;
use crate::i18n::shell::Words;
use crate::i18n::transparency::Words as TransparencyWords;
use crate::i18n::triage_rules::Words as RuleWords;
use crate::i18n::{Lang, Text};
use crate::icons::Glyph;
use vectispire_contracts::role::Role;
use vectispire_contracts::view::ViewMode;

/// A heading of the menu and the screens under it, each with its name in the reader's language.
#[derive(Debug, Clone, PartialEq)]
pub struct MenuGroup {
    pub heading: Words,
    pub entries: Vec<(Route, &'static str)>,
}

impl MenuGroup {
    /// The heading's icon — beside its word, never instead of it.
    #[must_use]
    pub const fn glyph(&self) -> Glyph {
        match self.heading {
            Words::GroupFindings => Glyph::Findings,
            Words::GroupEstate => Glyph::Estate,
            Words::GroupCompliance => Glyph::Compliance,
            Words::GroupConfiguration => Glyph::Configuration,
            Words::GroupAdministration => Glyph::Administration,
            Words::GroupHelp => Glyph::Book,
            _ => Glyph::Dashboard,
        }
    }
}

/// An entry's icon: beside its name in the open menu, alone in the folded one — where the name is still the
/// link's own text, hidden from sight only, and its tooltip.
#[must_use]
pub const fn entry_glyph(route: &Route) -> Glyph {
    match route {
        Route::Dashboard { .. } => Glyph::Dashboard,
        Route::Security { .. } => Glyph::Shield,
        Route::Quality { .. } => Glyph::Sparkle,
        Route::Remediation { .. } => Glyph::Wrench,
        Route::PostureAnalytics { .. } => Glyph::Trend,
        Route::Scorecards { .. } => Glyph::Award,
        Route::Issues { .. } => Glyph::Bug,
        Route::Exceptions { .. } => Glyph::Exempt,
        Route::Approvals { .. } => Glyph::Checklist,
        Route::IsThisUsed { .. } => Glyph::BarChart,
        Route::TriageRules { .. } => Glyph::Funnel,
        Route::TriageHistory { .. } => Glyph::History,
        Route::ThreatIntel { .. } => Glyph::Flame,
        Route::BlastRadius { .. } => Glyph::Rings,
        Route::AttackSurface { .. } => Glyph::Globe,
        Route::AttackPaths { .. } => Glyph::Path,
        Route::NotificationCenter { .. } => Glyph::Bell,
        Route::Repositories { .. } => Glyph::Branch,
        Route::Containers { .. } => Glyph::Container,
        Route::Solutions { .. } => Glyph::Layers,
        Route::Scans { .. } => Glyph::Scan,
        Route::ComponentInventory { .. } => Glyph::Archive,
        Route::ScanQueue { .. } => Glyph::Queue,
        Route::Compliance { .. } => Glyph::Grid,
        Route::OwaspCoverage { .. } => Glyph::Flag,
        Route::AsvsOverviewPage { .. } => Glyph::Clipboard,
        Route::ScanCoverage { .. } => Glyph::Pie,
        Route::CertifiedScope { .. } => Glyph::Seal,
        Route::GateVerdicts { .. } => Glyph::Scale,
        Route::StatementOfApplicability { .. } => Glyph::Document,
        Route::ComplianceHistory { .. } => Glyph::Timeline,
        Route::GatePolicies { .. } => Glyph::Gate,
        Route::ChecklistTemplates { .. } => Glyph::Copy,
        Route::AuditLog { .. } => Glyph::Ledger,
        Route::Settings { .. } => Glyph::Configuration,
        Route::Integrations { .. } => Glyph::Plug,
        Route::Plugins { .. } => Glyph::Puzzle,
        Route::Licenses { .. } => Glyph::Certificate,
        Route::RuleSets { .. } => Glyph::FileCode,
        Route::SarifSources { .. } => Glyph::Upload,
        Route::Siem { .. } => Glyph::Pulse,
        Route::Accounts { .. } => Glyph::User,
        Route::Teams { .. } => Glyph::Users,
        Route::ApiKeys { .. } => Glyph::Key,
        Route::Agents { .. } => Glyph::Server,
        Route::Credentials { .. } => Glyph::Lock,
        Route::ForgeConnections { .. } => Glyph::Link,
        Route::Glossary { .. } => Glyph::Book,
        Route::MyFindings { .. } => Glyph::Check,
        Route::WhoToAsk { .. } => Glyph::HelpCircle,
        Route::Transparency { .. } => Glyph::Eye,
        _ => Glyph::Chevron,
    }
}

/// A name or a query as the menu's search compares them: lower case, French accents and spacing folded, so that
/// "securite", "Sécurité" and "SÉCURITÉ" find the same screen.
#[must_use]
pub fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'â' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            '\u{2019}' => '\'',
            other => other,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The groups and entries whose name contains `query` — every group as it is for an empty query, a group whose
/// heading matches with all its entries, and no group left empty. **A filter on what the menu already offers,
/// never a search of the data**: it reaches no screen the role was not offered.
#[must_use]
pub fn search(groups: Vec<MenuGroup>, lang: Lang, query: &str) -> Vec<MenuGroup> {
    let needle = fold(query);
    if needle.is_empty() {
        return groups;
    }
    groups
        .into_iter()
        .filter_map(|mut group| {
            if !fold(group.heading.get(lang)).contains(&needle) {
                group
                    .entries
                    .retain(|(_, name)| fold(name).contains(&needle));
            }
            (!group.entries.is_empty()).then_some(group)
        })
        .collect()
}

/// The menu a role is offered — an unknown role (`None`) the screens every account reads.
#[must_use]
pub fn menu(lang: Lang, role: Option<Role>) -> Vec<MenuGroup> {
    let l = lang;
    // The audit reader's whole menu: every other screen would answer it "no such route".
    if role.is_some_and(Role::is_confined_to_audit_log) {
        return vec![MenuGroup {
            heading: Words::GroupCompliance,
            entries: vec![
                (Route::AuditLog {}, Text::MenuAuditLog.get(l)),
                // Whether the perimeter is complete is the audit reader's question: dates and names, no finding.
                (Route::ScanCoverage {}, CoverageWords::Menu.get(l)),
                // So is what the installation runs and how its scanners are isolated.
                (Route::Transparency {}, TransparencyWords::Menu.get(l)),
            ],
        }];
    }
    let governance = role.is_some_and(Role::can_read_governance);
    let administers = role.is_some_and(Role::is_administrative);
    let acts = role.is_some_and(Role::can_cause_effects);
    let only = |offered: bool, entries: Vec<(Route, &'static str)>| {
        if offered { entries } else { Vec::new() }
    };
    let groups = [
        MenuGroup {
            heading: Words::GroupOverview,
            entries: [
                vec![
                    (Route::Dashboard {}, Text::MenuDashboard.get(l)),
                    (Route::Security {}, PostureWords::MenuSecurity.get(l)),
                    (Route::Quality {}, PostureWords::MenuQuality.get(l)),
                    (Route::Remediation {}, PostureWords::MenuRemediation.get(l)),
                    (Route::PostureAnalytics {}, PostureWords::MenuPosture.get(l)),
                    (Route::Scorecards {}, PostureWords::MenuScorecards.get(l)),
                ],
                only(
                    governance,
                    vec![(
                        Route::IsThisUsed {},
                        crate::i18n::adoption::Words::Menu.get(l),
                    )],
                ),
            ]
            .concat(),
        },
        MenuGroup {
            heading: Words::GroupFindings,
            entries: [
                // Whoever fixes: the three groups behind the simplified home. A plain account fixes nothing, and
                // its list would be somebody else's work.
                only(
                    acts,
                    vec![(Route::MyFindings {}, ReleaseWords::MenuFindings.get(l))],
                ),
                vec![
                    (
                        Route::issues(BacklogFilter::default()),
                        Text::MenuIssues.get(l),
                    ),
                    (
                        Route::Exceptions {},
                        ExplorationWords::MenuExceptions.get(l),
                    ),
                    (Route::Approvals {}, ApprovalWords::Menu.get(l)),
                    (Route::TriageRules {}, RuleWords::Menu.get(l)),
                    (
                        Route::TriageHistory {},
                        ExplorationWords::MenuHistory.get(l),
                    ),
                    (
                        Route::ThreatIntel {},
                        ExplorationWords::MenuThreatIntel.get(l),
                    ),
                    (
                        Route::BlastRadius {},
                        ExplorationWords::MenuBlastRadius.get(l),
                    ),
                    (
                        Route::AttackSurface {},
                        ExplorationWords::MenuAttackSurface.get(l),
                    ),
                    (
                        Route::AttackPaths {},
                        ExplorationWords::MenuAttackPaths.get(l),
                    ),
                ],
            ]
            .concat(),
        },
        MenuGroup {
            heading: Words::GroupEstate,
            entries: vec![
                (Route::Repositories {}, Text::MenuRepositories.get(l)),
                (Route::Containers {}, Text::MenuContainers.get(l)),
                (Route::Solutions {}, Text::MenuSolutions.get(l)),
                (
                    Route::scans(crate::api::ScanFilter::default()),
                    Text::HistoryScans.get(l),
                ),
                (
                    Route::ComponentInventory {},
                    ExplorationWords::MenuInventory.get(l),
                ),
                (Route::Licenses {}, ConfigurationWords::MenuLicenses.get(l)),
            ],
        },
        MenuGroup {
            heading: Words::GroupCompliance,
            entries: [
                vec![
                    (Route::Compliance {}, Text::MenuCompliance.get(l)),
                    (
                        Route::OwaspCoverage {},
                        crate::i18n::owasp::Words::Menu.get(l),
                    ),
                    (
                        Route::AsvsOverviewPage {},
                        crate::i18n::asvs::Words::Menu.get(l),
                    ),
                    (Route::ScanCoverage {}, CoverageWords::Menu.get(l)),
                    // What the installation runs, for whoever is asked to trust it: every account reads it.
                    (Route::Transparency {}, TransparencyWords::Menu.get(l)),
                ],
                only(
                    governance,
                    vec![
                        // The governance readers', as the server serves them (`Caller<GovernanceReader>`):
                        // offered to anyone else, they would be links to a refusal. The scope is drawn by a
                        // security lead on the screen itself.
                        (Route::CertifiedScope {}, EvidenceWords::MenuScope.get(l)),
                        (Route::GateVerdicts {}, EvidenceWords::MenuVerdicts.get(l)),
                        (Route::StatementOfApplicability {}, Text::MenuSoa.get(l)),
                        (
                            Route::ComplianceHistory {},
                            PostureWords::MenuComplianceHistory.get(l),
                        ),
                        (Route::GatePolicies {}, Text::MenuGatePolicies.get(l)),
                        (
                            Route::ChecklistTemplates {},
                            ChecklistWords::MenuChecklistTemplates.get(l),
                        ),
                        (Route::AuditLog {}, Text::MenuAuditLog.get(l)),
                    ],
                ),
            ]
            .concat(),
        },
        MenuGroup {
            heading: Words::GroupConfiguration,
            entries: [
                vec![
                    (
                        Route::Settings {
                            query: crate::pages::SettingsQuery::default(),
                        },
                        ConfigurationWords::MenuSettings.get(l),
                    ),
                    (
                        Route::Integrations {},
                        IntegrationWords::MenuIntegrations.get(l),
                    ),
                    (
                        Route::NotificationCenter {},
                        ExplorationWords::MenuNotifications.get(l),
                    ),
                    (Route::Plugins {}, ConfigurationWords::MenuPlugins.get(l)),
                ],
                only(
                    governance,
                    vec![
                        (Route::RuleSets {}, ConfigurationWords::MenuRuleSets.get(l)),
                        (Route::SarifSources {}, Text::MenuSarifSources.get(l)),
                        (
                            Route::Siem {},
                            crate::i18n::governance::Words::MenuSiem.get(l),
                        ),
                    ],
                ),
            ]
            .concat(),
        },
        MenuGroup {
            heading: Words::GroupAdministration,
            entries: only(
                administers,
                vec![
                    (Route::Accounts {}, Text::MenuUsers.get(l)),
                    (Route::Teams {}, Text::MenuTeams.get(l)),
                    (Route::ApiKeys {}, Text::MenuApiKeys.get(l)),
                    (Route::Agents {}, Text::MenuAgents.get(l)),
                    (Route::ScanQueue {}, ExplorationWords::MenuQueue.get(l)),
                    (Route::Credentials {}, Text::MenuCredentials.get(l)),
                    (
                        Route::ForgeConnections {},
                        IntegrationWords::MenuForges.get(l),
                    ),
                ],
            ),
        },
        // Last, for every account that reaches this far: what a word means and whom to ask are questions a
        // newcomer has on any screen, and both pages read only the asker's own teams and checklists.
        MenuGroup {
            heading: Words::GroupHelp,
            entries: vec![
                (Route::Glossary {}, GlossaryWords::Title.get(l)),
                (Route::WhoToAsk {}, MyWorkWords::MenuWho.get(l)),
            ],
        },
    ];
    groups
        .into_iter()
        .filter(|group| !group.entries.is_empty())
        .collect()
}

/// Whether the simplified view keeps `route` for `role`: the screens a person opens to do their own part —
/// what is wrong, where, what waits for them — and none of the analysis, the registers or the configuration.
///
/// Read by role only to leave out what the role has no use for: a plain account runs no scan, fixes no library
/// and asks for no decision. Whoever acts keeps the approvals — an approver's to give, and a developer's own
/// requests waiting for somebody else, which that screen lists and lets them withdraw. It never adds a screen: [`menu_in`] applies it to the
/// menu the role is already offered.
fn kept_when_simplified(route: &Route, role: Option<Role>) -> bool {
    let acts = role.is_some_and(Role::can_cause_effects);
    match route {
        Route::Dashboard {}
        | Route::Glossary {}
        | Route::WhoToAsk {}
        | Route::Issues { .. }
        | Route::Repositories {}
        | Route::Solutions {} => true,
        Route::Remediation {} | Route::Scans { .. } => acts,
        // An administrator's short menu is its administration; its findings are the full list's.
        Route::MyFindings {} => acts && !role.is_some_and(Role::is_administrative),
        Route::Approvals {} => acts || role.is_some_and(Role::approves),
        Route::Compliance {} | Route::GateVerdicts {} => {
            role.is_some_and(Role::can_read_governance)
        }
        Route::Accounts {} => role.is_some_and(Role::is_administrative),
        _ => false,
    }
}

/// The menu a role is offered, in the view the account reads the interface in.
///
/// **The simplified menu is the full one with entries taken out, never a list of its own**: so it cannot offer
/// a screen the role's full menu does not, whatever is added to either later — and the audit reader's three
/// screens, already the shortest menu there is, are left as they are.
#[must_use]
pub fn menu_in(lang: Lang, role: Option<Role>, view: ViewMode) -> Vec<MenuGroup> {
    let groups = menu(lang, role);
    if view == ViewMode::Normal || role.is_some_and(Role::is_confined_to_audit_log) {
        return groups;
    }
    groups
        .into_iter()
        .filter_map(|mut group| {
            group
                .entries
                .retain(|(route, _)| kept_when_simplified(route, role));
            // The same address, another page: in this view the home is "My work" — or, for whoever sees the whole
            // estate, "State of security" —, the remediation "One update, many fixes" and an approver's queue "One
            // decision at a time", and their entries say so.
            for (route, name) in &mut group.entries {
                match route {
                    Route::Dashboard {} if role.is_some_and(Role::has_global_security_scope) => {
                        *name = crate::i18n::security_roles::Words::StateTitle.get(lang);
                    }
                    Route::Dashboard {} => *name = MyWorkWords::Title.get(lang),
                    Route::Approvals {} if role.is_some_and(Role::can_approve_triage) => {
                        *name = crate::i18n::security_roles::Words::DecideTitle.get(lang);
                    }
                    Route::Remediation {} => *name = crate::i18n::fix_plan::Words::Title.get(lang),
                    _ => {}
                }
            }
            (!group.entries.is_empty()).then_some(group)
        })
        .collect()
}

#[cfg(test)]
mod glyph_tests {
    use super::*;

    /// The folded menu shows icons alone: an entry left with the fallback chevron would be a row nobody can tell
    /// from another.
    #[test]
    fn every_entry_of_every_menu_has_an_icon_of_its_own() {
        for role in [
            Role::Superuser,
            Role::Admin,
            Role::Ciso,
            Role::SecurityChampion,
            Role::Auditor,
            Role::Developer,
            Role::User,
            Role::AuditReader,
        ] {
            for group in menu(Lang::En, Some(role)) {
                for (route, name) in group.entries {
                    assert_ne!(entry_glyph(&route), Glyph::Chevron, "{name}");
                }
            }
        }
    }

    /// In the folded menu icons stand alone: no two entries shown to a role may share one.
    #[test]
    fn no_two_entries_in_a_menu_share_an_icon() {
        for role in [
            Role::Superuser,
            Role::Admin,
            Role::Ciso,
            Role::SecurityChampion,
            Role::Auditor,
            Role::Developer,
            Role::User,
            Role::AuditReader,
        ] {
            let mut seen = std::collections::HashMap::new();
            for group in menu(Lang::En, Some(role)) {
                for (route, name) in group.entries {
                    let glyph = entry_glyph(&route);
                    if let Some(other) = seen.insert(glyph, name) {
                        panic!("{role:?}: {other:?} and {name:?} both use {glyph:?}");
                    }
                }
            }
        }
    }
}
