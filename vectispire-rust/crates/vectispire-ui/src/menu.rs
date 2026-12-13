//! The menu, as data: which screens a role is offered, grouped. The shell draws it; a test reads it.
//!
//! **A menu is not authorization** — the server refuses a route whatever the menu shows. It is the reader's
//! map: a screen that answers 403 to every role a menu offers it to is noise, so the governance and the
//! administration screens are offered by `Role`'s own methods, never by a list of role names.

use crate::app::Route;
use crate::i18n::checklists::Words as ChecklistWords;
use crate::i18n::configuration::Words as ConfigurationWords;
use crate::i18n::exploration::Words as ExplorationWords;
use crate::i18n::integrations::Words as IntegrationWords;
use crate::i18n::posture::Words as PostureWords;
use crate::i18n::shell::Words;
use crate::i18n::triage_rules::Words as RuleWords;
use crate::i18n::{Lang, Text};
use vectispire_domain::role::Role;

/// A heading of the menu and the screens under it, each with its name in the reader's language.
#[derive(Debug, Clone, PartialEq)]
pub struct MenuGroup {
    pub heading: Words,
    pub entries: Vec<(Route, &'static str)>,
}

/// The menu a role is offered — an unknown role (`None`) the screens every account reads.
#[must_use]
pub fn menu(lang: Lang, role: Option<Role>) -> Vec<MenuGroup> {
    let l = lang;
    // The audit reader's whole menu: every other screen would answer it "no such route".
    if role.is_some_and(Role::is_confined_to_audit_log) {
        return vec![MenuGroup {
            heading: Words::GroupCompliance,
            entries: vec![(Route::AuditLog {}, Text::MenuAuditLog.get(l))],
        }];
    }
    let governance = role.is_some_and(Role::can_read_governance);
    let administers = role.is_some_and(Role::is_administrative);
    let only = |offered: bool, entries: Vec<(Route, &'static str)>| {
        if offered { entries } else { Vec::new() }
    };
    let groups = [
        MenuGroup {
            heading: Words::GroupOverview,
            entries: vec![
                (Route::Dashboard {}, Text::MenuDashboard.get(l)),
                (Route::Security {}, PostureWords::MenuSecurity.get(l)),
                (Route::Quality {}, PostureWords::MenuQuality.get(l)),
                (Route::Remediation {}, PostureWords::MenuRemediation.get(l)),
                (Route::PostureAnalytics {}, PostureWords::MenuPosture.get(l)),
                (Route::Scorecards {}, PostureWords::MenuScorecards.get(l)),
            ],
        },
        MenuGroup {
            heading: Words::GroupFindings,
            entries: vec![
                (Route::Issues {}, Text::MenuIssues.get(l)),
                (
                    Route::Exceptions {},
                    ExplorationWords::MenuExceptions.get(l),
                ),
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
                (
                    Route::NotificationCenter {},
                    ExplorationWords::MenuNotifications.get(l),
                ),
            ],
        },
        MenuGroup {
            heading: Words::GroupEstate,
            entries: [
                vec![
                    (Route::Repositories {}, Text::MenuRepositories.get(l)),
                    (Route::Containers {}, Text::MenuContainers.get(l)),
                    (Route::Solutions {}, Text::MenuSolutions.get(l)),
                    (Route::Scans {}, Text::HistoryScans.get(l)),
                    (
                        Route::ComponentInventory {},
                        ExplorationWords::MenuInventory.get(l),
                    ),
                ],
                only(
                    administers,
                    vec![(Route::ScanQueue {}, ExplorationWords::MenuQueue.get(l))],
                ),
            ]
            .concat(),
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
                ],
                only(
                    governance,
                    vec![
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
                    (Route::Settings {}, ConfigurationWords::MenuSettings.get(l)),
                    (
                        Route::Integrations {},
                        IntegrationWords::MenuIntegrations.get(l),
                    ),
                    (Route::Plugins {}, ConfigurationWords::MenuPlugins.get(l)),
                    (Route::Licenses {}, ConfigurationWords::MenuLicenses.get(l)),
                ],
                only(
                    governance,
                    vec![
                        (Route::RuleSets {}, ConfigurationWords::MenuRuleSets.get(l)),
                        (Route::SarifSources {}, Text::MenuSarifSources.get(l)),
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
                    (Route::Credentials {}, Text::MenuCredentials.get(l)),
                    (
                        Route::ForgeConnections {},
                        IntegrationWords::MenuForges.get(l),
                    ),
                ],
            ),
        },
    ];
    groups
        .into_iter()
        .filter(|group| !group.entries.is_empty())
        .collect()
}
