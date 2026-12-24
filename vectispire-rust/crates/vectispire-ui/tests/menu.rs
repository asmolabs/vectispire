//! The menu by role (`vectispire_ui::menu`): what each role is offered, read from the data the shell draws.

use vectispire_domain::role::Role;
use vectispire_domain::view::ViewMode;
use vectispire_ui::api::BacklogFilter;
use vectispire_ui::app::Route;
use vectispire_ui::i18n::Lang;
use vectispire_ui::menu::{menu, menu_in};

const ROLES: [Role; 8] = [
    Role::Superuser,
    Role::Admin,
    Role::Ciso,
    Role::SecurityChampion,
    Role::Auditor,
    Role::Developer,
    Role::User,
    Role::AuditReader,
];

fn routes(role: Option<Role>) -> Vec<Route> {
    menu(Lang::En, role)
        .into_iter()
        .flat_map(|group| group.entries.into_iter().map(|(route, _)| route))
        .collect()
}

#[test]
fn an_ordinary_account_is_offered_neither_governance_nor_administration() {
    let offered = routes(Some(Role::User));
    for withheld in [
        Route::AuditLog {},
        Route::GatePolicies {},
        Route::RuleSets {},
        Route::Accounts {},
        Route::ApiKeys {},
        Route::Agents {},
        Route::ScanQueue {},
    ] {
        assert!(!offered.contains(&withheld), "{withheld} offered to a user");
    }
    assert!(
        offered.contains(&Route::issues(BacklogFilter::default()))
            && offered.contains(&Route::Dashboard {})
    );
    // An unknown role is offered what every account reads, nothing more.
    assert_eq!(routes(None), offered);
}

#[test]
fn each_role_is_offered_what_its_capabilities_say() {
    for role in ROLES {
        let offered = routes(Some(role));
        for governance in [
            Route::AuditLog {},
            Route::StatementOfApplicability {},
            Route::ChecklistTemplates {},
            Route::SarifSources {},
            Route::Siem {},
        ] {
            let expected = if governance == (Route::AuditLog {}) {
                role.can_read_audit_log()
            } else {
                role.can_read_governance()
            };
            assert_eq!(
                offered.contains(&governance),
                expected,
                "{governance} for {role:?}"
            );
        }
        for administration in [
            Route::Accounts {},
            Route::Teams {},
            Route::Credentials {},
            Route::ForgeConnections {},
            Route::ScanQueue {},
        ] {
            assert_eq!(
                offered.contains(&administration),
                role.is_administrative(),
                "{administration} for {role:?}"
            );
        }
    }
}

#[test]
fn the_superuser_is_offered_every_screen_once_and_no_group_is_empty() {
    let groups = menu(Lang::Fr, Some(Role::Superuser));
    assert!(groups.iter().all(|group| !group.entries.is_empty()));
    let offered = routes(Some(Role::Superuser));
    let mut unique = offered.iter().map(ToString::to_string).collect::<Vec<_>>();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), offered.len(), "a screen listed twice");
    // The 50 screens the menu reaches (the rest are opened from a row: an issue, a scan, a project, a rule),
    // including the dedicated OWASP ASVS 5.0 overview beside OWASP Top 10, the glossary, "Who to ask", "Is this
    // being used?" and the transparency — not "My findings", a list of work the superuser does not do.
    assert_eq!(offered.len(), 50);
    // An ordinary account's menu has no Administration group at all, rather than an empty heading.
    assert!(
        menu(Lang::En, Some(Role::User))
            .iter()
            .all(|group| group.heading != vectispire_ui::i18n::shell::Words::GroupAdministration)
    );
}

#[test]
fn the_audit_reader_is_offered_the_audit_log_the_scan_coverage_and_the_transparency_alone() {
    assert_eq!(
        routes(Some(Role::AuditReader)),
        vec![
            Route::AuditLog {},
            Route::ScanCoverage {},
            Route::Transparency {}
        ]
    );
}

#[test]
fn screens_sit_under_the_heading_that_names_what_they_do() {
    use vectispire_ui::i18n::shell::Words;
    let group_of = |target: &Route| {
        menu(Lang::En, Some(Role::Superuser))
            .into_iter()
            .find(|group| group.entries.iter().any(|(route, _)| route == target))
            .map(|group| group.heading)
    };
    assert_eq!(
        group_of(&Route::NotificationCenter {}),
        Some(Words::GroupConfiguration)
    );
    assert_eq!(group_of(&Route::Licenses {}), Some(Words::GroupEstate));
    assert_eq!(
        group_of(&Route::ScanQueue {}),
        Some(Words::GroupAdministration)
    );
    assert_eq!(group_of(&Route::IsThisUsed {}), Some(Words::GroupOverview));
}

/// What the installation runs is every account's, as the server serves it (`Caller<InstallationReader>`), in the
/// full menu; the simplified one leaves it out, as it does every register.
#[test]
fn the_transparency_is_offered_to_every_role() {
    for role in [
        None,
        Some(Role::User),
        Some(Role::SecurityChampion),
        Some(Role::Auditor),
        Some(Role::Ciso),
        Some(Role::Admin),
        Some(Role::Superuser),
        Some(Role::AuditReader),
    ] {
        assert!(routes(role).contains(&Route::Transparency {}), "{role:?}");
    }
}

/// The scan coverage report is every account's, as the server serves it (`Caller<CoverageReader>`).
#[test]
fn the_scan_coverage_is_offered_to_every_role() {
    for role in [
        None,
        Some(Role::User),
        Some(Role::SecurityChampion),
        Some(Role::Auditor),
        Some(Role::Ciso),
        Some(Role::Admin),
        Some(Role::Superuser),
        Some(Role::AuditReader),
    ] {
        assert!(routes(role).contains(&Route::ScanCoverage {}), "{role:?}");
    }
}

/// The menu's search: a filter on the entries offered, accents and case folded, never an empty group shown.
#[test]
fn the_search_filters_the_entries_offered_and_folds_accents_and_case() {
    use vectispire_ui::menu::search;
    let all = menu(Lang::Fr, Some(Role::Admin));
    assert_eq!(search(all.clone(), Lang::Fr, "  "), all);
    for query in ["sécurité", "SECURITE", "securite"] {
        let found = search(all.clone(), Lang::Fr, query);
        let routes: Vec<Route> = found
            .iter()
            .flat_map(|g| g.entries.iter().map(|(r, _)| r.clone()))
            .collect();
        assert!(routes.contains(&Route::Security {}), "{query}: {routes:?}");
        assert!(
            !routes.contains(&Route::issues(BacklogFilter::default())),
            "{query}"
        );
        assert!(found.iter().all(|g| !g.entries.is_empty()));
    }
    // A group's heading matched: the whole group, as the role is offered it.
    let administration = search(all.clone(), Lang::En, "administration");
    let offered = all
        .iter()
        .find(|g| g.heading == vectispire_ui::i18n::shell::Words::GroupAdministration)
        .map(|g| g.entries.len());
    assert_eq!(administration.first().map(|g| g.entries.len()), offered);
    assert!(search(all, Lang::En, "no such screen").is_empty());
}

/// The search reaches no screen the menu did not offer the role: it filters, it does not look elsewhere.
#[test]
fn the_search_offers_nothing_the_role_was_not_offered() {
    use vectispire_ui::menu::search;
    for role in ROLES {
        let offered = routes(Some(role));
        for query in ["a", "e", "users", "audit", "clés"] {
            for group in search(menu(Lang::En, Some(role)), Lang::En, query) {
                for (route, _) in group.entries {
                    assert!(offered.contains(&route), "{role:?} {query}: {route}");
                }
            }
        }
    }
}

/// The certified scope and the gate's register are the governance readers' on the server
/// (`Caller<GovernanceReader>`), as Angular's `governance-read` guard has them: offered to those roles alone —
/// not to an ordinary account, a security champion or the audit reader.
#[test]
fn the_scope_and_the_register_are_offered_to_the_governance_readers() {
    for role in ROLES {
        let offered = routes(Some(role));
        for screen in [Route::CertifiedScope {}, Route::GateVerdicts {}] {
            assert_eq!(
                offered.contains(&screen),
                role.can_read_governance(),
                "{screen} for {role:?}"
            );
        }
    }
    let ordinary = routes(Some(Role::User));
    assert!(!ordinary.contains(&Route::CertifiedScope {}));
    assert!(!ordinary.contains(&Route::GateVerdicts {}));
}

fn simplified(role: Option<Role>) -> Vec<Route> {
    menu_in(Lang::En, role, ViewMode::Simplified)
        .into_iter()
        .flat_map(|group| group.entries.into_iter().map(|(route, _)| route))
        .collect()
}

/// **A view is not a right**: whatever either menu becomes, the short one offers no screen the full one does
/// not, for any role — and the normal view is the full menu itself.
#[test]
fn the_simplified_menu_only_ever_takes_screens_out() {
    for role in ROLES.into_iter().map(Some).chain([None]) {
        let full = routes(role);
        let short = simplified(role);
        assert!(
            short.iter().all(|route| full.contains(route)),
            "{role:?}: {short:?}"
        );
        assert_eq!(
            menu_in(Lang::En, role, ViewMode::Normal),
            menu(Lang::En, role),
            "{role:?}"
        );
        assert!(!short.is_empty(), "{role:?} is left with no screen at all");
    }
}

/// What each role keeps: a plain account its findings and where they are; a developer also what to fix and its
/// scans; an approver its approvals; the governance readers the verdicts; an administrator the accounts.
#[test]
fn each_role_keeps_the_screens_of_its_own_part() {
    let common = vec![
        Route::Dashboard {},
        Route::issues(BacklogFilter::default()),
        Route::Repositories {},
        Route::Solutions {},
        Route::Glossary {},
        Route::WhoToAsk {},
    ];
    assert_eq!(simplified(Some(Role::User)), common);
    assert_eq!(simplified(None), common);
    let developer = simplified(Some(Role::Developer));
    assert_eq!(developer.len(), 10);
    assert!(developer.contains(&Route::MyFindings {}));
    assert!(
        !routes(Some(Role::User)).contains(&Route::MyFindings {}),
        "a plain account fixes nothing"
    );
    assert!(developer.contains(&Route::Remediation {}));
    assert!(
        developer
            .iter()
            .any(|route| matches!(route, Route::Scans { .. }))
    );
    assert!(
        developer.contains(&Route::Approvals {}),
        "a developer's own requests wait there for somebody else's decision"
    );
    assert!(!simplified(Some(Role::User)).contains(&Route::Approvals {}));
    for approver in [Role::SecurityChampion, Role::Ciso, Role::Admin] {
        assert!(
            simplified(Some(approver)).contains(&Route::Approvals {}),
            "{approver:?}"
        );
    }
    for (role, verdicts, accounts) in [
        (Role::Auditor, true, false),
        (Role::Ciso, true, false),
        (Role::Admin, true, true),
        (Role::Superuser, true, true),
        (Role::SecurityChampion, false, false),
        (Role::Developer, false, false),
    ] {
        let short = simplified(Some(role));
        assert_eq!(
            short.contains(&Route::GateVerdicts {}),
            verdicts,
            "{role:?}"
        );
        assert_eq!(short.contains(&Route::Accounts {}), accounts, "{role:?}");
        assert!(
            short.len() <= 12,
            "{role:?}: {} screens is not short",
            short.len()
        );
    }
}

/// The audit reader's three screens are its whole menu in either view: there is nothing to take out.
#[test]
fn the_audit_readers_menu_is_the_same_in_both_views() {
    assert_eq!(
        simplified(Some(Role::AuditReader)),
        routes(Some(Role::AuditReader))
    );
}

/// The help is every account's — the audit reader's aside, whose menu is its two screens — in both views, and
/// the simplified home is named for what it shows.
#[test]
fn the_help_is_offered_to_every_account_and_the_simplified_home_is_my_work() {
    for role in ROLES.into_iter().map(Some).chain([None]) {
        let confined = role.is_some_and(Role::is_confined_to_audit_log);
        for screen in [Route::Glossary {}, Route::WhoToAsk {}] {
            assert_eq!(
                routes(role).contains(&screen),
                !confined,
                "{screen} for {role:?}"
            );
            assert_eq!(
                simplified(role).contains(&screen),
                !confined,
                "{screen} for {role:?}"
            );
        }
    }
    let home = |view| {
        menu_in(Lang::Fr, Some(Role::User), view)
            .into_iter()
            .flat_map(|group| group.entries)
            .find(|(route, _)| *route == Route::Dashboard {})
            .map(|(_, name)| name)
    };
    assert_eq!(home(ViewMode::Simplified), Some("Mon travail"));
    let fixes = |view| {
        menu_in(Lang::En, Some(Role::Developer), view)
            .into_iter()
            .flat_map(|group| group.entries)
            .find(|(route, _)| *route == Route::Remediation {})
            .map(|(_, name)| name)
    };
    assert_eq!(fixes(ViewMode::Simplified), Some("One update, many fixes"));
    assert_ne!(fixes(ViewMode::Normal), Some("One update, many fixes"));
    assert_ne!(home(ViewMode::Normal), Some("Mon travail"));
}

/// The name of `route`'s entry in `role`'s menu, in `view`; `None` when it is not offered.
fn named(role: Role, view: ViewMode, route: &Route) -> Option<&'static str> {
    menu_in(Lang::En, Some(role), view)
        .into_iter()
        .flat_map(|group| group.entries)
        .find(|(offered, _)| offered == route)
        .map(|(_, name)| name)
}

/// In the simplified view the home is the estate's state for whoever sees the whole estate and "My work" for the
/// others, and an approver's queue is one decision at a time — the entries say which page they open.
#[test]
fn the_simplified_entries_name_the_page_each_role_lands_on() {
    let home = Route::Dashboard {};
    let queue = Route::Approvals {};
    for role in [Role::Ciso, Role::Admin, Role::Auditor] {
        assert_eq!(
            named(role, ViewMode::Simplified, &home),
            Some("State of security"),
            "{role:?}"
        );
        assert_ne!(
            named(role, ViewMode::Normal, &home),
            Some("State of security"),
            "{role:?}"
        );
    }
    for role in [Role::SecurityChampion, Role::Developer, Role::User] {
        assert_eq!(
            named(role, ViewMode::Simplified, &home),
            Some("My work"),
            "{role:?}"
        );
    }
    for role in [Role::Ciso, Role::SecurityChampion] {
        assert_eq!(
            named(role, ViewMode::Simplified, &queue),
            Some("One decision at a time"),
            "{role:?}"
        );
        assert_ne!(
            named(role, ViewMode::Normal, &queue),
            Some("One decision at a time"),
            "{role:?}"
        );
    }
    // A developer's queue holds its own requests, which it withdraws: the full queue, under its own name.
    assert_ne!(
        named(Role::Developer, ViewMode::Simplified, &queue),
        Some("One decision at a time")
    );
}
