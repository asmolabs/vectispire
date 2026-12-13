//! The menu by role (`vectispire_ui::menu`): what each role is offered, read from the data the shell draws.

use vectispire_domain::role::Role;
use vectispire_ui::app::Route;
use vectispire_ui::i18n::Lang;
use vectispire_ui::menu::menu;

const ROLES: [Role; 7] = [
    Role::Superuser,
    Role::Admin,
    Role::Ciso,
    Role::SecurityChampion,
    Role::Auditor,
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
    assert!(offered.contains(&Route::Issues {}) && offered.contains(&Route::Dashboard {}));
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
    // The 40 screens the menu reaches (the rest are opened from a row: an issue, a scan, a project, a rule).
    assert_eq!(offered.len(), 40);
    // An ordinary account's menu has no Administration group at all, rather than an empty heading.
    assert!(
        menu(Lang::En, Some(Role::User))
            .iter()
            .all(|group| group.heading != vectispire_ui::i18n::shell::Words::GroupAdministration)
    );
}

#[test]
fn the_audit_reader_is_offered_the_audit_log_alone() {
    assert_eq!(routes(Some(Role::AuditReader)), vec![Route::AuditLog {}]);
}
