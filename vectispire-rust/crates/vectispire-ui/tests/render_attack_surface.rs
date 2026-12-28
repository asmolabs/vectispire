//! The estate's attack surface: its counts as figures, a repository by its name opening its API surface, the
//! method, the auth and the visibility as tags.
#![expect(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_contracts::api_inventory::{
    AttackSurfaceSummary, EndpointView, GlobalAttackSurface, ShadowStatus,
};
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::SurfaceView;

fn endpoint(id: i64, repository: i64, method: &str, path: &str, auth: bool) -> EndpointView {
    EndpointView {
        id,
        scan_id: 1,
        repository_id: Some(repository),
        method: method.into(),
        path: path.into(),
        auth_required: auth,
        auth_type: None,
        visibility: "PUBLIC".into(),
        file_path: Some("src/Api.java".into()),
        line_number: Some(12),
        framework: None,
        operation_id: None,
        summary: None,
        tags: None,
        shadow_status: ShadowStatus::ShadowApi,
        created_at: Instant::parse("2026-06-01T10:00:00Z").expect("instant"),
    }
}

#[component]
fn Host(lang: Lang, names: Vec<(i64, String)>) -> Element {
    let open = endpoint(1, 1, "POST", "/webhooks/psp", false);
    let surface = GlobalAttackSurface {
        summary: AttackSurfaceSummary {
            total_endpoints: 2,
            public_endpoints: 2,
            unauthenticated_endpoints: 1,
            sensitive_unprotected_endpoints: 1,
            ..AttackSurfaceSummary::default()
        },
        frameworks: vec!["spring".into()],
        high_risk_endpoints: vec![open.clone()],
        all_endpoints: vec![open, endpoint(2, 7, "GET", "/receipt", true)],
    };
    rsx! { SurfaceView { lang, surface, names } }
}

fn render(lang: Lang, names: Vec<(i64, String)>) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, names });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn a_repository_reads_by_its_name_and_opens_its_api_surface() {
    let en = render(Lang::En, vec![(1, "checkout-api".into())]);
    for expected in [
        r#"href="/repositories/1/apis""#,
        ">checkout-api<",
        r#"class="tag method-write">POST<"#,
        r#"class="tag method-read">GET<"#,
        r#"class="tag verdict-failing">"#,
        r#"class="kpi-value danger-ink">1<"#,
        r#"<span class="tag">spring</span>"#,
    ] {
        assert!(en.contains(expected), "{expected} missing from {en}");
    }
    // A repository the list does not name stays its number, still a way to its surface.
    assert!(
        en.contains(r#"href="/repositories/7/apis""#) && en.contains(">#7<"),
        "{en}"
    );
    let fr = render(Lang::Fr, Vec::new());
    assert!(
        fr.contains("Sans authentification") && fr.contains(">#1<"),
        "{fr}"
    );
}
