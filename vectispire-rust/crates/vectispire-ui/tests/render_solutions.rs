//! The solutions tree and a project's page render, in both languages, with no browser (`dioxus-ssr`).
//! What it cannot show — events, requests, routing — is the browser build's.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::rules::Language;
use vectispire_domain::solution_tree::{
    ComponentTarget, InventoryWire, MergedComponentView, OpenIssues, ProjectDetail, ProjectNode,
    SolutionNode, SolutionRef, SolutionTree, TargetInventoryView, TargetRef, Unfiled,
};
use vectispire_domain::target::TargetKind;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::{
    ComponentTable, ProjectHeader, SolutionTreeView, TargetInventoryList, filtered,
    open_issues_line,
};

fn open() -> OpenIssues {
    OpenIssues {
        critical: 1,
        high: 0,
        medium: 2,
        low: 0,
        negligible: 0,
        unknown: 0,
        total: 3,
    }
}

fn project(partial: bool) -> ProjectNode {
    ProjectNode {
        id: 11,
        solution_id: 1,
        name: "Checkout".into(),
        description: Some("<b>the cart</b>".into()),
        created_at: Instant::EPOCH,
        partial,
        checklists_visible: !partial,
        repository_count: 1,
        open_issues: open(),
        repositories: vec![TargetRef {
            id: 4,
            name: "shop-api".into(),
        }],
        detected_languages: vec![Language::Java],
        languages_unknown_for: vec![],
        container_count: 1,
        containers: vec![TargetRef {
            id: 9,
            name: "nginx:1.27".into(),
        }],
    }
}

fn tree(partial: bool) -> SolutionTree {
    SolutionTree {
        solutions: vec![SolutionNode {
            id: 1,
            name: "Shop".into(),
            description: None,
            created_at: Instant::EPOCH,
            partial,
            repository_count: 1,
            open_issues: open(),
            projects: vec![project(partial)],
            container_count: 1,
        }],
        unfiled: Unfiled {
            repository_count: 0,
            open_issues: OpenIssues::default(),
            repositories: vec![],
            container_count: 0,
            containers: vec![],
        },
    }
}

#[derive(Props, Clone, PartialEq)]
struct TreeProps {
    lang: Lang,
    tree: SolutionTree,
    administers: bool,
}

/// The tree inside a component: its handlers are made in the runtime a component runs in.
#[allow(non_snake_case)]
fn TreeHost(props: TreeProps) -> Element {
    rsx! {
        SolutionTreeView { lang: props.lang, tree: props.tree, administers: props.administers, on_action: move |_| {} }
    }
}

fn render_tree(lang: Lang, tree: SolutionTree, administers: bool) -> String {
    let mut dom = VirtualDom::new_with_props(
        TreeHost,
        TreeProps {
            lang,
            tree,
            administers,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

#[test]
fn the_tree_says_a_partial_project_is_partial_and_offers_changes_to_an_administrator_only() {
    let en = render_tree(Lang::En, tree(true), false);
    assert!(en.contains("Shop") && en.contains("Checkout"), "{en}");
    assert!(
        en.contains("Partially visible: 1 repositories and 1 images you can see"),
        "{en}"
    );
    // Each figure opens the list it counts: that severity in that solution or project, settled triage left out.
    assert!(
        en.contains(r#"<a href="/issues?solution_id=1&#38;severity=critical&#38;unsettled=true" class="tag severity-critical">Critical 1<span class="visually-hidden"> — open issues of Shop</span></a> <a href="/issues?solution_id=1&#38;severity=medium&#38;unsettled=true""#),
        "{en}"
    );
    assert!(
        en.contains(r#"href="/issues?project_id=11&#38;severity=critical&#38;unsettled=true""#),
        "{en}"
    );
    // A target of the tree opens its own backlog.
    assert!(en.contains(r#"href="/issues?repository_id="#), "{en}");
    assert!(en.contains("Languages: java"), "{en}");
    // A reader is offered nothing to change.
    assert!(
        !en.contains("New project") && !en.contains("Move to…"),
        "{en}"
    );
    // Nothing from the API is markup.
    assert!(
        en.contains("&#60;b&#62;the cart") && !en.contains("<b>the cart"),
        "{en}"
    );
    assert!(en.contains(r#"href="/projects/11""#), "{en}");
    assert!(en.contains("Every repository and image you can see is filed in a project."));

    let fr = render_tree(Lang::Fr, tree(false), true);
    assert!(
        fr.contains("Nouveau projet") && fr.contains("Déplacer vers…"),
        "{fr}"
    );
    assert!(
        fr.contains("Sa checklist de sécurité vous est ouverte."),
        "{fr}"
    );
    assert!(!fr.contains("Visible en partie"), "{fr}");
    // One solution: the move is there, and disabled — nowhere to go yet.
    assert!(fr.contains("disabled"), "{fr}");
}

#[test]
fn an_empty_tree_says_what_to_do_to_whom() {
    let empty = SolutionTree {
        solutions: vec![],
        ..tree(false)
    };
    assert!(render_tree(Lang::En, empty.clone(), true).contains("No solution yet. Create one"));
    assert!(
        render_tree(Lang::Fr, empty, false).contains("Aucune solution ne vous est encore visible.")
    );
    assert_eq!(
        open_issues_line(Lang::Fr, &OpenIssues::default()),
        "Aucun constat ouvert"
    );
}

#[test]
fn a_project_page_names_its_solution_and_says_an_incomplete_inventory_is_incomplete() {
    let detail = ProjectDetail {
        id: 11,
        solution_id: 1,
        solution: SolutionRef {
            id: 1,
            name: Some("Shop".into()),
        },
        name: "Checkout".into(),
        description: None,
        created_at: Instant::EPOCH,
        partial: true,
        checklists_visible: false,
        repository_count: 1,
        open_issues: open(),
        repositories: vec![],
        detected_languages: vec![],
        languages_unknown_for: vec![],
        container_count: 0,
        containers: vec![],
    };
    let header =
        dioxus_ssr::render_element(rsx! { ProjectHeader { lang: Lang::Fr, project: detail } });
    assert!(header.contains("Dans la solution Shop"), "{header}");
    assert!(
        header.contains("Vulnérabilités ouvertes") && header.contains(">3<"),
        "{header}"
    );

    let targets = vec![
        TargetInventoryView {
            kind: TargetKind::Repository,
            id: 4,
            name: "shop-api".into(),
            scan_id: None,
            scanned_at: None,
            inventory: InventoryWire::NeverScanned,
            component_count: 0,
        },
        TargetInventoryView {
            kind: TargetKind::Container,
            id: 9,
            name: "nginx:1.27".into(),
            scan_id: None,
            scanned_at: None,
            inventory: InventoryWire::Listed,
            component_count: 1,
        },
    ];
    let list = dioxus_ssr::render_element(rsx! { TargetInventoryList { lang: Lang::En, targets } });
    assert!(
        list.contains("Never scanned") && list.contains("1 component"),
        "{list}"
    );

    let components = vec![
        MergedComponentView {
            name: "log4j-core".into(),
            version: Some("2.14.1".into()),
            purl: None,
            kind: Some("library".into()),
            targets: vec![ComponentTarget {
                kind: TargetKind::Repository,
                id: 4,
                name: "shop-api".into(),
            }],
            sources: vec!["scanner".into()],
        },
        MergedComponentView {
            name: "openssl".into(),
            version: None,
            purl: None,
            kind: None,
            targets: vec![],
            sources: vec![],
        },
    ];
    assert_eq!(filtered(&components, " LOG4J ").len(), 1);
    assert_eq!(filtered(&components, "").len(), 2);
    let table = dioxus_ssr::render_element(rsx! { ComponentTable { lang: Lang::Fr, components } });
    assert!(
        table.contains("Porté par") && table.contains("shop-api"),
        "{table}"
    );
    assert!(
        table.contains("—"),
        "an absent version is a dash, not an empty cell: {table}"
    );
    let none =
        dioxus_ssr::render_element(rsx! { ComponentTable { lang: Lang::En, components: vec![] } });
    assert!(none.contains("No component."), "{none}");
}
