//! The installation's name in the header, **with its own case** (Java `ada2a6d3b`). Java's header set it in
//! capitals, so an instance named `CloudSecElection` read `CLOUDSECELECTION` there and only there. A case can
//! be lost two ways, and each is held here: in the code that writes the name (`BrandName`, rendered with no
//! browser), and in the stylesheet, where a `text-transform` on the header or on the name would do the same
//! out of sight of any rendering test.

use dioxus::prelude::*;
use vectispire_domain::api::SignInMethods;
use vectispire_ui::app::BrandName;
use vectispire_ui::page::{BRAND, brand_name};

const CSS: &str = include_str!("../public/vectispire.css");

#[derive(Props, Clone, PartialEq)]
struct Named {
    name: String,
}

#[expect(non_snake_case)]
fn Host(props: Named) -> Element {
    rsx! { BrandName { name: props.name } }
}

fn render(name: &str) -> String {
    let mut dom = VirtualDom::new_with_props(
        Host,
        Named {
            name: name.to_owned(),
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

fn methods(brand: Option<&str>) -> SignInMethods {
    SignInMethods {
        password: true,
        configured: false,
        label: None,
        gitlab_url: None,
        brand_name: brand.map(str::to_owned),
        default_language: vectispire_domain::view::InterfaceLanguage::English,
    }
}

#[test]
fn the_header_writes_the_name_with_the_case_it_was_given() {
    let shown = render("CloudSecElection");
    assert!(shown.contains(">CloudSecElection</span>"), "{shown}");
    assert!(!shown.contains("CLOUDSECELECTION"), "{shown}");
    assert!(render("acme security").contains(">acme security</span>"));
}

#[test]
fn the_name_is_the_servers_and_the_products_until_it_says_one() {
    assert_eq!(
        brand_name(Some(&methods(Some("CloudSecElection")))),
        "CloudSecElection"
    );
    assert_eq!(
        brand_name(Some(&methods(Some("Acme Security")))),
        "Acme Security"
    );
    // Not read yet, refused, or nothing usable: the product's name, never an empty header.
    assert_eq!(brand_name(None), BRAND);
    assert_eq!(brand_name(Some(&methods(None))), BRAND);
    assert_eq!(brand_name(Some(&methods(Some("  ")))), BRAND);
}

/// Every rule that styles the header or the name, or an element the name sits in, sets no `text-transform`:
/// the stylesheet capitalising it would bring Java's defect back with every rendering test still green.
#[test]
fn no_rule_of_the_header_changes_the_names_case() {
    let around_the_name = |selector: &str| {
        selector.split(',').map(str::trim).any(|one| {
            one.contains("brand")
                || one.contains("topbar")
                || matches!(one, "html" | "body" | "header" | "a" | "span" | "*")
                || one.starts_with(".layout")
        })
    };
    let mut rules = 0;
    let mut rest = CSS;
    while let Some(open) = rest.find('{') {
        let head = &rest[..open];
        // The selector is what follows the last rule, declaration or comment before the brace.
        let selector = head
            .rsplit(['}', ';', '{', '/'])
            .next()
            .unwrap_or_default()
            .trim();
        let after = &rest[open + 1..];
        let close = after.find('}').unwrap_or(after.len());
        let body = &after[..close];
        if !selector.starts_with('@') && around_the_name(selector) {
            rules += 1;
            assert!(
                !body.contains("text-transform"),
                "`{selector}` sets a text-transform the header's name would take: {body}"
            );
        }
        rest = after;
    }
    // The header's own rules were found: a selector renamed would otherwise make this pass on nothing.
    assert!(rules >= 4, "only {rules} rules of the header read");
}
