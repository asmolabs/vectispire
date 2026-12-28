//! The endpoints narrowed by what a reader looks for — a word in the path, the summary or the file, a method, a
//! visibility, whether a caller must authenticate: Angular's attack-surface filters, on the estate's surface and on
//! one repository's. The filtering is a pure function over what the server answered: nothing is asked again, and a
//! filter that matches nothing says so rather than showing an empty table as if there were no endpoint.

use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use dioxus::prelude::*;
use vectispire_contracts::api_inventory::EndpointView;

/// The methods offered, as Angular offered them.
pub(super) const METHODS: [&str; 5] = ["GET", "POST", "PUT", "DELETE", "PATCH"];

/// What the reader narrows the endpoints to; an empty field is no filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointFilter {
    pub search: String,
    /// A method of [`METHODS`], or empty.
    pub method: String,
    /// A visibility by its wire name (`PUBLIC`, `INTERNAL`, `UNKNOWN`), or empty.
    pub visibility: String,
    /// `required`, `none`, or empty.
    pub auth: String,
}

impl EndpointFilter {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.search.trim().is_empty()
            && self.method.is_empty()
            && self.visibility.is_empty()
            && self.auth.is_empty()
    }
}

/// The endpoints `filter` keeps, in their order: the search in the path, the summary or the file, case aside.
#[must_use]
pub fn filter_endpoints(rows: &[EndpointView], filter: &EndpointFilter) -> Vec<EndpointView> {
    let wanted = filter.search.trim().to_lowercase();
    let holds = |text: Option<&str>| text.is_some_and(|t| t.to_lowercase().contains(&wanted));
    rows.iter()
        .filter(|ep| {
            wanted.is_empty()
                || holds(Some(&ep.path))
                || holds(ep.summary.as_deref())
                || holds(ep.file_path.as_deref())
        })
        .filter(|ep| filter.method.is_empty() || ep.method.eq_ignore_ascii_case(&filter.method))
        .filter(|ep| filter.visibility.is_empty() || ep.visibility.to_string() == filter.visibility)
        .filter(|ep| match filter.auth.as_str() {
            "required" => ep.auth_required,
            "none" => !ep.auth_required,
            _ => true,
        })
        .cloned()
        .collect()
}

/// The four filters, each labelled — a pure component; the filter is the caller's.
#[component]
pub fn EndpointFilterBar(
    lang: Lang,
    filter: EndpointFilter,
    shown: usize,
    total: usize,
    on_change: EventHandler<EndpointFilter>,
) -> Element {
    let l = lang;
    let (f1, f2, f3, f4) = (
        filter.clone(),
        filter.clone(),
        filter.clone(),
        filter.clone(),
    );
    rsx! {
        div { class: "filters", role: "search",
            label { {ProjectWords::SurfaceSearchLabel.get(l)} " "
                input { r#type: "search", value: "{filter.search}", placeholder: ProjectWords::SurfaceSearchPlaceholder.get(l),
                    oninput: move |e| on_change.call(EndpointFilter { search: e.value(), ..f1.clone() }) }
            }
            label { {ProjectWords::SurfaceMethod.get(l)} " "
                select { value: "{filter.method}", onchange: move |e| on_change.call(EndpointFilter { method: e.value(), ..f2.clone() }),
                    option { value: "", {ProjectWords::SurfaceMethodsAll.get(l)} }
                    for method in METHODS { option { key: "{method}", value: "{method}", selected: filter.method == method, "{method}" } }
                }
            }
            label { {ProjectWords::SurfaceVisibility.get(l)} " "
                select { value: "{filter.visibility}", onchange: move |e| on_change.call(EndpointFilter { visibility: e.value(), ..f3.clone() }),
                    option { value: "", {ProjectWords::SurfaceVisibilityAll.get(l)} }
                    option { value: "PUBLIC", selected: filter.visibility == "PUBLIC", {ProjectWords::SurfaceVisibilityPublic.get(l)} }
                    option { value: "INTERNAL", selected: filter.visibility == "INTERNAL", {ProjectWords::SurfaceVisibilityInternal.get(l)} }
                    option { value: "UNKNOWN", selected: filter.visibility == "UNKNOWN", {ProjectWords::SurfaceVisibilityUnknown.get(l)} }
                }
            }
            label { {ProjectWords::SurfaceAuth.get(l)} " "
                select { value: "{filter.auth}", onchange: move |e| on_change.call(EndpointFilter { auth: e.value(), ..f4.clone() }),
                    option { value: "", {ProjectWords::SurfaceAuthAll.get(l)} }
                    option { value: "required", selected: filter.auth == "required", {ProjectWords::SurfaceAuthRequired.get(l)} }
                    option { value: "none", selected: filter.auth == "none", {ProjectWords::SurfaceAuthNone.get(l)} }
                }
            }
        }
        p { class: "muted", role: "status",
            {fill(ProjectWords::SurfaceShown.get(l), &[("shown", &shown.to_string()), ("total", &total.to_string())])}
        }
        if shown == 0 && total > 0 { p { class: "muted", {ProjectWords::SurfaceNoMatch.get(l)} } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_contracts::api_inventory::ShadowStatus;
    use vectispire_kernel::instant::Instant;
    use vectispire_kernel::lenient::Lenient;

    fn endpoint(id: i64, method: &str, path: &str, visibility: &str, auth: bool) -> EndpointView {
        EndpointView {
            id,
            scan_id: 1,
            repository_id: Some(1),
            method: method.to_owned(),
            path: path.to_owned(),
            auth_required: auth,
            auth_type: None,
            visibility: serde_json::from_value::<Lenient<_>>(serde_json::json!(visibility))
                .unwrap(),
            file_path: Some(format!("src/{id}.rs")),
            line_number: None,
            framework: None,
            operation_id: None,
            summary: (id == 3).then(|| "Pays an Order".to_owned()),
            tags: None,
            shadow_status: ShadowStatus::Documented,
            created_at: Instant::EPOCH,
        }
    }

    fn ids(rows: &[EndpointView]) -> Vec<i64> {
        rows.iter().map(|r| r.id).collect()
    }

    #[test]
    fn each_filter_narrows_and_an_empty_one_keeps_everything() {
        let rows = vec![
            endpoint(1, "GET", "/v2/users", "PUBLIC", false),
            endpoint(2, "post", "/v2/users", "INTERNAL", true),
            endpoint(3, "PUT", "/v2/pay", "UNKNOWN", true),
        ];
        assert_eq!(
            ids(&filter_endpoints(&rows, &EndpointFilter::default())),
            [1, 2, 3]
        );
        let by = |filter: EndpointFilter| ids(&filter_endpoints(&rows, &filter));
        assert_eq!(
            by(EndpointFilter {
                search: " USERS ".into(),
                ..Default::default()
            }),
            [1, 2]
        );
        // The summary and the file are searched too.
        assert_eq!(
            by(EndpointFilter {
                search: "order".into(),
                ..Default::default()
            }),
            [3]
        );
        assert_eq!(
            by(EndpointFilter {
                search: "src/2".into(),
                ..Default::default()
            }),
            [2]
        );
        assert_eq!(
            by(EndpointFilter {
                method: "POST".into(),
                ..Default::default()
            }),
            [2]
        );
        assert_eq!(
            by(EndpointFilter {
                visibility: "PUBLIC".into(),
                ..Default::default()
            }),
            [1]
        );
        assert_eq!(
            by(EndpointFilter {
                auth: "none".into(),
                ..Default::default()
            }),
            [1]
        );
        assert_eq!(
            by(EndpointFilter {
                auth: "required".into(),
                ..Default::default()
            }),
            [2, 3]
        );
        assert_eq!(
            by(EndpointFilter {
                auth: "required".into(),
                method: "GET".into(),
                ..Default::default()
            }),
            Vec::<i64>::new()
        );
    }
}
