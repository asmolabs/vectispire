//! A target's issues, complete — `GET /api/v1/targets/{kind}/{id}/issues-complete.csv` and
//! `…/issues-report.pdf`. Rust's own (2.0.0), for a person or an auditor: the tool, the description, the
//! remediation and the whole triage history of each issue (`exports::complete`, `report::issues`). Java's
//! `issues.csv` and `posture.pdf`, read by pipelines, are left exactly as they were.
//!
//! **Refused as the other exports are**: a target the caller may not see answers as an absent one (404),
//! before anything of it is read. The remediation is this product's own, never a model's — an export does not
//! call a model once per issue. The visibility and the reads are `issue_reports_service`'s.

use crate::auth::{AnyAccount, ExportScope, Scoped};
use crate::error::ApiResult;
use crate::extract::Params;
use crate::issue_reports_service as service;
use crate::routes::exports::{attachment, target_file, target_of};
use crate::segment;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::response::Response;
use serde::Deserialize;
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::advisor::AdviceLanguageExt;
use vectispire_domain::exports::complete;
use vectispire_domain::report::issues as report;

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct CompleteQuery {
    /// `open`, `resolved`, or `all` (the default): which issues.
    state: Option<String>,
    /// `en` (the default) or `fr`: the language of the sentences — the remediation, the decisions, the
    /// document's words. The CSV's headers stay the API's.
    language: Option<String>,
}

/// `GET /api/v1/targets/{kind}/{id}/issues-complete.csv`: one row per issue, every column, formulas
/// neutralised.
pub(in crate::routes) async fn csv(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<CompleteQuery>,
) -> ApiResult<Response> {
    let language = AdviceLanguage::parse(query.language.as_deref())?;
    let target = target_of(&kind, &id)?;
    let (_, issues) =
        service::complete(&state, &allowance, target, query.state.as_deref(), language).await?;
    attachment(
        complete::csv(&issues, language).into_bytes(),
        "text/csv;charset=utf-8",
        &target_file(target, "issues-complete.csv"),
    )
}

/// `GET /api/v1/targets/{kind}/{id}/issues-report.pdf`: a summary, then a block per issue, most severe
/// first.
pub(in crate::routes) async fn pdf(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<AnyAccount, ExportScope>,
    Path((kind, id)): Path<(String, segment::Id)>,
    Params(query): Params<CompleteQuery>,
) -> ApiResult<Response> {
    let language = AdviceLanguage::parse(query.language.as_deref())?;
    let target = target_of(&kind, &id)?;
    let (name, issues) =
        service::complete(&state, &allowance, target, query.state.as_deref(), language).await?;
    let document = report::document(
        &report::Subject {
            target_name: &name,
            target_kind: target.kind(),
            generated_at: state.clock.now(),
            brand: &state.documents.brand,
            language,
        },
        &issues,
    );
    attachment(
        crate::pdf::render_blocking(document).await?,
        "application/pdf",
        &target_file(target, "issues-report.pdf"),
    )
}
