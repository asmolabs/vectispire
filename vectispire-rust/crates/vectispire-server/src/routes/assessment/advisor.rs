//! `/api/v1/ai-advisor` — the vulnerability advisor's status and its explanations (Java's
//! `AiAdvisorController`, `AiAdvisorService`, `AiReviewService.explainVulnerability`).
//!
//! **With model review on, the model is asked** through the model client ([`crate::ai`]): the provider's
//! switch first (409 `integration-disabled`, opened by "AI unavailable — provider disabled", never the
//! other provider), then six facts about the issue — identifier, package, version, fixed version, KEV
//! listing, EPSS, an unknown said as such. A model that cannot be reached, or answers something other
//! than the JSON object asked for, is replaced by the product's own explanation, marked as such
//! (`deterministic`). With review off — the default — the product's own explanation answers, as Java's.
//!
//! **No address in the status**: where the model lives is not any signed-in account's business. **An
//! explanation is the finding in prose**: an issue the caller may not see is absent (404), and a CVE
//! carried only by such issues is explained from the feeds alone, exactly as one carried nowhere.
//!
//! The reads and the model's call are `advisor_service`'s.

use crate::advisor_service as service;
use crate::auth::{AnyAccount, Caller, Scoped, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::advisor::AdviceLanguageExt;
use vectispire_domain::advisor::{Advice, AdviceLanguage, AdvisorStatus, UnknownLanguage};
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::query_param;

impl From<UnknownLanguage> for ApiError {
    fn from(error: UnknownLanguage) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// `GET /api/v1/ai-advisor/status`: whether model review is on, the provider's switch, the model chosen, and
/// the models the host holds — the suggestions when it cannot be reached or is switched off, never
/// presented as installed.
pub(in crate::routes) async fn status(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<AdvisorStatus>> {
    Ok(Json(service::status(&state).await?))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct AdviceParams {
    language: Option<String>,
}

/// `POST /api/v1/ai-advisor/explain/issue/{id}?language=`: one issue the caller may see, explained.
pub(in crate::routes) async fn explain_issue(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<Writer>,
    Path(id): Path<segment::Id>,
    Params(params): Params<AdviceParams>,
) -> ApiResult<Json<Advice>> {
    let language = AdviceLanguage::parse(params.language.as_deref())?;
    let id = query_param::path_id(&id)?;
    Ok(Json(
        service::explain_issue(&state, &allowance, id, language).await?,
    ))
}

/// `POST /api/v1/ai-advisor/explain/cve/{cve}?language=`: a CVE explained from the first visible issue that
/// carries it, or from the stored feeds alone — narrowed before anything is read.
pub(in crate::routes) async fn explain_cve(
    State(state): State<AppState>,
    Scoped { allowance, .. }: Scoped<Writer>,
    Path(cve): Path<String>,
    Params(params): Params<AdviceParams>,
) -> ApiResult<Json<Advice>> {
    let language = AdviceLanguage::parse(params.language.as_deref())?;
    let wanted = SearchTerm::optional(Some(&cve), "cve")?
        .ok_or_else(|| ApiError::bad_request("cve is required."))?;
    Ok(Json(
        service::explain_cve(&state, &allowance, &wanted, language).await?,
    ))
}
