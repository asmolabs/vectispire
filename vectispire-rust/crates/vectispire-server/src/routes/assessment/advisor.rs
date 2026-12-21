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

use crate::ai::{self as model, ModelError};
use crate::auth::{AnyAccount, Caller, Scoped, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::advisor::AdviceExt;
use vectispire_domain::advisor::AdviceLanguageExt;
use vectispire_domain::advisor::{Advice, AdviceLanguage, AdvisorStatus, Subject, UnknownLanguage};
use vectispire_domain::ai::{AdviceFacts, advice_messages, model_advice};
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::query_param;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::threat_intel::{Exploitation, KevListing};
use vectispire_storage::{issues, threat_feeds};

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
    let settings = model::settings(&state).await?;
    Ok(Json(AdvisorStatus {
        enabled: settings.enabled,
        provider_enabled: settings.provider_enabled,
        available_models: model::available_models(&state, &settings).await,
        selected_model: settings.model,
    }))
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct AdviceParams {
    language: Option<String>,
}

/// An issue explained by the model, or by this product when none answers. With review on and its provider
/// off, refused — not this product's words in the model's place, which no screen could tell apart.
async fn explain_vulnerability(
    state: &AppState,
    issue: &IssueView,
    exploitation: Exploitation,
    language: AdviceLanguage,
) -> ApiResult<Advice> {
    let settings = model::settings(state).await?;
    if settings.enabled {
        if !settings.provider_enabled {
            return Err(model::unavailable(settings.integration()));
        }
        let facts = AdviceFacts::of(issue, exploitation);
        match model::chat(state, &settings, &advice_messages(&facts, language)).await {
            Ok(answer) => {
                if let Some(advice) = model_advice(&facts, issue.identifier.as_deref(), &answer) {
                    return Ok(advice);
                }
            }
            // Switched off between the question above and the call: the same refusal, never the fallback.
            Err(ModelError::Disabled(integration)) => {
                return Err(model::unavailable(integration));
            }
            Err(error) => tracing::info!(
                %error,
                "model inference not available or failed, falling back to deterministic advice"
            ),
        }
    }
    Ok(Advice::deterministic(&subject_of(issue), exploitation))
}

/// The issue's own figures where it holds them, the feeds' for what it cannot tell (`exploitationOf`).
async fn exploitation_of(state: &AppState, issue: &IssueView) -> ApiResult<Exploitation> {
    if issue.is_kev && issue.epss_score.is_some() {
        return Ok(Exploitation {
            kev: KevListing::Listed,
            epss: issue.epss_score,
        });
    }
    let stored = threat_feeds::exploitation_of(&state.db, issue.identifier.as_deref()).await?;
    Ok(Exploitation {
        kev: if issue.is_kev {
            KevListing::Listed
        } else {
            stored.kev
        },
        epss: issue.epss_score.or(stored.epss),
    })
}

fn subject_of(issue: &IssueView) -> Subject {
    Subject {
        identifier: Some(
            issue
                .identifier
                .clone()
                .unwrap_or_else(|| format!("VULN-{}", issue.id)),
        ),
        package_name: issue.package_name.clone(),
        package_version: issue.package_version.clone(),
        fix_version: issue.fix_versions.clone(),
        purl: issue.purl.clone(),
        carried_by_an_issue: true,
    }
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
    let visible = allowance.visibility;
    // An absent row goes to the same refusal as a hidden one: the words alone must not tell which ids exist.
    let issue = issues::find(&state.db, vectispire_kernel::ids::IssueId(id))
        .await?
        .filter(|issue| {
            visible.permits_row(ScanTarget::of_columns(issue.repo_id, issue.container_id))
        })
        .ok_or_else(|| ApiError::not_found("Issue not found."))?;
    let exploitation = exploitation_of(&state, &issue).await?;
    Ok(Json(
        explain_vulnerability(&state, &issue, exploitation, language).await?,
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
    let visible = allowance.visibility;
    let carriers = threat_feeds::issues_with_identifier(&state.db, wanted.as_str()).await?;
    let first = carriers.into_iter().find(|(_, repository, container)| {
        visible.permits_row(ScanTarget::of_columns(*repository, *container))
    });
    if let Some((id, _, _)) = first
        && let Some(issue) = issues::find(&state.db, vectispire_kernel::ids::IssueId(id)).await?
    {
        let exploitation = exploitation_of(&state, &issue).await?;
        return Ok(Json(
            explain_vulnerability(&state, &issue, exploitation, language).await?,
        ));
    }
    let exploitation = threat_feeds::exploitation_of(&state.db, Some(wanted.as_str())).await?;
    Ok(Json(Advice::deterministic(
        &Subject {
            identifier: Some(wanted.as_str().to_owned()),
            package_name: None,
            package_version: None,
            fix_version: None,
            purl: None,
            carried_by_an_issue: false,
        },
        exploitation,
    )))
}
