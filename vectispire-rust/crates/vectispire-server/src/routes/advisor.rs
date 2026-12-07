//! `/api/v1/ai-advisor` — the vulnerability advisor's status and its explanations (Java's
//! `AiAdvisorController`, `AiAdvisorService`, `AiReviewService.explainVulnerability`).
//!
//! **The model is not asked**: the AI client is not ported. Model review is off by default, and Java then
//! answers with the explanation this product writes itself — which is what this answers. Switched on, the
//! provider's integration is still asked first (409 `integration-disabled` when the governor switched it
//! off), and the answer is that same explanation — the one Java gives when the model cannot be reached —
//! marked as written by this product (`deterministic`), never presented as a model's.
//!
//! **No address in the status**: where the model lives is not any signed-in account's business. **An
//! explanation is the finding in prose**: an issue the caller may not see is absent (404), and a CVE
//! carried only by such issues is explained from the feeds alone, exactly as one carried nowhere.

use crate::auth::{AnyAccount, Caller, Writer};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use vectispire_domain::advisor::{
    Advice, AdviceLanguage, AdvisorStatus, Subject, UnknownLanguage, model_suggestions,
};
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::integrations::{Integration, IntegrationDisabled};
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::query_param;
use vectispire_domain::settings::AiProvider;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::threat_intel::{Exploitation, KevListing};
use vectispire_storage::{integrations, issues, settings, threat_feeds};

impl From<UnknownLanguage> for ApiError {
    fn from(error: UnknownLanguage) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// The configured provider, and whether model review is on.
async fn configuration(state: &AppState) -> ApiResult<(bool, AiProvider)> {
    let enabled = settings::get(&state.db, "ai_review_enabled")
        .await?
        .is_some_and(|v| v == "true");
    let provider = AiProvider::of(
        &settings::get(&state.db, "ai_review_provider")
            .await?
            .unwrap_or_else(|| "ollama".to_owned()),
    );
    Ok((enabled, provider))
}

fn integration_of(provider: AiProvider) -> Integration {
    match provider {
        AiProvider::Ollama => Integration::AiOllama,
        AiProvider::Openai => Integration::AiOpenai,
    }
}

/// `GET /api/v1/ai-advisor/status`: whether model review is on, the provider's switch, the model chosen, and
/// the suggestions — never presented as installed: no provider is asked here.
pub async fn status(
    State(state): State<AppState>,
    _caller: Caller<AnyAccount>,
) -> ApiResult<Json<AdvisorStatus>> {
    let (enabled, provider) = configuration(&state).await?;
    let model = settings::get(&state.db, "ai_review_model")
        .await?
        .map(|m| vectispire_domain::text::java_trim(&m).to_owned())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "gemma4:12b-it-qat".to_owned());
    Ok(Json(AdvisorStatus {
        enabled,
        provider_enabled: integrations::is_enabled(&state.db, integration_of(provider)).await?,
        selected_model: model,
        available_models: model_suggestions(provider == AiProvider::Openai),
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdviceParams {
    language: Option<String>,
}

/// Model review switched on asks the provider's switch first, as Java does before any call.
async fn require_provider_if_on(state: &AppState) -> ApiResult<()> {
    let (enabled, provider) = configuration(state).await?;
    if enabled {
        let integration = integration_of(provider);
        if !integrations::is_enabled(&state.db, integration).await? {
            return Err(IntegrationDisabled(integration).into());
        }
        tracing::info!(
            "model review is on, but no model client runs here: the explanation is the product's own"
        );
    }
    Ok(())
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
pub async fn explain_issue(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(id): Path<String>,
    Params(params): Params<AdviceParams>,
) -> ApiResult<Json<Advice>> {
    let _language = AdviceLanguage::parse(params.language.as_deref())?;
    let id = query_param::path_id(&id)?;
    let visible = caller.allowance(&state).await?.visibility;
    // An absent row goes to the same refusal as a hidden one: the words alone must not tell which ids exist.
    let issue = issues::find(&state.db, id)
        .await?
        .filter(|issue| {
            visible.permits_row(ScanTarget::of_columns(issue.repo_id, issue.container_id))
        })
        .ok_or_else(|| ApiError::not_found("Issue not found."))?;
    require_provider_if_on(&state).await?;
    let exploitation = exploitation_of(&state, &issue).await?;
    Ok(Json(Advice::deterministic(
        &subject_of(&issue),
        exploitation,
    )))
}

/// `POST /api/v1/ai-advisor/explain/cve/{cve}?language=`: a CVE explained from the first visible issue that
/// carries it, or from the stored feeds alone — narrowed before anything is read.
pub async fn explain_cve(
    State(state): State<AppState>,
    caller: Caller<Writer>,
    Path(cve): Path<String>,
    Params(params): Params<AdviceParams>,
) -> ApiResult<Json<Advice>> {
    let _language = AdviceLanguage::parse(params.language.as_deref())?;
    let wanted = SearchTerm::optional(Some(&cve), "cve")?
        .ok_or_else(|| ApiError::bad_request("cve is required."))?;
    let visible = caller.allowance(&state).await?.visibility;
    let carriers = threat_feeds::issues_with_identifier(&state.db, wanted.as_str()).await?;
    let first = carriers.into_iter().find(|(_, repository, container)| {
        visible.permits_row(ScanTarget::of_columns(*repository, *container))
    });
    if let Some((id, _, _)) = first
        && let Some(issue) = issues::find(&state.db, id).await?
    {
        require_provider_if_on(&state).await?;
        let exploitation = exploitation_of(&state, &issue).await?;
        return Ok(Json(Advice::deterministic(
            &subject_of(&issue),
            exploitation,
        )));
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
