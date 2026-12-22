//! The vulnerability advisor — what `routes::advisor` calls (Java's `AiAdvisorService`,
//! `AiReviewService.explainVulnerability`): the status, and an issue or a CVE explained.
//!
//! **An explanation is the finding in prose**: an issue the caller may not see is absent (404), and a CVE
//! carried only by such issues is explained from the feeds alone, exactly as one carried nowhere — so every
//! function that reaches an issue takes the caller's [`Allowance`].

use crate::ai::{self as model, ModelError};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use vectispire_domain::advisor::AdviceExt;
use vectispire_domain::advisor::{Advice, AdviceLanguage, AdvisorStatus, Subject};
use vectispire_domain::ai::{AdviceFacts, advice_messages, model_advice};
use vectispire_domain::component_search::SearchTerm;
use vectispire_domain::issue_view::IssueView;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::threat_intel::{Exploitation, KevListing};
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{issues, threat_feeds};

/// Whether model review is on, the provider's switch, the model chosen, and the models the host holds — the
/// suggestions when it cannot be reached or is switched off, never presented as installed.
pub(crate) async fn status(state: &AppState) -> ApiResult<AdvisorStatus> {
    let settings = model::settings(state).await?;
    Ok(AdvisorStatus {
        enabled: settings.enabled,
        provider_enabled: settings.provider_enabled,
        available_models: model::available_models(state, &settings).await,
        selected_model: settings.model,
    })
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

/// One issue the caller may see, explained.
pub(crate) async fn explain_issue(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
    language: AdviceLanguage,
) -> ApiResult<Advice> {
    let visible = &allowance.visibility;
    // An absent row goes to the same refusal as a hidden one: the words alone must not tell which ids exist.
    let issue = issues::find(&state.db, vectispire_kernel::ids::IssueId(id))
        .await?
        .filter(|issue| {
            visible.permits_row(ScanTarget::of_columns(issue.repo_id, issue.container_id))
        })
        .ok_or_else(|| ApiError::not_found("Issue not found."))?;
    let exploitation = exploitation_of(state, &issue).await?;
    explain_vulnerability(state, &issue, exploitation, language).await
}

/// A CVE explained from the first visible issue that carries it, or from the stored feeds alone — narrowed
/// before anything is read.
pub(crate) async fn explain_cve(
    state: &AppState,
    allowance: &Allowance,
    wanted: &SearchTerm,
    language: AdviceLanguage,
) -> ApiResult<Advice> {
    let visible = &allowance.visibility;
    let carriers = threat_feeds::issues_with_identifier(&state.db, wanted.as_str()).await?;
    let first = carriers.into_iter().find(|(_, repository, container)| {
        visible.permits_row(ScanTarget::of_columns(*repository, *container))
    });
    if let Some((id, _, _)) = first
        && let Some(issue) = issues::find(&state.db, vectispire_kernel::ids::IssueId(id)).await?
    {
        let exploitation = exploitation_of(state, &issue).await?;
        return explain_vulnerability(state, &issue, exploitation, language).await;
    }
    let exploitation = threat_feeds::exploitation_of(&state.db, Some(wanted.as_str())).await?;
    Ok(Advice::deterministic(
        &Subject {
            identifier: Some(wanted.as_str().to_owned()),
            package_name: None,
            package_version: None,
            fix_version: None,
            purl: None,
            carried_by_an_issue: false,
        },
        exploitation,
    ))
}
