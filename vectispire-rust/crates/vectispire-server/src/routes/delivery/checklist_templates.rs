//! `/api/v1/checklist-templates` — the organisation's checklist templates and their versions (decision
//! 0032 §3, §4, §8): Java's `ChecklistTemplatesController` and `ChecklistTemplateService`.
//!
//! **A handler extracts, calls, maps.** Each one parses what its path, query and body carry, builds the
//! [`Context`] and [`Actor`], calls one function of [`crate::checklists::service::templates`], and turns
//! its outcome into a response.
//!
//! **Organisation-wide, not target-scoped**: a template names no target and describes nobody's estate,
//! so the roles decide — reading is `Caller<GovernanceReader>` (the auditor included), writing
//! `Caller<SecurityLead>`. With four-eyes on, an author of a version may not publish or retire it.
//!
//! **A screen's routes**: camelCase, `ListWindow`, a 409 told by its `code` (`checklist-template-…`,
//! `checklist-four-eyes`, `approver-not-independent`) where Java set the problem's `type`; Java's paths,
//! sentences and audit entries.

use crate::auth::{Actor, Caller, GovernanceReader, SecurityLead};
use crate::checklists::service::{Context, templates};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params, RawBody};
use crate::routes::accounts::ListQuery;
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use vectispire_domain::checklists::layout::Layout;
use vectispire_domain::checklists::package::Package;
use vectispire_domain::checklists::pairing::ManualPair;
use vectispire_domain::checklists::rule::Rule;
use vectispire_domain::checklists::template::{
    self as rules, DeriveRequest, EvidenceRequest, PackageRequest, PairsRequest, PublishRequest,
    RulesRequest, Slug, TryFromEvidenceRequest, TryFromLayoutForm, TryFromPairsRequest,
    TryFromRulesRequest,
};
use vectispire_domain::checklists::views::{LayoutForm, Preview, TemplateView, VersionView};
use vectispire_domain::checklists::{Conflict, Invalid, Members, Refusal};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;

impl From<Invalid> for ApiError {
    fn from(refused: Invalid) -> Self {
        Self::bad_request(refused.0)
    }
}

impl From<Conflict> for ApiError {
    fn from(conflict: Conflict) -> Self {
        let mut error = Self::new(StatusCode::CONFLICT, ProblemCode::Conflict, conflict.detail);
        conflict.cause.wire_name().clone_into(&mut error.code);
        let mut members = serde_json::Map::new();
        let value = |v: Result<serde_json::Value, serde_json::Error>| v.unwrap_or_default();
        match conflict.members {
            Members::None => {}
            Members::Incomplete(lines) => {
                members.insert("lines".to_owned(), value(serde_json::to_value(lines)));
            }
            Members::Measured(lines) => {
                members.insert("lines".to_owned(), value(serde_json::to_value(lines)));
            }
            Members::Cells(cells) => {
                members.insert("cells".to_owned(), value(serde_json::to_value(cells)));
            }
            Members::Independence {
                gesture,
                window_days,
            } => {
                members.insert("gesture".to_owned(), gesture.into());
                members.insert("windowDays".to_owned(), window_days.into());
            }
        }
        *error.members = members;
        error
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Invalid(invalid) => invalid.into(),
            Refusal::NotFound(sentence) => Self::not_found(sentence),
            Refusal::Forbidden(sentence) => Self::forbidden(sentence),
            Refusal::Conflict(conflict) => conflict.into(),
            Refusal::Unavailable(sentence) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemCode::Unavailable,
                sentence,
            ),
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct ImportQuery {
    name: Option<String>,
    label: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct RevisionQuery {
    revision: Option<i64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct SheetQuery {
    sheet: Option<String>,
}

fn ordinal_of(raw: &str) -> ApiResult<i64> {
    raw.parse::<i32>().map(i64::from).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid version number: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

/// Java's `consumes`: an `.xlsx` workbook or octet-stream; no `Content-Type` reads as the latter.
fn require_workbook_type(headers: &HeaderMap) -> ApiResult<()> {
    let essence = headers
        .get(header::CONTENT_TYPE)
        .map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    if essence == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        || essence == "application/octet-stream"
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ProblemCode::UnsupportedMediaType,
            format!(
                "Content-Type '{essence}' is not supported: the body is an .xlsx workbook (application/vnd.openxmlformats-officedocument.spreadsheetml.sheet or application/octet-stream)."
            ),
        ))
    }
}

// ------------------------------------------------------------------ reads

/// `GET /api/v1/checklist-templates`: every template by slug, with its versions; all or one page.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TemplateView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(templates::list(&Context::from(&state), window).await?))
}

/// `GET /api/v1/checklist-templates/{slug}`.
pub(in crate::routes) async fn get_one(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(slug): Path<String>,
) -> ApiResult<Json<TemplateView>> {
    Ok(Json(
        templates::get_one(&Context::from(&state), &slug).await?,
    ))
}

/// `GET /api/v1/checklist-templates/{slug}/versions/{ordinal}`.
pub(in crate::routes) async fn version(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
) -> ApiResult<Json<VersionView>> {
    let ordinal = ordinal_of(&ordinal)?;
    Ok(Json(
        templates::version(&Context::from(&state), &slug, ordinal).await?,
    ))
}

/// `GET …/versions/{ordinal}/preview?sheet=`: the proposal from the workbook's structure, the confirmed
/// layout, a sheet's cells, and each item's pairing with the previous version.
pub(in crate::routes) async fn preview(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    Params(query): Params<SheetQuery>,
) -> ApiResult<Json<Preview>> {
    let ordinal = ordinal_of(&ordinal)?;
    Ok(Json(
        templates::preview(
            &Context::from(&state),
            &slug,
            ordinal,
            query.sheet.as_deref(),
        )
        .await?,
    ))
}

// ------------------------------------------------------------------ writes

/// `POST /api/v1/checklist-templates/{slug}/versions?name=&label=`: the `.xlsx` as the raw body, the
/// template's next version — a draft. A new slug creates the template.
pub(in crate::routes) async fn import(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path(slug): Path<String>,
    Params(query): Params<ImportQuery>,
    headers: HeaderMap,
    RawBody(body): RawBody<{ rules::WORKBOOK_LIMIT }>,
) -> ApiResult<(StatusCode, Json<VersionView>)> {
    require_workbook_type(&headers)?;
    let slug = Slug::parse(&slug)?;
    let name = rules::optional_text(
        query.name.as_deref(),
        rules::MAX_NAME,
        "The template's name",
    )?;
    let label = rules::optional_text(
        query.label.as_deref(),
        rules::MAX_LABEL,
        "The version's label",
    )?;
    if body.is_empty() {
        return Err(ApiError::bad_request(
            "The body is the template's .xlsx workbook, and it is empty.",
        ));
    }
    crate::antivirus::screen(
        &state,
        &caller,
        &crate::antivirus::Upload::new(
            crate::antivirus::UploadKind::ChecklistWorkbook,
            slug.as_str(),
        ),
        &[crate::antivirus::File::new(&body)],
    )
    .await?;
    let view = templates::import(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        name.as_deref(),
        label.as_deref(),
        body.to_vec(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST /api/v1/checklist-packages`: a checklist as one JSON file — its workbook, its layout, the proof
/// its lines ask for and the rules that measure them — installed as the template's next draft, with
/// nothing left to state by hand. A package that cannot be installed whole leaves no draft.
///
/// The workbook is screened as an uploaded workbook is: a package is another way in for the same
/// file, and a way in that skipped the antivirus would be the one an attacker chose.
pub(in crate::routes) async fn install_package(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Body(request): Body<PackageRequest>,
) -> ApiResult<(StatusCode, Json<VersionView>)> {
    let package = Package::parse(&request)?;
    crate::antivirus::screen(
        &state,
        &caller,
        &crate::antivirus::Upload::new(
            crate::antivirus::UploadKind::ChecklistPackage,
            package.slug.as_str(),
        ),
        &[crate::antivirus::File::new(&package.workbook)],
    )
    .await?;
    let view = templates::install(&Context::from(&state), &Actor::from(&caller), package).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `PUT …/versions/{ordinal}/layout?revision=`: confirms a draft's layout and answer words, and reads its
/// items by it. Pairs made earlier are cleared; requirements and rules kept by key.
pub(in crate::routes) async fn confirm_layout(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    Params(query): Params<RevisionQuery>,
    Body(form): Body<LayoutForm>,
) -> ApiResult<Json<VersionView>> {
    let layout = Layout::try_from_form(&form)?;
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::confirm_layout(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
        query.revision,
        layout,
    )
    .await?;
    Ok(Json(view))
}

/// `PUT …/versions/{ordinal}/pairs?revision=`: an added item is a removed one reworded — it takes the
/// old key, and a project's answer follows it, to be confirmed. The list replaces the draft's pairs.
pub(in crate::routes) async fn pair_items(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    Params(query): Params<RevisionQuery>,
    Body(request): Body<PairsRequest>,
) -> ApiResult<Json<VersionView>> {
    let pairs = Vec::<ManualPair>::try_from_request(&request)?;
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::pair_items(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
        query.revision,
        pairs,
    )
    .await?;
    Ok(Json(view))
}

/// `PUT …/versions/{ordinal}/evidence?revision=`: what proof some lines ask for, and how long it holds.
pub(in crate::routes) async fn set_evidence(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    Params(query): Params<RevisionQuery>,
    Body(request): Body<EvidenceRequest>,
) -> ApiResult<Json<VersionView>> {
    let wanted = Vec::<(
        String,
        vectispire_domain::checklists::items::EvidenceRequirement,
    )>::try_from_request(&request)?;
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::set_evidence(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
        query.revision,
        wanted,
    )
    .await?;
    Ok(Json(view))
}

/// `PUT …/versions/{ordinal}/rules?revision=`: the rule each listed line is measured by, `null` unbinding.
pub(in crate::routes) async fn bind_rules(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    Params(query): Params<RevisionQuery>,
    Body(request): Body<RulesRequest>,
) -> ApiResult<Json<VersionView>> {
    let wanted = Vec::<(String, Option<Rule>)>::try_from_request(&request)?;
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::bind_rules(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
        query.revision,
        wanted,
    )
    .await?;
    Ok(Json(view))
}

/// `POST …/versions/{ordinal}/derive`: a new draft from a published version, without a new file.
pub(in crate::routes) async fn derive(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    OptionalBody(body): OptionalBody<DeriveRequest>,
) -> ApiResult<(StatusCode, Json<VersionView>)> {
    let label = rules::optional_text(
        body.as_ref().and_then(|b| b.label.as_deref()),
        rules::MAX_LABEL,
        "The version's label",
    )?;
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::derive(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
        label.as_deref(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST …/versions/{ordinal}/publish` `{revision}`: from now on, what projects open their checklists on.
pub(in crate::routes) async fn publish(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
    Body(request): Body<PublishRequest>,
) -> ApiResult<Json<VersionView>> {
    let Some(reviewed) = request.revision else {
        return Err(ApiError::bad_request(
            "State the revision you reviewed — the version's \"revision\": what is published is what somebody has read.",
        ));
    };
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::publish(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
        reviewed,
    )
    .await?;
    Ok(Json(view))
}

/// `POST …/versions/{ordinal}/retire`: a published version stops being offered — with four-eyes on, not
/// by one of its authors — and a draft is set aside.
pub(in crate::routes) async fn retire(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, segment::Number)>,
) -> ApiResult<Json<VersionView>> {
    let ordinal = ordinal_of(&ordinal)?;
    let view = templates::retire(
        &Context::from(&state),
        &Actor::from(&caller),
        &slug,
        ordinal,
    )
    .await?;
    Ok(Json(view))
}
