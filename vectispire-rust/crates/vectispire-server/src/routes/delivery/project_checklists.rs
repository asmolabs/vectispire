//! `/api/v1/projects/{id}/checklists` — a project's security checklist, answered by people (decision 0032
//! §4, §5, §8): Java's `ProjectChecklistsController`. Java's `ProjectChecklistService` is
//! [`crate::checklists::service`]; what it decides without reading anything is the domain's
//! (`vectispire_domain::checklists::decisions`).
//!
//! **A handler extracts, calls, maps.** Each one parses what its path and body carry, builds the
//! [`Context`] and the [`Actor`], calls one function of the service and turns its outcome into a response —
//! nothing else: no read, no rule, no audit entry here.
//!
//! **The whole project, or nothing.** Every route names a project and refuses it first: a project that
//! does not exist, one the caller sees nothing of and one it sees only part of are all "Project not
//! found." (404, never 403) — the tree's `checklistsVisible`, `Reader::sees_whole_project`. Reading is
//! `Scoped<AnyAccount>` (the auditor reads); writing `Scoped<ChecklistWriter>`; signing off is further an
//! approver's (`can_approve_triage`), refused 403 before anything is read.
//!
//! **What a person has read is what is changed.** Every write names the edition its writer read: absent
//! is 400; a line's write is refused when *that line* changed since (`checklist-line-changed`), a
//! transition when *anything* did (`checklist-changed`). Each write is then one conditional statement on
//! the edition this request read, read again and decided again a few times before answering 409.
//!
//! **Measured lines** (§6): a line bound to a rule is measured over exactly the repositories the guard
//! judged the caller by (`crate::checklists::measure`) — for a read of a draft, an answer resting on its
//! measurement, the one-act answer, the submission and the sign-off, each time applied again, since
//! freshness is judged at every step that relies on it. Vectispire answers a draft's measured lines itself
//! after a revision is opened, moved or reopened (`crate::checklists::answer_automatically`).
//! A screen's routes: camelCase, `ListWindow`, a refusal told by its `code`.

use crate::auth::{Actor, Allowance, AnyAccount, Caller, ChecklistWriter, Requirement, Scoped};
use crate::checklists::service::{self, Context, FileProof, Project};
use crate::checklists::suggestions;
use crate::error::ApiResult;
use crate::extract::{Body, Params, RawBody};
use crate::routes::accounts::{ListQuery, path_id};
use crate::segment;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vectispire_domain::checklists::contacts::{Candidate, ContactsView};
use vectispire_domain::checklists::decisions;
use vectispire_domain::checklists::progress::ProgressView;
use vectispire_domain::checklists::requests::{
    AnswerRequest, AsMeasuredRequest, AsMeasuredView, BundleQuery, ContactRequest, EditionRequest,
    ExcerptsRequest, ExcerptsView, FileQuery, LinkRequest, OpenRequest, ReturnRequest,
    SuggestRequest,
};
use vectispire_domain::checklists::suggestions::{RequestView, SuggestionsView};
use vectispire_domain::checklists::views::{
    ChecklistView, LineHistory, MeasurementsView, OfferedVersion, ProjectContext, RevisionSummary,
};
use vectispire_domain::paging::ListWindow;

/// The ceiling on a proof's file: `vectispire.http.max-body.checklist-evidence`, 25 MB.
pub(crate) const EVIDENCE_LIMIT: usize = 25 * 1024 * 1024;

/// The context, the actor, and the project the whole-project guard let through — what every route starts with.
/// The guard judges by the allowance the request was admitted with (`Scoped`), never one of its own: the
/// path's id is refused first (400), then the project (404).
async fn guarded<'a, R: Requirement>(
    state: &'a AppState,
    caller: &Caller<R>,
    allowance: &Allowance,
    raw: &str,
) -> ApiResult<(Context<'a>, Actor, Project)> {
    let id = path_id(raw, "project")?;
    let ctx = Context::from(state);
    let actor = Actor::from(caller);
    let project = service::project(&ctx, &actor, allowance, id).await?;
    Ok((ctx, actor, project))
}

// ------------------------------------------------------------------ reads

/// `GET /api/v1/projects/{id}/checklists`: the project's revisions, newest first.
pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<RevisionSummary>>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::list(&ctx, &project, window).await?))
}

/// `GET …/checklists/context`: the project's name and its newest revision — what the page shows before a
/// checklist exists, behind the same guard.
pub(in crate::routes) async fn context(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<TemplateQuery>,
) -> ApiResult<Json<ProjectContext>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::context(&ctx, project, query.template.as_deref()).await?,
    ))
}

/// `GET …/checklists/offered`: the published versions a checklist may be opened on, by slug then number,
/// each one no sign-off could fill in flagged with the trial's reason.
pub(in crate::routes) async fn offered(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<TemplateQuery>,
) -> ApiResult<Json<Vec<OfferedVersion>>> {
    let (ctx, _, _) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::offered(&ctx, query.template.as_deref()).await?,
    ))
}

/// `?template=`: the template a route about "the" open checklist is asked about (decision 0051 §2) — optional
/// while a project has one.
#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub(in crate::routes) struct TemplateQuery {
    pub(in crate::routes) template: Option<String>,
}

/// `GET …/checklists/{revision}`: a revision whole.
pub(in crate::routes) async fn read(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
) -> ApiResult<Json<ChecklistView>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(service::read(&ctx, &project, &number).await?))
}

/// `GET …/checklists/{revision}/items/{item_id}/history`: every answer and proof of one line, oldest first.
pub(in crate::routes) async fn history(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number, item)): Path<(segment::Id, segment::Number, segment::Id)>,
) -> ApiResult<Json<LineHistory>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::history(&ctx, &project, &number, &item).await?,
    ))
}

/// `GET …/checklists/{revision}/evidence/{evidence_id}/file`: an uploaded proof, withdrawn or not — only
/// ever as a download: an opaque type, an attachment, no sniffing, whatever the uploader declared (an
/// HTML or SVG file served inline would be a script on this origin).
pub(in crate::routes) async fn download(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number, evidence_id)): Path<(segment::Id, segment::Number, segment::Id)>,
) -> ApiResult<Response> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let file = service::download(&ctx, &project, &number, &evidence_id).await?;
    let mut response = (StatusCode::OK, file.content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = HeaderValue::from_str(&attachment(&file.name)) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// `attachment; filename="…"; filename*=UTF-8''…` — the ASCII name with anything a header could be
/// split by replaced, and the exact name percent-encoded (RFC 6266).
fn attachment(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

/// `GET …/checklists/{revision}/measurements`: the measured lines beside their answers — what a signed-off
/// or superseded revision stored; for a draft or a submitted one what the rules find now.
pub(in crate::routes) async fn measurements(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
) -> ApiResult<Json<MeasurementsView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::measurements(&ctx, &actor, &allowance, &project, &number).await?,
    ))
}

// ------------------------------------------------------------------ opening, moving, reopening

/// `POST /api/v1/projects/{id}/checklists` `{template, version, edition}`: opens the project's checklist on
/// a published version — its first, or the next revision with its answers carried.
pub(in crate::routes) async fn open(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path(raw): Path<segment::Id>,
    Body(request): Body<OpenRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let opened = service::open(&ctx, &actor, &project, &request).await?;
    Ok((StatusCode::CREATED, Json(opened)))
}

/// `POST …/checklists/{revision}/reopen` `{edition}`: the next revision of a signed-off one, on the same
/// version, every answer and proof carried as current. The signed revision is never modified.
pub(in crate::routes) async fn reopen(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let opened = service::reopen(&ctx, &actor, &project, &number, &request).await?;
    Ok((StatusCode::CREATED, Json(opened)))
}

// ------------------------------------------------------------------ a line's writes

/// `POST …/checklists/{revision}/items/{item_id}/answers`: a new row of the line's history, the principal
/// its author — resting on the line's measurement when the person names the one they read.
pub(in crate::routes) async fn answer(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number, item)): Path<(segment::Id, segment::Number, segment::Id)>,
    Body(request): Body<AnswerRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let view = service::answer(&ctx, &actor, &project, (&number, &item), &request).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST …/checklists/{revision}/answers/as-measured` `{edition, lines}`: every measured line the person
/// was shown answered "yes" as measured, in one act.
pub(in crate::routes) async fn answer_as_measured(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Body(request): Body<AsMeasuredRequest>,
) -> ApiResult<Json<AsMeasuredView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::answer_as_measured(&ctx, &actor, &project, &number, &request).await?,
    ))
}

/// `POST …/checklists/{revision}/items/{item_id}/confirmation` `{edition}`: an answer carried onto a line
/// that changed, stated to still hold.
pub(in crate::routes) async fn confirm(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number, item)): Path<(segment::Id, segment::Number, segment::Id)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let view = service::confirm(&ctx, &actor, &project, (&number, &item), &request).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST …/checklists/{revision}/items/{item_id}/evidence/links` `{link, performedOn, edition}`.
pub(in crate::routes) async fn attach_link(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number, item)): Path<(segment::Id, segment::Number, segment::Id)>,
    Body(request): Body<LinkRequest>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let view = service::attach_link(&ctx, &actor, &project, (&number, &item), &request).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST …/checklists/{revision}/items/{item_id}/evidence/files?name=&performedOn=&edition=`: the file as
/// the raw body, at most 25 MB, stored apart and served back only as a download. Its declared media type
/// is stored and shown, never used to serve it. Every check on the request is made before the antivirus
/// reads the bytes, and the file is attached only once it has screened them (ASVS V5.4.3).
pub(in crate::routes) async fn attach_file(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number, item)): Path<(segment::Id, segment::Number, segment::Id)>,
    Params(query): Params<FileQuery>,
    headers: HeaderMap,
    RawBody(content): RawBody<EVIDENCE_LIMIT>,
) -> ApiResult<(StatusCode, Json<ChecklistView>)> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let declared = headers
        .get(header::CONTENT_TYPE)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let prepared = service::prepare_file(
        &ctx,
        &project,
        (&number, &item),
        FileProof {
            query: &query,
            declared_type: declared.as_deref(),
            content: &content,
        },
    )
    .await?;
    crate::antivirus::screen(
        &state,
        &caller,
        &crate::antivirus::Upload::new(
            crate::antivirus::UploadKind::ChecklistProof,
            prepared.resource(&project),
        ),
        &[crate::antivirus::File::named(prepared.name(), &content)],
    )
    .await?;
    let view = service::attach_file(&ctx, &actor, &project, prepared).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST …/checklists/{revision}/evidence/{evidence_id}/withdrawal` `{edition}`: a proof withdrawn from a
/// draft's line — the row stays, dated and attributed.
pub(in crate::routes) async fn withdraw(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number, evidence_id)): Path<(segment::Id, segment::Number, segment::Id)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<Json<ChecklistView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::withdraw(&ctx, &actor, &project, (&number, &evidence_id), &request).await?,
    ))
}

// ------------------------------------------------------------------ submitting, returning, signing off

/// `POST …/checklists/{revision}/submission` `{edition}`: for sign-off — refused while the revision is
/// incomplete or a "yes" is contradicted by its measurement; the measurements stored with it.
pub(in crate::routes) async fn submit(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<Json<ChecklistView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::submit(&ctx, &actor, &project, &number, &request).await?,
    ))
}

/// `POST …/checklists/{revision}/return` `{reason, edition}`: a submitted revision back to its authors,
/// with the reason — a draft again.
pub(in crate::routes) async fn return_to_authors(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Body(request): Body<ReturnRequest>,
) -> ApiResult<Json<ChecklistView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::return_to_authors(&ctx, &actor, &project, &number, &request).await?,
    ))
}

/// `POST …/checklists/{revision}/sign-off` `{edition}`: the release attestation — an approver's, refused on
/// the role before the project is read, so the answer depends on nothing but the role.
pub(in crate::routes) async fn sign_off(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Body(request): Body<EditionRequest>,
) -> ApiResult<Json<ChecklistView>> {
    decisions::may_sign_off(caller.account.role)?;
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::sign_off(&ctx, &actor, &project, &number, &request).await?,
    ))
}

// ------------------------------------------------------------------ progress, suggestions, bundle (decision 0051)

/// `GET …/checklists/progress?template=`: each signed-off revision of one template and its open one, per
/// domain the lines met by who answered them, and the lines that changed from one revision to the next.
pub(in crate::routes) async fn progress(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<TemplateQuery>,
) -> ApiResult<Json<ProgressView>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        crate::checklists::progress::read(&ctx, &project, query.template.as_deref()).await?,
    ))
}

/// `GET …/checklists/excerpts`: whether the project's scans read source excerpts for a model.
pub(in crate::routes) async fn excerpts(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ExcerptsView>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(suggestions::excerpts(&ctx, &project).await?))
}

/// `PUT …/checklists/excerpts` `{enabled}`: the project's next scans read source excerpts for a model, or stop.
pub(in crate::routes) async fn set_excerpts(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path(raw): Path<segment::Id>,
    Body(request): Body<ExcerptsRequest>,
) -> ApiResult<Json<ExcerptsView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        suggestions::set_excerpts(&ctx, &actor, &project, &request).await?,
    ))
}

/// `GET …/checklists/{revision}/suggestions`: what a model may be asked about, the requests made, and each
/// line's newest suggestion — a model's, never an answer.
pub(in crate::routes) async fn suggestions_of(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
) -> ApiResult<Json<SuggestionsView>> {
    let (_, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(suggestions::view(&state, &project, &number).await?))
}

/// `POST …/checklists/{revision}/suggestion-requests` `{chapters}`: a model asked to suggest answers to these
/// chapters of a draft — 202, the run continuing in the background.
pub(in crate::routes) async fn request_suggestions(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Body(request): Body<SuggestRequest>,
) -> ApiResult<(StatusCode, Json<RequestView>)> {
    let (_, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let view = suggestions::request(&state, &actor, &project, &number, &request).await?;
    Ok((StatusCode::ACCEPTED, Json(view)))
}

/// `POST …/checklists/{revision}/suggestions/{suggestion_id}/dismissal`: a suggestion set aside, kept and
/// attributed.
pub(in crate::routes) async fn dismiss_suggestion(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, number, suggestion)): Path<(segment::Id, segment::Number, segment::Id)>,
) -> ApiResult<Json<SuggestionsView>> {
    let (_, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        suggestions::dismiss(&state, &actor, &project, (&number, &suggestion)).await?,
    ))
}

/// `GET …/checklists/{revision}/suggestion-requests/{request_id}/exchange`: what the model was sent and what
/// it answered, signed — source code, audited with its reader.
pub(in crate::routes) async fn suggestion_exchange(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number, request)): Path<(segment::Id, segment::Number, segment::Id)>,
) -> ApiResult<Response> {
    let (_, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let (name, content) =
        suggestions::export_exchange(&state, &actor, &project, (&number, &request)).await?;
    Ok(zip_response(axum::body::Body::from(content), None, &name))
}

/// `GET …/checklists/{revision}/bundle?exchanges=`: the revision's document, evidence, measurements and
/// signed manifest — with its model exchanges only when asked — streamed, its length stated first.
pub(in crate::routes) async fn bundle(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path((raw, number)): Path<(segment::Id, segment::Number)>,
    Params(query): Params<BundleQuery>,
) -> ApiResult<Response> {
    let (_, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let built = crate::checklists::bundle::build(
        &state,
        &actor,
        &allowance,
        &project,
        &number,
        query.exchanges.unwrap_or(false),
    )
    .await?;
    Ok(zip_response(
        built.body,
        Some(built.length),
        &built.file_name,
    ))
}

fn zip_response(body: axum::body::Body, length: Option<u64>, name: &str) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Some(length) = length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    if let Ok(value) = HeaderValue::from_str(&attachment(name)) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

// ------------------------------------------------------------------ contacts (decision 0044)

/// `GET …/checklists/contacts`: the profiles the newest revision's lines name, each with the account
/// linked to it and what would keep it from being reminded — in detail to a caller who may relink it.
pub(in crate::routes) async fn contacts(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<AnyAccount>,
    Path(raw): Path<segment::Id>,
) -> ApiResult<Json<ContactsView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(service::contacts(&ctx, &actor, &project).await?))
}

/// `GET …/checklists/contacts/candidates`: the active accounts that may fill the checklist in.
pub(in crate::routes) async fn contact_candidates(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path(raw): Path<segment::Id>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<Candidate>>> {
    let (ctx, _, project) = guarded(&state, &caller, &allowance, &raw).await?;
    let window = ListWindow::requested(query.limit, query.offset)?;
    Ok(Json(service::candidates(&ctx, &project, window).await?))
}

/// `PUT …/checklists/contacts/{profile}` `{accountId}`: a profile linked to a candidate account.
pub(in crate::routes) async fn link_contact(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, profile)): Path<(segment::Id, String)>,
    Body(request): Body<ContactRequest>,
) -> ApiResult<Json<ContactsView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::link_contact(&ctx, &actor, &project, &profile, &request).await?,
    ))
}

/// `DELETE …/checklists/contacts/{profile}`: the link removed.
pub(in crate::routes) async fn unlink_contact(
    State(state): State<AppState>,
    Scoped { caller, allowance }: Scoped<ChecklistWriter>,
    Path((raw, profile)): Path<(segment::Id, String)>,
) -> ApiResult<Json<ContactsView>> {
    let (ctx, actor, project) = guarded(&state, &caller, &allowance, &raw).await?;
    Ok(Json(
        service::unlink_contact(&ctx, &actor, &project, &profile).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::attachment;

    #[test]
    fn a_download_names_its_file_and_nothing_else() {
        assert_eq!(
            attachment("report.pdf"),
            "attachment; filename=\"report.pdf\"; filename*=UTF-8''report.pdf"
        );
        let tricky = attachment("a\"b\r\nX-Injected: 1 é.html");
        assert!(!tricky.contains('\r') && !tricky.contains('\n'));
        assert!(tricky.starts_with("attachment; filename=\"a_b__X-Injected: 1 _.html\""));
        assert!(tricky.ends_with("filename*=UTF-8''a%22b%0D%0AX-Injected%3A%201%20%C3%A9.html"));
    }
}
