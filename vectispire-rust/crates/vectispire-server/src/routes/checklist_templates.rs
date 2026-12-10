//! `/api/v1/checklist-templates` — the organisation's checklist templates and their versions (decision
//! 0032 §3, §4, §8): Java's `ChecklistTemplatesController` and `ChecklistTemplateService`.
//!
//! **Organisation-wide, not target-scoped**: a template names no target and describes nobody's estate,
//! so the roles decide — reading is `Caller<GovernanceReader>` (the auditor included), writing
//! `Caller<SecurityLead>`. With four-eyes on, an author of a version may not publish or retire it.
//!
//! **A screen's routes**: camelCase, `ListWindow`, a 409 told by its `code` (`checklist-template-…`,
//! `checklist-four-eyes`, `approver-not-independent`) where Java set the problem's `type`; Java's paths,
//! sentences and audit entries.

use super::accounts::ListQuery;
use crate::auth::{Caller, GovernanceReader, SecurityLead};
use crate::error::{ApiError, ApiResult};
use crate::extract::{Body, OptionalBody, Params, RawBody};
use crate::state::AppState;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::TemplateVersionStatus;
use vectispire_domain::checklists::items::{ItemKey, read_items};
use vectispire_domain::checklists::layout::{
    Layout, Proposal, written_formulas, written_formulas_sentence,
};
use vectispire_domain::checklists::pairing::{Change, ManualPair, pair};
use vectispire_domain::checklists::rule::Rule;
use vectispire_domain::checklists::stored::{self, DraftAuthor};
use vectispire_domain::checklists::template::{
    self as rules, DeriveRequest, Editor, EvidenceRequest, PairsRequest, PublishRequest,
    RulesRequest, Slug,
};
use vectispire_domain::checklists::views::{
    HeaderCellForm, ItemPair, ItemRow, ItemView, LayoutForm, PairingChange, Preview, PreviewCell,
    ProposedLayout, TemplateRow, TemplateView, VersionRow, VersionSummary, VersionView,
};
use vectispire_domain::checklists::workbook::Workbook;
use vectispire_domain::checklists::{Cause, Conflict, Invalid, Members, Refusal};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::siem::SecurityEventType;
use vectispire_storage::checklists::{
    self as store, DraftEdit, Drafted, ItemsEdit, LineEdit, NewImport,
};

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

/// A stored row this version cannot read: a defect, answered 500 with its cause in the log.
pub(super) fn corrupt(refused: &Invalid) -> ApiError {
    ApiError::internal(refused)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportQuery {
    name: Option<String>,
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionQuery {
    revision: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SheetQuery {
    sheet: Option<String>,
}

fn editor<R: crate::auth::Requirement>(caller: &Caller<R>) -> Editor {
    Editor {
        account_id: caller.account.id,
        username: caller.account.username.clone(),
    }
}

fn ordinal_of(raw: &str) -> ApiResult<i64> {
    raw.parse::<i32>().map(i64::from).map_err(|_| {
        ApiError::bad_request(format!(
            "Invalid version number: \"{}\".",
            raw.chars().take(40).collect::<String>()
        ))
    })
}

async fn require_template(state: &AppState, slug: &str) -> ApiResult<TemplateRow> {
    store::template(&state.db, vectispire_domain::text::java_strip(slug))
        .await?
        .ok_or_else(|| ApiError::not_found(rules::no_template(slug)))
}

async fn require_version(
    state: &AppState,
    template: &TemplateRow,
    raw: &str,
) -> ApiResult<VersionRow> {
    let ordinal = ordinal_of(raw)?;
    store::version(&state.db, template.id, ordinal)
        .await?
        .ok_or_else(|| ApiError::not_found(rules::no_version(&template.slug, ordinal)))
}

async fn version_view(
    state: &AppState,
    template: &TemplateRow,
    version_id: i64,
) -> ApiResult<VersionView> {
    let versions = store::versions(&state.db, template.id).await?;
    let ordinals: BTreeMap<i64, i64> = versions.iter().map(|v| (v.id, v.ordinal)).collect();
    let version = versions
        .iter()
        .find(|v| v.id == version_id)
        .ok_or_else(|| ApiError::internal(&format!("Template version {version_id} is gone.")))?;
    let items = store::items(&state.db, version_id).await?;
    let layout = version.read_layout().map_err(|e| corrupt(&e))?;
    let pairs = stored::read_pairs(version.item_pairs.as_deref()).map_err(|e| corrupt(&e))?;
    Ok(VersionView {
        template_slug: template.slug.clone(),
        template_name: template.name.clone(),
        version: VersionSummary::of(version, &ordinals),
        layout: layout.as_ref().map(LayoutForm::from),
        items: items.iter().map(ItemView::from).collect(),
        pairs: pairs
            .iter()
            .map(|p| ItemPair {
                added: Some(p.added.as_str().to_owned()),
                removed: Some(p.removed.as_str().to_owned()),
            })
            .collect(),
    })
}

/// The ceiling on a stored workbook: the one in force at its import may have been higher.
fn stored_ceiling(bytes: &[u8]) -> u64 {
    (rules::WORKBOOK_LIMIT as u64).max(bytes.len() as u64)
}

async fn workbook_of(state: &AppState, version: &VersionRow) -> ApiResult<(Vec<u8>, Workbook)> {
    let bytes = store::source(&state.db, version.id)
        .await?
        .ok_or_else(|| ApiError::internal(&"A template version has no workbook."))?;
    let workbook = Workbook::read(&bytes, stored_ceiling(&bytes)).map_err(|e| corrupt(&e))?;
    Ok((bytes, workbook))
}

/// Items as the domain reads them.
fn domain_items(
    rows: &[ItemRow],
) -> ApiResult<Vec<vectispire_domain::checklists::items::ChecklistItem>> {
    rows.iter()
        .map(ItemRow::item)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| corrupt(&e))
}

/// For each key an item was stored under by a pair, the key its layout read it with.
fn read_keys(pairs: &[ManualPair]) -> BTreeMap<ItemKey, ItemKey> {
    pairs
        .iter()
        .map(|p| (p.removed.clone(), p.added.clone()))
        .collect()
}

/// A draft's items as its layout read them: an item paired by hand goes back to its own key.
fn as_read(
    items: Vec<vectispire_domain::checklists::items::ChecklistItem>,
    pairs: &[ManualPair],
) -> Vec<vectispire_domain::checklists::items::ChecklistItem> {
    let keys = read_keys(pairs);
    items
        .into_iter()
        .map(|item| match keys.get(&item.key) {
            Some(read) => item.with_key(read.clone()),
            None => item,
        })
        .collect()
}

// ------------------------------------------------------------------ reads

/// `GET /api/v1/checklist-templates`: every template by slug, with its versions; all or one page.
pub async fn list(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Params(query): Params<ListQuery>,
) -> ApiResult<Json<Vec<TemplateView>>> {
    let window = ListWindow::requested(query.limit, query.offset)?;
    let every = store::templates(&state.db).await?;
    let page = window.map_or_else(|| every.clone(), |w| w.cut(&every));
    let mut views = Vec::with_capacity(page.len());
    for template in &page {
        views.push(TemplateView::of(
            template,
            &store::versions(&state.db, template.id).await?,
        ));
    }
    Ok(Json(views))
}

/// `GET /api/v1/checklist-templates/{slug}`.
pub async fn get_one(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path(slug): Path<String>,
) -> ApiResult<Json<TemplateView>> {
    let template = require_template(&state, &slug).await?;
    let versions = store::versions(&state.db, template.id).await?;
    Ok(Json(TemplateView::of(&template, &versions)))
}

/// `GET /api/v1/checklist-templates/{slug}/versions/{ordinal}`.
pub async fn version(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path((slug, ordinal)): Path<(String, String)>,
) -> ApiResult<Json<VersionView>> {
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    Ok(Json(version_view(&state, &template, version.id).await?))
}

fn header_forms(
    header: &BTreeMap<
        vectispire_domain::checklists::layout::HeaderField,
        vectispire_domain::checklists::layout::HeaderCell,
    >,
) -> BTreeMap<String, HeaderCellForm> {
    header
        .iter()
        .map(|(field, cell)| {
            (
                field.wire_name().to_owned(),
                HeaderCellForm {
                    label: Some(cell.label.to_string()),
                    value: Some(cell.value.to_string()),
                },
            )
        })
        .collect()
}

/// `GET …/versions/{ordinal}/preview?sheet=`: the proposal from the workbook's structure, the confirmed
/// layout, a sheet's cells, and each item's pairing with the previous version.
pub async fn preview(
    State(state): State<AppState>,
    _caller: Caller<GovernanceReader>,
    Path((slug, ordinal)): Path<(String, String)>,
    Params(query): Params<SheetQuery>,
) -> ApiResult<Json<Preview>> {
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    let (_, workbook) = workbook_of(&state, &version).await?;
    let proposal = Proposal::of(&workbook);
    let layout = version.read_layout().map_err(|e| corrupt(&e))?;
    let shown = match query
        .sheet
        .as_deref()
        .map(vectispire_domain::text::java_strip)
    {
        Some(sheet) if !sheet.is_empty() => sheet.to_owned(),
        _ => layout
            .as_ref()
            .map_or_else(|| proposal.sheet.clone(), |l| l.sheet().to_owned()),
    };
    let Some(sheet) = workbook.sheet(&shown) else {
        let names: Vec<String> = workbook
            .sheets
            .iter()
            .map(|s| format!("\"{}\"", s.name))
            .collect();
        return Err(ApiError::bad_request(format!(
            "The workbook has no sheet \"{}\"; it has {}.",
            vectispire_domain::checklists::text::clip(&shown, 40),
            names.join(", ")
        )));
    };
    let cells: Vec<PreviewCell> = sheet
        .cells
        .iter()
        .take(rules::PREVIEW_CELLS)
        .map(|(cell, value)| PreviewCell {
            reference: cell.to_string(),
            row: cell.row(),
            column: cell.column_letters(),
            text: value.text().to_owned(),
            formula: value.is_formula(),
        })
        .collect();
    let pairs = stored::read_pairs(version.item_pairs.as_deref()).map_err(|e| corrupt(&e))?;
    let pairing = if layout.is_some() {
        let previous = match version.previous_version_id {
            Some(id) => domain_items(&store::items(&state.db, id).await?)?,
            None => Vec::new(),
        };
        let mine = as_read(
            domain_items(&store::items(&state.db, version.id).await?)?,
            &pairs,
        );
        let keys = read_keys(&pairs);
        pair(&previous, &mine, &pairs)?
            .changes
            .into_iter()
            .map(|change| change_view(change, &keys))
            .collect()
    } else {
        Vec::new()
    };
    let versions = store::versions(&state.db, template.id).await?;
    let ordinals: BTreeMap<i64, i64> = versions.iter().map(|v| (v.id, v.ordinal)).collect();
    Ok(Json(Preview {
        template_slug: template.slug.clone(),
        version: VersionSummary::of(&version, &ordinals),
        sheets: workbook.sheets.iter().map(|s| s.name.clone()).collect(),
        sheet: sheet.name.clone(),
        truncated: sheet.cells.len() > rules::PREVIEW_CELLS,
        cells,
        proposal: ProposedLayout {
            sheet: proposal.sheet.clone(),
            column_header_row: proposal.column_header_row,
            first_item_row: proposal.first_item_row,
            last_item_row: proposal.last_item_row,
            columns: proposal
                .columns
                .iter()
                .map(|(c, l)| (c.wire_name().to_owned(), l.clone()))
                .collect(),
            header: header_forms(&proposal.header),
            answer_values: proposal.answer_values.clone(),
        },
        layout: layout.as_ref().map(LayoutForm::from),
        pairing,
    }))
}

fn change_view(change: Change, read_keys: &BTreeMap<ItemKey, ItemKey>) -> PairingChange {
    let side = |item: &vectispire_domain::checklists::items::ChecklistItem| {
        (
            Some(item.key.as_str().to_owned()),
            Some(item.row),
            Some(item.control.clone()),
        )
    };
    let (change, by_hand, next, previous) = match change {
        Change::Unchanged { previous, next } => {
            ("unchanged", false, Some(side(&next)), Some(side(&previous)))
        }
        Change::Changed {
            previous,
            next,
            paired_by_hand,
        } => {
            // Paired by hand, the item carries the old key; the pair named it by the one it was read with.
            let mut shown = side(&next);
            if paired_by_hand {
                shown.0 = Some(
                    read_keys
                        .get(&next.key)
                        .unwrap_or(&next.key)
                        .as_str()
                        .to_owned(),
                );
            }
            (
                "changed",
                paired_by_hand,
                Some(shown),
                Some(side(&previous)),
            )
        }
        Change::Added(next) => ("added", false, Some(side(&next)), None),
        Change::Removed(previous) => ("removed", false, None, Some(side(&previous))),
    };
    let (read_key, row, control) = next.unwrap_or((None, None, None));
    let (previous_key, previous_row, previous_control) = previous.unwrap_or((None, None, None));
    PairingChange {
        change: change.to_owned(),
        paired_by_hand: by_hand,
        read_key,
        row,
        control,
        previous_key,
        previous_row,
        previous_control,
    }
}

// ------------------------------------------------------------------ writes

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

/// `POST /api/v1/checklist-templates/{slug}/versions?name=&label=`: the `.xlsx` as the raw body, the
/// template's next version — a draft. A new slug creates the template.
pub async fn import(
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
    // Read before any transaction opens: parsing is the costly part and needs no row.
    let workbook = Workbook::read(&body, rules::WORKBOOK_LIMIT as u64)?;
    let me = editor(&caller);
    let authors = stored::write_authors(&[DraftAuthor {
        account_id: me.account_id,
        username: me.username.clone(),
    }]);
    let now = state.clock.now();
    let drafted = store::import(
        &state.db,
        &NewImport {
            slug: slug.as_str(),
            name: name.as_deref(),
            label: label.as_deref(),
            bytes: &body,
            sha256: &workbook.sha256,
            authors: &authors,
            by: &me.username,
            now,
        },
    )
    .await?;
    let Drafted::Made {
        version_id,
        created,
    } = drafted
    else {
        return Err(rules::has_draft(slug.as_str()).into());
    };
    let template = require_template(&state, slug.as_str()).await?;
    let view = version_view(&state, &template, version_id).await?;
    let ordinal = view.version.ordinal;
    let lead = if created {
        format!("Checklist template \"{}\" created; its ", slug.as_str())
    } else {
        format!("Checklist template \"{}\": ", slug.as_str())
    };
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplateImported,
            format!("{}/{ordinal}", slug.as_str()),
            format!(
                "{lead}version {ordinal} imported as a draft from a workbook of {} bytes, sha256 {}.",
                body.len(),
                workbook.sha256
            ),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(view)))
}

/// The items a layout has just read, each asking for the proof and measured by the rule its line
/// already had: the draft's own when read before, else the previous version's line under the same key.
fn keeping_evidence(
    read: Vec<vectispire_domain::checklists::items::ChecklistItem>,
    previous: &[vectispire_domain::checklists::items::ChecklistItem],
    draft: &[vectispire_domain::checklists::items::ChecklistItem],
) -> Vec<vectispire_domain::checklists::items::ChecklistItem> {
    let mut set: BTreeMap<
        ItemKey,
        (
            vectispire_domain::checklists::items::EvidenceRequirement,
            Option<String>,
        ),
    > = BTreeMap::new();
    for item in previous.iter().chain(draft) {
        set.insert(item.key.clone(), (item.evidence, item.bound_rule.clone()));
    }
    read.into_iter()
        .map(|mut item| {
            if let Some((evidence, rule)) = set.get(&item.key) {
                item.evidence = *evidence;
                item.bound_rule.clone_from(rule);
            }
            item
        })
        .collect()
}

async fn draft_authors(version: &VersionRow) -> ApiResult<Vec<DraftAuthor>> {
    version.authors().map_err(|e| corrupt(&e))
}

/// `PUT …/versions/{ordinal}/layout?revision=`: confirms a draft's layout and answer words, and reads its
/// items by it. Pairs made earlier are cleared; requirements and rules kept by key.
pub async fn confirm_layout(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
    Params(query): Params<RevisionQuery>,
    Body(form): Body<LayoutForm>,
) -> ApiResult<Json<VersionView>> {
    let layout = Layout::try_from(&form)?;
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    rules::require_draft(&version, "have its layout confirmed")?;
    rules::require_seen(
        &template.slug,
        &version,
        query.revision,
        "confirming its layout",
    )?;
    let (_, workbook) = workbook_of(&state, &version).await?;
    let read = read_items(&workbook, &layout)?;
    let count = read.len();
    let previous = match version.previous_version_id {
        Some(id) => domain_items(&store::items(&state.db, id).await?)?,
        None => Vec::new(),
    };
    let pairs = stored::read_pairs(version.item_pairs.as_deref()).map_err(|e| corrupt(&e))?;
    let draft = as_read(
        domain_items(&store::items(&state.db, version.id).await?)?,
        &pairs,
    );
    let lines = keeping_evidence(read, &previous, &draft);
    let me = editor(&caller);
    let authors = stored::write_authors(&me.joining(draft_authors(&version).await?));
    let layout_json = stored::write_layout(&layout);
    let written = store::edit_draft(
        &state.db,
        version.id,
        version.revision,
        &DraftEdit {
            layout: Some(&layout_json),
            offers_not_applicable: layout.offers_not_applicable(),
            pairs: None,
            authors: &authors,
        },
        ItemsEdit::Replace(&lines),
    )
    .await?;
    if !written {
        return Err(rules::changed_meanwhile(version.ordinal).into());
    }
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplateLayoutConfirmed,
            format!("{}/{}", template.slug, version.ordinal),
            rules::layout_confirmed(&template.slug, version.ordinal, &layout, count),
        ))
        .await;
    Ok(Json(version_view(&state, &template, version.id).await?))
}

/// `PUT …/versions/{ordinal}/pairs?revision=`: an added item is a removed one reworded — it takes the
/// old key, and a project's answer follows it, to be confirmed. The list replaces the draft's pairs.
pub async fn pair_items(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
    Params(query): Params<RevisionQuery>,
    Body(request): Body<PairsRequest>,
) -> ApiResult<Json<VersionView>> {
    let pairs = Vec::<ManualPair>::try_from(&request)?;
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    rules::require_draft(&version, "have its items paired")?;
    rules::require_seen(
        &template.slug,
        &version,
        query.revision,
        "pairing its items",
    )?;
    rules::require_layout(&version, "pairing its items")?;
    let Some(previous_id) = version.previous_version_id else {
        return Err(Conflict::new(
            Cause::TemplateNothingToPair,
            format!(
                "Version {} of \"{}\" follows no published version: there is nothing to pair its items with.",
                version.ordinal, template.slug
            ),
        )
        .into());
    };
    let previous = domain_items(&store::items(&state.db, previous_id).await?)?;
    let old_pairs = stored::read_pairs(version.item_pairs.as_deref()).map_err(|e| corrupt(&e))?;
    let mine = as_read(
        domain_items(&store::items(&state.db, version.id).await?)?,
        &old_pairs,
    );
    let pairing = pair(&previous, &mine, &pairs)?;
    let me = editor(&caller);
    let authors = stored::write_authors(&me.joining(draft_authors(&version).await?));
    let pairs_json = stored::write_pairs(&pairs);
    let written = store::edit_draft(
        &state.db,
        version.id,
        version.revision,
        &DraftEdit {
            layout: version.layout.as_deref(),
            offers_not_applicable: version.offers_not_applicable,
            pairs: pairs_json.as_deref(),
            authors: &authors,
        },
        ItemsEdit::Replace(&pairing.next),
    )
    .await?;
    if !written {
        return Err(rules::changed_meanwhile(version.ordinal).into());
    }
    let previous_ordinal = store::version_by_id(&state.db, previous_id)
        .await?
        .map_or(0, |v| v.ordinal);
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplateItemsPaired,
            format!("{}/{}", template.slug, version.ordinal),
            format!(
                "Checklist template \"{}\" version {}: {} {} paired by hand with version {previous_ordinal}; their answers follow them, to be confirmed.",
                template.slug,
                version.ordinal,
                pairs.len(),
                if pairs.len() == 1 { "item" } else { "items" }
            ),
        ))
        .await;
    Ok(Json(version_view(&state, &template, version.id).await?))
}

fn no_item(slug: &str, ordinal: i64, key: &str) -> ApiError {
    ApiError::bad_request(format!(
        "Version {ordinal} of \"{slug}\" has no item \"{}\"; a line is named by its key as the version shows it.",
        vectispire_domain::checklists::text::clip(key, 60)
    ))
}

/// `PUT …/versions/{ordinal}/evidence?revision=`: what proof some lines ask for, and how long it holds.
pub async fn set_evidence(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
    Params(query): Params<RevisionQuery>,
    Body(request): Body<EvidenceRequest>,
) -> ApiResult<Json<VersionView>> {
    let wanted = Vec::<(
        String,
        vectispire_domain::checklists::items::EvidenceRequirement,
    )>::try_from(&request)?;
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    rules::require_draft(&version, "have its evidence requirements set")?;
    rules::require_seen(
        &template.slug,
        &version,
        query.revision,
        "setting its evidence requirements",
    )?;
    rules::require_layout(&version, "setting its evidence requirements")?;
    let rows = store::items(&state.db, version.id).await?;
    let mut lines = Vec::new();
    let mut described = Vec::new();
    for (key, evidence) in &wanted {
        let row = rows
            .iter()
            .find(|r| r.item_key == *key)
            .ok_or_else(|| no_item(&template.slug, version.ordinal, key))?;
        let mut item = row.item().map_err(|e| corrupt(&e))?;
        item.evidence = *evidence;
        lines.push(LineEdit {
            item_id: row.id,
            evidence_kind: evidence.kind().wire_name().to_owned(),
            evidence_validity_months: evidence.validity_months(),
            bound_rule: row.bound_rule.clone(),
            content_digest: item.content_digest(),
        });
        described.push(format!(
            "line {} (row {}) {}",
            row.position,
            row.sheet_row,
            evidence.described()
        ));
    }
    let me = editor(&caller);
    let authors = stored::write_authors(&me.joining(draft_authors(&version).await?));
    let written = store::edit_draft(
        &state.db,
        version.id,
        version.revision,
        &DraftEdit {
            layout: version.layout.as_deref(),
            offers_not_applicable: version.offers_not_applicable,
            pairs: version.item_pairs.as_deref(),
            authors: &authors,
        },
        ItemsEdit::Update(&lines),
    )
    .await?;
    if !written {
        return Err(rules::changed_meanwhile(version.ordinal).into());
    }
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplateEvidenceSet,
            format!("{}/{}", template.slug, version.ordinal),
            format!(
                "Checklist template \"{}\" version {}: evidence requirement set on {}{}.",
                template.slug,
                version.ordinal,
                rules::line_count(lines.len()),
                rules::lines_described(&described)
            ),
        ))
        .await;
    Ok(Json(version_view(&state, &template, version.id).await?))
}

/// `PUT …/versions/{ordinal}/rules?revision=`: the rule each listed line is measured by, `null` unbinding.
pub async fn bind_rules(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
    Params(query): Params<RevisionQuery>,
    Body(request): Body<RulesRequest>,
) -> ApiResult<Json<VersionView>> {
    let wanted = Vec::<(String, Option<Rule>)>::try_from(&request)?;
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    rules::require_draft(&version, "have its rules bound")?;
    rules::require_seen(
        &template.slug,
        &version,
        query.revision,
        "binding its rules",
    )?;
    rules::require_layout(&version, "binding its rules")?;
    let rows = store::items(&state.db, version.id).await?;
    let mut lines = Vec::new();
    let mut described = Vec::new();
    for (key, rule) in &wanted {
        let row = rows
            .iter()
            .find(|r| r.item_key == *key)
            .ok_or_else(|| no_item(&template.slug, version.ordinal, key))?;
        let mut item = row.item().map_err(|e| corrupt(&e))?;
        item.bound_rule = rule.as_ref().map(Rule::canonical);
        lines.push(LineEdit {
            item_id: row.id,
            evidence_kind: row.evidence_kind.clone(),
            evidence_validity_months: row.evidence_validity_months,
            bound_rule: item.bound_rule.clone(),
            content_digest: item.content_digest(),
        });
        described.push(format!(
            "line {} (row {}) {}",
            row.position,
            row.sheet_row,
            rule.as_ref()
                .map_or_else(|| "unbound".to_owned(), Rule::described)
        ));
    }
    let me = editor(&caller);
    let authors = stored::write_authors(&me.joining(draft_authors(&version).await?));
    let written = store::edit_draft(
        &state.db,
        version.id,
        version.revision,
        &DraftEdit {
            layout: version.layout.as_deref(),
            offers_not_applicable: version.offers_not_applicable,
            pairs: version.item_pairs.as_deref(),
            authors: &authors,
        },
        ItemsEdit::Update(&lines),
    )
    .await?;
    if !written {
        return Err(rules::changed_meanwhile(version.ordinal).into());
    }
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplateRulesBound,
            format!("{}/{}", template.slug, version.ordinal),
            format!(
                "Checklist template \"{}\" version {}: rules set on {}{}.",
                template.slug,
                version.ordinal,
                rules::line_count(lines.len()),
                rules::lines_described(&described)
            ),
        ))
        .await;
    Ok(Json(version_view(&state, &template, version.id).await?))
}

/// `POST …/versions/{ordinal}/derive`: a new draft from a published version, without a new file.
pub async fn derive(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
    OptionalBody(body): OptionalBody<DeriveRequest>,
) -> ApiResult<(StatusCode, Json<VersionView>)> {
    let label = rules::optional_text(
        body.as_ref().and_then(|b| b.label.as_deref()),
        rules::MAX_LABEL,
        "The version's label",
    )?;
    let template = require_template(&state, &slug).await?;
    let source = require_version(&state, &template, &ordinal).await?;
    if source.status() != Some(TemplateVersionStatus::Published) {
        return Err(Conflict::new(
            Cause::TemplateNotPublished,
            format!(
                "Version {} of \"{}\" is {}: a new version is derived from a published one.",
                source.ordinal, template.slug, source.status
            ),
        )
        .into());
    }
    let me = editor(&caller);
    let authors = stored::write_authors(&[DraftAuthor {
        account_id: me.account_id,
        username: me.username.clone(),
    }]);
    let drafted = store::derive(
        &state.db,
        &template.slug,
        source.id,
        label.as_deref(),
        &authors,
        &me.username,
        state.clock.now(),
    )
    .await?;
    let Drafted::Made { version_id, .. } = drafted else {
        return Err(rules::has_draft(&template.slug).into());
    };
    let view = version_view(&state, &template, version_id).await?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplateDerived,
            format!("{}/{}", template.slug, view.version.ordinal),
            format!(
                "Checklist template \"{}\": version {} derived as a draft from version {}, workbook sha256 {}, {} items.",
                template.slug, view.version.ordinal, source.ordinal, source.source_sha256, source.item_count
            ),
        ))
        .await;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Four-eyes on a publication or a retirement: not an author, nor an account an author administered
/// within the independence window, nor one that administered an author's. `Ok(true)` when the rule
/// applied.
pub(super) async fn require_another_person(
    state: &AppState,
    slug: &str,
    version: &VersionRow,
    me: &Editor,
    act: &str,
) -> ApiResult<bool> {
    let four_eyes = vectispire_storage::triage::four_eyes(&state.db).await?;
    if !four_eyes.required {
        return Ok(false);
    }
    let authors = version.authors().map_err(|e| corrupt(&e))?;
    if me.wrote(&authors) {
        return Err(rules::written_by_publisher(slug, version.ordinal, &authors, act).into());
    }
    require_independent(
        state,
        &authors
            .iter()
            .map(|a| (a.account_id, a.username.clone()))
            .collect::<Vec<_>>(),
        me.account_id,
        four_eyes,
    )
    .await?;
    Ok(true)
}

/// `ApproverIndependence.requireIndependentOfAuthors`.
pub(super) async fn require_independent(
    state: &AppState,
    authors: &[(i64, String)],
    approver: i64,
    four_eyes: vectispire_domain::triage::FourEyes,
) -> ApiResult<()> {
    let Some(window) = four_eyes.independence_window() else {
        return Ok(());
    };
    let since = state.clock.now() - window;
    if let Some((author, gesture, by_approver)) =
        store::not_independent(&state.db, authors, approver, since).await?
        && let Some(made) = vectispire_domain::account_admin::AccountGesture::from_wire(&gesture)
    {
        let sentence = vectispire_domain::report_plugins::not_independent(
            &author,
            made,
            four_eyes.independence_days,
            by_approver,
        );
        return Err(Conflict::new(Cause::ApproverNotIndependent, sentence)
            .with(Members::Independence {
                gesture,
                window_days: four_eyes.independence_days,
            })
            .into());
    }
    Ok(())
}

/// `POST …/versions/{ordinal}/publish` `{revision}`: from now on, what projects open their checklists on.
pub async fn publish(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
    Body(request): Body<PublishRequest>,
) -> ApiResult<Json<VersionView>> {
    let Some(reviewed) = request.revision else {
        return Err(ApiError::bad_request(
            "State the revision you reviewed — the version's \"revision\": what is published is what somebody has read.",
        ));
    };
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    rules::require_draft(&version, "be published")?;
    rules::require_layout(&version, "publishing it")?;
    rules::require_seen(&template.slug, &version, Some(reviewed), "publishing it")?;
    let me = editor(&caller);
    let four_eyes =
        require_another_person(&state, &template.slug, &version, &me, "published").await?;
    require_renderable(&state, &template, &version, Cause::TemplateUnrenderable).await?;
    if !store::publish(
        &state.db,
        version.id,
        reviewed,
        &me.username,
        state.clock.now(),
    )
    .await?
    {
        return Err(rules::changed_meanwhile(version.ordinal).into());
    }
    let authors = version.authors().map_err(|e| corrupt(&e))?;
    state
        .audit(caller.record(
            AuditOperation::ChecklistTemplatePublished,
            format!("{}/{}", template.slug, version.ordinal),
            format!(
                "Checklist template \"{}\" version {} published, workbook sha256 {}; four-eyes {}.",
                template.slug,
                version.ordinal,
                version.source_sha256,
                if four_eyes {
                    format!(
                        "required, and the publisher is none of its authors ({})",
                        rules::author_names(&authors)
                    )
                } else {
                    "not required".to_owned()
                }
            ),
        ))
        .await;
    Ok(Json(version_view(&state, &template, version.id).await?))
}

/// The trial a publication runs: the cells a sign-off writes must not carry a formula other cells depend
/// on. A version's workbook never changes once imported.
pub(super) async fn require_renderable(
    state: &AppState,
    template: &TemplateRow,
    version: &VersionRow,
    cause: Cause,
) -> ApiResult<()> {
    let Some(layout) = version.read_layout().map_err(|e| corrupt(&e))? else {
        return Ok(());
    };
    let (_, workbook) = workbook_of(state, version).await?;
    let Some(sheet) = workbook.sheet(layout.sheet()) else {
        return Ok(());
    };
    let rows: Vec<u32> = store::items(&state.db, version.id)
        .await?
        .iter()
        .filter_map(|i| u32::try_from(i.sheet_row).ok())
        .collect();
    let cells = written_formulas(sheet, &layout, &rows);
    if cells.is_empty() {
        return Ok(());
    }
    let refused = written_formulas_sentence(&cells);
    let detail = match cause {
        Cause::TemplateUnrenderable => format!(
            "Version {} of \"{}\" cannot be published: no sign-off could fill its workbook in. {refused} A version's workbook never changes once imported: set this draft aside first.",
            version.ordinal, template.slug
        ),
        _ => refused,
    };
    Err(Conflict::new(cause, detail)
        .with(Members::Cells(cells))
        .into())
}

/// `POST …/versions/{ordinal}/retire`: a published version stops being offered — with four-eyes on, not
/// by one of its authors — and a draft is set aside.
pub async fn retire(
    State(state): State<AppState>,
    caller: Caller<SecurityLead>,
    Path((slug, ordinal)): Path<(String, String)>,
) -> ApiResult<Json<VersionView>> {
    let template = require_template(&state, &slug).await?;
    let version = require_version(&state, &template, &ordinal).await?;
    let from = rules::status_of(&version).map_err(|e| corrupt(&e))?;
    if from == TemplateVersionStatus::Retired {
        return Err(Conflict::new(
            Cause::TemplateRetired,
            format!(
                "Version {} of \"{}\" is already retired.",
                version.ordinal, template.slug
            ),
        )
        .into());
    }
    let published = from == TemplateVersionStatus::Published;
    let me = editor(&caller);
    let four_eyes = published
        && require_another_person(&state, &template.slug, &version, &me, "retired").await?;
    if !store::retire(
        &state.db,
        version.id,
        version.revision,
        from,
        &me.username,
        state.clock.now(),
    )
    .await?
    {
        return Err(rules::changed_meanwhile(version.ordinal).into());
    }
    let record = caller.record(
        AuditOperation::ChecklistTemplateRetired,
        format!("{}/{}", template.slug, version.ordinal),
        if published {
            format!(
                "Checklist template \"{}\" version {} retired: no new checklist opens on it; four-eyes {}.",
                template.slug,
                version.ordinal,
                if four_eyes { "required" } else { "not required" }
            )
        } else {
            format!(
                "Checklist template \"{}\" version {}, a draft never published, set aside.",
                template.slug, version.ordinal
            )
        },
    );
    state
        .audit(if published {
            record.signalling(SecurityEventType::ChecklistTemplateChanged)
        } else {
            record
        })
        .await;
    Ok(Json(version_view(&state, &template, version.id).await?))
}
