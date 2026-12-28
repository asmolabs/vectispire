//! Organisation-wide checklist templates and their versions — what `routes::checklist_templates` calls.
//!
//! **A handler extracts, calls one function here, and maps its outcome.** Everything between — reading
//! workbooks, confirming layouts, pairing items, binding rules, checking four-eyes and renderability,
//! auditing — lives here behind [`Context`] and [`Actor`].

use super::{Context, Failure, require_independent, require_renderable, workbook_of};
use crate::auth::Actor;
use std::collections::BTreeMap;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::TemplateVersionStatus;
use vectispire_domain::checklists::items::{
    ChecklistItem, EvidenceRequirement, ItemKey, read_items,
};
use vectispire_domain::checklists::layout::{HeaderCell, HeaderField, Layout, Proposal};
use vectispire_domain::checklists::package::Package;
use vectispire_domain::checklists::pairing::{Change, ManualPair, pair};
use vectispire_domain::checklists::rule::Rule;
use vectispire_domain::checklists::stored::{self, DraftAuthor};
use vectispire_domain::checklists::template::{self as rules, Editor, Slug};
use vectispire_domain::checklists::views::TemplateViewExt;
use vectispire_domain::checklists::views::VersionSummaryExt;
use vectispire_domain::checklists::views::{
    HeaderCellForm, ItemPair, ItemRow, ItemView, LayoutForm, PairingChange, Preview, PreviewCell,
    ProposedLayout, TemplateRow, TemplateView, VersionRow, VersionSummary, VersionView,
};
use vectispire_domain::checklists::workbook::Workbook;
use vectispire_domain::checklists::{Cause, Conflict, Invalid, Refusal};
use vectispire_domain::paging::ListWindow;
use vectispire_domain::siem::SecurityEventType;
use vectispire_storage::checklists::{
    self as store, DraftEdit, Drafted, Installed, ItemsEdit, LineEdit, NewImport,
};

fn editor(actor: &Actor) -> Editor {
    Editor {
        account_id: actor.id,
        username: actor.username.clone(),
    }
}

/// A stored row this version cannot read: a defect, answered 500 with its cause in the log.
fn corrupt(refused: &Invalid) -> Failure {
    Failure::defect(refused)
}

async fn require_template(ctx: &Context<'_>, slug: &str) -> Result<TemplateRow, Failure> {
    store::template(ctx.db, vectispire_kernel::text::java_strip(slug))
        .await?
        .ok_or_else(|| Failure::not_found(rules::no_template(slug)))
}

async fn require_version(
    ctx: &Context<'_>,
    template: &TemplateRow,
    ordinal: i64,
) -> Result<VersionRow, Failure> {
    store::version(ctx.db, template.id, ordinal)
        .await?
        .ok_or_else(|| Failure::not_found(rules::no_version(&template.slug, ordinal)))
}

async fn version_view(
    ctx: &Context<'_>,
    template: &TemplateRow,
    version_id: i64,
) -> Result<VersionView, Failure> {
    let versions = store::versions(ctx.db, template.id).await?;
    let ordinals: BTreeMap<i64, i64> = versions.iter().map(|v| (v.id, v.ordinal)).collect();
    let version = versions
        .iter()
        .find(|v| v.id == version_id)
        .ok_or_else(|| Failure::defect(format!("Template version {version_id} is gone.")))?;
    let items = store::items(ctx.db, version_id).await?;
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

/// Items as the domain reads them.
fn domain_items(rows: &[ItemRow]) -> Result<Vec<ChecklistItem>, Failure> {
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
fn as_read(items: Vec<ChecklistItem>, pairs: &[ManualPair]) -> Vec<ChecklistItem> {
    let keys = read_keys(pairs);
    items
        .into_iter()
        .map(|item| match keys.get(&item.key) {
            Some(read) => item.with_key(read.clone()),
            None => item,
        })
        .collect()
}

fn header_forms(header: &BTreeMap<HeaderField, HeaderCell>) -> BTreeMap<String, HeaderCellForm> {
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

fn change_view(change: Change, read_keys: &BTreeMap<ItemKey, ItemKey>) -> PairingChange {
    let side = |item: &ChecklistItem| {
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

/// The items a layout has just read, each asking for the proof and measured by the rule its line
/// already had: the draft's own when read before, else the previous version's line under the same key.
fn keeping_evidence(
    read: Vec<ChecklistItem>,
    previous: &[ChecklistItem],
    draft: &[ChecklistItem],
) -> Vec<ChecklistItem> {
    let mut set: BTreeMap<ItemKey, (EvidenceRequirement, Option<String>)> = BTreeMap::new();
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

fn draft_authors(version: &VersionRow) -> Result<Vec<DraftAuthor>, Failure> {
    version.authors().map_err(|e| corrupt(&e))
}

fn no_item(slug: &str, ordinal: i64, key: &str) -> Failure {
    Failure::invalid(format!(
        "Version {ordinal} of \"{slug}\" has no item \"{}\"; a line is named by its key as the version shows it.",
        vectispire_domain::checklists::text::clip(key, 60)
    ))
}

/// Four-eyes on a publication or a retirement: not an author, nor an account an author administered
/// within the independence window, nor one that administered an author's. `Ok(true)` when the rule
/// applied.
async fn require_another_person(
    ctx: &Context<'_>,
    slug: &str,
    version: &VersionRow,
    me: &Editor,
    act: &str,
) -> Result<bool, Failure> {
    let four_eyes = vectispire_storage::triage::four_eyes(ctx.db).await?;
    if !four_eyes.required {
        return Ok(false);
    }
    let authors = version.authors().map_err(|e| corrupt(&e))?;
    if me.wrote(&authors) {
        return Err(rules::written_by_publisher(slug, version.ordinal, &authors, act).into());
    }
    require_independent(
        ctx,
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

// ------------------------------------------------------------------ reads

/// Every template by slug, with its versions; all or one page.
pub(crate) async fn list(
    ctx: &Context<'_>,
    window: Option<ListWindow>,
) -> Result<Vec<TemplateView>, Failure> {
    let every = store::templates(ctx.db).await?;
    let page = match window {
        Some(window) => window.cut(&every),
        None => every,
    };
    let db = ctx.db.clone();
    let results = crate::join_bounded(page, 8, |template| {
        let db = db.clone();
        async move {
            let versions = store::versions(&db, template.id).await?;
            Ok::<_, Failure>(TemplateView::of(&template, &versions))
        }
    })
    .await
    .map_err(Failure::defect)?;
    results.into_iter().collect()
}

/// One template by slug, with its versions.
pub(crate) async fn get_one(ctx: &Context<'_>, slug: &str) -> Result<TemplateView, Failure> {
    let template = require_template(ctx, slug).await?;
    let versions = store::versions(ctx.db, template.id).await?;
    Ok(TemplateView::of(&template, &versions))
}

/// One version of a template.
pub(crate) async fn version(
    ctx: &Context<'_>,
    slug: &str,
    ordinal: i64,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    version_view(ctx, &template, version.id).await
}

/// The proposal from the workbook's structure, the confirmed layout, a sheet's cells, and each
/// item's pairing with the previous version.
pub(crate) async fn preview(
    ctx: &Context<'_>,
    slug: &str,
    ordinal: i64,
    sheet: Option<&str>,
) -> Result<Preview, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    let (_, workbook) = workbook_of(ctx, &version).await?;
    let proposal = Proposal::of(&workbook);
    let layout = version.read_layout().map_err(|e| corrupt(&e))?;
    let shown = match sheet.map(vectispire_kernel::text::java_strip) {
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
        return Err(Failure::invalid(format!(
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
            Some(id) => domain_items(&store::items(ctx.db, id).await?)?,
            None => Vec::new(),
        };
        let mine = as_read(
            domain_items(&store::items(ctx.db, version.id).await?)?,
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
    let versions = store::versions(ctx.db, template.id).await?;
    let ordinals: BTreeMap<i64, i64> = versions.iter().map(|v| (v.id, v.ordinal)).collect();
    Ok(Preview {
        template_slug: template.slug,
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
    })
}

// ------------------------------------------------------------------ writes

/// Import an `.xlsx` workbook as a template's next draft version (creating the template on a new slug).
pub(crate) async fn import(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &Slug,
    name: Option<&str>,
    label: Option<&str>,
    body: Vec<u8>,
) -> Result<VersionView, Failure> {
    let body_len = body.len();
    // Read before any transaction opens: parsing is the costly part and needs no row.
    let body_for_read = body.clone();
    let workbook = tokio::task::spawn_blocking(move || {
        Workbook::read(&body_for_read, rules::WORKBOOK_LIMIT as u64)
    })
    .await
    .map_err(Failure::defect)?
    .map_err(Refusal::from)?;
    let me = editor(actor);
    let authors = stored::write_authors(&[DraftAuthor {
        account_id: me.account_id,
        username: me.username.clone(),
    }]);
    let now = ctx.now();
    let drafted = store::import(
        ctx.db,
        &NewImport {
            slug: slug.as_str(),
            name,
            label,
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
        return Err(Refusal::from(rules::has_draft(slug.as_str())).into());
    };
    let template = require_template(ctx, slug.as_str()).await?;
    let view = version_view(ctx, &template, version_id).await?;
    let ordinal = view.version.ordinal;
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateImported,
        format!("{}/{ordinal}", slug.as_str()),
        imported(slug.as_str(), ordinal, created, body_len, &workbook.sha256),
    ))
    .await;
    Ok(view)
}

/// Install a checklist package: its workbook as the template's next draft, its layout confirmed, its
/// evidence requirements set and its rules bound — the four gestures a person makes on the template
/// screen, each audited as its own, written in **one transaction**.
///
/// The draft exists whole or not at all. Written as four edits, a failure after the first left a
/// draft with no line, and a template takes one draft at a time: the package could not be installed
/// again until somebody set that draft aside. So the lines are worked out here, before any write —
/// read by the package's layout, each given the proof and the rule the package names for it — and
/// handed to the store with the workbook.
///
/// A line the package says nothing about keeps what the previous published version's line of the same
/// key had, as it does when a person confirms a layout. That version is read before the transaction;
/// the store compares it under the template's lock and writes nothing if one was published meanwhile.
pub(crate) async fn install(
    ctx: &Context<'_>,
    actor: &Actor,
    package: Package,
) -> Result<VersionView, Failure> {
    let for_read = package.workbook.clone();
    let workbook = tokio::task::spawn_blocking(move || {
        Workbook::read(&for_read, rules::WORKBOOK_LIMIT as u64)
    })
    .await
    .map_err(Failure::defect)?
    .map_err(Refusal::from)?;
    let read = read_items(&workbook, &package.layout).map_err(Refusal::from)?;
    package.require_lines(&read).map_err(Refusal::from)?;
    let Package {
        slug,
        name,
        label,
        workbook: body,
        layout,
        evidence,
        rules: bound,
    } = package;

    let follows = match store::template(ctx.db, slug.as_str()).await? {
        Some(template) => store::versions(ctx.db, template.id)
            .await?
            .into_iter()
            .filter(|version| version.published_at.is_some())
            .max_by_key(|version| version.ordinal)
            .map(|version| version.id),
        None => None,
    };
    let previous = match follows {
        Some(id) => domain_items(&store::items(ctx.db, id).await?)?,
        None => Vec::new(),
    };
    let mut lines = keeping_evidence(read, &previous, &[]);
    let mut proofs = Vec::new();
    for (key, requirement) in &evidence {
        // `require_lines` found every key: a line missing here is one this function lost.
        if let Some(line) = lines.iter_mut().find(|line| line.key.as_str() == key) {
            line.evidence = *requirement;
            proofs.push(line_described(line, &requirement.described()));
        }
    }
    let mut measured = Vec::new();
    for (key, rule) in &bound {
        if let Some(line) = lines.iter_mut().find(|line| line.key.as_str() == key) {
            line.bound_rule = Some(rule.canonical());
            measured.push(line_described(line, &rule.described()));
        }
    }

    let me = editor(actor);
    let authors = stored::write_authors(&[DraftAuthor {
        account_id: me.account_id,
        username: me.username.clone(),
    }]);
    let layout_json = stored::write_layout(&layout);
    let drafted = store::install(
        ctx.db,
        &NewImport {
            slug: slug.as_str(),
            name: name.as_deref(),
            label: label.as_deref(),
            bytes: &body,
            sha256: &workbook.sha256,
            authors: &authors,
            by: &me.username,
            now: ctx.now(),
        },
        &Installed {
            layout: &layout_json,
            offers_not_applicable: layout.offers_not_applicable(),
            items: &lines,
            follows,
        },
    )
    .await?;
    let (version_id, created) = match drafted {
        Drafted::Made {
            version_id,
            created,
        } => (version_id, created),
        Drafted::HasDraft => return Err(Refusal::from(rules::has_draft(slug.as_str())).into()),
        Drafted::Moved => {
            return Err(Refusal::from(rules::published_meanwhile(slug.as_str())).into());
        }
    };

    let template = require_template(ctx, slug.as_str()).await?;
    let view = version_view(ctx, &template, version_id).await?;
    let ordinal = view.version.ordinal;
    let entity = format!("{}/{ordinal}", slug.as_str());
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateImported,
        entity.clone(),
        imported(
            slug.as_str(),
            ordinal,
            created,
            body.len(),
            &workbook.sha256,
        ),
    ))
    .await;
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateLayoutConfirmed,
        entity.clone(),
        rules::layout_confirmed(slug.as_str(), ordinal, &layout, lines.len()),
    ))
    .await;
    if !proofs.is_empty() {
        ctx.record(actor.record(
            AuditOperation::ChecklistTemplateEvidenceSet,
            entity.clone(),
            evidence_set(slug.as_str(), ordinal, &proofs),
        ))
        .await;
    }
    if !measured.is_empty() {
        ctx.record(actor.record(
            AuditOperation::ChecklistTemplateRulesBound,
            entity,
            rules_set(slug.as_str(), ordinal, &measured),
        ))
        .await;
    }
    Ok(view)
}

// The audit sentences of the four gestures, said once: a package records the same ones a person's
// edits do, and whoever reads the trail must not have to tell the two apart by their wording.

fn imported(slug: &str, ordinal: i64, created: bool, size: usize, sha256: &str) -> String {
    let lead = if created {
        format!("Checklist template \"{slug}\" created; its ")
    } else {
        format!("Checklist template \"{slug}\": ")
    };
    format!(
        "{lead}version {ordinal} imported as a draft from a workbook of {size} bytes, sha256 {sha256}."
    )
}

fn line_described(line: &ChecklistItem, what: &str) -> String {
    format!("line {} (row {}) {what}", line.position, line.row)
}

fn evidence_set(slug: &str, ordinal: i64, described: &[String]) -> String {
    format!(
        "Checklist template \"{slug}\" version {ordinal}: evidence requirement set on {}{}.",
        rules::line_count(described.len()),
        rules::lines_described(described)
    )
}

fn rules_set(slug: &str, ordinal: i64, described: &[String]) -> String {
    format!(
        "Checklist template \"{slug}\" version {ordinal}: rules set on {}{}.",
        rules::line_count(described.len()),
        rules::lines_described(described)
    )
}

/// Confirm a draft's layout and answer words, and read its items by it.
pub(crate) async fn confirm_layout(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
    seen_revision: Option<i64>,
    layout: Layout,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    rules::require_draft(&version, "have its layout confirmed").map_err(Refusal::from)?;
    rules::require_seen(
        &template.slug,
        &version,
        seen_revision,
        "confirming its layout",
    )?;
    let (_, workbook) = workbook_of(ctx, &version).await?;
    let read = read_items(&workbook, &layout).map_err(Refusal::from)?;
    let count = read.len();
    let previous = match version.previous_version_id {
        Some(id) => domain_items(&store::items(ctx.db, id).await?)?,
        None => Vec::new(),
    };
    let pairs = stored::read_pairs(version.item_pairs.as_deref()).map_err(|e| corrupt(&e))?;
    let draft = as_read(
        domain_items(&store::items(ctx.db, version.id).await?)?,
        &pairs,
    );
    let lines = keeping_evidence(read, &previous, &draft);
    let me = editor(actor);
    let authors = stored::write_authors(&me.joining(draft_authors(&version)?));
    let layout_json = stored::write_layout(&layout);
    let written = store::edit_draft(
        ctx.db,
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
        return Err(Refusal::from(rules::changed_meanwhile(version.ordinal)).into());
    }
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateLayoutConfirmed,
        format!("{}/{}", template.slug, version.ordinal),
        rules::layout_confirmed(&template.slug, version.ordinal, &layout, count),
    ))
    .await;
    version_view(ctx, &template, version.id).await
}

/// Pair added items with removed ones from the previous version so project answers follow them.
pub(crate) async fn pair_items(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
    seen_revision: Option<i64>,
    pairs: Vec<ManualPair>,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    rules::require_draft(&version, "have its items paired").map_err(Refusal::from)?;
    rules::require_seen(&template.slug, &version, seen_revision, "pairing its items")?;
    rules::require_layout(&version, "pairing its items").map_err(Refusal::from)?;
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
    let previous = domain_items(&store::items(ctx.db, previous_id).await?)?;
    let old_pairs = stored::read_pairs(version.item_pairs.as_deref()).map_err(|e| corrupt(&e))?;
    let mine = as_read(
        domain_items(&store::items(ctx.db, version.id).await?)?,
        &old_pairs,
    );
    let pairing = pair(&previous, &mine, &pairs)?;
    let me = editor(actor);
    let authors = stored::write_authors(&me.joining(draft_authors(&version)?));
    let pairs_json = stored::write_pairs(&pairs);
    let written = store::edit_draft(
        ctx.db,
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
        return Err(Refusal::from(rules::changed_meanwhile(version.ordinal)).into());
    }
    let previous_ordinal = store::version_by_id(ctx.db, previous_id)
        .await?
        .map_or(0, |v| v.ordinal);
    ctx.record(actor.record(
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
    version_view(ctx, &template, version.id).await
}

/// Set evidence requirements and validity windows on a draft's listed lines.
pub(crate) async fn set_evidence(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
    seen_revision: Option<i64>,
    wanted: Vec<(String, EvidenceRequirement)>,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    rules::require_draft(&version, "have its evidence requirements set").map_err(Refusal::from)?;
    rules::require_seen(
        &template.slug,
        &version,
        seen_revision,
        "setting its evidence requirements",
    )?;
    rules::require_layout(&version, "setting its evidence requirements").map_err(Refusal::from)?;
    let rows = store::items(ctx.db, version.id).await?;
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
    let me = editor(actor);
    let authors = stored::write_authors(&me.joining(draft_authors(&version)?));
    let written = store::edit_draft(
        ctx.db,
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
        return Err(Refusal::from(rules::changed_meanwhile(version.ordinal)).into());
    }
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateEvidenceSet,
        format!("{}/{}", template.slug, version.ordinal),
        evidence_set(&template.slug, version.ordinal, &described),
    ))
    .await;
    version_view(ctx, &template, version.id).await
}

/// Bind or unbind measurement rules on a draft's listed lines.
pub(crate) async fn bind_rules(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
    seen_revision: Option<i64>,
    wanted: Vec<(String, Option<Rule>)>,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    rules::require_draft(&version, "have its rules bound").map_err(Refusal::from)?;
    rules::require_seen(&template.slug, &version, seen_revision, "binding its rules")?;
    rules::require_layout(&version, "binding its rules").map_err(Refusal::from)?;
    let rows = store::items(ctx.db, version.id).await?;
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
    let me = editor(actor);
    let authors = stored::write_authors(&me.joining(draft_authors(&version)?));
    let written = store::edit_draft(
        ctx.db,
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
        return Err(Refusal::from(rules::changed_meanwhile(version.ordinal)).into());
    }
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateRulesBound,
        format!("{}/{}", template.slug, version.ordinal),
        rules_set(&template.slug, version.ordinal, &described),
    ))
    .await;
    version_view(ctx, &template, version.id).await
}

/// Derive a new draft from a published version, without a new file.
pub(crate) async fn derive(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
    label: Option<&str>,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let source = require_version(ctx, &template, ordinal).await?;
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
    let me = editor(actor);
    let authors = stored::write_authors(&[DraftAuthor {
        account_id: me.account_id,
        username: me.username.clone(),
    }]);
    let drafted = store::derive(
        ctx.db,
        &template.slug,
        source.id,
        label,
        &authors,
        &me.username,
        ctx.now(),
    )
    .await?;
    let Drafted::Made { version_id, .. } = drafted else {
        return Err(Refusal::from(rules::has_draft(&template.slug)).into());
    };
    let view = version_view(ctx, &template, version_id).await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistTemplateDerived,
        format!("{}/{}", template.slug, view.version.ordinal),
        format!(
            "Checklist template \"{}\": version {} derived as a draft from version {}, workbook sha256 {}, {} items.",
            template.slug,
            view.version.ordinal,
            source.ordinal,
            source.source_sha256,
            source.item_count
        ),
    ))
    .await;
    Ok(view)
}

/// Publish a draft version so projects can open their checklists on it.
pub(crate) async fn publish(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
    reviewed_revision: i64,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
    rules::require_draft(&version, "be published").map_err(Refusal::from)?;
    rules::require_layout(&version, "publishing it").map_err(Refusal::from)?;
    rules::require_seen(
        &template.slug,
        &version,
        Some(reviewed_revision),
        "publishing it",
    )?;
    let me = editor(actor);
    let four_eyes = require_another_person(ctx, &template.slug, &version, &me, "published").await?;
    require_renderable(ctx, &template, &version, Cause::TemplateUnrenderable).await?;
    if !store::publish(
        ctx.db,
        version.id,
        reviewed_revision,
        &me.username,
        ctx.now(),
    )
    .await?
    {
        return Err(Refusal::from(rules::changed_meanwhile(version.ordinal)).into());
    }
    let authors = version.authors().map_err(|e| corrupt(&e))?;
    ctx.record(actor.record(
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
    version_view(ctx, &template, version.id).await
}

/// Retire a published version or set aside a draft.
pub(crate) async fn retire(
    ctx: &Context<'_>,
    actor: &Actor,
    slug: &str,
    ordinal: i64,
) -> Result<VersionView, Failure> {
    let template = require_template(ctx, slug).await?;
    let version = require_version(ctx, &template, ordinal).await?;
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
    let me = editor(actor);
    let four_eyes =
        published && require_another_person(ctx, &template.slug, &version, &me, "retired").await?;
    if !store::retire(
        ctx.db,
        version.id,
        version.revision,
        from,
        &me.username,
        ctx.now(),
    )
    .await?
    {
        return Err(Refusal::from(rules::changed_meanwhile(version.ordinal)).into());
    }
    let record = actor.record(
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
    ctx.record(if published {
        record.signalling(SecurityEventType::ChecklistTemplateChanged)
    } else {
        record
    })
    .await;
    version_view(ctx, &template, version.id).await
}
