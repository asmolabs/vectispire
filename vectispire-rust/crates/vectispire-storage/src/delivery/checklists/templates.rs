//! Checklist templates, versions, items, draft editing, publishing, retiring, and approver independence.

use super::{BATCH, at, at_opt};
use crate::{Database, Engine, InTransaction, Result, StorageError, flag, on, within};
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::TemplateVersionStatus;
use vectispire_domain::checklists::items::ChecklistItem;
use vectispire_domain::checklists::views::{ItemRow, TemplateRow, VersionRow};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

// ------------------------------------------------------------------ templates and versions

#[derive(sqlx::FromRow)]
struct TemplateRecord {
    id: i64,
    slug: String,
    name: String,
    created_at: time::OffsetDateTime,
    created_by: String,
}

impl From<TemplateRecord> for TemplateRow {
    fn from(r: TemplateRecord) -> Self {
        Self {
            id: r.id,
            slug: r.slug,
            name: r.name,
            created_at: at(r.created_at),
            created_by: r.created_by,
        }
    }
}

const TEMPLATE: &str = "select id, slug, name, created_at, created_by from t_checklist_template";

/// Every template, by slug.
pub async fn templates(db: &Database) -> Result<Vec<TemplateRow>> {
    let rows: Vec<TemplateRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{TEMPLATE} order by slug")))
            .fetch_all(pool)
            .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn template(db: &Database, slug: &str) -> Result<Option<TemplateRow>> {
    let row: Option<TemplateRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{TEMPLATE} where slug = ?")))
            .bind(slug)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

pub async fn template_by_id(db: &Database, id: i64) -> Result<Option<TemplateRow>> {
    let row: Option<TemplateRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{TEMPLATE} where id = ?")))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

#[derive(sqlx::FromRow)]
struct VersionRecord {
    id: i64,
    template_id: i64,
    ordinal: i64,
    label: Option<String>,
    status: String,
    revision: i64,
    source_sha256: String,
    source_size: i64,
    layout: Option<String>,
    offers_not_applicable: i64,
    item_pairs: Option<String>,
    previous_version_id: Option<i64>,
    derived_from_version_id: Option<i64>,
    draft_authors: String,
    imported_at: time::OffsetDateTime,
    imported_by: String,
    published_at: Option<time::OffsetDateTime>,
    published_by: Option<String>,
    retired_at: Option<time::OffsetDateTime>,
    retired_by: Option<String>,
    item_count: i64,
}

impl From<VersionRecord> for VersionRow {
    fn from(r: VersionRecord) -> Self {
        Self {
            id: r.id,
            template_id: r.template_id,
            ordinal: r.ordinal,
            label: r.label,
            status: Lenient::read(r.status),
            revision: r.revision,
            source_sha256: r.source_sha256,
            source_size: r.source_size,
            layout: r.layout,
            offers_not_applicable: flag(r.offers_not_applicable),
            item_pairs: r.item_pairs,
            previous_version_id: r.previous_version_id,
            derived_from_version_id: r.derived_from_version_id,
            draft_authors: r.draft_authors,
            imported_at: at(r.imported_at),
            imported_by: r.imported_by,
            published_at: at_opt(r.published_at),
            published_by: r.published_by,
            retired_at: at_opt(r.retired_at),
            retired_by: r.retired_by,
            item_count: r.item_count,
        }
    }
}

fn version_select(engine: Engine) -> String {
    format!(
        "select v.id, v.template_id, {ordinal} as ordinal, v.label, v.status, {revision} as revision, v.source_sha256,
                v.source_size, v.layout, {na} as offers_not_applicable, v.item_pairs, v.previous_version_id,
                v.derived_from_version_id, v.draft_authors, v.imported_at, v.imported_by, v.published_at, v.published_by,
                v.retired_at, v.retired_by,
                {count} as item_count
           from t_checklist_template_version v",
        ordinal = engine.as_bigint("v.ordinal"),
        revision = engine.as_bigint("v.revision"),
        na = engine.flag("v.offers_not_applicable"),
        count = engine.as_bigint("(select count(*) from t_checklist_item i where i.version_id = v.id)"),
    )
}

/// A template's versions, by number — what a summary names another version by.
pub async fn versions(db: &Database, template_id: i64) -> Result<Vec<VersionRow>> {
    let rows: Vec<VersionRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where v.template_id = ? order by v.ordinal",
            version_select(engine)
        )))
        .bind(template_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn version(db: &Database, template_id: i64, ordinal: i64) -> Result<Option<VersionRow>> {
    let row: Option<VersionRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where v.template_id = ? and v.ordinal = ?",
            version_select(engine)
        )))
        .bind(template_id)
        .bind(ordinal)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// Every published version of every template, by template then number — what a checklist may be opened on,
/// in one statement rather than one per template.
pub async fn published_versions(db: &Database) -> Result<Vec<VersionRow>> {
    let rows: Vec<VersionRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where v.status = ? order by v.template_id, v.ordinal",
            version_select(engine)
        )))
        .bind(TemplateVersionStatus::Published.wire_name())
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// These versions, by id, with their templates — what a page of revisions names its versions by, in one
/// statement per thousand of each rather than two per revision.
pub async fn versions_with_templates(
    db: &Database,
    ids: &[i64],
) -> Result<BTreeMap<i64, (VersionRow, TemplateRow)>> {
    let mut versions: Vec<VersionRow> = Vec::new();
    for batch in ids.chunks(BATCH) {
        let list = crate::marks(batch.len());
        let rows: Vec<VersionRecord> = on!(db, |pool, engine| {
            let text = format!("{} where v.id in ({list})", version_select(engine));
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, VersionRecord>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        versions.extend(rows.into_iter().map(VersionRow::from));
    }
    let mut template_ids: Vec<i64> = versions.iter().map(|v| v.template_id).collect();
    template_ids.sort_unstable();
    template_ids.dedup();
    let mut templates: BTreeMap<i64, TemplateRow> = BTreeMap::new();
    for batch in template_ids.chunks(BATCH) {
        let list = crate::marks(batch.len());
        let rows: Vec<TemplateRecord> = on!(db, |pool, engine| {
            let text = format!("{TEMPLATE} where id in ({list})");
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, TemplateRecord>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        templates.extend(rows.into_iter().map(|r| {
            let row = TemplateRow::from(r);
            (row.id, row)
        }));
    }
    Ok(versions
        .into_iter()
        .filter_map(|v| {
            templates
                .get(&v.template_id)
                .cloned()
                .map(|t| (v.id, (v, t)))
        })
        .collect())
}

pub async fn version_by_id(db: &Database, id: i64) -> Result<Option<VersionRow>> {
    let row: Option<VersionRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{} where v.id = ?", version_select(engine))))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

/// The workbook a version was imported from — read only where it is parsed.
pub async fn source(db: &Database, version_id: i64) -> Result<Option<Vec<u8>>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_scalar(
            &engine.sql("select source_bytes from t_checklist_template_version where id = ?"),
        )
        .bind(version_id)
        .fetch_optional(pool)
        .await?
    }))
}

#[derive(sqlx::FromRow)]
struct ItemRecord {
    id: i64,
    version_id: i64,
    item_key: String,
    item_position: i64,
    domain: String,
    objective: String,
    control: String,
    contact: String,
    kpi: String,
    content_digest: String,
    sheet_row: i64,
    evidence_kind: String,
    evidence_validity_months: Option<i64>,
    bound_rule: Option<String>,
}

impl From<ItemRecord> for ItemRow {
    fn from(r: ItemRecord) -> Self {
        Self {
            id: r.id,
            version_id: r.version_id,
            item_key: r.item_key,
            position: r.item_position,
            domain: r.domain,
            objective: r.objective,
            control: r.control,
            contact: r.contact,
            kpi: r.kpi,
            content_digest: r.content_digest,
            sheet_row: r.sheet_row,
            evidence_kind: r.evidence_kind,
            evidence_validity_months: r.evidence_validity_months,
            bound_rule: r.bound_rule,
        }
    }
}

fn item_select(engine: Engine) -> String {
    format!(
        "select id, version_id, item_key, {position} as item_position, domain, objective, control, contact, kpi,
                content_digest, {row} as sheet_row, evidence_kind, {validity} as evidence_validity_months, bound_rule
           from t_checklist_item",
        position = engine.as_bigint("item_position"),
        row = engine.as_bigint("sheet_row"),
        validity = engine.as_bigint("evidence_validity_months"),
    )
}

/// A version's items, in the sheet's order.
pub async fn items(db: &Database, version_id: i64) -> Result<Vec<ItemRow>> {
    let rows: Vec<ItemRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where version_id = ? order by item_position, id",
            item_select(engine)
        )))
        .bind(version_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn item(db: &Database, id: i64) -> Result<Option<ItemRow>> {
    let row: Option<ItemRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{} where id = ?", item_select(engine))))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

/// A workbook imported as a new draft.
#[derive(Debug)]
pub struct NewImport<'a> {
    pub slug: &'a str,
    /// Names the template when the slug is new; unused otherwise.
    pub name: Option<&'a str>,
    pub label: Option<&'a str>,
    pub bytes: &'a [u8],
    pub sha256: &'a str,
    pub authors: &'a str,
    pub by: &'a str,
    pub now: Instant,
}

/// What an import or a derivation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drafted {
    /// The new draft's id, and whether the template was created with it.
    Made { version_id: i64, created: bool },
    /// The template already has a draft: one at a time.
    HasDraft,
    /// An install only: the newest published version is no longer the one the installed lines were
    /// worked out against. Nothing written.
    Moved,
}

/// What an install writes with the draft itself: the layout its items were read by, and those items,
/// each already carrying its proof and its rule.
#[derive(Debug)]
pub struct Installed<'a> {
    pub layout: &'a str,
    pub offers_not_applicable: bool,
    pub items: &'a [ChecklistItem],
    /// The newest published version the caller read, `None` when the template had none — a line of it
    /// lends its proof and rule to the line of the same key. Compared under the template's lock: a
    /// version published in between would have lent other ones.
    pub follows: Option<i64>,
}

const INSERT_TEMPLATE: &str =
    "insert into t_checklist_template (slug, name, created_at, created_by) values (?, ?, ?, ?)";

const INSERT_VERSION: &str = "insert into t_checklist_template_version
    (template_id, ordinal, label, status, revision, source_sha256, source_size, source_bytes, layout,
     offers_not_applicable, item_pairs, previous_version_id, derived_from_version_id, draft_authors,
     imported_at, imported_by)
    values (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, null, ?, ?, ?, ?, ?)";

/// The template's row, locked; `None` when there is no such template.
async fn lock_template(tx: &mut InTransaction<'_, '_>, slug: &str) -> Result<Option<i64>> {
    Ok(within!(tx, |conn, engine| {
        sqlx::query_scalar(
            &engine.sql("select id from t_checklist_template where slug = ? for update"),
        )
        .bind(slug)
        .fetch_optional(&mut *conn)
        .await?
    }))
}

async fn has_draft(tx: &mut InTransaction<'_, '_>, template_id: i64) -> Result<bool> {
    let count: i64 = within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_checklist_template_version where template_id = ? and status = ?",
            engine.as_bigint("count(*)")
        )))
        .bind(template_id)
        .bind(TemplateVersionStatus::Draft.wire_name())
        .fetch_one(&mut *conn)
        .await?
    });
    Ok(count > 0)
}

/// The next number, and the newest published version — what a new draft follows.
async fn next_and_previous(
    tx: &mut InTransaction<'_, '_>,
    template_id: i64,
) -> Result<(i64, Option<i64>)> {
    let last: i64 = within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_checklist_template_version where template_id = ?",
            engine.as_bigint("coalesce(max(ordinal), 0)")
        )))
        .bind(template_id)
        .fetch_one(&mut *conn)
        .await?
    });
    let previous: Option<i64> = within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql(
            "select id from t_checklist_template_version where template_id = ? and published_at is not null
              order by ordinal desc limit 1",
        ))
        .bind(template_id)
        .fetch_optional(&mut *conn)
        .await?
    });
    Ok((last + 1, previous))
}

/// Imports a workbook as the template's next version, a draft — the template created when the slug is
/// new. Decided under the template's row lock.
pub async fn import(db: &Database, new: &NewImport<'_>) -> Result<Drafted> {
    drafted(db, new, None).await
}

/// [`import`], with the draft's layout and items written in the same transaction: the draft exists
/// whole or not at all. A package is one gesture, and a failure between its writes would otherwise
/// leave a draft with no line, which blocks the template until somebody sets it aside.
pub async fn install(
    db: &Database,
    new: &NewImport<'_>,
    installed: &Installed<'_>,
) -> Result<Drafted> {
    drafted(db, new, Some(installed)).await
}

async fn drafted(
    db: &Database,
    new: &NewImport<'_>,
    installed: Option<&Installed<'_>>,
) -> Result<Drafted> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let outcome = import_once(db, new, installed).await;
        match outcome {
            // Two imports creating one template at once: the slug's key refuses the second; read as
            // the draft the first made when the committed rows say so.
            Err(StorageError::Database(ref error))
                if error
                    .as_database_error()
                    .is_some_and(sqlx::error::DatabaseError::is_unique_violation) =>
            {
                return match template(db, new.slug).await? {
                    Some(_) => Ok(Drafted::HasDraft),
                    None => outcome,
                };
            }
            // MySQL: both took the gap lock on the absent slug (`for update`), then both inserted — one is
            // chosen as the deadlock's victim, rolled back whole. Decided again: the template now exists,
            // and its row lock orders the two.
            Err(StorageError::Database(ref error))
                if attempt < 3 && crate::is_lock_failure(error) => {}
            other => return other,
        }
    }
}

async fn import_once(
    db: &Database,
    new: &NewImport<'_>,
    installed: Option<&Installed<'_>>,
) -> Result<Drafted> {
    transaction!(db, |tx| {
        let (template_id, created) = match lock_template(tx, new.slug).await? {
            Some(id) => (id, false),
            None => {
                let id = crate::insert_returning_id!(in tx, INSERT_TEMPLATE, |q| q
                    .bind(new.slug)
                    .bind(new.name.unwrap_or(new.slug))
                    .bind(new.now.offset_date_time())
                    .bind(new.by))?;
                (id, true)
            }
        };
        if has_draft(tx, template_id).await? {
            (false, Drafted::HasDraft)
        } else {
            let (ordinal, previous) = next_and_previous(tx, template_id).await?;
            if installed.is_some_and(|i| i.follows != previous) {
                // Rolled back: a template created just above for this install goes with it.
                (false, Drafted::Moved)
            } else {
                let version_id = crate::insert_returning_id!(in tx, INSERT_VERSION, |q| q
                    .bind(template_id)
                    .bind(ordinal)
                    .bind(new.label)
                    .bind(TemplateVersionStatus::Draft.wire_name())
                    .bind(new.sha256)
                    .bind(i64::try_from(new.bytes.len()).unwrap_or(i64::MAX))
                    .bind(new.bytes)
                    .bind(installed.map(|i| i.layout))
                    .bind(installed.is_some_and(|i| i.offers_not_applicable))
                    .bind(previous)
                    .bind(None::<i64>)
                    .bind(new.authors)
                    .bind(new.now.offset_date_time())
                    .bind(new.by))?;
                if let Some(installed) = installed {
                    insert_items(tx, version_id, installed.items).await?;
                }
                (
                    true,
                    Drafted::Made {
                        version_id,
                        created,
                    },
                )
            }
        }
    })
}

/// Derives a new draft from a published version: the same workbook, layout and items.
pub async fn derive(
    db: &Database,
    slug: &str,
    source_id: i64,
    label: Option<&str>,
    authors: &str,
    by: &str,
    now: Instant,
) -> Result<Drafted> {
    transaction!(db, |tx| {
        let Some(template_id) = lock_template(tx, slug).await? else {
            return Ok(Drafted::HasDraft);
        };
        if has_draft(tx, template_id).await? {
            (false, Drafted::HasDraft)
        } else {
            let (ordinal, _) = next_and_previous(tx, template_id).await?;
            const DERIVE: &str = "insert into t_checklist_template_version
                (template_id, ordinal, label, status, revision, source_sha256, source_size, source_bytes, layout,
                 offers_not_applicable, item_pairs, previous_version_id, derived_from_version_id, draft_authors,
                 imported_at, imported_by)
                select template_id, ?, ?, ?, 1, source_sha256, source_size, source_bytes, layout,
                       offers_not_applicable, null, id, id, ?, ?, ?
                  from t_checklist_template_version where id = ?";
            let version_id = crate::insert_returning_id!(in tx, DERIVE, |q| q
                .bind(ordinal)
                .bind(label)
                .bind(TemplateVersionStatus::Draft.wire_name())
                .bind(authors)
                .bind(now.offset_date_time())
                .bind(by)
                .bind(source_id))?;
            within!(tx, |conn, engine| {
                sqlx::query(&engine.sql(
                    "insert into t_checklist_item (version_id, item_key, item_position, domain, objective, control,
                         contact, kpi, content_digest, sheet_row, evidence_kind, evidence_validity_months, bound_rule)
                     select ?, item_key, item_position, domain, objective, control, contact, kpi, content_digest,
                            sheet_row, evidence_kind, evidence_validity_months, bound_rule
                       from t_checklist_item where version_id = ? order by item_position",
                ))
                .bind(version_id)
                .bind(source_id)
                .execute(&mut *conn)
                .await?
                .rows_affected()
            });
            (
                true,
                Drafted::Made {
                    version_id,
                    created: false,
                },
            )
        }
    })
}

/// A draft's columns an edit writes.
#[derive(Debug)]
pub struct DraftEdit<'a> {
    pub layout: Option<&'a str>,
    pub offers_not_applicable: bool,
    pub pairs: Option<&'a str>,
    pub authors: &'a str,
}

/// What an edit does to the draft's items.
#[derive(Debug)]
pub enum ItemsEdit<'a> {
    /// Every item read again by a layout (or re-keyed by pairs): the old rows deleted.
    Replace(&'a [ChecklistItem]),
    /// Some lines' requirement or rule, with their new digest.
    Update(&'a [LineEdit]),
}

/// One line's new requirement or rule.
#[derive(Debug, Clone)]
pub struct LineEdit {
    pub item_id: i64,
    pub evidence_kind: String,
    pub evidence_validity_months: Option<i64>,
    pub bound_rule: Option<String>,
    pub content_digest: String,
}

async fn insert_items(
    tx: &mut InTransaction<'_, '_>,
    version_id: i64,
    items: &[ChecklistItem],
) -> Result<()> {
    for item in items {
        within!(tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "insert into t_checklist_item (version_id, item_key, item_position, domain, objective, control,
                     contact, kpi, content_digest, sheet_row, evidence_kind, evidence_validity_months, bound_rule)
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ))
            .bind(version_id)
            .bind(item.key.as_str())
            .bind(i64::from(item.position))
            .bind(&item.domain)
            .bind(&item.objective)
            .bind(&item.control)
            .bind(&item.contact)
            .bind(&item.kpi)
            .bind(item.content_digest())
            .bind(i64::from(item.row))
            .bind(item.evidence.kind().wire_name())
            .bind(item.evidence.validity_months())
            .bind(item.bound_rule.as_deref())
            .execute(&mut *conn)
            .await?
            .rows_affected()
        });
    }
    Ok(())
}

/// Changes a draft if it is still at the revision its writer read: `false` when somebody else changed
/// it first (nothing written).
pub async fn edit_draft(
    db: &Database,
    version_id: i64,
    seen_revision: i64,
    edit: &DraftEdit<'_>,
    items: ItemsEdit<'_>,
) -> Result<bool> {
    transaction!(db, |tx| {
        let updated = within!(tx, |conn, engine| {
            sqlx::query(&engine.sql(
                "update t_checklist_template_version
                    set revision = revision + 1, layout = ?, offers_not_applicable = ?, item_pairs = ?, draft_authors = ?
                  where id = ? and status = ? and revision = ?",
            ))
            .bind(edit.layout)
            .bind(edit.offers_not_applicable)
            .bind(edit.pairs)
            .bind(edit.authors)
            .bind(version_id)
            .bind(TemplateVersionStatus::Draft.wire_name())
            .bind(seen_revision)
            .execute(&mut *conn)
            .await?
            .rows_affected()
        });
        if updated == 1 {
            match items {
                ItemsEdit::Replace(read) => {
                    within!(tx, |conn, engine| {
                        sqlx::query(
                            &engine.sql("delete from t_checklist_item where version_id = ?"),
                        )
                        .bind(version_id)
                        .execute(&mut *conn)
                        .await?
                        .rows_affected()
                    });
                    insert_items(tx, version_id, read).await?;
                }
                ItemsEdit::Update(lines) => {
                    for line in lines {
                        within!(tx, |conn, engine| {
                            sqlx::query(&engine.sql(
                                "update t_checklist_item set evidence_kind = ?, evidence_validity_months = ?,
                                        bound_rule = ?, content_digest = ?
                                  where id = ? and version_id = ?",
                            ))
                            .bind(&line.evidence_kind)
                            .bind(line.evidence_validity_months)
                            .bind(line.bound_rule.as_deref())
                            .bind(&line.content_digest)
                            .bind(line.item_id)
                            .bind(version_id)
                            .execute(&mut *conn)
                            .await?
                            .rows_affected()
                        });
                    }
                }
            }
        }
        (updated == 1, updated == 1)
    })
}

/// Publishes a draft at the revision the publisher reviewed; `false` when it moved since.
pub async fn publish(
    db: &Database,
    version_id: i64,
    revision: i64,
    by: &str,
    now: Instant,
) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist_template_version set status = ?, revision = revision + 1, published_at = ?, published_by = ?
              where id = ? and status = ? and revision = ?",
        ))
        .bind(TemplateVersionStatus::Published.wire_name())
        .bind(now.offset_date_time())
        .bind(by)
        .bind(version_id)
        .bind(TemplateVersionStatus::Draft.wire_name())
        .bind(revision)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// Retires a published version, or sets a draft aside; `false` when it moved since it was read.
pub async fn retire(
    db: &Database,
    version_id: i64,
    revision: i64,
    from: TemplateVersionStatus,
    by: &str,
    now: Instant,
) -> Result<bool> {
    let updated = on!(db, |pool, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist_template_version set status = ?, revision = revision + 1, retired_at = ?, retired_by = ?
              where id = ? and status = ? and revision = ?",
        ))
        .bind(TemplateVersionStatus::Retired.wire_name())
        .bind(now.offset_date_time())
        .bind(by)
        .bind(version_id)
        .bind(from.wire_name())
        .bind(revision)
        .execute(pool)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

// ------------------------------------------------------------------ approver independence

/// The approver independence rule over a list of authors: the first author who administered the
/// approver's account — or whose account the approver administered — since `since`, with the gesture and
/// which way round (`true`: the approver administered the author).
pub async fn not_independent(
    db: &Database,
    authors: &[(i64, String)],
    approver: i64,
    since: Instant,
) -> Result<Option<(String, String, bool)>> {
    for (author, name) in authors {
        if *author == approver {
            continue;
        }
        for (account, administrator, by_approver) in
            [(approver, *author, false), (*author, approver, true)]
        {
            let gestures: Vec<String> = on!(db, |pool, engine| {
                sqlx::query_scalar(&engine.sql(
                    "select gesture from t_account_administration
                      where account_id = ? and administrator_id = ? and occurred_at >= ?
                      order by occurred_at desc, id desc",
                ))
                .bind(account)
                .bind(administrator)
                .bind(since.offset_date_time())
                .fetch_all(pool)
                .await?
            });
            if let Some(gesture) = gestures
                .into_iter()
                .find(|g| vectispire_domain::account_admin::AccountGesture::from_wire(g).is_some())
            {
                return Ok(Some((name.clone(), gesture, by_approver)));
            }
        }
    }
    Ok(None)
}
