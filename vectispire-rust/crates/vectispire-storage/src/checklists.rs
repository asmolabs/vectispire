//! The checklists' tables (decision 0032): templates, their versions and items, a project's checklists,
//! their answers, evidence, files and measurements — Java's schema read in place (V51–V56, V91).
//!
//! **Every change to a version or a revision is a conditional statement** on the revision or edition its
//! writer read (`… where id = ? and revision = ? and status = ?`), whose row count says whether another
//! write came first: two edits never interleave and a publication never overtakes an edit. A new draft
//! is decided under the template's row lock, so two imports of one template cannot both make one; two
//! revisions opened at once meet at the project's keys (`uq_checklist_revision`, `uq_checklist_open_slot`)
//! and the loser is answered as stale.
//!
//! **Answers are never rewritten**: answering inserts a row. Evidence is withdrawn, never deleted.

use crate::{Database, Engine, InTransaction, Result, StorageError, flag, on, within};
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::{
    AnswerAuthor, ChecklistStatus, MeasurementPurpose, ProofKind, TemplateVersionStatus,
};
use vectispire_domain::checklists::items::ChecklistItem;
use vectispire_domain::checklists::revision::{CarriedAnswer, CarriedProof};
use vectispire_domain::checklists::views::{
    AnswerRow, ChecklistRow, EvidenceRow, ItemRow, TemplateRow, VersionRow,
};
use vectispire_domain::paging::ListWindow;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// Ids bound per statement: every engine stops binding somewhere.
const BATCH: usize = 1_000;

fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// An `insert` answering the new row's id on either engine.
macro_rules! inserted {
    ($conn:ident, $engine:ident, $sql:expr, |$q:ident| $binds:expr) => {{
        match $engine {
            Engine::MySql => {
                let $q = sqlx::query($sql);
                $binds.execute(&mut *$conn).await?;
                sqlx::query_scalar::<_, i64>("select cast(last_insert_id() as signed)")
                    .fetch_one(&mut *$conn)
                    .await?
            }
            Engine::Postgres => {
                let text = format!("{} returning id", $engine.sql($sql));
                let $q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(text));
                $binds.fetch_one(&mut *$conn).await?
            }
        }
    }};
}

/// A transaction around `body`, committed when it answers `Ok(Ok(_))` or `Ok(true)`-like values the
/// caller decides on: the body returns `Result<(bool, T)>`, `true` to commit.
macro_rules! transaction {
    ($db:expr, |$tx:ident| $body:expr) => {
        on!($db, |pool, _engine| {
            let mut transaction = pool.begin().await?;
            let (commit, value) = {
                let mut tx: InTransaction<'_, '_> = (&mut transaction).into();
                let $tx = &mut tx;
                $body
            };
            if commit {
                transaction.commit().await?;
            }
            Ok(value)
        })
    };
}

fn at(value: time::OffsetDateTime) -> Instant {
    Instant::from(value)
}

fn at_opt(value: Option<time::OffsetDateTime>) -> Option<Instant> {
    value.map(Instant::from)
}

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
        let list = placeholders(batch.len());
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
        let list = placeholders(batch.len());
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

/// Who writes: the account, and the name it writes under.
#[derive(Debug, Clone, Copy)]
pub struct Person<'a> {
    pub id: i64,
    pub name: &'a str,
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
    let mut attempt = 0;
    loop {
        attempt += 1;
        let outcome = import_once(db, new).await;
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

async fn import_once(db: &Database, new: &NewImport<'_>) -> Result<Drafted> {
    transaction!(db, |tx| {
        let (template_id, created) = match lock_template(tx, new.slug).await? {
            Some(id) => (id, false),
            None => {
                let id = within!(tx, |conn, engine| inserted!(
                    conn,
                    engine,
                    INSERT_TEMPLATE,
                    |q| q
                        .bind(new.slug)
                        .bind(new.name.unwrap_or(new.slug))
                        .bind(new.now.offset_date_time())
                        .bind(new.by)
                ));
                (id, true)
            }
        };
        if has_draft(tx, template_id).await? {
            (false, Drafted::HasDraft)
        } else {
            let (ordinal, previous) = next_and_previous(tx, template_id).await?;
            let version_id = within!(tx, |conn, engine| inserted!(
                conn,
                engine,
                INSERT_VERSION,
                |q| q
                    .bind(template_id)
                    .bind(ordinal)
                    .bind(new.label)
                    .bind(TemplateVersionStatus::Draft.wire_name())
                    .bind(new.sha256)
                    .bind(i64::try_from(new.bytes.len()).unwrap_or(i64::MAX))
                    .bind(new.bytes)
                    .bind(None::<String>)
                    .bind(false)
                    .bind(previous)
                    .bind(None::<i64>)
                    .bind(new.authors)
                    .bind(new.now.offset_date_time())
                    .bind(new.by)
            ));
            (
                true,
                Drafted::Made {
                    version_id,
                    created,
                },
            )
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
            let version_id = within!(tx, |conn, engine| inserted!(conn, engine, DERIVE, |q| q
                .bind(ordinal)
                .bind(label)
                .bind(TemplateVersionStatus::Draft.wire_name())
                .bind(authors)
                .bind(now.offset_date_time())
                .bind(by)
                .bind(source_id)));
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

// ------------------------------------------------------------------ a project's checklists

#[derive(sqlx::FromRow)]
struct ChecklistRecord {
    id: i64,
    project_id: i64,
    template_version_id: i64,
    revision: i64,
    status: String,
    edition: i64,
    author_id: i64,
    author: String,
    opened_at: time::OffsetDateTime,
    opened_by: String,
    supersedes_id: Option<i64>,
    submitted_at: Option<time::OffsetDateTime>,
    submitted_by: Option<String>,
    submitted_by_id: Option<i64>,
    returned_at: Option<time::OffsetDateTime>,
    returned_by: Option<String>,
    return_reason: Option<String>,
    signed_off_at: Option<time::OffsetDateTime>,
    signed_off_by: Option<String>,
    signed_off_by_id: Option<i64>,
    sign_off_four_eyes: Option<i64>,
    superseded_at: Option<time::OffsetDateTime>,
    superseded_by: Option<String>,
}

impl From<ChecklistRecord> for ChecklistRow {
    fn from(r: ChecklistRecord) -> Self {
        Self {
            id: r.id,
            project_id: r.project_id,
            template_version_id: r.template_version_id,
            revision: r.revision,
            status: Lenient::read(r.status),
            edition: r.edition,
            author_id: r.author_id,
            author: r.author,
            opened_at: at(r.opened_at),
            opened_by: r.opened_by,
            supersedes_id: r.supersedes_id,
            submitted_at: at_opt(r.submitted_at),
            submitted_by: r.submitted_by,
            submitted_by_id: r.submitted_by_id,
            returned_at: at_opt(r.returned_at),
            returned_by: r.returned_by,
            return_reason: r.return_reason,
            signed_off_at: at_opt(r.signed_off_at),
            signed_off_by: r.signed_off_by,
            signed_off_by_id: r.signed_off_by_id,
            sign_off_four_eyes: r.sign_off_four_eyes.map(flag),
            superseded_at: at_opt(r.superseded_at),
            superseded_by: r.superseded_by,
        }
    }
}

fn checklist_select(engine: Engine) -> String {
    format!(
        "select id, project_id, template_version_id, {revision} as revision, status, {edition} as edition, author_id,
                author, opened_at, opened_by, supersedes_id, submitted_at, submitted_by, submitted_by_id, returned_at,
                returned_by, return_reason, signed_off_at, signed_off_by, signed_off_by_id,
                {four_eyes} as sign_off_four_eyes, superseded_at, superseded_by
           from t_checklist",
        revision = engine.as_bigint("revision"),
        edition = engine.as_bigint("edition"),
        four_eyes = engine.flag("sign_off_four_eyes"),
    )
}

/// A project's revisions, newest first.
pub async fn checklists(db: &Database, project_id: i64) -> Result<Vec<ChecklistRow>> {
    let rows: Vec<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? order by revision desc",
            checklist_select(engine)
        )))
        .bind(project_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// The project's newest revision — one row read, not its whole history.
pub async fn latest(db: &Database, project_id: i64) -> Result<Option<ChecklistRow>> {
    Ok(checklists_page(db, project_id, Some(ListWindow::FIRST))
        .await?
        .into_iter()
        .next())
}

/// The project's newest revision on one template (decision 0051 §2: a project holds one open revision per
/// template, and opening, moving and reopening follow only that template's history).
pub async fn latest_of_template(
    db: &Database,
    project_id: i64,
    template_id: i64,
) -> Result<Option<ChecklistRow>> {
    let row: Option<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? and template_id = ? order by revision desc limit 1",
            checklist_select(engine)
        )))
        .bind(project_id)
        .bind(template_id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

/// The templates a project has revisions on, by id, oldest first by their first revision.
pub async fn templates_of_project(db: &Database, project_id: i64) -> Result<Vec<i64>> {
    let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select template_id, {} as first from t_checklist where project_id = ? group by template_id order by first",
            engine.as_bigint("min(revision)")
        )))
        .bind(project_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(|(t, _)| t).collect())
}

/// The template a revision is on — its column, written at opening (decision 0051 §2).
pub async fn template_of_checklist(db: &Database, checklist_id: i64) -> Result<Option<i64>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select template_id from t_checklist where id = ?"))
            .bind(checklist_id)
            .fetch_optional(pool)
            .await?
    }))
}

/// The revision an answer row belongs to.
pub async fn checklist_of_answer(db: &Database, answer_id: i64) -> Result<Option<i64>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select checklist_id from t_checklist_answer where id = ?"))
            .bind(answer_id)
            .fetch_optional(pool)
            .await?
    }))
}

/// A page of a project's revisions, newest first — the whole history without a window. The page is cut by
/// the statement: a project's history is read a page at a time, whatever its length.
pub async fn checklists_page(
    db: &Database,
    project_id: i64,
    window: Option<ListWindow>,
) -> Result<Vec<ChecklistRow>> {
    let Some(window) = window else {
        return checklists(db, project_id).await;
    };
    let rows: Vec<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? order by revision desc limit ? offset ?",
            checklist_select(engine)
        )))
        .bind(project_id)
        .bind(i64::from(window.limit()))
        .bind(i64::from(window.offset()))
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// The revision number of each of these checklists, by id — what a page names the revisions it superseded
/// by, read in one statement per thousand.
pub async fn revision_numbers(db: &Database, ids: &[i64]) -> Result<BTreeMap<i64, i64>> {
    let mut numbers = BTreeMap::new();
    for batch in ids.chunks(BATCH) {
        let list = placeholders(batch.len());
        let rows: Vec<(i64, i64)> = on!(db, |pool, engine| {
            let text = format!(
                "select id, {} from t_checklist where id in ({list})",
                engine.as_bigint("revision")
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, (i64, i64)>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        numbers.extend(rows);
    }
    Ok(numbers)
}

pub async fn revision(
    db: &Database,
    project_id: i64,
    revision: i64,
) -> Result<Option<ChecklistRow>> {
    let row: Option<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where project_id = ? and revision = ?",
            checklist_select(engine)
        )))
        .bind(project_id)
        .bind(revision)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(Into::into))
}

pub async fn checklist(db: &Database, id: i64) -> Result<Option<ChecklistRow>> {
    let row: Option<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!("{} where id = ?", checklist_select(engine))))
            .bind(id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row.map(Into::into))
}

#[derive(sqlx::FromRow)]
struct AnswerRecord {
    id: i64,
    checklist_id: i64,
    item_id: i64,
    answer_value: String,
    answer_comment: Option<String>,
    answered_by: String,
    answered_by_id: Option<i64>,
    answered_by_kind: String,
    answered_at: time::OffsetDateTime,
    measurement_id: Option<i64>,
    suggestion_id: Option<i64>,
    carried_from_id: Option<i64>,
    carried_by: Option<String>,
    carried_by_id: Option<i64>,
    carried_at: Option<time::OffsetDateTime>,
    needs_confirmation: i64,
    withdrawn: i64,
    edition: i64,
}

impl From<AnswerRecord> for AnswerRow {
    fn from(r: AnswerRecord) -> Self {
        Self {
            id: r.id,
            checklist_id: r.checklist_id,
            item_id: r.item_id,
            value: Lenient::read(r.answer_value),
            comment: r.answer_comment,
            answered_by: r.answered_by,
            answered_by_id: r.answered_by_id,
            answered_by_kind: Lenient::read(r.answered_by_kind),
            answered_at: at(r.answered_at),
            measurement_id: r.measurement_id,
            suggestion_id: r.suggestion_id,
            carried_from_id: r.carried_from_id,
            carried_by: r.carried_by,
            carried_by_id: r.carried_by_id,
            carried_at: at_opt(r.carried_at),
            needs_confirmation: flag(r.needs_confirmation),
            withdrawn: flag(r.withdrawn),
            edition: r.edition,
        }
    }
}

/// Every answer row of a revision, oldest first.
pub async fn answers(db: &Database, checklist_id: i64) -> Result<Vec<AnswerRow>> {
    let rows: Vec<AnswerRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select id, checklist_id, item_id, answer_value, answer_comment, answered_by, answered_by_id,
                    answered_by_kind, answered_at, measurement_id, suggestion_id, carried_from_id, carried_by, carried_by_id, carried_at,
                    {confirm} as needs_confirmation, {withdrawn} as withdrawn, {edition} as edition
               from t_checklist_answer where checklist_id = ? order by id",
            confirm = engine.flag("needs_confirmation"),
            withdrawn = engine.flag("withdrawn"),
            edition = engine.as_bigint("edition"),
        )))
        .bind(checklist_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

#[derive(sqlx::FromRow)]
struct EvidenceRecord {
    id: i64,
    checklist_id: i64,
    item_id: i64,
    kind: String,
    link: Option<String>,
    file_id: Option<i64>,
    file_name: Option<String>,
    media_type: Option<String>,
    file_size: Option<i64>,
    file_sha256: Option<String>,
    performed_on: time::OffsetDateTime,
    valid_until: Option<time::OffsetDateTime>,
    added_by: String,
    added_by_id: i64,
    added_at: time::OffsetDateTime,
    carried_from_id: Option<i64>,
    carried_by_id: Option<i64>,
    edition: i64,
    withdrawn_by: Option<String>,
    withdrawn_by_id: Option<i64>,
    withdrawn_at: Option<time::OffsetDateTime>,
    withdrawn_edition: Option<i64>,
}

impl From<EvidenceRecord> for EvidenceRow {
    fn from(r: EvidenceRecord) -> Self {
        Self {
            id: r.id,
            checklist_id: r.checklist_id,
            item_id: r.item_id,
            kind: r.kind,
            link: r.link,
            file_id: r.file_id,
            file_name: r.file_name,
            media_type: r.media_type,
            file_size: r.file_size,
            file_sha256: r.file_sha256,
            performed_on: at(r.performed_on),
            valid_until: at_opt(r.valid_until),
            added_by: r.added_by,
            added_by_id: r.added_by_id,
            added_at: at(r.added_at),
            carried_from_id: r.carried_from_id,
            carried_by_id: r.carried_by_id,
            edition: r.edition,
            withdrawn_by: r.withdrawn_by,
            withdrawn_by_id: r.withdrawn_by_id,
            withdrawn_at: at_opt(r.withdrawn_at),
            withdrawn_edition: r.withdrawn_edition,
        }
    }
}

fn evidence_select(engine: Engine) -> String {
    format!(
        "select id, checklist_id, item_id, kind, link, file_id, file_name, media_type, file_size, file_sha256,
                performed_on, valid_until, added_by, added_by_id, added_at, carried_from_id, carried_by_id,
                {edition} as edition, withdrawn_by, withdrawn_by_id, withdrawn_at, {withdrawn} as withdrawn_edition
           from t_checklist_evidence",
        edition = engine.as_bigint("edition"),
        withdrawn = engine.as_bigint("withdrawn_edition"),
    )
}

/// Every proof of a revision, oldest first, withdrawn ones included.
pub async fn evidence(db: &Database, checklist_id: i64) -> Result<Vec<EvidenceRow>> {
    let rows: Vec<EvidenceRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where checklist_id = ? order by id",
            evidence_select(engine)
        )))
        .bind(checklist_id)
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}

/// A proof's file: its digest and bytes.
pub async fn file(db: &Database, file_id: i64) -> Result<Option<(String, Vec<u8>)>> {
    let row: Option<(String, Vec<u8>)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select sha256, content from t_checklist_file where id = ?"))
            .bind(file_id)
            .fetch_optional(pool)
            .await?
    });
    Ok(row)
}

/// A revision to open.
#[derive(Debug)]
pub struct Opening<'a> {
    pub project_id: i64,
    /// The version's template: the open slot is the project's *and the template's* (decision 0051 §2).
    pub template_id: i64,
    pub version_id: i64,
    pub revision: i64,
    /// The revision it follows, superseded when open, at the edition read.
    pub previous: Option<(&'a ChecklistRow, bool)>,
    pub opener: Person<'a>,
    pub answers: &'a [CarriedAnswer],
    pub proofs: &'a [CarriedProof],
    pub now: Instant,
}

/// What opening a revision did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    Revision(i64),
    /// The revision it follows changed meanwhile, or somebody else took the number or the open slot.
    Stale,
}

/// Opens a revision in one transaction: the previous one superseded if it was open, the new row, and
/// what it carries.
pub async fn open(db: &Database, opening: &Opening<'_>) -> Result<Opened> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match open_once(db, opening).await {
            Err(StorageError::Database(error))
                if error
                    .as_database_error()
                    .is_some_and(sqlx::error::DatabaseError::is_unique_violation) =>
            {
                return Ok(Opened::Stale);
            }
            // A deadlock's victim wrote nothing: decided again, it meets the other's keys or opens.
            Err(StorageError::Database(error)) if attempt < 3 && crate::is_lock_failure(&error) => {
            }
            other => return other,
        }
    }
}

async fn open_once(db: &Database, o: &Opening<'_>) -> Result<Opened> {
    transaction!(db, |tx| {
        let mut stale = false;
        if let Some((previous, true)) = o.previous {
            let updated = within!(tx, |conn, engine| {
                sqlx::query(&engine.sql(
                    "update t_checklist set status = ?, edition = edition + 1, open_slot = null, superseded_at = ?,
                            superseded_by = ?
                      where id = ? and edition = ? and status in (?, ?)",
                ))
                .bind(ChecklistStatus::Superseded.wire_name())
                .bind(o.now.offset_date_time())
                .bind(o.opener.name)
                .bind(previous.id)
                .bind(previous.edition)
                .bind(ChecklistStatus::Draft.wire_name())
                .bind(ChecklistStatus::Submitted.wire_name())
                .execute(&mut *conn)
                .await?
                .rows_affected()
            });
            stale = updated != 1;
        }
        if stale {
            (false, Opened::Stale)
        } else {
            const OPEN: &str = "insert into t_checklist (project_id, template_version_id, revision, status, edition,
                    open_slot, author_id, author, opened_at, opened_by, supersedes_id, template_id)
                values (?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?)";
            let id = within!(tx, |conn, engine| inserted!(conn, engine, OPEN, |q| q
                .bind(o.project_id)
                .bind(o.version_id)
                .bind(o.revision)
                .bind(ChecklistStatus::Draft.wire_name())
                .bind(o.opener.id)
                .bind(o.opener.name)
                .bind(o.now.offset_date_time())
                .bind(o.opener.name)
                .bind(o.previous.map(|(p, _)| p.id))
                .bind(o.template_id)));
            for carried in o.answers {
                let a = &carried.source;
                within!(tx, |conn, engine| {
                    sqlx::query(&engine.sql(
                        "insert into t_checklist_answer (checklist_id, item_id, answer_value, answer_comment, answered_by,
                             answered_by_id, answered_by_kind, answered_at, carried_from_id, carried_by, carried_by_id,
                             carried_at, needs_confirmation, withdrawn, edition, suggestion_id)
                         values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    ))
                    .bind(id)
                    .bind(carried.item_id)
                    // As stored, byte for byte — a spelling this version does not know included.
                    .bind(a.value.as_str())
                    .bind(a.comment.as_deref())
                    .bind(&a.answered_by)
                    .bind(a.answered_by_id)
                    .bind(a.answered_by_kind.as_str())
                    .bind(a.answered_at.offset_date_time())
                    .bind(a.id)
                    .bind(o.opener.name)
                    .bind(o.opener.id)
                    .bind(o.now.offset_date_time())
                    .bind(carried.needs_confirmation)
                    .bind(false)
                    // A carried answer still rests on the suggestion its person accepted: the document names it.
                    .bind(a.suggestion_id)
                    .execute(&mut *conn)
                    .await?
                .rows_affected()
                });
            }
            for carried in o.proofs {
                let p = &carried.source;
                let performed = vectispire_domain::checklists::answers::day_of(p.performed_on);
                let until = vectispire_domain::checklists::answers::valid_until(
                    performed,
                    carried.validity_months,
                )
                .map(vectispire_domain::checklists::answers::start_of);
                within!(tx, |conn, engine| {
                    sqlx::query(&engine.sql(
                        "insert into t_checklist_evidence (checklist_id, item_id, kind, link, file_id, file_name, media_type,
                             file_size, file_sha256, performed_on, valid_until, added_by, added_by_id, added_at,
                             carried_from_id, carried_by_id, edition)
                         values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                    ))
                    .bind(id)
                    .bind(carried.item_id)
                    .bind(&p.kind)
                    .bind(p.link.as_deref())
                    .bind(p.file_id)
                    .bind(p.file_name.as_deref())
                    .bind(p.media_type.as_deref())
                    .bind(p.file_size)
                    .bind(p.file_sha256.as_deref())
                    .bind(p.performed_on.offset_date_time())
                    .bind(until.map(Instant::offset_date_time))
                    .bind(&p.added_by)
                    .bind(p.added_by_id)
                    .bind(p.added_at.offset_date_time())
                    .bind(p.id)
                    .bind(o.opener.id)
                    .execute(&mut *conn)
                    .await?
                .rows_affected()
                });
            }
            (true, Opened::Revision(id))
        }
    })
}

/// An answer a person gives, or confirms (`confirmed_from`: the carried answer it confirms).
#[derive(Debug)]
pub struct NewAnswer<'a> {
    pub item_id: i64,
    pub value: &'static str,
    pub comment: Option<String>,
    pub by: Person<'a>,
    pub confirmed_from: Option<i64>,
    pub measurement: Option<&'a NewMeasurement>,
    /// The model's suggestion the person accepted or edited (decision 0051 §3) — the answer stays theirs.
    pub suggestion: Option<i64>,
}

/// A proof attached to a line.
#[derive(Debug)]
pub struct NewProof<'a> {
    pub item_id: i64,
    pub kind: ProofKind,
    pub link: Option<String>,
    pub file: Option<ProofFile<'a>>,
    pub performed_on: Instant,
    pub valid_until: Option<Instant>,
    pub by: Person<'a>,
}

/// An uploaded proof: its name, its declared media type — stored and shown, never used to serve it —
/// its bytes and their digest.
#[derive(Debug)]
pub struct ProofFile<'a> {
    pub name: String,
    pub media_type: String,
    pub bytes: &'a [u8],
    pub sha256: String,
}

/// One write on one line of a draft.
#[derive(Debug)]
pub enum LineWrite<'a> {
    Answer(NewAnswer<'a>),
    Proof(NewProof<'a>),
    Withdrawal { evidence_id: i64, by: Person<'a> },
}

/// What a line's write did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Done,
    /// Another write came first: nothing written.
    Moved,
    /// The proof was withdrawn by somebody else meanwhile.
    AlreadyWithdrawn,
}

/// A measurement to store — the rule applied, what it found, and the answer it was reconciled with.
#[derive(Debug, Clone)]
pub struct NewMeasurement {
    pub item_id: i64,
    pub purpose: MeasurementPurpose,
    pub rule_kind: String,
    pub rule_digest: String,
    pub bound_rule: String,
    pub outcome: String,
    pub reason: Option<String>,
    pub as_of: Option<Instant>,
    pub computed_by: String,
    pub answer_id: Option<i64>,
    pub answer_value: Option<String>,
    pub reconciliation: String,
    pub evidence_digest: String,
    pub evidence: String,
}

async fn store_measurement(
    tx: &mut InTransaction<'_, '_>,
    checklist_id: i64,
    m: &NewMeasurement,
    now: Instant,
) -> Result<i64> {
    const INSERT: &str = "insert into t_checklist_measurement (checklist_id, item_id, purpose, rule_kind, rule_digest,
            bound_rule, outcome, reason, as_of, computed_at, computed_by, answer_id, answer_value, reconciliation,
            evidence_digest, evidence)
        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    Ok(within!(tx, |conn, engine| inserted!(
        conn,
        engine,
        INSERT,
        |q| q
            .bind(checklist_id)
            .bind(m.item_id)
            .bind(m.purpose.wire_name())
            .bind(&m.rule_kind)
            .bind(&m.rule_digest)
            .bind(&m.bound_rule)
            .bind(&m.outcome)
            .bind(m.reason.as_deref())
            .bind(m.as_of.map(Instant::offset_date_time))
            .bind(now.offset_date_time())
            .bind(&m.computed_by)
            .bind(m.answer_id)
            .bind(m.answer_value.as_deref())
            .bind(&m.reconciliation)
            .bind(&m.evidence_digest)
            .bind(&m.evidence)
    )))
}

async fn touch_draft(
    tx: &mut InTransaction<'_, '_>,
    checklist_id: i64,
    edition: i64,
) -> Result<bool> {
    let updated = within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "update t_checklist set edition = edition + 1 where id = ? and edition = ? and status = ?",
        ))
        .bind(checklist_id)
        .bind(edition)
        .bind(ChecklistStatus::Draft.wire_name())
        .execute(&mut *conn)
        .await?
        .rows_affected()
    });
    Ok(updated == 1)
}

/// One write on a line of a draft, behind the conditional statement on the edition this request read:
/// the write is recorded at the edition after it.
pub async fn write_line(
    db: &Database,
    checklist: &ChecklistRow,
    write: &LineWrite<'_>,
    now: Instant,
) -> Result<Written> {
    let edition = checklist.edition + 1;
    transaction!(db, |tx| {
        if !touch_draft(tx, checklist.id, checklist.edition).await? {
            (false, Written::Moved)
        } else {
            match write {
                LineWrite::Answer(answer) => {
                    let measurement = match answer.measurement {
                        Some(m) => Some(store_measurement(tx, checklist.id, m, now).await?),
                        None => None,
                    };
                    insert_answer(tx, checklist.id, answer, measurement, edition, now).await?;
                    (true, Written::Done)
                }
                LineWrite::Proof(proof) => {
                    insert_proof(tx, checklist, proof, edition, now).await?;
                    (true, Written::Done)
                }
                LineWrite::Withdrawal { evidence_id, by } => {
                    let updated = within!(tx, |conn, engine| {
                        sqlx::query(&engine.sql(
                            "update t_checklist_evidence set withdrawn_at = ?, withdrawn_by = ?, withdrawn_by_id = ?,
                                    withdrawn_edition = ?
                              where id = ? and checklist_id = ? and withdrawn_at is null",
                        ))
                        .bind(now.offset_date_time())
                        .bind(by.name)
                        .bind(by.id)
                        .bind(edition)
                        .bind(*evidence_id)
                        .bind(checklist.id)
                        .execute(&mut *conn)
                        .await?
                        .rows_affected()
                    });
                    if updated == 1 {
                        (true, Written::Done)
                    } else {
                        (false, Written::AlreadyWithdrawn)
                    }
                }
            }
        }
    })
}

async fn insert_answer(
    tx: &mut InTransaction<'_, '_>,
    checklist_id: i64,
    answer: &NewAnswer<'_>,
    measurement: Option<i64>,
    edition: i64,
    now: Instant,
) -> Result<i64> {
    const INSERT: &str = "insert into t_checklist_answer (checklist_id, item_id, answer_value, answer_comment,
            answered_by, answered_by_id, answered_by_kind, answered_at, measurement_id, carried_from_id,
            needs_confirmation, withdrawn, edition, suggestion_id)
        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    Ok(within!(tx, |conn, engine| inserted!(
        conn,
        engine,
        INSERT,
        |q| q
            .bind(checklist_id)
            .bind(answer.item_id)
            .bind(answer.value)
            .bind(answer.comment.as_deref())
            .bind(answer.by.name)
            .bind(answer.by.id)
            .bind(AnswerAuthor::Person.wire_name())
            .bind(now.offset_date_time())
            .bind(measurement)
            .bind(answer.confirmed_from)
            .bind(false)
            .bind(false)
            .bind(edition)
            .bind(answer.suggestion)
    )))
}

async fn insert_proof(
    tx: &mut InTransaction<'_, '_>,
    checklist: &ChecklistRow,
    proof: &NewProof<'_>,
    edition: i64,
    now: Instant,
) -> Result<()> {
    let file_id = match &proof.file {
        Some(file) => {
            const FILE: &str = "insert into t_checklist_file (project_id, sha256, size_bytes, content) values (?, ?, ?, ?)";
            Some(within!(tx, |conn, engine| inserted!(
                conn,
                engine,
                FILE,
                |q| q
                    .bind(checklist.project_id)
                    .bind(&file.sha256)
                    .bind(i64::try_from(file.bytes.len()).unwrap_or(i64::MAX))
                    .bind(file.bytes)
            )))
        }
        None => None,
    };
    let file = proof.file.as_ref();
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "insert into t_checklist_evidence (checklist_id, item_id, kind, link, file_id, file_name, media_type,
                 file_size, file_sha256, performed_on, valid_until, added_by, added_by_id, added_at, edition)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(checklist.id)
        .bind(proof.item_id)
        .bind(proof.kind.wire_name())
        .bind(proof.link.as_deref())
        .bind(file_id)
        .bind(file.map(|f| f.name.as_str()))
        .bind(file.map(|f| f.media_type.as_str()))
        .bind(file.map(|f| i64::try_from(f.bytes.len()).unwrap_or(i64::MAX)))
        .bind(file.map(|f| f.sha256.as_str()))
        .bind(proof.performed_on.offset_date_time())
        .bind(proof.valid_until.map(Instant::offset_date_time))
        .bind(proof.by.name)
        .bind(proof.by.id)
        .bind(now.offset_date_time())
        .bind(edition)
        .execute(&mut *conn)
        .await?
                .rows_affected()
    });
    Ok(())
}

/// A transition of a revision.
#[derive(Debug)]
pub enum Transition<'a> {
    Submit {
        by: Person<'a>,
    },
    Return {
        by: &'a str,
        reason: &'a str,
    },
    /// Signed off, with the document rendered and signed for it: stored in the same transaction, so that the
    /// sign-off and its document commit or roll back together.
    SignOff {
        by: Person<'a>,
        four_eyes: bool,
        document: &'a NewDocument<'a>,
    },
}

/// A signed-off revision's package, as `t_checklist_document` keeps it.
#[derive(Debug)]
pub struct NewDocument<'a> {
    pub project_id: i64,
    pub content: &'a [u8],
    pub sha256: &'a str,
    pub workbook_sha256: &'a str,
    pub workbook_signature: &'a str,
    pub statement_sha256: &'a str,
    pub statement_signature: &'a str,
    pub signing_key_id: &'a str,
    pub product_version: Option<&'a str>,
}

/// A stored package: its bytes and their SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDocument {
    pub content: Vec<u8>,
    pub sha256: String,
}

/// The package signed at the revision's sign-off, when one was stored.
pub async fn document(db: &Database, checklist_id: i64) -> Result<Option<StoredDocument>> {
    let row: Option<(Vec<u8>, String)> = on!(db, |pool, engine| {
        sqlx::query_as(
            &engine.sql("select content, sha256 from t_checklist_document where checklist_id = ?"),
        )
        .bind(checklist_id)
        .fetch_optional(pool)
        .await?
    });
    Ok(row.map(|(content, sha256)| StoredDocument { content, sha256 }))
}

/// Moves a revision if it is still at the edition the person read, storing the measurements taken for
/// it in the same transaction; `false` when another write came first.
pub async fn transition(
    db: &Database,
    checklist: &ChecklistRow,
    seen_edition: i64,
    step: &Transition<'_>,
    measurements: &[NewMeasurement],
    now: Instant,
) -> Result<bool> {
    transaction!(db, |tx| {
        let ts = now.offset_date_time();
        let updated = within!(tx, |conn, engine| {
            match step {
                Transition::Submit { by } => sqlx::query(&engine.sql(
                    "update t_checklist set status = ?, edition = edition + 1, submitted_at = ?, submitted_by = ?,
                            submitted_by_id = ?
                      where id = ? and edition = ? and status = ?",
                ))
                .bind(ChecklistStatus::Submitted.wire_name())
                .bind(ts)
                .bind(by.name)
                .bind(by.id)
                .bind(checklist.id)
                .bind(seen_edition)
                .bind(ChecklistStatus::Draft.wire_name())
                .execute(&mut *conn)
                .await?
                .rows_affected(),
                Transition::Return { by, reason } => sqlx::query(&engine.sql(
                    "update t_checklist set status = ?, edition = edition + 1, returned_at = ?, returned_by = ?,
                            return_reason = ?
                      where id = ? and edition = ? and status = ?",
                ))
                .bind(ChecklistStatus::Draft.wire_name())
                .bind(ts)
                .bind(*by)
                .bind(*reason)
                .bind(checklist.id)
                .bind(seen_edition)
                .bind(ChecklistStatus::Submitted.wire_name())
                .execute(&mut *conn)
                .await?
                .rows_affected(),
                Transition::SignOff { by, four_eyes, .. } => sqlx::query(&engine.sql(
                    "update t_checklist set status = ?, edition = edition + 1, open_slot = null, signed_off_at = ?,
                            signed_off_by = ?, signed_off_by_id = ?, sign_off_four_eyes = ?
                      where id = ? and edition = ? and status = ?",
                ))
                .bind(ChecklistStatus::SignedOff.wire_name())
                .bind(ts)
                .bind(by.name)
                .bind(by.id)
                .bind(*four_eyes)
                .bind(checklist.id)
                .bind(seen_edition)
                .bind(ChecklistStatus::Submitted.wire_name())
                .execute(&mut *conn)
                .await?
                .rows_affected(),
            }
        });
        if updated == 1 {
            for m in measurements {
                store_measurement(tx, checklist.id, m, now).await?;
            }
            if let Transition::SignOff { document, .. } = step {
                store_document(tx, checklist.id, document, now).await?;
            }
        }
        (updated == 1, updated == 1)
    })
}

/// The package, dated by the sign-off it was produced with.
async fn store_document(
    tx: &mut InTransaction<'_, '_>,
    checklist_id: i64,
    document: &NewDocument<'_>,
    produced_at: Instant,
) -> Result<()> {
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "insert into t_checklist_document (checklist_id, project_id, content, size_bytes, sha256, workbook_sha256,
                    workbook_signature, statement_sha256, statement_signature, signing_key_id, product_version, produced_at)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ))
        .bind(checklist_id)
        .bind(document.project_id)
        .bind(document.content)
        .bind(i64::try_from(document.content.len()).unwrap_or(i64::MAX))
        .bind(document.sha256)
        .bind(document.workbook_sha256)
        .bind(document.workbook_signature)
        .bind(document.statement_sha256)
        .bind(document.statement_signature)
        .bind(document.signing_key_id)
        .bind(document.product_version)
        .bind(produced_at.offset_date_time())
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

#[derive(sqlx::FromRow)]
struct MeasurementRecord {
    id: i64,
    checklist_id: i64,
    item_id: i64,
    purpose: String,
    rule_kind: String,
    rule_digest: String,
    bound_rule: String,
    outcome: String,
    reason: Option<String>,
    as_of: Option<time::OffsetDateTime>,
    computed_at: time::OffsetDateTime,
    computed_by: String,
    answer_id: Option<i64>,
    answer_value: Option<String>,
    reconciliation: Option<String>,
    evidence_digest: String,
    evidence: String,
}

/// Every measurement stored for a revision with `purpose`, oldest first.
pub async fn measurements(
    db: &Database,
    checklist_id: i64,
    purpose: MeasurementPurpose,
) -> Result<Vec<vectispire_domain::checklists::views::MeasurementRow>> {
    let rows: Vec<MeasurementRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select id, checklist_id, item_id, purpose, rule_kind, rule_digest, bound_rule, outcome, reason, as_of,
                    computed_at, computed_by, answer_id, answer_value, reconciliation, evidence_digest, evidence
               from t_checklist_measurement where checklist_id = ? and purpose = ? order by id",
        ))
        .bind(checklist_id)
        .bind(purpose.wire_name())
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| vectispire_domain::checklists::views::MeasurementRow {
            id: r.id,
            checklist_id: r.checklist_id,
            item_id: r.item_id,
            purpose: r.purpose,
            rule_kind: r.rule_kind,
            rule_digest: r.rule_digest,
            bound_rule: r.bound_rule,
            outcome: r.outcome,
            reason: r.reason,
            as_of: at_opt(r.as_of),
            computed_at: at(r.computed_at),
            computed_by: r.computed_by,
            answer_id: r.answer_id,
            answer_value: r.answer_value,
            reconciliation: r.reconciliation,
            evidence_digest: r.evidence_digest,
            evidence: r.evidence,
        })
        .collect())
}

// ------------------------------------------------------------------ contacts

/// A project and template's links, profile by profile: `(profile, account)`.
pub async fn contacts(
    db: &Database,
    project_id: i64,
    template_id: i64,
) -> Result<Vec<(String, i64)>> {
    Ok(on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select profile, account_id from t_checklist_contact
              where project_id = ? and template_id = ? order by profile",
        ))
        .bind(project_id)
        .bind(template_id)
        .fetch_all(pool)
        .await?
    }))
}

/// Links a profile of a project's template to an account: the account it was linked to before, if
/// any. Two links of one profile at once meet at its key; the second reads the first's row and
/// replaces it.
pub async fn link(
    db: &Database,
    project_id: i64,
    template_id: i64,
    profile: &str,
    account_id: i64,
    by: &str,
    now: Instant,
) -> Result<Option<i64>> {
    for attempt in 0..2 {
        let previous: Option<i64> = on!(db, |pool, engine| {
            sqlx::query_scalar(&engine.sql(
                "select account_id from t_checklist_contact
                  where project_id = ? and template_id = ? and profile = ?",
            ))
            .bind(project_id)
            .bind(template_id)
            .bind(profile)
            .fetch_optional(pool)
            .await?
        });
        if previous == Some(account_id) {
            return Ok(previous);
        }
        let written = on!(db, |pool, engine| {
            let text = match previous {
                Some(_) => "update t_checklist_contact set account_id = ?, linked_by = ?, linked_at = ?
                             where project_id = ? and template_id = ? and profile = ?",
                None => "insert into t_checklist_contact (account_id, linked_by, linked_at, project_id, template_id, profile)
                         values (?, ?, ?, ?, ?, ?)",
            };
            sqlx::query(&engine.sql(text))
                .bind(account_id)
                .bind(by)
                .bind(now.offset_date_time())
                .bind(project_id)
                .bind(template_id)
                .bind(profile)
                .execute(pool)
                .await
                .map(|done| done.rows_affected())
        });
        match written {
            // The row unlinked between the read and the update: read again, and insert.
            Ok(0) if attempt == 0 => {}
            Ok(_) => return Ok(previous),
            Err(error)
                if attempt == 0
                    && error
                        .as_database_error()
                        .is_some_and(sqlx::error::DatabaseError::is_unique_violation) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(StorageError::Corrupt(format!(
        "the contact {profile} of project {project_id} template {template_id} could not be linked"
    )))
}

/// Unlinks a profile (on one template when `template_id` is `Some`, or across all templates of the
/// project when `None`): the account it was linked to, when a row was deleted.
pub async fn unlink(
    db: &Database,
    project_id: i64,
    template_id: Option<i64>,
    profile: &str,
) -> Result<Option<i64>> {
    match template_id {
        Some(template_id) => {
            let linked: Option<i64> = on!(db, |pool, engine| {
                sqlx::query_scalar(&engine.sql(
                    "select account_id from t_checklist_contact
                      where project_id = ? and template_id = ? and profile = ?",
                ))
                .bind(project_id)
                .bind(template_id)
                .bind(profile)
                .fetch_optional(pool)
                .await?
            });
            let Some(account) = linked else {
                return Ok(None);
            };
            let deleted = on!(db, |pool, engine| {
                sqlx::query(&engine.sql(
                    "delete from t_checklist_contact
                      where project_id = ? and template_id = ? and profile = ? and account_id = ?",
                ))
                .bind(project_id)
                .bind(template_id)
                .bind(profile)
                .bind(account)
                .execute(pool)
                .await?
                .rows_affected()
            });
            Ok((deleted > 0).then_some(account))
        }
        None => {
            let linked: Option<i64> = on!(db, |pool, engine| {
                sqlx::query_scalar(&engine.sql(
                    "select account_id from t_checklist_contact
                      where project_id = ? and profile = ? order by id limit 1",
                ))
                .bind(project_id)
                .bind(profile)
                .fetch_optional(pool)
                .await?
            });
            let Some(account) = linked else {
                return Ok(None);
            };
            let deleted =
                on!(db, |pool, engine| {
                    sqlx::query(&engine.sql(
                        "delete from t_checklist_contact where project_id = ? and profile = ?",
                    ))
                    .bind(project_id)
                    .bind(profile)
                    .execute(pool)
                    .await?
                    .rows_affected()
                });
            Ok((deleted > 0).then_some(account))
        }
    }
}

/// An answer written resting on the measurement stored beside it: a person's (the one-act answer) or
/// Vectispire's own (`by: None` — no account, the kind `system`, and a withdrawal of its own answer when the
/// data is gone).
#[derive(Debug)]
pub struct MeasuredAnswer<'a> {
    pub measurement: NewMeasurement,
    pub value: &'static str,
    pub comment: Option<String>,
    pub withdrawn: bool,
    pub by: Option<Person<'a>>,
}

/// Several measured lines answered in one act, behind the conditional statement on the edition read:
/// every row at the next edition, or none (`None` when another write came first). The ids written, answer
/// and measurement, in order.
pub async fn answer_measured(
    db: &Database,
    checklist: &ChecklistRow,
    seen_edition: i64,
    answers: &[MeasuredAnswer<'_>],
    now: Instant,
) -> Result<Option<Vec<(i64, i64)>>> {
    transaction!(db, |tx| {
        if touch_draft(tx, checklist.id, seen_edition).await? {
            let mut written = Vec::new();
            for answer in answers {
                let measurement =
                    store_measurement(tx, checklist.id, &answer.measurement, now).await?;
                const INSERT: &str = "insert into t_checklist_answer (checklist_id, item_id, answer_value, answer_comment,
                        answered_by, answered_by_id, answered_by_kind, answered_at, measurement_id, needs_confirmation,
                        withdrawn, edition)
                    values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                let (name, id, kind) = match answer.by {
                    Some(person) => (person.name, Some(person.id), AnswerAuthor::Person),
                    None => (
                        vectispire_domain::checklists::answers::SYSTEM_NAME,
                        None,
                        AnswerAuthor::System,
                    ),
                };
                let answer_id = within!(tx, |conn, engine| inserted!(conn, engine, INSERT, |q| q
                    .bind(checklist.id)
                    .bind(answer.measurement.item_id)
                    .bind(answer.value)
                    .bind(answer.comment.as_deref())
                    .bind(name)
                    .bind(id)
                    .bind(kind.wire_name())
                    .bind(now.offset_date_time())
                    .bind(measurement)
                    .bind(false)
                    .bind(answer.withdrawn)
                    .bind(seen_edition + 1)));
                written.push((answer_id, measurement));
            }
            (true, Some(written))
        } else {
            (false, None)
        }
    })
}

/// The project a repository is filed in, if any.
pub async fn project_of_repository(db: &Database, repository: i64) -> Result<Option<i64>> {
    let project: Option<Option<i64>> = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql("select project_id from t_repository where id = ?"))
            .bind(repository)
            .fetch_optional(pool)
            .await?
    });
    Ok(project.flatten())
}

/// Every draft revision, by project — `findByStatusOrderByProjectIdAsc(DRAFT)`: what the weekly reminders read.
pub async fn drafts(db: &Database) -> Result<Vec<ChecklistRow>> {
    let rows: Vec<ChecklistRecord> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "{} where status = ? order by project_id, id",
            checklist_select(engine)
        )))
        .bind("draft")
        .fetch_all(pool)
        .await?
    });
    Ok(rows.into_iter().map(Into::into).collect())
}
