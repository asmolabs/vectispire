//! Checklist answers, proofs, files, measurements, transitions, and signed documents.

use super::{Person, at, at_opt};
use crate::{Database, Engine, InTransaction, Result, flag, on, within};
use vectispire_domain::checklists::answers::{
    AnswerAuthor, ChecklistStatus, MeasurementPurpose, ProofKind,
};
use vectispire_domain::checklists::views::{AnswerRow, ChecklistRow, EvidenceRow};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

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
    crate::insert_returning_id!(in tx, INSERT, |q| q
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
        .bind(&m.evidence))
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
    crate::insert_returning_id!(in tx, INSERT, |q| q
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
        .bind(answer.suggestion))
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
            Some(crate::insert_returning_id!(in tx, FILE, |q| q
                .bind(checklist.project_id)
                .bind(&file.sha256)
                .bind(i64::try_from(file.bytes.len()).unwrap_or(i64::MAX))
                .bind(file.bytes))?)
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
                let answer_id = crate::insert_returning_id!(in tx, INSERT, |q| q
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
                    .bind(seen_edition + 1))?;
                written.push((answer_id, measurement));
            }
            (true, Some(written))
        } else {
            (false, None)
        }
    })
}
