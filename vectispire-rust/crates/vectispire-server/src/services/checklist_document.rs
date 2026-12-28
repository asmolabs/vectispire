//! A revision's document — Java's `ChecklistDocumentService`, its effects: the rows read, the workbook
//! rendered ([`vectispire_domain::checklists::render`]), the statement written as Jackson writes it, signed
//! with the platform's key for a sign-off.
//!
//! **Signed with the sign-off, served as stored.** A signed-off revision's package is rendered and signed
//! for the sign-off and stored by the same transaction that signs the revision off (`storage::checklists::
//! transition`): the route then serves those bytes, so the document an auditor receives next year is the one
//! that was signed. Any other revision renders on request, unsigned, its `Evidence` sheet opening with
//! "Draft — not signed off".
//!
//! **Rendered before the transaction, from what it will commit.** Java renders inside the sign-off's
//! transaction, from the rows it has just written. Here the rows the document reads are read first — every
//! write to a revision moves its edition, and the sign-off is a conditional update on the edition the signer
//! read, so a row that changed in between refuses the sign-off — and the two things the transaction writes,
//! the sign-off's act and its measurements, are known before it opens. The rendering is computation; the
//! insert of its result is in the transaction. A sign-off whose document cannot be produced does not happen,
//! and a document is never stored for a sign-off that rolled back.

use crate::checklists::service::{Context, Failure, Outcome};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use std::collections::BTreeMap;
use vectispire_domain::checklists::answers::{ChecklistStatus, MeasurementPurpose};
use vectispire_domain::checklists::document::{self, Rows};
use vectispire_domain::checklists::document_zip::{self, Entry};
use vectispire_domain::checklists::render::{self, RenderError};
use vectispire_domain::checklists::statement::{Measured, Statement, Suggested};
use vectispire_domain::checklists::views::{ChecklistRow, ItemRow, MeasurementRow};
use vectispire_domain::checklists::{Cause, Conflict, Members};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::jackson_json::to_jackson_pretty_vec;
use vectispire_storage::checklists as store;

/// The version every document states.
pub(crate) const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The project a document is rendered for, as the whole-project guard let it through.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Project<'a> {
    pub id: i64,
    pub name: &'a str,
    /// Every repository filed in it: what a draft is measured over.
    pub repositories: &'a [i64],
}

/// The two parts of a document.
#[derive(Debug)]
pub(crate) struct Rendered {
    pub workbook: Vec<u8>,
    pub statement: Vec<u8>,
    pub parsed: Statement,
}

impl From<RenderError> for ApiError {
    fn from(refused: RenderError) -> Self {
        match refused {
            RenderError::Invalid(invalid) => ApiError::bad_request(invalid.0),
            RenderError::WrittenFormula(cells) => Conflict::new(
                Cause::TemplateUnrenderable,
                vectispire_domain::checklists::layout::written_formulas_sentence(&cells),
            )
            .with(Members::Cells(cells))
            .into(),
            RenderError::Mismatch(sentence) => ApiError::internal(&sentence),
        }
    }
}

fn gone(what: &str) -> Failure {
    Failure::Defect(format!("{what} is gone."))
}

/// What a closed revision's stored measurements are: its submission's, the sign-off's over them.
pub(crate) async fn closed_rows(
    ctx: &Context<'_>,
    checklist_id: i64,
) -> Outcome<(Vec<MeasurementRow>, Vec<MeasurementRow>)> {
    Ok((
        store::measurements(ctx.db, checklist_id, MeasurementPurpose::Submission).await?,
        store::measurements(ctx.db, checklist_id, MeasurementPurpose::SignOff).await?,
    ))
}

/// Each measured line's measurement, as a read shows it: for a draft or a submitted revision what the rules
/// find now — computed for this rendering, stored nowhere —, for a closed one what was stored.
pub(crate) async fn measured_for(
    ctx: &Context<'_>,
    project: Project<'_>,
    checklist: &ChecklistRow,
    items: &[ItemRow],
    now: Instant,
) -> Outcome<BTreeMap<i64, Measured>> {
    let status = checklist.status().map_err(Failure::defect)?;
    if matches!(status, ChecklistStatus::Draft | ChecklistStatus::Submitted) {
        let lines = crate::checklists::measure(ctx.db, project.repositories, items, now).await?;
        return Ok(lines
            .into_iter()
            .map(|line| {
                let found = &line.measurement;
                (
                    line.item.id,
                    Measured {
                        purpose: MeasurementPurpose::Read.wire_name().to_owned(),
                        rule_kind: line.rule.kind().wire_name().to_owned(),
                        rule_digest: line.rule.digest(),
                        rule: line.rule.canonical(),
                        outcome: found.outcome.wire_name().to_owned(),
                        reason: found.reason.map(|r| r.wire_name().to_owned()),
                        as_of: found.as_of,
                        computed_at: Some(now),
                        summary: Some(found.summary.clone()),
                        evidence_digest: Some(found.evidence_digest()),
                        evidence: Some(found.evidence_json()),
                    },
                )
            })
            .collect());
    }
    let (submission, sign_off) = closed_rows(ctx, checklist.id).await?;
    Ok(document::closed_measurements(&submission, &sign_off)
        .into_iter()
        .map(|(item, row)| (item, document::measured(row)))
        .collect())
}

/// The statement and the workbook of a revision, from its rows and the measurements given.
pub(crate) async fn render(
    ctx: &Context<'_>,
    project: Project<'_>,
    checklist: &ChecklistRow,
    signed: bool,
    now: Instant,
    measured: &BTreeMap<i64, Measured>,
) -> Outcome<Rendered> {
    let version = store::version_by_id(ctx.db, checklist.template_version_id)
        .await?
        .ok_or_else(|| gone(&format!("The version of checklist {}", checklist.id)))?;
    let template = store::template_by_id(ctx.db, version.template_id)
        .await?
        .ok_or_else(|| gone(&format!("Template {}", version.template_id)))?;
    let layout = version
        .read_layout()
        .map_err(Failure::defect)?
        .ok_or_else(|| Failure::defect("A published version has no layout."))?;
    let source = store::source(ctx.db, version.id)
        .await?
        .ok_or_else(|| gone(&format!("The source of version {}", version.id)))?;
    let items = store::items(ctx.db, version.id).await?;
    let answers = store::answers(ctx.db, checklist.id).await?;
    let evidence = store::evidence(ctx.db, checklist.id).await?;
    let suggested = suggested(ctx, &answers).await?;
    let parsed = document::statement(&Rows {
        project_id: project.id,
        project_name: project.name,
        checklist,
        version: &version,
        template: &template,
        words: layout.answers(),
        items: &items,
        answers: &answers,
        evidence: &evidence,
        measured,
        suggested: &suggested,
        signed,
        product_version: Some(PRODUCT_VERSION),
        now,
    });
    let workbook = render::render(&source, &layout, &parsed)?;
    // The real mapper's form — ISO instants, nulls written, the members in the record's order.
    let statement = to_jackson_pretty_vec(&parsed).map_err(Failure::defect)?;
    Ok(Rendered {
        workbook,
        statement,
        parsed,
    })
}

/// By answer id, where each answer written from a model's suggestion came from (decision 0051 §3).
async fn suggested(
    ctx: &Context<'_>,
    answers: &[vectispire_domain::checklists::views::AnswerRow],
) -> Outcome<BTreeMap<i64, Suggested>> {
    let ids: Vec<i64> = answers.iter().filter_map(|a| a.suggestion_id).collect();
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let found = crate::checklists::suggestions::provenance(ctx.db, &ids).await?;
    let mut exchanges: BTreeMap<
        i64,
        Vec<vectispire_storage::checklist_suggestions::StoredExchange>,
    > = BTreeMap::new();
    let mut suggested = BTreeMap::new();
    for answer in answers {
        let Some((suggestion, request)) = answer.suggestion_id.and_then(|id| found.get(&id)) else {
            continue;
        };
        let kept = match exchanges.entry(request.id) {
            std::collections::btree_map::Entry::Occupied(kept) => kept.into_mut(),
            std::collections::btree_map::Entry::Vacant(slot) => slot.insert(
                vectispire_storage::checklist_suggestions::exchanges(ctx.db, request.id).await?,
            ),
        };
        let exchange_sha256 = kept
            .iter()
            .find(|e| e.chapter == suggestion.chapter)
            .map(|e| e.sha256.clone());
        suggested.insert(
            answer.id,
            Suggested {
                suggestion_id: suggestion.id,
                provider: request.provider.clone(),
                model: request.model.clone(),
                model_identity: request.model_identity.clone(),
                prompt_version: request.prompt_version.clone(),
                exchange_sha256,
                as_suggested: crate::checklists::suggestions::as_suggested(
                    suggestion,
                    answer.value.known(),
                    answer.comment.as_deref(),
                ),
            },
        );
    }
    Ok(suggested)
}

/// The package: the workbook and the statement, then — for a signed one — their detached signatures as
/// cosign writes them (base64 text), which `cosign verify-blob --key --signature checklist.xlsx.sig
/// checklist.xlsx` checks against the published key.
#[must_use]
pub(crate) fn package(rendered: &Rendered, signatures: Option<(&str, &str)>) -> Vec<u8> {
    let mut entries = vec![
        Entry::of(document::WORKBOOK, rendered.workbook.clone()),
        Entry::of(document::STATEMENT, rendered.statement.clone()),
    ];
    if let Some((workbook, statement)) = signatures {
        entries.push(Entry::of(
            format!("{}{}", document::WORKBOOK, document::SIGNATURE),
            workbook.as_bytes().to_vec(),
        ));
        entries.push(Entry::of(
            format!("{}{}", document::STATEMENT, document::SIGNATURE),
            statement.as_bytes().to_vec(),
        ));
    }
    document_zip::write(&entries)
}

/// A sign-off's signed package, owned until the transaction stores it.
#[derive(Debug)]
pub(crate) struct Signed {
    pub content: Vec<u8>,
    pub sha256: String,
    pub workbook_sha256: String,
    pub workbook_signature: String,
    pub statement_sha256: String,
    pub statement_signature: String,
    pub signing_key_id: String,
}

impl Signed {
    #[must_use]
    pub(crate) fn row(&self, project_id: i64) -> store::NewDocument<'_> {
        store::NewDocument {
            project_id,
            content: &self.content,
            sha256: &self.sha256,
            workbook_sha256: &self.workbook_sha256,
            workbook_signature: &self.workbook_signature,
            statement_sha256: &self.statement_sha256,
            statement_signature: &self.statement_signature,
            signing_key_id: &self.signing_key_id,
            product_version: Some(PRODUCT_VERSION),
        }
    }
}

/// A measurement the sign-off is about to store, as the statement carries it once stored.
#[must_use]
pub(crate) fn measured_of_new(m: &store::NewMeasurement, now: Instant) -> Measured {
    Measured {
        purpose: m.purpose.wire_name().to_owned(),
        rule_kind: m.rule_kind.clone(),
        rule_digest: m.rule_digest.clone(),
        rule: m.bound_rule.clone(),
        outcome: m.outcome.clone(),
        reason: m.reason.clone(),
        as_of: m.as_of,
        computed_at: Some(now),
        summary: document::stored_summary(&m.evidence),
        evidence_digest: Some(m.evidence_digest.clone()),
        evidence: Some(m.evidence.clone()),
    }
}

/// Renders and signs the package of a revision as it stands once signed off: `signed_off` is the row with
/// the sign-off's act written in, `measured` the measurements the sign-off stores over the submission's.
pub(crate) async fn produce_signed(
    ctx: &Context<'_>,
    project: Project<'_>,
    signed_off: &ChecklistRow,
    measured: &BTreeMap<i64, Measured>,
) -> Outcome<Signed> {
    let at = signed_off
        .signed_off_at
        .ok_or_else(|| Failure::defect("Only a signed-off revision's document is signed."))?;
    let rendered = render(ctx, project, signed_off, true, at, measured).await?;
    let (workbook_signature, signing_key_id) = ctx
        .signing
        .sign(ctx.signing_store(), &rendered.workbook)
        .await?;
    let (statement_signature, _) = ctx
        .signing
        .sign(ctx.signing_store(), &rendered.statement)
        .await?;
    let content = package(&rendered, Some((&workbook_signature, &statement_signature)));
    Ok(Signed {
        sha256: sha256_hex(&content),
        workbook_sha256: sha256_hex(&rendered.workbook),
        statement_sha256: sha256_hex(&rendered.statement),
        content,
        workbook_signature,
        statement_signature,
        signing_key_id,
    })
}

/// A revision's statement as the project export embeds it (decision 0035 §1): the open revision rendered for
/// the export, unsigned; a signed-off one's as it was signed — read back from its stored package.
#[derive(Debug, Clone)]
pub(crate) struct ExportedStatement {
    pub draft: bool,
    pub document_sha256: Option<String>,
    pub statement: Statement,
    /// Every repository it carries evidence of: the project's now for the open revision, those its stored
    /// measurements name for a signed one.
    pub repository_ids: Vec<i64>,
}

/// What a project's export says of its checklists — Java's `statementsForExport`: for each template, the
/// newest revision signed off with a stored package, then the open revision if there is one, oldest template
/// first. A signed statement carrying a repository the reader does not see refuses the whole export (404): a
/// history with that revision left out would state one the project does not have.
pub(crate) async fn statements_for_export(
    state: &AppState,
    project: Project<'_>,
    visibility: &vectispire_domain::visibility::Visibility,
    narrowed_by_credential: bool,
) -> ApiResult<Vec<ExportedStatement>> {
    let ctx = Context::from(state);
    let now = state.clock.now();
    let revisions = vectispire_storage::project_export::revisions(&state.db, project.id).await?;
    let mut signed_by_template: Vec<(i64, ExportedStatement)> = Vec::new();
    let mut open = None;
    for revision in &revisions {
        let status = revision.status().map_err(|e| ApiError::internal(&e))?;
        if status.is_open() {
            let items = store::items(&state.db, revision.template_version_id).await?;
            let measured = measured_for(&ctx, project, revision, &items, now).await?;
            let rendered = render(&ctx, project, revision, false, now, &measured).await?;
            open = Some(ExportedStatement {
                draft: true,
                document_sha256: None,
                statement: rendered.parsed,
                repository_ids: project.repositories.to_vec(),
            });
            continue;
        }
        if revision.signed_off_at.is_none() {
            continue;
        }
        let Some(template_id) = store::version_by_id(&state.db, revision.template_version_id)
            .await?
            .map(|v| v.template_id)
        else {
            continue;
        };
        if signed_by_template.iter().any(|(t, _)| *t == template_id) {
            continue;
        }
        let Some(stored) = store::document(&state.db, revision.id).await? else {
            continue;
        };
        let (submission, sign_off) = closed_rows(&ctx, revision.id).await?;
        let carried =
            document::carried(document::closed_measurements(&submission, &sign_off).into_values());
        if !document::seen_by(carried.as_ref(), visibility, narrowed_by_credential) {
            return Err(ApiError::not_found(format!(
                "The export of project \"{}\" would carry checklist revision {}, which is not available to you.",
                project.name, revision.revision
            )));
        }
        let carried = carried.ok_or_else(|| {
            ApiError::internal(&format!(
                "The stored measurements of checklist {} do not read back: what it carried cannot be recorded.",
                revision.id
            ))
        })?;
        let statement = document_zip::read_entry(&stored.content, document::STATEMENT)
            .and_then(|bytes| serde_json::from_slice::<Statement>(&bytes).ok())
            .ok_or_else(|| {
                ApiError::internal(&"A stored checklist document holds no readable checklist.json.")
            })?;
        signed_by_template.push((
            template_id,
            ExportedStatement {
                draft: false,
                document_sha256: Some(stored.sha256),
                statement,
                repository_ids: carried.into_iter().collect(),
            },
        ));
    }
    let mut statements: Vec<ExportedStatement> = signed_by_template
        .into_iter()
        .rev()
        .map(|(_, s)| s)
        .collect();
    statements.extend(open);
    Ok(statements)
}
