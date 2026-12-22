//! Opening a project's checklist, moving it to another version, reopening a signed-off revision.

use super::{
    Context, Failure, Outcome, Project, checks, person, require_revision, version_of, view_again,
};
use crate::auth::Actor;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::answers::{ChecklistStatus, TemplateVersionStatus};
use vectispire_domain::checklists::requests::{EditionRequest, OpenRequest};
use vectispire_domain::checklists::revision::{self, Carried};
use vectispire_domain::checklists::views::{ChecklistRow, ChecklistView, VersionRow};
use vectispire_domain::checklists::{Cause, decisions};
use vectispire_storage::checklists::{self as store, Opened, Opening, Person};

/// What a new revision carries from the one it follows, onto `version`.
async fn carry_onto(
    ctx: &Context<'_>,
    previous: &ChecklistRow,
    version: &VersionRow,
) -> Outcome<Carried> {
    let from = version_of(ctx, previous).await?;
    let offers = version
        .read_layout()
        .map_err(Failure::defect)?
        .is_some_and(|l| l.offers_not_applicable());
    revision::carry(
        from.template_id == version.template_id,
        &store::items(ctx.db, from.id).await?,
        &store::items(ctx.db, version.id).await?,
        offers,
        &store::answers(ctx.db, previous.id).await?,
        &store::evidence(ctx.db, previous.id).await?,
    )
    .map_err(Failure::defect)
}

async fn open_revision(
    ctx: &Context<'_>,
    project: &Project,
    version: &VersionRow,
    previous: Option<&ChecklistRow>,
    carried: &Carried,
    who: Person<'_>,
) -> Outcome<ChecklistRow> {
    // One numbering per project, whatever the template (decision 0051 §2): the next number is the project's,
    // and the revision this one follows — superseded when open — is only ever of the same template.
    let next = store::latest(ctx.db, project.id)
        .await?
        .map_or(1, |l| l.revision + 1);
    let open = previous.map(|p| (p, p.status().is_ok_and(ChecklistStatus::is_open)));
    let opened = store::open(
        ctx.db,
        &Opening {
            project_id: project.id,
            template_id: version.template_id,
            version_id: version.id,
            revision: next,
            previous: open,
            opener: who,
            answers: &carried.answers,
            proofs: &carried.proofs,
            now: ctx.now(),
        },
    )
    .await?;
    match opened {
        Opened::Revision(id) => store::checklist(ctx.db, id)
            .await?
            .ok_or_else(|| Failure::Defect(format!("Checklist {id} is gone."))),
        Opened::Stale => {
            let latest = store::latest_of_template(ctx.db, project.id, version.template_id).await?;
            Err(decisions::opened_meanwhile(latest.as_ref(), next).into())
        }
    }
}

/// The revision of another template a first revision carries from, when the request names one (decision 0051,
/// settled question 1): only onto a template the project has no revision of, and only from a template it has.
async fn carried_from(
    ctx: &Context<'_>,
    project: &Project,
    latest: Option<&ChecklistRow>,
    request: &OpenRequest,
    template_id: i64,
) -> Outcome<Option<ChecklistRow>> {
    let Some(slug) = request
        .carry_from
        .as_deref()
        .map(vectispire_kernel::text::java_strip)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if latest.is_some() {
        return Err(Failure::invalid(
            "Answers are carried from another template only into a template's first revision; this project already has one on it.",
        ));
    }
    let other = store::template(ctx.db, slug).await?.ok_or_else(|| {
        Failure::not_found(vectispire_domain::checklists::template::no_template(slug))
    })?;
    if other.id == template_id {
        return Err(Failure::invalid(
            "\"carryFrom\" names another template than the one opened.",
        ));
    }
    store::latest_of_template(ctx.db, project.id, other.id)
        .await?
        .map(Some)
        .ok_or_else(|| {
            Failure::invalid(format!(
                "The project has no checklist on \"{slug}\" to carry answers from."
            ))
        })
}

/// What a first revision carries from another template's revision: by key, as between two versions of one
/// template — the ASVS identifiers are the same in its three workbooks.
async fn carry_across(
    ctx: &Context<'_>,
    previous: &ChecklistRow,
    version: &VersionRow,
) -> Outcome<Carried> {
    let from = version_of(ctx, previous).await?;
    let offers = version
        .read_layout()
        .map_err(Failure::defect)?
        .is_some_and(|l| l.offers_not_applicable());
    revision::carry(
        true,
        &store::items(ctx.db, from.id).await?,
        &store::items(ctx.db, version.id).await?,
        offers,
        &store::answers(ctx.db, previous.id).await?,
        &store::evidence(ctx.db, previous.id).await?,
    )
    .map_err(Failure::defect)
}

/// Vectispire's answers right after a revision was opened, moved or reopened: after the opening's own
/// commit and audit entry — a failure here is logged and leaves the lines for the next scan to answer.
async fn answer_after_opening(ctx: &Context<'_>, project: &Project, opened: &ChecklistRow) {
    match crate::checklists::auto_answer_on(ctx.db).await {
        Ok(true) => {
            if let Err(failed) = crate::checklists::answer_automatically(
                ctx,
                (project.id, &project.name),
                &project.repositories,
                opened,
            )
            .await
            {
                tracing::warn!(project = project.id, revision = opened.revision, error = %failed,
                    "a checklist revision was opened; answering its measured lines failed");
            }
        }
        Ok(false) => {}
        Err(failed) => {
            tracing::warn!(error = %failed, "the checklist auto-answer setting could not be read")
        }
    }
}

/// Opens the project's checklist on a published version — its first, or the next revision with its answers
/// carried.
///
/// # Errors
/// 400 without a template and a version; 404 for an unknown one; 409 for a version not published, a checklist
/// that changed since the edition read, the version it is already on, or a workbook no sign-off could fill.
pub(crate) async fn open(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    request: &OpenRequest,
) -> Outcome<ChecklistView> {
    let (Some(slug), Some(ordinal)) = (
        request.template.as_deref().filter(|s| !s.trim().is_empty()),
        request.version,
    ) else {
        return Err(Failure::invalid(
            "Name the template (\"template\", its slug) and its version (\"version\", its number) to open the checklist on.",
        ));
    };
    let slug = vectispire_kernel::text::java_strip(slug);
    let template = store::template(ctx.db, slug).await?.ok_or_else(|| {
        Failure::not_found(vectispire_domain::checklists::template::no_template(slug))
    })?;
    let version = store::version(ctx.db, template.id, ordinal)
        .await?
        .ok_or_else(|| {
            Failure::not_found(vectispire_domain::checklists::template::no_version(
                &template.slug,
                ordinal,
            ))
        })?;
    if version.status() != Some(TemplateVersionStatus::Published) {
        return Err(decisions::version_not_published(
            ordinal,
            &template.slug,
            version.status.as_str(),
        )
        .into());
    }
    // The template's own history: another template's open revision stays open beside it (decision 0051 §2).
    let latest = store::latest_of_template(ctx.db, project.id, template.id).await?;
    decisions::require_openable(
        latest.as_ref(),
        request.edition,
        version.id,
        ordinal,
        &template.slug,
    )?;
    if let Some(mut refused) =
        checks::unrenderable(ctx, &template, &version, Cause::VersionUnrenderable).await?
    {
        refused.detail = decisions::unrenderable_opening(
            version.ordinal,
            &template.slug,
            latest.is_some(),
            &refused.detail,
        );
        return Err(refused.into());
    }
    let carried_from = carried_from(ctx, project, latest.as_ref(), request, template.id).await?;
    let carried = match (&latest, &carried_from) {
        (Some(previous), _) => carry_onto(ctx, previous, &version).await?,
        (None, Some(other)) => carry_across(ctx, other, &version).await?,
        (None, None) => Carried::default(),
    };
    let opened = open_revision(
        ctx,
        project,
        &version,
        latest.as_ref(),
        &carried,
        person(actor),
    )
    .await?;
    let (operation, line) = match &latest {
        Some(previous) => (
            AuditOperation::ChecklistMovedToVersion,
            format!(
                "Checklist of project \"{}\": revision {} opened on version {ordinal} of \"{}\", moved from revision {}{}",
                project.name,
                opened.revision,
                template.slug,
                previous.revision,
                carried.describe()
            ),
        ),
        None => (
            AuditOperation::ChecklistOpened,
            match &carried_from {
                Some(other) => format!(
                    "Checklist of project \"{}\" opened on version {ordinal} of \"{}\", revision {}, carrying by key from revision {} on another template{}",
                    project.name,
                    template.slug,
                    opened.revision,
                    other.revision,
                    carried.describe()
                ),
                None => format!(
                    "Checklist of project \"{}\" opened on version {ordinal} of \"{}\", revision {}.",
                    project.name, template.slug, opened.revision
                ),
            },
        ),
    };
    ctx.record(actor.record(operation, project.resource(opened.revision), line))
        .await;
    answer_after_opening(ctx, project, &opened).await;
    view_again(ctx, project, &opened).await
}

/// The next revision of a signed-off one, on the same version, every answer and proof carried as current. The
/// signed revision is never modified.
///
/// # Errors
/// As a revision's read; 400 without an edition; 409 for a revision not signed off, not the newest, or changed
/// since the edition read.
pub(crate) async fn reopen(
    ctx: &Context<'_>,
    actor: &Actor,
    project: &Project,
    number: &str,
    request: &EditionRequest,
) -> Outcome<ChecklistView> {
    let signed = require_revision(ctx, project, number).await?;
    let seen = revision::require_edition(request.edition)?;
    // Read only once the status allows a reopening, as the refusals' order has it.
    let latest = if signed.status.is(ChecklistStatus::SignedOff) {
        let template = store::template_of_checklist(ctx.db, signed.id)
            .await?
            .ok_or_else(|| Failure::Defect(format!("Checklist {} is gone.", signed.id)))?;
        store::latest_of_template(ctx.db, project.id, template).await?
    } else {
        None
    };
    decisions::require_reopenable(&signed, latest.as_ref(), seen)?;
    let version = version_of(ctx, &signed).await?;
    let carried = carry_onto(ctx, &signed, &version).await?;
    let opened = open_revision(
        ctx,
        project,
        &version,
        Some(&signed),
        &carried,
        person(actor),
    )
    .await?;
    ctx.record(actor.record(
        AuditOperation::ChecklistReopened,
        project.resource(opened.revision),
        format!(
            "Checklist of project \"{}\": signed-off revision {} reopened as revision {} on the same version{}",
            project.name,
            signed.revision,
            opened.revision,
            carried.describe()
        ),
    ))
    .await;
    answer_after_opening(ctx, project, &opened).await;
    view_again(ctx, project, &opened).await
}
