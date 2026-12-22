//! A project's checklists across their revisions — decision 0051 §5, read for the domain's
//! [`vectispire_domain::checklists::progress`]: every signed-off revision of one template, then its open one.
//!
//! **No snapshot table**: answers are append-only, so each revision is recomputed from its rows. The route
//! sees what the project's checklists see — the whole project, or a 404 (0032 §8).

use super::service::{Context, Failure, Outcome, Project};
use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::checklists::answers::ChecklistStatus;
use vectispire_domain::checklists::progress::{CarriedFrom, ProgressView, RevisionInput, progress};
use vectispire_domain::checklists::suggestions::SuggestionRow;
use vectispire_domain::checklists::views::{AnswerRow, ChecklistRow, ItemRow};
use vectispire_storage::checklist_suggestions as suggestions;
use vectispire_storage::checklists as store;

/// The template a progress is asked about: named, or the project's only one.
async fn template_of(
    ctx: &Context<'_>,
    project: &Project,
    named: Option<&str>,
) -> Outcome<vectispire_domain::checklists::views::TemplateRow> {
    if let Some(slug) = named
        .map(vectispire_kernel::text::java_strip)
        .filter(|s| !s.is_empty())
    {
        return store::template(ctx.db, slug).await?.ok_or_else(|| {
            Failure::not_found(vectispire_domain::checklists::template::no_template(slug))
        });
    }
    let ids = store::templates_of_project(ctx.db, project.id).await?;
    match ids.as_slice() {
        [] => Err(Failure::not_found(format!(
            "Project \"{}\" has no checklist yet.",
            project.name
        ))),
        [one] => store::template_by_id(ctx.db, *one)
            .await?
            .ok_or_else(|| Failure::defect(format!("Template {one} is gone."))),
        several => {
            let mut slugs = Vec::new();
            for id in several {
                if let Some(t) = store::template_by_id(ctx.db, *id).await? {
                    slugs.push(t.slug);
                }
            }
            Err(Failure::invalid(format!(
                "Project \"{}\" has checklists on several templates: name one (\"template\": {}).",
                project.name,
                slugs.join(", ")
            )))
        }
    }
}

/// What one revision's progress needs.
struct Read {
    row: ChecklistRow,
    version: i64,
    items: Vec<ItemRow>,
    answers: Vec<AnswerRow>,
    suggestions: Vec<SuggestionRow>,
    carried_from: Option<CarriedFrom>,
}

/// `GET /api/v1/projects/{id}/checklists/progress?template=`.
///
/// # Errors
/// 404 for an unknown template or a project without a checklist; 400 when several templates and none named.
pub(crate) async fn read(
    ctx: &Context<'_>,
    project: &Project,
    named: Option<&str>,
) -> Outcome<ProgressView> {
    let template = template_of(ctx, project, named).await?;
    let mut versions: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for v in store::versions(ctx.db, template.id).await? {
        versions.insert(v.id, (v.template_id, v.ordinal));
    }
    let mut rows: Vec<ChecklistRow> = store::checklists(ctx.db, project.id)
        .await?
        .into_iter()
        .filter(|c| versions.contains_key(&c.template_version_id))
        .filter(|c| {
            c.status
                .known()
                .is_some_and(|s| s == ChecklistStatus::SignedOff || s.is_open())
        })
        .collect();
    rows.sort_by_key(|c| c.revision);
    let mut read = Vec::new();
    for (index, row) in rows.into_iter().enumerate() {
        let items = store::items(ctx.db, row.template_version_id).await?;
        let answers = store::answers(ctx.db, row.id).await?;
        let mut found = suggestions::suggestions(ctx.db, row.id).await?;
        // A carried answer names a suggestion of the revision it came from.
        let known: BTreeSet<i64> = found.iter().map(|s| s.id).collect();
        let elsewhere: Vec<i64> = answers
            .iter()
            .filter_map(|a| a.suggestion_id)
            .filter(|id| !known.contains(id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        found.extend(suggestions::suggestions_by_id(ctx.db, &elsewhere).await?);
        let carried_from = if index == 0 && row.supersedes_id.is_none() {
            carried_across(ctx, &answers, template.id).await?
        } else {
            None
        };
        read.push(Read {
            version: versions.get(&row.template_version_id).map_or(0, |v| v.1),
            row,
            items,
            answers,
            suggestions: found,
            carried_from,
        });
    }
    let inputs: Vec<RevisionInput<'_>> = read
        .iter()
        .map(|r| RevisionInput {
            row: &r.row,
            version: r.version,
            items: &r.items,
            answers: &r.answers,
            suggestions: &r.suggestions,
            carried_from: r.carried_from.clone(),
        })
        .collect();
    Ok(ProgressView {
        template_slug: template.slug,
        template_name: template.name,
        revisions: progress(&inputs),
    })
}

/// The revision of another template a first revision carried its answers from — the change of level marker.
async fn carried_across(
    ctx: &Context<'_>,
    answers: &[AnswerRow],
    template: i64,
) -> Outcome<Option<CarriedFrom>> {
    let Some(source) = answers.iter().find_map(|a| a.carried_from_id) else {
        return Ok(None);
    };
    let Some(checklist) = store::checklist_of_answer(ctx.db, source).await? else {
        return Ok(None);
    };
    let Some(other) = store::template_of_checklist(ctx.db, checklist).await? else {
        return Ok(None);
    };
    if other == template {
        return Ok(None);
    }
    let (Some(row), Some(revision)) = (
        store::template_by_id(ctx.db, other).await?,
        store::checklist(ctx.db, checklist).await?,
    ) else {
        return Ok(None);
    };
    Ok(Some(CarriedFrom {
        template_slug: row.slug,
        revision: revision.revision,
    }))
}
