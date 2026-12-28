//! The checks a checklist route and a template route share: whether a version's workbook can be filled in by
//! a sign-off, and whether an approver is independent of the authors whose work it approves.

use super::{Context, Failure, Outcome};
use vectispire_domain::checklists::layout::{written_formulas, written_formulas_sentence};
use vectispire_domain::checklists::template as rules;
use vectispire_domain::checklists::views::{TemplateRow, VersionRow};
use vectispire_domain::checklists::workbook::Workbook;
use vectispire_domain::checklists::{Cause, Conflict, Members};
use vectispire_storage::checklists as store;

/// The ceiling on a stored workbook: the one in force at its import may have been higher.
fn stored_ceiling(bytes: &[u8]) -> u64 {
    (rules::WORKBOOK_LIMIT as u64).max(bytes.len() as u64)
}

/// A version's workbook, its bytes and as read.
///
/// # Errors
/// A defect when the version has no workbook or it no longer reads; the storage's failure.
pub(crate) async fn workbook_of(
    ctx: &Context<'_>,
    version: &VersionRow,
) -> Outcome<(Vec<u8>, Workbook)> {
    let bytes = store::source(ctx.db, version.id)
        .await?
        .ok_or_else(|| Failure::defect("A template version has no workbook."))?;
    let workbook = Workbook::read(&bytes, stored_ceiling(&bytes)).map_err(Failure::defect)?;
    Ok((bytes, workbook))
}

/// The cells a sign-off would write over a formula other cells depend on — `None` when it can fill the
/// workbook in.
///
/// # Errors
/// A defect when the layout or the workbook no longer reads; the storage's failure.
pub(super) async fn unrenderable(
    ctx: &Context<'_>,
    template: &TemplateRow,
    version: &VersionRow,
    cause: Cause,
) -> Outcome<Option<Conflict>> {
    let Some(layout) = version.read_layout().map_err(Failure::defect)? else {
        return Ok(None);
    };
    let (_, workbook) = workbook_of(ctx, version).await?;
    let Some(sheet) = workbook.sheet(layout.sheet()) else {
        return Ok(None);
    };
    let rows: Vec<u32> = store::items(ctx.db, version.id)
        .await?
        .iter()
        .filter_map(|i| u32::try_from(i.sheet_row).ok())
        .collect();
    let cells = written_formulas(sheet, &layout, &rows);
    if cells.is_empty() {
        return Ok(None);
    }
    let refused = written_formulas_sentence(&cells);
    let detail = match cause {
        Cause::TemplateUnrenderable => format!(
            "Version {} of \"{}\" cannot be published: no sign-off could fill its workbook in. {refused} A version's workbook never changes once imported: set this draft aside first.",
            version.ordinal, template.slug
        ),
        _ => refused,
    };
    Ok(Some(
        Conflict::new(cause, detail).with(Members::Cells(cells)),
    ))
}

/// [`unrenderable`] as a refusal.
///
/// # Errors
/// [`Conflict`] with `cause` and the cells; as [`unrenderable`].
pub(crate) async fn require_renderable(
    ctx: &Context<'_>,
    template: &TemplateRow,
    version: &VersionRow,
    cause: Cause,
) -> Outcome<()> {
    match unrenderable(ctx, template, version, cause).await? {
        None => Ok(()),
        Some(conflict) => Err(conflict.into()),
    }
}

/// With four-eyes on, an approver who administered one of the authors' accounts — or whose account one of
/// them administered — within the independence window is refused.
///
/// # Errors
/// [`Conflict`] `approver-not-independent`; the storage's failure.
pub(crate) async fn require_independent(
    ctx: &Context<'_>,
    authors: &[(i64, String)],
    approver: i64,
    four_eyes: vectispire_domain::triage::FourEyes,
) -> Outcome<()> {
    let Some(window) = four_eyes.independence_window() else {
        return Ok(());
    };
    let since = ctx.now() - window;
    if let Some((author, gesture, by_approver)) =
        store::not_independent(ctx.db, authors, approver, since).await?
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
