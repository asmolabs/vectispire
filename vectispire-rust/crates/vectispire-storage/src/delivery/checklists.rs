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

use vectispire_kernel::instant::Instant;

/// Ids bound per statement: every engine stops binding somewhere.
const BATCH: usize = 1_000;

/// A transaction around `body`, committed when it answers `Ok(true)`-like values the
/// caller decides on: the body returns `(bool, T)`, `true` to commit.
macro_rules! transaction {
    ($db:expr, |$tx:ident| $body:expr) => {
        $crate::on!($db, |pool, _engine| {
            let mut transaction = pool.begin().await?;
            let (commit, value) = {
                let mut tx: $crate::InTransaction<'_, '_> = (&mut transaction).into();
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

/// Who writes: the account, and the name it writes under.
#[derive(Debug, Clone, Copy)]
pub struct Person<'a> {
    pub id: i64,
    pub name: &'a str,
}

mod answers;
mod contacts;
mod revisions;
mod templates;

pub use answers::{
    LineWrite, MeasuredAnswer, NewAnswer, NewDocument, NewMeasurement, NewProof, ProofFile,
    StoredDocument, Transition, Written, answer_measured, answers, document, evidence, file,
    measurements, transition, write_line,
};
pub use contacts::{contacts, link, unlink};
pub use revisions::{
    Opened, Opening, checklist, checklist_of_answer, checklists, checklists_page, drafts, latest,
    latest_of_template, open, project_of_repository, revision, revision_numbers,
    template_of_checklist, templates_of_project,
};
pub use templates::{
    DraftEdit, Drafted, Installed, ItemsEdit, LineEdit, NewImport, derive, edit_draft, import,
    install, item, items, not_independent, publish, published_versions, retire, source, template,
    template_by_id, templates, version, version_by_id, versions, versions_with_templates,
};
