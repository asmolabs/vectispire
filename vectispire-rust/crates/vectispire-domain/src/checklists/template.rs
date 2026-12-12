//! The template routes' rules — Java's `ChecklistTemplateService`, its forms read at the edge and its
//! sentences: a slug, a layout, pairs, evidence requirements and rules as a person states them; the
//! refusals of a version's state; four-eyes on a publication; what the audit log says of each write.

use super::answers::TemplateVersionStatus;
use super::cells::CellRef;
use super::items::{EvidenceRequirement, ItemKey};
use super::layout::{AnswerWords, Column, HeaderCell, HeaderField, Layout};
use super::pairing::ManualPair;
use super::rule::Rule;
use super::stored::DraftAuthor;
use super::text::clip;
use super::views::{ItemPair, LayoutForm, VersionRow};
use super::{Cause, Conflict, Invalid};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vectispire_kernel::text::java_strip;

/// The most cells of a sheet a preview carries; a template is a few hundred, a catalogue more.
pub const PREVIEW_CELLS: usize = 20_000;
pub const MAX_NAME: usize = 200;
pub const MAX_LABEL: usize = 200;
/// Column `t_checklist_item.item_key`.
pub const MAX_KEY: usize = 255;
/// The lines an evidence or rules entry of the audit log names one by one.
pub const AUDITED_LINES: usize = 20;
/// The ceiling on a workbook's body: `vectispire.http.max-body.checklist-template-import`, 10 MB.
pub const WORKBOOK_LIMIT: usize = 10 * 1024 * 1024;

/// A template's slug: 1 to 64 lowercase letters, digits and inner hyphens — what a URL segment reads
/// without escaping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slug(String);

impl Slug {
    /// # Errors
    /// [`Invalid`] for anything else.
    pub fn parse(value: &str) -> Result<Self, Invalid> {
        let value = java_strip(value);
        let bytes = value.as_bytes();
        let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let well_formed = (1..=64).contains(&bytes.len())
            && edge(bytes[0])
            && edge(bytes[bytes.len() - 1])
            && bytes.iter().all(|b| edge(*b) || *b == b'-');
        if well_formed {
            Ok(Self(value.to_owned()))
        } else {
            Err(Invalid(format!(
                "A template's slug is 1 to 64 lowercase letters, digits and inner hyphens{}",
                if value.is_empty() {
                    ".".to_owned()
                } else {
                    format!("; \"{}\" is not one.", clip(value, 70))
                }
            )))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `"No checklist template \"x\"."`, for a slug no template has.
#[must_use]
pub fn no_template(slug: &str) -> String {
    format!("No checklist template \"{}\".", clip(java_strip(slug), 70))
}

#[must_use]
pub fn no_version(slug: &str, ordinal: i64) -> String {
    format!("Checklist template \"{slug}\" has no version {ordinal}.")
}

fn column_named(name: &str) -> Result<Column, Invalid> {
    let wanted = java_strip(name).to_lowercase();
    Column::from_wire(&wanted).ok_or_else(|| {
        let all: Vec<&str> = Column::ALL.iter().map(|c| c.wire_name()).collect();
        Invalid(format!(
            "\"{}\" is no column of a layout; one of {}.",
            clip(name, 40),
            all.join(", ")
        ))
    })
}

fn field_named(name: &str) -> Result<HeaderField, Invalid> {
    let wanted = java_strip(name).to_lowercase();
    HeaderField::from_wire(&wanted).ok_or_else(|| {
        let all: Vec<&str> = HeaderField::ALL.iter().map(|c| c.wire_name()).collect();
        Invalid(format!(
            "\"{}\" is no header entry of a layout; one of {}.",
            clip(name, 40),
            all.join(", ")
        ))
    })
}

fn cell_of(reference: Option<&str>, field: HeaderField, which: &str) -> Result<CellRef, Invalid> {
    reference.and_then(CellRef::parse).ok_or_else(|| {
        Invalid(format!(
            "The {field} header's {which} cell is \"{}\", which is no cell — a column's letters and a row, B3.",
            clip(reference.unwrap_or("null"), 20)
        ))
    })
}

impl TryFrom<&LayoutForm> for Layout {
    type Error = Invalid;

    /// A layout as the importer stated it, refused in words where it cannot be one.
    fn try_from(form: &LayoutForm) -> Result<Self, Invalid> {
        let (Some(first), Some(last)) = (form.first_item_row, form.last_item_row) else {
            return Err(Invalid::new("Name the first and the last item rows."));
        };
        let Some(answers) = &form.answers else {
            return Err(Invalid::new(
                "Map the template's answer words to yes and no.",
            ));
        };
        let mut columns = Vec::new();
        for (name, letters) in &form.columns {
            columns.push((column_named(name)?, letters.clone()));
        }
        columns.sort_by_key(|(column, _)| *column);
        let mut header = Vec::new();
        for (name, cell) in &form.header {
            let field = field_named(name)?;
            header.push((
                field,
                HeaderCell::new(
                    cell_of(cell.label.as_deref(), field, "label")?,
                    cell_of(cell.value.as_deref(), field, "value")?,
                )?,
            ));
        }
        let not_applicable = answers
            .not_applicable
            .as_deref()
            .filter(|w| !w.trim().is_empty());
        let words = AnswerWords::new(
            answers.yes.as_deref(),
            answers.no.as_deref(),
            not_applicable,
        )?;
        Self::new(
            form.sheet.as_deref().unwrap_or(""),
            &columns,
            first,
            last,
            &header,
            words,
        )
    }
}

/// A key as the preview shows it: the two forms `ItemKey` derives, and nothing a caller writes.
fn key_of(value: Option<&str>, side: &str) -> Result<ItemKey, Invalid> {
    let key = java_strip(value.unwrap_or(""));
    ItemKey::stored(key)
        .filter(|_| key.chars().count() <= MAX_KEY)
        .ok_or_else(|| {
            Invalid(format!(
                "A pair's {side} item is named by its key as the preview shows it, \"text:…\" or \"id:…\"; \"{}\" is not one.",
                clip(key, 40)
            ))
        })
}

/// `PUT …/pairs`: every pair the draft is to have; an empty list clears them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PairsRequest {
    pub pairs: Option<Vec<Option<ItemPair>>>,
}

impl TryFrom<&PairsRequest> for Vec<ManualPair> {
    type Error = Invalid;

    fn try_from(request: &PairsRequest) -> Result<Self, Invalid> {
        let Some(pairs) = &request.pairs else {
            return Err(Invalid::new("State the pairs — an empty list clears them."));
        };
        pairs
            .iter()
            .map(|pair| {
                let pair = pair.as_ref().ok_or_else(|| {
                    Invalid::new(
                        "A pair names the added item and the removed one; one of them is empty.",
                    )
                })?;
                Ok(ManualPair {
                    added: key_of(pair.added.as_deref(), "added")?,
                    removed: key_of(pair.removed.as_deref(), "removed")?,
                })
            })
            .collect()
    }
}

/// One line's requirement as a request states it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceLine {
    pub item_key: Option<String>,
    pub evidence_kind: Option<String>,
    pub evidence_validity_months: Option<i64>,
}

/// `PUT …/evidence`: the lines whose requirement changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequest {
    pub items: Option<Vec<Option<EvidenceLine>>>,
}

/// One line's rule as a request states it: `null` unbinds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleLine {
    pub item_key: Option<String>,
    #[serde(default)]
    pub rule: Option<Value>,
}

/// `PUT …/rules`: the lines whose rule changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RulesRequest {
    pub items: Option<Vec<Option<RuleLine>>>,
}

fn line_key(key: Option<&str>) -> Result<String, Invalid> {
    let key = key
        .map(java_strip)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            Invalid::new(
                "Each line is named by its \"itemKey\", as the version shows it; one is empty.",
            )
        })?;
    if key.chars().count() > MAX_KEY {
        return Err(Invalid(format!(
            "A line's key is at most {MAX_KEY} characters; \"{}\" is longer.",
            clip(key, 40)
        )));
    }
    Ok(key.to_owned())
}

fn named_once<T>(wanted: &mut Vec<(String, T)>, key: String, value: T) -> Result<(), Invalid> {
    if wanted.iter().any(|(k, _)| *k == key) {
        return Err(Invalid(format!(
            "The line \"{}\" is named twice.",
            clip(&key, 60)
        )));
    }
    wanted.push((key, value));
    Ok(())
}

impl TryFrom<&EvidenceRequest> for Vec<(String, EvidenceRequirement)> {
    type Error = Invalid;

    fn try_from(request: &EvidenceRequest) -> Result<Self, Invalid> {
        let items = request.items.as_ref().filter(|i| !i.is_empty()).ok_or_else(|| {
            Invalid::new(
                "Name the lines whose evidence requirement to set — \"items\", each with its \"itemKey\" and its \"evidenceKind\".",
            )
        })?;
        let mut wanted = Vec::new();
        for line in items {
            let key = line_key(line.as_ref().and_then(|l| l.item_key.as_deref()))?;
            let line = line.as_ref().ok_or_else(|| {
                Invalid::new(
                    "Each line is named by its \"itemKey\", as the version shows it; one is empty.",
                )
            })?;
            let evidence = EvidenceRequirement::new(
                EvidenceRequirement::parse_kind(line.evidence_kind.as_deref())?,
                line.evidence_validity_months,
            )?;
            named_once(&mut wanted, key, evidence)?;
        }
        Ok(wanted)
    }
}

impl TryFrom<&RulesRequest> for Vec<(String, Option<Rule>)> {
    type Error = Invalid;

    fn try_from(request: &RulesRequest) -> Result<Self, Invalid> {
        let items = request.items.as_ref().filter(|i| !i.is_empty()).ok_or_else(|| {
            Invalid::new(
                "Name the lines whose rule to bind — \"items\", each with its \"itemKey\" and its \"rule\", or a null rule to unbind the line.",
            )
        })?;
        let mut wanted = Vec::new();
        for line in items {
            let key = line_key(line.as_ref().and_then(|l| l.item_key.as_deref()))?;
            let rule = match line.as_ref().and_then(|l| l.rule.as_ref()) {
                None | Some(Value::Null) => None,
                Some(node) => Some(Rule::parse(node)?),
            };
            named_once(&mut wanted, key, rule)?;
        }
        Ok(wanted)
    }
}

/// `POST …/derive`: how the new version is known, beside its number; optional.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DeriveRequest {
    pub label: Option<String>,
}

/// `POST …/publish`: the draft's revision the publisher reviewed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub revision: Option<i64>,
}

/// A version's status read back; an unknown one is a defect.
///
/// # Errors
/// [`Invalid`] for a status this version does not know.
pub fn status_of(version: &VersionRow) -> Result<TemplateVersionStatus, Invalid> {
    version.status().ok_or_else(|| {
        Invalid(format!(
            "A template version has an unknown status: {}",
            version.status
        ))
    })
}

/// Only a draft is edited, published — "a change to a published version is a new version".
///
/// # Errors
/// [`Conflict`] `checklist-template-not-draft`.
pub fn require_draft(version: &VersionRow, act: &str) -> Result<(), Conflict> {
    if version.status() == Some(TemplateVersionStatus::Draft) {
        return Ok(());
    }
    Err(Conflict::new(
        Cause::TemplateNotDraft,
        format!(
            "Version {} is {}: only a draft can {act}. A change to a published version is a new version, derived from it.",
            version.ordinal, version.status
        ),
    ))
}

/// # Errors
/// [`Conflict`] `checklist-template-no-layout`.
pub fn require_layout(version: &VersionRow, act: &str) -> Result<(), Conflict> {
    if version.layout.is_some() {
        return Ok(());
    }
    Err(Conflict::new(
        Cause::TemplateNoLayout,
        format!(
            "Version {} has no confirmed layout, so no item: confirm its layout before {act}.",
            version.ordinal
        ),
    ))
}

/// What a person has seen is what is changed: the revision they name is the version's now.
///
/// # Errors
/// [`Invalid`] without a revision; [`Conflict`] `checklist-template-changed` for another.
pub fn require_seen(
    slug: &str,
    version: &VersionRow,
    seen: Option<i64>,
    doing: &str,
) -> Result<(), super::Refusal> {
    let Some(seen) = seen else {
        return Err(Invalid::new(
            "State the revision you read — the version's \"revision\": a draft is changed from what somebody has seen.",
        )
        .into());
    };
    if version.revision != seen {
        return Err(Conflict::new(
            Cause::TemplateChanged,
            format!(
                "Version {} of \"{slug}\" has changed since revision {seen} — it is at revision {}. Read it again before {doing}.",
                version.ordinal, version.revision
            ),
        )
        .into());
    }
    Ok(())
}

/// The conditional update matched nothing: somebody else changed the version first.
#[must_use]
pub fn changed_meanwhile(ordinal: i64) -> Conflict {
    Conflict::new(
        Cause::TemplateChanged,
        format!(
            "Version {ordinal} changed while this was being done — edited, published or retired by somebody else. Read it again."
        ),
    )
}

#[must_use]
pub fn has_draft(slug: &str) -> Conflict {
    Conflict::new(
        Cause::TemplateHasDraft,
        format!(
            "Checklist template \"{slug}\" already has a draft: publish it or set it aside before making another."
        ),
    )
}

/// Who is writing: the signed-in account and its name — never a name taken from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Editor {
    pub account_id: i64,
    pub username: String,
}

impl Editor {
    /// Whether this person wrote the draft: the account, or its name — a name reused by another account
    /// is refused too.
    #[must_use]
    pub fn wrote(&self, authors: &[DraftAuthor]) -> bool {
        let name = java_strip(&self.username);
        authors.iter().any(|a| {
            a.account_id == self.account_id
                || vectispire_kernel::text::java_equals_ignore_case(java_strip(&a.username), name)
        })
    }

    /// The draft's authors with this person among them.
    #[must_use]
    pub fn joining(&self, mut authors: Vec<DraftAuthor>) -> Vec<DraftAuthor> {
        if !authors.iter().any(|a| a.account_id == self.account_id) {
            authors.push(DraftAuthor {
                account_id: self.account_id,
                username: self.username.clone(),
            });
        }
        authors
    }
}

#[must_use]
pub fn author_names(authors: &[DraftAuthor]) -> String {
    authors
        .iter()
        .map(|a| a.username.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Four-eyes on a publication or a retirement: an author of the version may not be the one.
#[must_use]
pub fn written_by_publisher(
    slug: &str,
    ordinal: i64,
    authors: &[DraftAuthor],
    act: &str,
) -> Conflict {
    Conflict::new(
        Cause::FourEyes,
        format!(
            "Four-eyes approval: version {ordinal} of \"{slug}\" was written by {}, so it has to be {act} by somebody else.",
            author_names(authors)
        ),
    )
}

/// `"line 3 (row 7) asks for a file; …; and 4 more"`.
#[must_use]
pub fn lines_described(described: &[String]) -> String {
    let shown = &described[..described.len().min(AUDITED_LINES)];
    let more = described.len().saturating_sub(AUDITED_LINES);
    format!(
        "{}{}",
        shown.join("; "),
        if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        }
    )
}

#[must_use]
pub fn line_count(n: usize) -> String {
    if n == 1 {
        "1 line — ".to_owned()
    } else {
        format!("{n} lines — ")
    }
}

/// The audit sentence of a layout confirmed.
#[must_use]
pub fn layout_confirmed(slug: &str, ordinal: i64, layout: &Layout, items: usize) -> String {
    let words = layout.answers();
    format!(
        "Checklist template \"{slug}\" version {ordinal}: layout confirmed on sheet \"{}\", rows {} to {}, {items} items; answers \"{}\" / \"{}\"{}.",
        layout.sheet(),
        layout.first_item_row(),
        layout.last_item_row(),
        words.yes(),
        words.no(),
        words.not_applicable().map_or_else(
            || ", no not applicable".to_owned(),
            |w| format!(" / \"{w}\" (not applicable)")
        )
    )
}

/// An optional text of a form, trimmed as `String.trim` trims, refused past `max`.
///
/// # Errors
/// [`Invalid`] past `max` characters.
pub fn optional_text(
    value: Option<&str>,
    max: usize,
    what: &str,
) -> Result<Option<String>, Invalid> {
    super::answers::optional(value, max, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert!(Slug::parse(" security-2026 ").is_ok());
        assert!(Slug::parse("-x").is_err());
        assert!(Slug::parse("x-").is_err());
        assert!(Slug::parse("Upper").is_err());
        assert!(Slug::parse(&"a".repeat(65)).is_err());
        assert_eq!(
            Slug::parse("").err().map(|e| e.0).as_deref(),
            Some("A template's slug is 1 to 64 lowercase letters, digits and inner hyphens.")
        );
    }

    #[test]
    fn an_editor_is_compared_as_a_person() {
        let alice = Editor {
            account_id: 1,
            username: "alice".to_owned(),
        };
        let authors = vec![DraftAuthor {
            account_id: 2,
            username: " ALICE ".to_owned(),
        }];
        assert!(alice.wrote(&authors));
        assert_eq!(alice.joining(authors).len(), 2);
    }
}
