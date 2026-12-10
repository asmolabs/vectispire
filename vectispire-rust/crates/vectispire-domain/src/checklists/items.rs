//! A template version's lines: their key, what each asks, and how they are read from the sheet —
//! Java's `ItemKey`, `EvidenceRequirement`, `ChecklistItem`, `TemplateItems` and `TemplateVersion`.
//!
//! **Data contracts.** The key pairs a line across versions and the content digest decides whether it
//! changed; both are stored with the item and compared with what the next version computes. Proven
//! against the JVM (`parity/Checklists.java`).

use super::Invalid;
use super::cells::{CellRef, Sheet};
use super::layout::{Column, Layout};
use super::text::{clip, normalize};
use super::workbook::Workbook;
use std::collections::HashMap;
use std::fmt;
use vectispire_kernel::digest::{sha256_fields, sha256_hex};
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

/// The most characters of an id from an id column.
pub const MAX_ID: usize = 200;

/// What identifies an item across the versions of its template: `id:` and the id column's value, or
/// `text:` and the SHA-256 of the control's text folded to lower case. A row number never is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemKey(String);

impl ItemKey {
    /// # Errors
    /// [`Invalid`] for a blank id, or one past [`MAX_ID`] characters.
    pub fn from_id(id: &str) -> Result<Self, Invalid> {
        let normalized = normalize(id);
        if normalized.is_empty() {
            return Err(Invalid::new("The item's id is blank."));
        }
        if normalized.chars().count() > MAX_ID {
            return Err(Invalid(format!(
                "The item's id is longer than {MAX_ID} characters."
            )));
        }
        Ok(Self(format!("id:{normalized}")))
    }

    /// # Errors
    /// [`Invalid`] for a blank control, which is not an item.
    pub fn from_control(control: &str) -> Result<Self, Invalid> {
        let normalized = normalize(control);
        if normalized.is_empty() {
            return Err(Invalid::new("The item's control is blank."));
        }
        Ok(Self(format!(
            "text:{}",
            sha256_hex(normalized.to_lowercase())
        )))
    }

    /// A key as stored or as the preview shows it: one of the two forms, never anything a caller wrote.
    #[must_use]
    pub fn stored(value: &str) -> Option<Self> {
        (value.starts_with("id:") || value.starts_with("text:")).then(|| Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

wire_enum! {
    /// What proof a "yes" on a line needs before its checklist can be submitted.
    pub enum EvidenceKind {
        None => "none",
        LinkOrFile => "link_or_file",
        File => "file",
    }
}

/// Ten years: a proof said to hold longer is one nobody means to renew.
pub const MAX_VALIDITY_MONTHS: i64 = 120;

/// What proof a line asks for, and for how long a proof holds. Part of the content digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceRequirement {
    kind: EvidenceKind,
    validity_months: Option<i64>,
}

impl EvidenceRequirement {
    pub const NONE: Self = Self {
        kind: EvidenceKind::None,
        validity_months: None,
    };

    /// # Errors
    /// [`Invalid`]: a validity on a line asking for no proof, or one outside 1 to 120 months.
    pub fn new(kind: EvidenceKind, validity_months: Option<i64>) -> Result<Self, Invalid> {
        if kind == EvidenceKind::None && validity_months.is_some() {
            return Err(Invalid::new(
                "A validity applies to a proof, and this line asks for none.",
            ));
        }
        if let Some(months) = validity_months.filter(|m| !(1..=MAX_VALIDITY_MONTHS).contains(m)) {
            return Err(Invalid(format!(
                "A proof's validity is between 1 and {MAX_VALIDITY_MONTHS} months; {months} is not."
            )));
        }
        Ok(Self {
            kind,
            validity_months,
        })
    }

    /// A kind as a request names it, refused in words.
    ///
    /// # Errors
    /// [`Invalid`] naming the three.
    pub fn parse_kind(value: Option<&str>) -> Result<EvidenceKind, Invalid> {
        let wanted = java_strip(value.unwrap_or("")).to_lowercase();
        EvidenceKind::from_wire(&wanted).ok_or_else(|| {
            Invalid(format!(
                "A line's evidence requirement is one of none, link_or_file, file{}",
                if wanted.is_empty() {
                    "; none was given.".to_owned()
                } else {
                    format!("; \"{}\" is not one.", clip(&wanted, 40))
                }
            ))
        })
    }

    #[must_use]
    pub const fn kind(self) -> EvidenceKind {
        self.kind
    }

    #[must_use]
    pub const fn validity_months(self) -> Option<i64> {
        self.validity_months
    }

    /// The form the content digest reads: the kind, and the validity when there is one.
    #[must_use]
    pub fn canonical(self) -> String {
        match self.validity_months {
            Some(months) => format!("{}/{months}", self.kind),
            None => self.kind.wire_name().to_owned(),
        }
    }

    /// How it is described in an audit entry.
    #[must_use]
    pub fn described(self) -> String {
        let asked = match self.kind {
            EvidenceKind::None => "asks for no proof",
            EvidenceKind::LinkOrFile => "asks for a link or a file",
            EvidenceKind::File => "asks for a file",
        };
        match self.validity_months {
            Some(1) => format!("{asked}, holding 1 month"),
            Some(months) => format!("{asked}, holding {months} months"),
            None => asked.to_owned(),
        }
    }
}

/// Ceilings on the template's words, refused rather than clipped: a control cut short asks something
/// else.
pub const MAX_LABEL: usize = 1_000;
pub const MAX_CONTROL: usize = 4_000;
pub const MAX_CONTACT: usize = 255;
pub const MAX_KPI: usize = 4_000;

/// Written into the digest first, so that a change of what it covers is a new prefix.
const DIGEST_FORM: &str = "vectispire/checklist-item/1";

/// One line of a template version: the template's words, as imported, and what the version asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecklistItem {
    pub key: ItemKey,
    /// Its place among the version's items, from 1, in the sheet's order.
    pub position: u32,
    pub domain: String,
    pub objective: String,
    pub control: String,
    /// A role, not an account; out of the digest: who to ask is not what the line asks.
    pub contact: String,
    pub kpi: String,
    /// The sheet row it was read from, which the renderer writes into.
    pub row: u32,
    pub evidence: EvidenceRequirement,
    /// The canonical form of the rule bound to the line.
    pub bound_rule: Option<String>,
}

/// The words of a line as read from a sheet, before they are checked.
#[derive(Debug, Clone, Default)]
pub struct Words<'a> {
    pub domain: &'a str,
    pub objective: &'a str,
    pub control: &'a str,
    pub contact: &'a str,
    pub kpi: &'a str,
}

fn bounded(value: &str, max: usize, what: &str, row: u32) -> Result<String, Invalid> {
    let kept = java_strip(value);
    if kept.chars().count() > max {
        return Err(Invalid(format!(
            "Row {row}: the {what} is longer than {max} characters."
        )));
    }
    Ok(kept.to_owned())
}

impl ChecklistItem {
    /// # Errors
    /// [`Invalid`]: a field too long, or no control — a line that asks nothing is not an item.
    pub fn new(
        key: ItemKey,
        position: u32,
        words: &Words<'_>,
        row: u32,
        evidence: EvidenceRequirement,
        bound_rule: Option<String>,
    ) -> Result<Self, Invalid> {
        let item = Self {
            key,
            position,
            domain: bounded(words.domain, MAX_LABEL, "domain", row)?,
            objective: bounded(words.objective, MAX_LABEL, "objective", row)?,
            control: bounded(words.control, MAX_CONTROL, "control", row)?,
            contact: bounded(words.contact, MAX_CONTACT, "contact", row)?,
            kpi: bounded(words.kpi, MAX_KPI, "KPI", row)?,
            row,
            evidence,
            bound_rule,
        };
        if normalize(&item.control).is_empty() {
            return Err(Invalid(format!(
                "Row {row} has no control: a line that asks nothing is not an item."
            )));
        }
        Ok(item)
    }

    /// SHA-256 over what the line asks, NUL-separated: the normalised domain, objective, control and KPI
    /// text, the evidence requirement, and the bound rule. The key, the position, the row and the
    /// contact stay out.
    #[must_use]
    pub fn content_digest(&self) -> String {
        let rule = self
            .bound_rule
            .as_ref()
            .map_or_else(|| "unbound".to_owned(), |rule| format!("rule:{rule}"));
        let (domain, objective, control, kpi) = (
            normalize(&self.domain),
            normalize(&self.objective),
            normalize(&self.control),
            normalize(&self.kpi),
        );
        let evidence = self.evidence.canonical();
        sha256_fields([
            Some(DIGEST_FORM),
            Some(domain.as_str()),
            Some(objective.as_str()),
            Some(control.as_str()),
            Some(kpi.as_str()),
            Some(evidence.as_str()),
            Some(rule.as_str()),
        ])
    }

    #[must_use]
    pub fn with_key(mut self, key: ItemKey) -> Self {
        self.key = key;
        self
    }
}

fn cell_text(sheet: &Sheet, column: Option<u32>, row: u32) -> String {
    column
        .and_then(|c| CellRef::new(c, row).ok())
        .map_or_else(String::new, |cell| java_strip(sheet.text(cell)).to_owned())
}

/// The items a confirmed layout reads from its sheet: blank domain and objective cells filled down
/// within the item rows — a new domain stops the objective carried from the previous one — and rows
/// without a control left out. Every key unique, every item on a row of the block.
///
/// # Errors
/// [`Invalid`]: no such sheet, no item, two items with one key, a field too long, an id missing.
pub fn read_items(workbook: &Workbook, layout: &Layout) -> Result<Vec<ChecklistItem>, Invalid> {
    let sheet = workbook.sheet(layout.sheet()).ok_or_else(|| {
        Invalid(format!(
            "The layout names sheet \"{}\", which the workbook does not have.",
            layout.sheet()
        ))
    })?;
    let id = layout.column(Column::Id);
    let control = layout.column(Column::Control);
    let mut items: Vec<ChecklistItem> = Vec::new();
    let mut domain = String::new();
    let mut objective = String::new();
    for row in layout.first_item_row()..=layout.last_item_row() {
        let written_domain = cell_text(sheet, layout.column(Column::Domain), row);
        if !written_domain.is_empty() && written_domain != domain {
            domain = written_domain;
            objective.clear();
        }
        let written_objective = cell_text(sheet, layout.column(Column::Objective), row);
        if !written_objective.is_empty() {
            objective = written_objective;
        }
        let control_text = control
            .and_then(|c| CellRef::new(c, row).ok())
            .map_or("", |cell| sheet.text(cell))
            .to_owned();
        if normalize(&control_text).is_empty() {
            continue;
        }
        let key = match id {
            Some(column) => {
                let written = CellRef::new(column, row)
                    .map_or("", |cell| sheet.text(cell))
                    .to_owned();
                let normalized = normalize(&written);
                if normalized.is_empty() {
                    return Err(Invalid(format!(
                        "Row {row} has a control and no id, and the layout says the id column identifies the items."
                    )));
                }
                if normalized.chars().count() > MAX_ID {
                    return Err(Invalid(format!(
                        "Row {row}: the id is longer than {MAX_ID} characters."
                    )));
                }
                ItemKey::from_id(&written)?
            }
            None => ItemKey::from_control(&control_text)?,
        };
        let contact = cell_text(sheet, layout.column(Column::Contact), row);
        let kpi = cell_text(sheet, layout.column(Column::Kpi), row);
        let position = u32::try_from(items.len() + 1).unwrap_or(u32::MAX);
        items.push(ChecklistItem::new(
            key,
            position,
            &Words {
                domain: &domain,
                objective: &objective,
                control: &control_text,
                contact: &contact,
                kpi: &kpi,
            },
            row,
            EvidenceRequirement::NONE,
            None,
        )?);
    }
    if items.is_empty() {
        // A version of nothing would be a checklist every project passes by answering nothing.
        return Err(Invalid(format!(
            "The item rows {} to {} of sheet \"{}\" hold no control: the template has no item.",
            layout.first_item_row(),
            layout.last_item_row(),
            layout.sheet()
        )));
    }
    let mut rows: HashMap<&ItemKey, u32> = HashMap::new();
    for item in &items {
        if let Some(same) = rows.insert(&item.key, item.row) {
            return Err(Invalid(format!(
                "Rows {same} and {} read as the same item{}",
                item.row,
                if id.is_some() {
                    ": they carry the same id."
                } else {
                    ": their controls say the same thing. Name an id column to tell them apart, or reword one of them."
                }
            )));
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_derived_key_folds_case_and_the_digest_does_not() {
        let upper = ItemKey::from_control("Static analysis runs").expect("a key");
        let lower = ItemKey::from_control("  static   analysis runs ").expect("a key");
        assert_eq!(upper, lower);
        assert!(upper.as_str().starts_with("text:"));
        let item = |control: &str| {
            ChecklistItem::new(
                upper.clone(),
                1,
                &Words {
                    control,
                    ..Words::default()
                },
                3,
                EvidenceRequirement::NONE,
                None,
            )
            .expect("an item")
        };
        assert_ne!(
            item("Static analysis runs").content_digest(),
            item("static analysis runs").content_digest()
        );
        assert_eq!(
            item("Static analysis runs").content_digest(),
            item(" Static\u{00A0}analysis runs ").content_digest()
        );
        assert!(ItemKey::from_id("  ").is_err());
        assert_eq!(ItemKey::stored("row:3"), None);
    }

    #[test]
    fn a_validity_belongs_to_a_proof() {
        assert!(EvidenceRequirement::new(EvidenceKind::None, Some(3)).is_err());
        assert!(EvidenceRequirement::new(EvidenceKind::File, Some(121)).is_err());
        let yearly = EvidenceRequirement::new(EvidenceKind::File, Some(12)).expect("a requirement");
        assert_eq!(yearly.canonical(), "file/12");
        assert_eq!(EvidenceRequirement::NONE.canonical(), "none");
    }
}
