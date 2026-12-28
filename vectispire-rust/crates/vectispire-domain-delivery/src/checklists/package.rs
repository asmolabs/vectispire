//! A checklist package: the organisation's workbook and everything a person would otherwise state about
//! it by hand — its layout, the proof some lines ask for, the rule each measured line is judged by — in
//! one JSON file, installed in one gesture.
//!
//! **Why one file.** A template imported by hand is three forms filled in after the upload, and the
//! layout's is the one the importer cannot propose (an identifier column is never guessed). Typed
//! again on each installation, the same workbook ends up measured by rules that differ by a digit.
//! The package is written once, beside the workbook, by whoever owns the checklist, and reviewed
//! like any other file.
//!
//! **Read whole before anything is written.** [`Package::parse`] refuses a package in words — its
//! format, its workbook's digest, its layout, each rule — and [`Package::require_lines`] refuses a
//! line the workbook does not have under the layout stated. A package that passes both installs; one
//! that fails either leaves no draft behind, so a typo in the fourteenth rule is not a half-made
//! template somebody has to find and set aside.
//!
//! **It publishes nothing.** The result is a draft: what projects open their checklists on is what a
//! person has read, and with four-eyes on, a person who did not install it.

use super::Invalid;
use super::items::{ChecklistItem, EvidenceRequirement};
use super::layout::Layout;
use super::rule::Rule;
use super::template::{
    EvidenceRequest, MAX_LABEL, MAX_NAME, PACKAGE_SCHEMA, PackageRequest, RulesRequest, Slug,
    TryFromEvidenceRequest, TryFromLayoutForm, TryFromRulesRequest, WORKBOOK_LIMIT, optional_text,
};
use super::text::clip;
use base64::Engine as _;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::text::java_strip;

/// What a refusal shows of a line's key: a `text:` key whole — five characters and a digest's sixty-four —,
/// since the keys it lists are there to be copied into the package.
const MAX_NAMED_KEY: usize = 80;

/// A package as it was read: every part already what the template routes would have accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub slug: Slug,
    pub name: Option<String>,
    pub label: Option<String>,
    /// The `.xlsx` as the package carried it; its digest already compared when one was stated.
    pub workbook: Vec<u8>,
    pub layout: Layout,
    pub evidence: Vec<(String, EvidenceRequirement)>,
    pub rules: Vec<(String, Rule)>,
}

impl Package {
    /// # Errors
    /// [`Invalid`], naming the part that is not what a package holds.
    pub fn parse(request: &PackageRequest) -> Result<Self, Invalid> {
        // A later format may give a field another meaning: reading it as this one would bind rules
        // nobody wrote.
        let schema = request.schema_version.as_deref().map(java_strip);
        if schema != Some(PACKAGE_SCHEMA) {
            return Err(Invalid(format!(
                "A checklist package states its format, \"schemaVersion\": \"{PACKAGE_SCHEMA}\"; this one states {}.",
                schema.map_or_else(|| "none".to_owned(), |s| format!("\"{}\"", clip(s, 20)))
            )));
        }
        let slug = Slug::parse(request.slug.as_deref().unwrap_or(""))?;
        let name = optional_text(request.name.as_deref(), MAX_NAME, "The template's name")?;
        let label = optional_text(request.label.as_deref(), MAX_LABEL, "The version's label")?;
        let workbook = workbook_of(request)?;
        let Some(form) = &request.layout else {
            return Err(Invalid::new(
                "A checklist package states its workbook's \"layout\": the sheet, the columns, the item rows, the header cells and the answer words.",
            ));
        };
        let layout = Layout::try_from_form(form)?;
        let evidence = if request.evidence.is_empty() {
            Vec::new()
        } else {
            <Vec<_> as TryFromEvidenceRequest>::try_from_request(&EvidenceRequest {
                items: Some(request.evidence.clone()),
            })?
        };
        let rules = if request.rules.is_empty() {
            Vec::new()
        } else {
            bound(<Vec<_> as TryFromRulesRequest>::try_from_request(
                &RulesRequest {
                    items: Some(request.rules.clone()),
                },
            )?)?
        };
        Ok(Self {
            slug,
            name,
            label,
            workbook,
            layout,
            evidence,
            rules,
        })
    }

    /// Every line the package names is one the workbook has under the package's layout.
    ///
    /// # Errors
    /// [`Invalid`] naming the first line that is not, and the keys the layout does read.
    pub fn require_lines(&self, items: &[ChecklistItem]) -> Result<(), Invalid> {
        let named = self
            .evidence
            .iter()
            .map(|(key, _)| (key, "evidence"))
            .chain(self.rules.iter().map(|(key, _)| (key, "rules")));
        for (key, part) in named {
            if !items.iter().any(|item| item.key.as_str() == key) {
                let known: Vec<&str> = items.iter().take(5).map(|i| i.key.as_str()).collect();
                return Err(Invalid(format!(
                    "The package's \"{part}\" name the line \"{}\", which its workbook does not have under its layout; the {} it reads {}.",
                    clip(key, MAX_NAMED_KEY),
                    if items.len() == 1 { "line" } else { "lines" },
                    if items.is_empty() {
                        "are none".to_owned()
                    } else {
                        format!(
                            "begin {}",
                            known
                                .iter()
                                .map(|k| format!("\"{}\"", clip(k, MAX_NAMED_KEY)))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                )));
            }
        }
        Ok(())
    }
}

/// A package binds; it has nothing to unbind, so a line named without its rule is a rule somebody
/// forgot — installed as it is, the line would silently be one a person answers.
fn bound(lines: Vec<(String, Option<Rule>)>) -> Result<Vec<(String, Rule)>, Invalid> {
    lines
        .into_iter()
        .map(|(key, rule)| {
            rule.map(|rule| (key.clone(), rule)).ok_or_else(|| {
                Invalid(format!(
                    "The package names the line \"{}\" among its \"rules\" without a rule; leave out a line Vectispire does not measure.",
                    clip(&key, MAX_NAMED_KEY)
                ))
            })
        })
        .collect()
}

fn workbook_of(request: &PackageRequest) -> Result<Vec<u8>, Invalid> {
    let carried = request.workbook.as_ref();
    let encoded = carried
        .and_then(|w| w.base64.as_deref())
        .map(java_strip)
        .filter(|b| !b.is_empty())
        .ok_or_else(|| {
            Invalid::new(
                "A checklist package carries its workbook: \"workbook\", with the .xlsx in \"base64\".",
            )
        })?;
    // Refused on its length before it is decoded: the ceiling is the workbook route's own.
    if encoded.len() / 4 * 3 > WORKBOOK_LIMIT + 3 {
        return Err(Invalid(format!(
            "The package's workbook is larger than {WORKBOOK_LIMIT} bytes, the most a template's workbook weighs."
        )));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| {
            Invalid::new(
                "The package's workbook is not standard base64: the .xlsx file's bytes, encoded on one line with its padding.",
            )
        })?;
    if bytes.len() > WORKBOOK_LIMIT {
        return Err(Invalid(format!(
            "The package's workbook is larger than {WORKBOOK_LIMIT} bytes, the most a template's workbook weighs."
        )));
    }
    if let Some(stated) = carried
        .and_then(|w| w.sha256.as_deref())
        .map(java_strip)
        .filter(|s| !s.is_empty())
    {
        let found = sha256_hex(&bytes);
        if !stated.eq_ignore_ascii_case(&found) {
            let file = carried
                .and_then(|w| w.file_name.as_deref())
                .map(java_strip)
                .filter(|n| !n.is_empty())
                .map_or_else(String::new, |n| format!(" ({})", clip(n, 80)));
            return Err(Invalid(format!(
                "The package states its workbook{file} as sha256 {}, and the workbook it carries is {found}: the layout and the rules were written for another file.",
                clip(stated, 64)
            )));
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn request(change: impl FnOnce(&mut Value)) -> PackageRequest {
        let bytes = b"not a workbook, and parsing a package does not open it";
        let mut package = json!({
            "schemaVersion": "1.0",
            "slug": "release",
            "name": "Release checklist",
            "label": "1.1",
            "workbook": {
                "fileName": "release.xlsx",
                "sha256": sha256_hex(bytes),
                "base64": base64::engine::general_purpose::STANDARD.encode(bytes),
            },
            "layout": {
                "sheet": "Checklist",
                "columns": {"id": "A", "control": "C", "answer": "F", "comment": "G"},
                "firstItemRow": 7,
                "lastItemRow": 11,
                "header": {},
                "answers": {"yes": "oui", "no": "non"}
            },
            "evidence": [{"itemKey": "id:SEC-13", "evidenceKind": "file", "evidenceValidityMonths": 12}],
            "rules": [{"itemKey": "id:SEC-07", "rule": {"kind": "component_present", "maxAgeDays": 8,
                "components": [{"purlPrefix": "pkg:maven/org.example/security-core"}]}}]
        });
        change(&mut package);
        serde_json::from_value(package).expect("a package's shape")
    }

    fn refusal(change: impl FnOnce(&mut Value)) -> String {
        Package::parse(&request(change)).expect_err("refused").0
    }

    #[test]
    fn a_package_reads_into_what_the_template_routes_accept() {
        let package = Package::parse(&request(|_| {})).expect("a package");
        assert_eq!(package.slug.as_str(), "release");
        assert_eq!(package.label.as_deref(), Some("1.1"));
        assert_eq!(package.layout.first_item_row(), 7);
        assert_eq!(package.evidence.len(), 1);
        assert_eq!(package.rules[0].0, "id:SEC-07");
    }

    #[test]
    fn a_package_without_lines_is_a_layout_alone() {
        let package = Package::parse(&request(|p| {
            p["evidence"] = json!([]);
            p.as_object_mut().expect("object").remove("rules");
        }))
        .expect("a package");
        assert!(package.evidence.is_empty() && package.rules.is_empty());
    }

    #[test]
    fn another_format_is_refused_before_anything_is_read() {
        assert!(refusal(|p| p["schemaVersion"] = json!("2.0")).contains("this one states \"2.0\""),);
        assert!(refusal(|p| p["schemaVersion"] = Value::Null).contains("this one states none"));
    }

    #[test]
    fn a_workbook_that_is_not_the_one_stated_is_refused() {
        let other = refusal(|p| p["workbook"]["sha256"] = json!("0".repeat(64)));
        assert!(
            other.contains("(release.xlsx)") && other.contains("another file"),
            "{other}"
        );
        // Upper case is the same digest: the comparison is of the bytes, not of a spelling.
        let upper =
            sha256_hex(b"not a workbook, and parsing a package does not open it").to_uppercase();
        assert!(Package::parse(&request(|p| p["workbook"]["sha256"] = json!(upper))).is_ok());
        assert!(Package::parse(&request(|p| p["workbook"]["sha256"] = Value::Null)).is_ok());
    }

    #[test]
    fn a_missing_or_unreadable_workbook_is_refused() {
        assert!(refusal(|p| p["workbook"] = Value::Null).contains("carries its workbook"));
        assert!(
            refusal(|p| p["workbook"]["base64"] = json!("  ")).contains("carries its workbook")
        );
        assert!(
            refusal(|p| p["workbook"]["base64"] = json!("@@@@")).contains("not standard base64")
        );
        let large = "A".repeat((WORKBOOK_LIMIT + 3) / 3 * 4 + 8);
        assert!(refusal(|p| p["workbook"]["base64"] = json!(large)).contains("larger than"));
    }

    #[test]
    fn the_layout_the_slug_and_each_line_are_refused_as_the_routes_refuse_them() {
        assert!(refusal(|p| p["slug"] = json!("Release!")).contains("lowercase letters"));
        assert!(refusal(|p| p["layout"] = Value::Null).contains("\"layout\""));
        assert!(
            refusal(|p| p["layout"]["columns"]["answer"] = json!("C")).contains("both column C")
        );
        assert!(refusal(|p| p["rules"][0]["rule"]["kind"] = json!("magic")).contains("magic"));
        assert!(refusal(|p| p["rules"][0]["rule"] = Value::Null).contains("without a rule"));
        assert!(
            refusal(|p| {
                let again = p["rules"][0].clone();
                p["rules"].as_array_mut().expect("array").push(again);
            })
            .contains("named twice")
        );
    }

    #[test]
    fn a_line_the_workbook_does_not_have_is_named() {
        let package = Package::parse(&request(|_| {})).expect("a package");
        let refused = package.require_lines(&[]).expect_err("no line");
        assert!(
            refused
                .0
                .contains("\"evidence\" name the line \"id:SEC-13\"")
                && refused.0.contains("are none"),
            "{}",
            refused.0
        );
    }

    /// The keys a refusal lists are copied into the package: one cut short is a line that does not exist.
    #[test]
    fn a_refusal_shows_a_text_key_whole() {
        let key = format!("text:{}", "a".repeat(64));
        let named = refusal(|p| {
            p["rules"][0]["itemKey"] = json!(key);
            p["rules"][0]["rule"] = Value::Null;
        });
        assert!(named.contains(&format!("\"{key}\"")), "{named}");
    }
}
