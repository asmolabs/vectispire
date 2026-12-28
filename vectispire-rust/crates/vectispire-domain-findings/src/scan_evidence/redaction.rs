//! What is taken out of a scanner's report before it leaves the executor as evidence — Java's
//! `EvidenceRedaction` (decision 0049 §2).
//!
//! **A security boundary, and tested as one**: what passes here is stored in the database, sent over the
//! agent protocol and handed to whoever downloads the bundle. It runs on the executor, before the output is
//! hashed and compressed, so nothing removed here exists anywhere else.
//!
//! **A report this cannot read is not kept at all** (`None`): a redaction that skipped what it did not
//! understand would pass it through whole.

use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// A redacted document, and the names of what was taken out of it: field paths, `*` standing for any key of
/// a map, sorted — what the record's details list, so that an auditor knows the document is not what the
/// tool printed and what is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    pub document: Value,
    pub removed: BTreeSet<String>,
}

/// The shape a kept Gitleaks field must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Text,
    Integer,
    Number,
    TextList,
}

impl Shape {
    fn fits(self, value: &Value) -> bool {
        match self {
            Self::Text => value.is_string(),
            Self::Integer => value.is_i64() || value.is_u64(),
            Self::Number => value.is_number(),
            Self::TextList => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)),
        }
    }
}

/// The only fields of a Gitleaks finding that leave the executor, with the shape each must have.
///
/// **An allowlist, not a removal of `Secret` and `Match`.** Gitleaks has already added a field that carries
/// the value — `Line` — and the next one must be dropped by default rather than shipped until somebody
/// notices. A field of the wrong shape is dropped too: a `Tags` that became an object could carry anything.
///
/// No hash of the secret is kept: a hash of a short or structured credential is a search away from the
/// credential, and `Fingerprint` already identifies the finding (`file:rule:line` without git).
const GITLEAKS_KEPT: [(&str, Shape); 11] = [
    ("RuleID", Shape::Text),
    ("Description", Shape::Text),
    ("File", Shape::Text),
    ("SymlinkFile", Shape::Text),
    ("StartLine", Shape::Integer),
    ("EndLine", Shape::Integer),
    ("StartColumn", Shape::Integer),
    ("EndColumn", Shape::Integer),
    ("Entropy", Shape::Number),
    ("Tags", Shape::TextList),
    ("Fingerprint", Shape::Text),
];

/// What a removed field whose name is not an identifier is listed as: a key is text too, and this list
/// leaves the executor.
const UNLISTABLE: &str = "(a field whose name is not an identifier)";

/// A name Gitleaks would write: `[A-Za-z][A-Za-z0-9_]{0,63}`.
fn listable(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Gitleaks' report, every finding reduced to [`GITLEAKS_KEPT`]; `None` for a document that is not the
/// array of objects Gitleaks writes.
#[must_use]
pub fn gitleaks(report: &Value) -> Option<Redacted> {
    let findings = report.as_array()?;
    let mut removed = BTreeSet::new();
    let mut kept = Vec::with_capacity(findings.len());
    for finding in findings {
        let finding = finding.as_object()?;
        let mut reduced = Map::new();
        for (name, value) in finding {
            let fits = GITLEAKS_KEPT
                .iter()
                .any(|(kept, shape)| kept == name && shape.fits(value));
            if fits {
                reduced.insert(name.clone(), value.clone());
            } else {
                removed.insert(if listable(name) {
                    name.clone()
                } else {
                    UNLISTABLE.to_owned()
                });
            }
        }
        kept.push(Value::Object(reduced));
    }
    Some(Redacted {
        document: Value::Array(kept),
        removed,
    })
}

/// Fields of a Semgrep result's `extra` that are source text, rewritten source, or a digest of it.
///
/// `lines` is the matched lines; `dataflow_trace` quotes the taint's source, sink and every variable
/// between; `fix`, `fixed_lines` and `rendered_fix` are the matched code rewritten. Semgrep's rules include
/// secret detectors, so without this the evidence would carry the very secrets the Gitleaks redaction
/// removes. `fingerprint`, `match_based_id` and `syntactic_id` are digests over the matched code with the
/// rule and the path, all three known to the reader — a search away from a short secret.
///
/// **`message` is kept**, though a rule may interpolate a metavariable into it: it is the finding's
/// description, stored on the issue and shown to everyone who sees the target — wider than this bundle's
/// readers — so removing it here would hide nothing.
const SEMGREP_EXTRA_REMOVED: [&str; 8] = [
    "lines",
    "dataflow_trace",
    "fix",
    "fixed_lines",
    "rendered_fix",
    "fingerprint",
    "match_based_id",
    "syntactic_id",
];

/// Fields of a metavariable binding that hold the code it bound, or a digest of it (`unique_id.md5sum`).
const SEMGREP_METAVARIABLE_REMOVED: [&str; 3] =
    ["abstract_content", "svalue_abstract_content", "md5sum"];

/// Fields of a Semgrep error that quote the analysed file: a syntax error names the token it did not
/// expect, which is whatever the file held there.
const SEMGREP_ERROR_REMOVED: [&str; 3] = ["message", "long_msg", "short_msg"];

/// Semgrep's report with the source text above removed; `None` for a document that is not the object
/// Semgrep writes, or whose results or errors are not lists of objects.
#[must_use]
pub fn semgrep(report: &Value) -> Option<Redacted> {
    let mut copy = report.as_object()?.clone();
    let mut removed = BTreeSet::new();
    if let Some(results) = copy.get_mut("results") {
        for result in objects(results)? {
            let Some(Value::Object(extra)) = result.get_mut("extra") else {
                continue;
            };
            for field in SEMGREP_EXTRA_REMOVED {
                if extra.shift_remove(field).is_some() {
                    removed.insert(format!("results.extra.{field}"));
                }
            }
            match extra.get_mut("metavars") {
                Some(Value::Object(bindings)) => {
                    for binding in bindings.values_mut() {
                        remove_everywhere(
                            binding,
                            &SEMGREP_METAVARIABLE_REMOVED,
                            "results.extra.metavars.*",
                            &mut removed,
                        );
                    }
                }
                None => {}
                Some(_) => {
                    extra.shift_remove("metavars");
                    removed.insert("results.extra.metavars".to_owned());
                }
            }
        }
    }
    if let Some(errors) = copy.get_mut("errors") {
        for error in objects(errors)? {
            for field in SEMGREP_ERROR_REMOVED {
                if error.shift_remove(field).is_some() {
                    removed.insert(format!("errors.{field}"));
                }
            }
        }
    }
    Some(Redacted {
        document: Value::Object(copy),
        removed,
    })
}

/// Checkov's report without its code blocks — the lines of the checked file, which its secrets framework
/// fills with what it found. The scanner runs it with `--compact`, which prints none; removed here as well
/// so that an image override, or a version that ignores the flag, does not change what leaves.
///
/// `None` for a document that is neither an object nor an array.
#[must_use]
pub fn checkov(report: &Value) -> Option<Redacted> {
    if !(report.is_object() || report.is_array()) {
        return None;
    }
    let mut copy = report.clone();
    let mut removed = BTreeSet::new();
    remove_everywhere(&mut copy, &["code_block"], "**", &mut removed);
    Some(Redacted {
        document: copy,
        removed,
    })
}

/// Each element of a list of objects, mutably; `None` when it is not one — `null` included, as Java's
/// `eachObject` refuses it.
fn objects(list: &mut Value) -> Option<Vec<&mut Map<String, Value>>> {
    list.as_array_mut()?
        .iter_mut()
        .map(Value::as_object_mut)
        .collect()
}

/// Removes every field of those names at any depth beneath `node`, listing each under `prefix`.
fn remove_everywhere(
    node: &mut Value,
    names: &[&str],
    prefix: &str,
    removed: &mut BTreeSet<String>,
) {
    match node {
        Value::Object(object) => {
            for name in names {
                if object.shift_remove(*name).is_some() {
                    removed.insert(format!("{prefix}.{name}"));
                }
            }
            for child in object.values_mut() {
                remove_everywhere(child, names, prefix, removed);
            }
        }
        Value::Array(items) => {
            for child in items {
                remove_everywhere(child, names, prefix, removed);
            }
        }
        _ => {}
    }
}
