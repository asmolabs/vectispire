//! A SARIF 2.1.0 log read with the guards every outside document gets — Java's `SarifReport` and
//! `SarifFinding`, walked as Jackson's tree is walked so that the same document says the same thing.
//!
//! The guards: the caller's ceiling before a byte is parsed; [`super::strict_json`]'s bounds (nesting,
//! a string's and a number's length, a key given twice, content after the end); 20 runs and 100,000
//! results; no link — `inlineExternalProperties`, `externalPropertyFileReferences`, a location outside
//! the tree ([`super::sarif_paths`]).
//!
//! **Absent is not empty, as SARIF says itself**: a run without `results` computed none, an empty array
//! found none ([`Run::results`] is an `Option`). A run whose invocation says `executionSuccessful: false`
//! is a tool telling us it failed.

use super::strict_json::{self, Unreadable, as_text, elements, get, text};
use super::{InvalidSarif, has_iso_control, sarif_paths, utf16_len};
use crate::issue::Severity;
use serde_json::Value;
use std::collections::HashMap;

pub const MAX_RUNS: usize = 20;
pub const MAX_RESULTS: usize = 100_000;
/// Longer than any rule identifier worth keeping; the whole value enters the fingerprint.
pub const MAX_RULE_ID: usize = 1_000;
/// A tool name is part of an imported issue's tool key, so it is bounded rather than clipped.
pub const MAX_TOOL_NAME: usize = 100;

/// One result of a run, reduced to what Vectispire keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifFinding {
    /// Enters the fingerprint, whole: a tool that renames a rule loses the triage attached to it.
    pub rule_id: String,
    pub severity: Severity,
    /// Relative to the analysed tree ([`sarif_paths::normalize`]) — a fingerprint input too.
    pub file: Option<String>,
    /// The region's first line; never in the fingerprint.
    pub line: Option<i32>,
    pub message: Option<String>,
    /// OWASP 2021 category (`A01`…`A10`) declared by the rule/result metadata or mapped from its CWE;
    /// read, never inferred.
    pub owasp_category: Option<String>,
    /// Canonical comma-separated CWE list (`CWE-22,CWE-89`) declared by the rule/result; never in the fingerprint.
    pub cwes: Option<String>,
    /// Canonical comma-separated OWASP ASVS requirement IDs (`V1.2.4,V5.3.2`) declared by the rule/result.
    pub asvs_refs: Option<String>,
}

/// One run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// `tool.driver.name`, stripped.
    pub tool_name: String,
    /// `semanticVersion`, else `version`.
    pub tool_version: Option<String>,
    /// False when an invocation says `executionSuccessful: false`.
    pub successful: bool,
    /// `None` when the run carries no `results`: it did not compute any.
    pub results: Option<Vec<SarifFinding>>,
}

/// A log's runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifReport {
    pub runs: Vec<Run>,
}

fn refused(sentence: impl Into<String>) -> InvalidSarif {
    InvalidSarif(sentence.into())
}

impl SarifReport {
    /// Reads a log; `roots` are the absolute directories standing for the analysed tree — empty for a
    /// document whose producer's checkout is unknown (an import).
    pub fn read(document: &[u8], max_bytes: usize, roots: &[&str]) -> Result<Self, InvalidSarif> {
        if document.is_empty() {
            return Err(refused("The SARIF document is empty."));
        }
        if document.len() > max_bytes {
            return Err(refused(format!(
                "The SARIF document is larger than the {max_bytes} bytes accepted."
            )));
        }
        let root = match strict_json::read(document) {
            Ok(root) => root,
            Err(Unreadable::Trailing) => {
                return Err(refused("The SARIF document carries content after its end."));
            }
            Err(Unreadable::Syntax(why)) => {
                return Err(refused(format!(
                    "The SARIF document is not readable JSON: {}",
                    first_line(&why)
                )));
            }
        };
        let Some(root @ Value::Object(_)) = root.as_ref() else {
            return Err(refused("A SARIF document is a JSON object."));
        };
        let version = get(Some(root), "version");
        if crate::scan_artifacts::jackson::as_text(version).as_deref() != Some("2.1.0") {
            return Err(refused(format!(
                "Only SARIF 2.1.0 is read; this document says version \"{}\".",
                as_text(version, "")
            )));
        }
        if present(get(Some(root), "inlineExternalProperties")) {
            return Err(refused(
                "The SARIF document refers to external properties; they are not followed.",
            ));
        }
        let Some(Value::Array(runs)) = get(Some(root), "runs") else {
            return Err(refused("A SARIF document carries a \"runs\" array."));
        };
        if runs.len() > MAX_RUNS {
            return Err(refused(format!(
                "The SARIF document carries more than {MAX_RUNS} runs."
            )));
        }
        let mut budget = MAX_RESULTS;
        let runs = runs
            .iter()
            .map(|run| read_run(run, roots, &mut budget))
            .collect::<Result<_, _>>()?;
        Ok(Self { runs })
    }
}

fn read_run(run: &Value, roots: &[&str], budget: &mut usize) -> Result<Run, InvalidSarif> {
    if !run.is_object() {
        return Err(refused("A SARIF run is a JSON object."));
    }
    if present(get(Some(run), "externalPropertyFileReferences")) {
        return Err(refused(
            "A SARIF run refers to external property files; they are not followed.",
        ));
    }
    let driver = get(get(Some(run), "tool"), "driver");
    let tool_name = match get(driver, "name") {
        Some(Value::String(name)) => vectispire_kernel::text::java_strip(name).to_owned(),
        _ => String::new(),
    };
    if tool_name.is_empty() {
        return Err(refused("A SARIF run names no tool (tool.driver.name)."));
    }
    if utf16_len(&tool_name) > MAX_TOOL_NAME || has_iso_control(&tool_name) {
        return Err(refused(format!(
            "The tool name of a SARIF run is longer than {MAX_TOOL_NAME} characters or carries a control character."
        )));
    }
    let tool_version = text(driver, "semanticVersion").or_else(|| text(driver, "version"));
    let successful = !elements(get(Some(run), "invocations"))
        .into_iter()
        .any(|invocation| {
            get(Some(invocation), "executionSuccessful") == Some(&Value::Bool(false))
        });

    let results = match get(Some(run), "results") {
        None | Some(Value::Null) => {
            return Ok(Run {
                tool_name,
                tool_version,
                successful,
                results: None,
            });
        }
        Some(Value::Array(results)) => results,
        Some(_) => return Err(refused("The \"results\" of a SARIF run are an array.")),
    };
    *budget = budget.checked_sub(results.len()).ok_or_else(|| {
        refused(format!(
            "The SARIF document carries more than {MAX_RESULTS} results."
        ))
    })?;

    let rules = Rules::of(get(driver, "rules"));
    let mut findings = Vec::with_capacity(results.len());
    for (index, result) in results.iter().enumerate() {
        if let Some(finding) = read_finding(result, &rules, roots, index)? {
            findings.push(finding);
        }
    }
    Ok(Run {
        tool_name,
        tool_version,
        successful,
        results: Some(findings),
    })
}

/// A result as a finding, or `None` for one SARIF itself says is not a finding.
fn read_finding(
    result: &Value,
    rules: &Rules<'_>,
    roots: &[&str],
    index: usize,
) -> Result<Option<SarifFinding>, InvalidSarif> {
    if !result.is_object() {
        return Err(refused(format!("Result {index} is not a JSON object.")));
    }
    // `pass` and `notApplicable` are the tool saying there is nothing here; the other kinds (`fail`,
    // the default, `review`, `open`, `informational`) describe something to look at.
    let kind = as_text(get(Some(result), "kind"), "fail");
    if kind == "pass" || kind == "notApplicable" {
        return Ok(None);
    }
    // A suppression the producer accepted — the default status — is a decision already taken where the
    // report was made; importing it as an open issue would undo it here, with nobody's name on it.
    if elements(get(Some(result), "suppressions"))
        .into_iter()
        .any(|suppression| as_text(get(Some(suppression), "status"), "accepted") == "accepted")
    {
        return Ok(None);
    }

    let rule = rules.rule_of(result);
    let rule_id = text(Some(result), "ruleId")
        .or_else(|| text(get(Some(result), "rule"), "id"))
        .or_else(|| text(rule, "id"))
        .ok_or_else(|| {
            refused(format!(
                "Result {index} names no rule: without one it has no identity across runs, and every run would open it again."
            ))
        })?;
    if utf16_len(&rule_id) > MAX_RULE_ID || has_iso_control(&rule_id) {
        return Err(refused(format!(
            "Result {index} has a rule identifier longer than {MAX_RULE_ID} characters or carrying a control character."
        )));
    }

    let location = get(
        elements_at(get(Some(result), "locations"), 0),
        "physicalLocation",
    );
    let uri =
        crate::scan_artifacts::jackson::as_text(get(get(location, "artifactLocation"), "uri"));
    let file = sarif_paths::normalize(uri.as_deref(), roots)?;
    let line = get(get(location, "region"), "startLine")
        .and_then(int_of_number)
        .filter(|line| *line > 0);
    let message = text(get(Some(result), "message"), "text")
        .or_else(|| text(get(rule, "shortDescription"), "text"))
        .or_else(|| text(get(rule, "fullDescription"), "text"));
    let owasp_category = owasp_category(result, rule);
    let cwes = extract_sarif_cwes(result, rule);
    let asvs_refs = extract_sarif_asvs(result, rule);

    Ok(Some(SarifFinding {
        rule_id,
        severity: severity(result, rule),
        file,
        line,
        message,
        owasp_category,
        cwes,
        asvs_refs,
    }))
}

/// `path(0)`: an array's first element, nothing for anything else.
fn elements_at(node: Option<&Value>, index: usize) -> Option<&Value> {
    node.and_then(Value::as_array)
        .and_then(|items| items.get(index))
}

/// `canConvertToInt() ? asInt()`: a number within `int`'s range, cut toward zero.
fn int_of_number(node: &Value) -> Option<i32> {
    let number = node.as_number()?;
    if let Some(whole) = number.as_i64() {
        return i32::try_from(whole).ok();
    }
    let real = number.as_f64()?;
    // Within `int`'s range by the check, so the cast cuts toward zero and saturates nothing.
    #[expect(clippy::cast_possible_truncation)]
    (real >= f64::from(i32::MIN) && real <= f64::from(i32::MAX)).then(|| real.trunc() as i32)
}

/// `isInt()`: an integral number within `int`'s range, as Jackson's tree builds an `IntNode`.
fn is_int(node: Option<&Value>) -> Option<i32> {
    node.and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
}

/// The severity from the most specific statement the producer made: `security-severity` (GitHub's
/// convention, the CVSS scale) of the result then of the rule, then the SARIF level of the result,
/// then of the rule's default configuration — SARIF's own default is `warning`. `note` and `none` are
/// low, not negligible: a tool emitting only notes is still reporting something.
fn severity(result: &Value, rule: Option<&Value>) -> Severity {
    let score = score(get(get(Some(result), "properties"), "security-severity"))
        .or_else(|| score(get(get(rule, "properties"), "security-severity")));
    if let Some(value) = score {
        return if value >= 9.0 {
            Severity::Critical
        } else if value >= 7.0 {
            Severity::High
        } else if value >= 4.0 {
            Severity::Medium
        } else {
            Severity::Low
        };
    }
    let level = text(Some(result), "level")
        .or_else(|| text(get(rule, "defaultConfiguration"), "level"))
        .unwrap_or_else(|| "warning".to_owned())
        .to_lowercase();
    match level.as_str() {
        "error" => Severity::High,
        "note" | "none" => Severity::Low,
        _ => Severity::Medium,
    }
}

/// A score on 0–10: a number, or a string `Double.parseDouble` reads (its float suffixes included).
fn score(value: Option<&Value>) -> Option<f64> {
    let parsed = match value? {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => {
            let text = vectispire_kernel::text::java_trim(text);
            let text = text.strip_suffix(['d', 'D', 'f', 'F']).unwrap_or(text);
            text.parse::<f64>().ok()?
        }
        _ => return None,
    };
    (parsed.is_finite() && (0.0..=10.0).contains(&parsed)).then_some(parsed)
}

/// The OWASP 2021 category declared on a SARIF result or its rule (`owasp`, `owasp_category`, `tags`),
/// falling back to any mapped CWE in `properties`, `taxa`, or `rule.relationships`. Read, never inferred.
fn owasp_category(result: &Value, rule: Option<&Value>) -> Option<String> {
    let result_props = get(Some(result), "properties");
    let rule_props = get(rule, "properties");

    for props in [result_props, rule_props] {
        for key in ["owasp", "owasp_category", "owaspCategory", "tags"] {
            if let Some(found) = first_in_value(get(props, key), |text| {
                crate::owasp_tag::category_of_declaration(text)
            }) {
                return Some(found);
            }
        }
    }

    for props in [result_props, rule_props] {
        for key in ["cwe", "cwes", "cwe_id", "cweId"] {
            if let Some(found) = first_cwe_in_value(get(props, key)) {
                return Some(found);
            }
        }
    }

    for taxon in elements(get(Some(result), "taxa")) {
        if let Some(found) = taxon_cwe(Some(taxon)) {
            return Some(found);
        }
    }
    for relationship in elements(get(rule, "relationships")) {
        let target = get(Some(relationship), "target");
        let component = text(get(target, "toolComponent"), "name");
        if component
            .as_deref()
            .is_some_and(|name| !name.eq_ignore_ascii_case("cwe"))
        {
            continue;
        }
        if let Some(found) = taxon_cwe(target) {
            return Some(found);
        }
    }

    for props in [result_props, rule_props] {
        if let Some(found) = first_in_value(get(props, "tags"), |text| {
            crate::owasp_tag::category_of_cwe_declaration(text).map(str::to_owned)
        }) {
            return Some(found);
        }
    }
    None
}

fn first_in_value(
    value: Option<&Value>,
    reader: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    match value? {
        Value::String(text) => reader(text),
        Value::Array(items) => items.iter().filter_map(Value::as_str).find_map(&reader),
        _ => None,
    }
}

fn first_cwe_in_value(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => cwe_text_or_number(text),
        Value::Number(num) => num
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .and_then(crate::owasp_tag::category_of_cwe)
            .map(str::to_owned),
        Value::Array(items) => items.iter().find_map(|item| first_cwe_in_value(Some(item))),
        _ => None,
    }
}

fn taxon_cwe(node: Option<&Value>) -> Option<String> {
    let id = text(node, "id")?;
    cwe_text_or_number(&id)
}

fn cwe_text_or_number(text: &str) -> Option<String> {
    crate::owasp_tag::category_of_cwe_declaration(text)
        .or_else(|| {
            vectispire_kernel::text::java_trim(text)
                .parse::<u32>()
                .ok()
                .and_then(crate::owasp_tag::category_of_cwe)
        })
        .map(str::to_owned)
}

/// All distinct CWE identifiers declared on a SARIF result or its rule (`properties`, `taxa`,
/// `rule.relationships`, `tags`), formatted canonically (`CWE-22,CWE-89`).
fn extract_sarif_cwes(result: &Value, rule: Option<&Value>) -> Option<String> {
    let mut found = std::collections::BTreeSet::new();
    let result_props = get(Some(result), "properties");
    let rule_props = get(rule, "properties");

    for props in [result_props, rule_props] {
        for key in ["cwe", "cwes", "cwe_id", "cweId", "tags"] {
            collect_cwes_from_value(get(props, key), &mut found);
        }
    }
    for taxon in elements(get(Some(result), "taxa")) {
        if let Some(id) = text(Some(taxon), "id") {
            collect_cwes_from_text(&id, &mut found);
        }
    }
    for relationship in elements(get(rule, "relationships")) {
        let target = get(Some(relationship), "target");
        let component = text(get(target, "toolComponent"), "name");
        if component
            .as_deref()
            .is_some_and(|name| !name.eq_ignore_ascii_case("cwe"))
        {
            continue;
        }
        if let Some(id) = text(target, "id") {
            collect_cwes_from_text(&id, &mut found);
        }
    }
    crate::owasp_tag::format_cwes(&found, 255)
}

fn collect_cwes_from_value(value: Option<&Value>, into: &mut std::collections::BTreeSet<u32>) {
    let Some(value) = value else {
        return;
    };
    match value {
        Value::String(text) => collect_cwes_from_text(text, into),
        Value::Number(num) => {
            if let Some(n) = num.as_u64().and_then(|n| u32::try_from(n).ok())
                && n > 0
            {
                into.insert(n);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_cwes_from_value(Some(item), into);
            }
        }
        _ => {}
    }
}

fn collect_cwes_from_text(text: &str, into: &mut std::collections::BTreeSet<u32>) {
    let extracted = crate::owasp_tag::extract_cwes(text);
    if !extracted.is_empty() {
        into.extend(extracted);
    } else if let Ok(n) = vectispire_kernel::text::java_trim(text).parse::<u32>()
        && n > 0
    {
        into.insert(n);
    }
}

/// All distinct OWASP ASVS requirement IDs (`V1.2.4`, …) explicitly declared in SARIF rule/result
/// properties (`asvs`, `asvs_refs`, `asvsRefs`) or `tags` when prefixed with `asvs`.
fn extract_sarif_asvs(result: &Value, rule: Option<&Value>) -> Option<String> {
    let mut found = std::collections::BTreeSet::new();
    let result_props = get(Some(result), "properties");
    let rule_props = get(rule, "properties");

    for props in [result_props, rule_props] {
        for key in ["asvs", "asvs_refs", "asvsRefs"] {
            collect_asvs_from_value(get(props, key), false, &mut found);
        }
        collect_asvs_from_value(get(props, "tags"), true, &mut found);
    }
    crate::owasp_tag::format_asvs_refs(&found, 255)
}

fn collect_asvs_from_value(
    value: Option<&Value>,
    require_asvs_hint: bool,
    into: &mut std::collections::BTreeSet<String>,
) {
    let Some(value) = value else {
        return;
    };
    match value {
        Value::String(text) => {
            if !require_asvs_hint || text.to_ascii_lowercase().contains("asvs") {
                into.extend(crate::owasp_tag::extract_asvs_refs(text));
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_asvs_from_value(Some(item), require_asvs_hint, into);
            }
        }
        _ => {}
    }
}

/// The driver's rules, reachable by index and by identifier (the first of an identifier wins).
struct Rules<'a> {
    by_index: Vec<&'a Value>,
    by_id: HashMap<String, &'a Value>,
}

impl<'a> Rules<'a> {
    fn of(rules: Option<&'a Value>) -> Self {
        let by_index = elements(rules);
        let mut by_id = HashMap::new();
        for rule in &by_index {
            if let Some(id) = text(Some(rule), "id") {
                by_id.entry(id).or_insert(*rule);
            }
        }
        Self { by_index, by_id }
    }

    fn rule_of(&self, result: &Value) -> Option<&'a Value> {
        // `ruleIndex` when it is an int, else `rule.index`; out of range, the identifier decides.
        let index = is_int(get(Some(result), "ruleIndex"))
            .or_else(|| is_int(get(get(Some(result), "rule"), "index")));
        if let Some(rule) = index
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.by_index.get(i))
        {
            return Some(*rule);
        }
        text(Some(result), "ruleId").and_then(|id| self.by_id.get(&id).copied())
    }
}

/// `present`: there, not `null`, and not an empty container.
fn present(node: Option<&Value>) -> bool {
    match node {
        None | Some(Value::Null) => false,
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(object)) => !object.is_empty(),
        Some(_) => true,
    }
}

/// The parser's first line, cut at 200 characters.
fn first_line(message: &str) -> String {
    let line = message.lines().next().unwrap_or("no detail");
    super::shorten(line, 200)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: usize = 1_000_000;

    fn read(json: &str) -> Result<SarifReport, InvalidSarif> {
        SarifReport::read(json.as_bytes(), CAP, &["/repo/source"])
    }

    fn log(runs: &str) -> String {
        format!(r#"{{"version":"2.1.0","runs":[{runs}]}}"#)
    }

    const RUN: &str = r#"
        {"tool":{"driver":{"name":"acme-lint","semanticVersion":"4.2.0","rules":[
            {"id":"ACME001","defaultConfiguration":{"level":"error"},"shortDescription":{"text":"Forbidden call"}},
            {"id":"ACME002","properties":{"security-severity":"9.1"}}]}},
         "results":[
            {"ruleId":"ACME001","message":{"text":"eval() here"},
             "locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///repo/source/src/a.py"},"region":{"startLine":12}}}]},
            {"ruleIndex":1,"level":"note","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/b.py","uriBaseId":"%SRCROOT%"}}}]},
            {"ruleId":"ACME003","kind":"pass"},
            {"ruleId":"ACME004","suppressions":[{"kind":"inSource"}]},
            {"ruleId":"ACME005","suppressions":[{"kind":"external","status":"rejected"}],"level":"warning"}
         ]}"#;

    fn finding(
        rule: &str,
        severity: Severity,
        file: Option<&str>,
        line: Option<i32>,
        message: Option<&str>,
    ) -> SarifFinding {
        SarifFinding {
            rule_id: rule.to_owned(),
            severity,
            file: file.map(str::to_owned),
            line,
            message: message.map(str::to_owned),
            owasp_category: None,
            cwes: None,
            asvs_refs: None,
        }
    }

    fn message(result: Result<SarifReport, InvalidSarif>) -> String {
        result.expect_err("refused").0
    }

    #[test]
    fn keeps_the_rule_the_path_the_line_the_message_and_a_severity() {
        let report = read(&log(RUN)).expect("read");
        let run = &report.runs[0];
        assert_eq!(run.tool_name, "acme-lint");
        assert_eq!(run.tool_version.as_deref(), Some("4.2.0"));
        assert!(run.successful);
        assert_eq!(
            run.results.as_deref(),
            Some(
                &[
                    finding(
                        "ACME001",
                        Severity::High,
                        Some("src/a.py"),
                        Some(12),
                        Some("eval() here")
                    ),
                    // The rule's security-severity outranks the result's own `note`.
                    finding("ACME002", Severity::Critical, Some("src/b.py"), None, None),
                    finding("ACME005", Severity::Medium, None, None, None),
                ][..]
            )
        );
    }

    #[test]
    fn a_run_without_results_computed_none() {
        let absent = read(&log(r#"{"tool":{"driver":{"name":"t"}}}"#)).expect("read");
        let empty = read(&log(r#"{"tool":{"driver":{"name":"t"}},"results":[]}"#)).expect("read");
        assert_eq!(absent.runs[0].results, None);
        assert_eq!(empty.runs[0].results, Some(Vec::new()));
    }

    #[test]
    fn an_invocation_that_failed_is_a_failed_run() {
        let report = read(&log(
            r#"{"tool":{"driver":{"name":"t"}},"invocations":[{"executionSuccessful":false}],"results":[]}"#,
        ))
        .expect("read");
        assert!(!report.runs[0].successful);
    }

    #[test]
    fn levels_and_scores() {
        let report = read(&log(
            r#"{"tool":{"driver":{"name":"t"}},"results":[
                {"ruleId":"a"},{"ruleId":"b","level":"error"},
                {"ruleId":"c","level":"note"},{"ruleId":"d","level":"none"},
                {"ruleId":"e","properties":{"security-severity":7.0}},
                {"ruleId":"f","properties":{"security-severity":"not a score"},"level":"error"}]}"#,
        ))
        .expect("read");
        let severities: Vec<Severity> = report.runs[0]
            .results
            .as_ref()
            .expect("results")
            .iter()
            .map(|f| f.severity)
            .collect();
        assert_eq!(
            severities,
            [
                Severity::Medium,
                Severity::High,
                Severity::Low,
                Severity::Low,
                Severity::High,
                Severity::High
            ]
        );
    }

    #[test]
    fn refusals_in_javas_words() {
        assert!(
            message(read(&log(
                r#"{"tool":{"driver":{"name":"t"}},"results":[{"message":{"text":"x"}}]}"#
            )))
            .contains("names no rule")
        );
        assert!(
            message(read(&log(r#"{"tool":{"driver":{}},"results":[]}"#)))
                .contains("tool.driver.name")
        );
        let document = log(RUN);
        assert!(
            message(SarifReport::read(
                document.as_bytes(),
                document.len() - 1,
                &[]
            ))
            .contains("larger than")
        );
        assert!(
            message(read(
                r#"{"version":"2.1.0","inlineExternalProperties":[{"guid":"x"}],"runs":[]}"#
            ))
            .contains("external")
        );
        assert!(message(read(&log(
            r#"{"tool":{"driver":{"name":"t"}},"externalPropertyFileReferences":{"results":[{"location":{"uri":"https://x/r.json"}}]}}"#
        )))
        .contains("external"));
        assert!(message(read(&log(
            r#"{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"a","locations":[{"physicalLocation":{"artifactLocation":{"uri":"https://evil/x.java"}}}]}]}"#
        )))
        .contains("outside the analysed tree"));
        assert!(message(read(r#"{"version":"2.0.0","runs":[]}"#)).contains("2.1.0"));
        assert!(
            message(read(&log(
                r#"{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"a\u0000b"}]}"#
            )))
            .contains("control character")
        );
        assert_eq!(message(read("[]")), "A SARIF document is a JSON object.");
        assert_eq!(
            message(SarifReport::read(b"", CAP, &[])),
            "The SARIF document is empty."
        );
    }

    #[test]
    fn a_document_built_to_cost_more_to_read_than_to_send() {
        let deep = format!(
            r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"t","x":{}{}}}}}}}]}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        assert!(read(&deep).is_err());
        assert!(
            message(read(r#"{"version":"2.1.0","version":"2.1.0","runs":[]}"#))
                .contains("not readable")
        );
        assert_eq!(
            message(read(&format!("{}{{}}", log("")))),
            "The SARIF document carries content after its end."
        );
        assert!(message(read("not json")).starts_with("The SARIF document is not readable JSON: "));
    }

    #[test]
    fn more_results_than_the_ceiling() {
        let many = format!(
            "{}{}",
            r#"{"ruleId":"a"},"#.repeat(MAX_RESULTS),
            r#"{"ruleId":"a"}"#
        );
        let document = log(&format!(
            r#"{{"tool":{{"driver":{{"name":"t"}}}},"results":[{many}]}}"#
        ));
        assert!(
            message(SarifReport::read(document.as_bytes(), 100_000_000, &[])).contains("results")
        );
    }

    #[test]
    fn the_rule_is_found_by_index_then_by_identifier() {
        let report = read(&log(
            r#"{"tool":{"driver":{"name":"t","rules":[{"id":"R0","shortDescription":{"text":"zero"}},{"id":"R1","fullDescription":{"text":"one"}}]}},
                "results":[{"rule":{"index":1}},{"ruleId":"R0"},{"ruleIndex":7,"ruleId":"R1"},
                           {"ruleId":"x","locations":[{"physicalLocation":{"region":{"startLine":3.9}}}]},
                           {"ruleId":"y","locations":[{"physicalLocation":{"region":{"startLine":0}}}]}]}"#,
        ))
        .expect("read");
        let results = report.runs[0].results.as_ref().expect("results");
        assert_eq!(results[0].rule_id, "R1");
        assert_eq!(results[0].message.as_deref(), Some("one"));
        assert_eq!(results[1].message.as_deref(), Some("zero"));
        assert_eq!(results[2].message.as_deref(), Some("one"));
        assert_eq!(results[3].line, Some(3));
        assert_eq!(results[4].line, None);
    }

    #[test]
    fn extracts_owasp_2021_from_properties_tags_cwes_and_relationships() {
        let report = read(&log(
            r#"{"tool":{"driver":{"name":"multi","rules":[
                {"id":"TAGGED","properties":{"tags":["HIGH CONFIDENCE","OWASP-A03:2021 - Injection"]}},
                {"id":"CWE_REL","relationships":[{"target":{"id":"CWE-918","toolComponent":{"name":"CWE"}},"kinds":["superset"]}]},
                {"id":"CWE_PROP","properties":{"cwe":[89],"owasp":"A01:2017 - Injection"}},
                {"id":"OVERRIDE","properties":{"owasp":"A02:2021 - Cryptographic Failures"}}
            ]}},
            "results":[
                {"ruleId":"TAGGED"},
                {"ruleId":"CWE_REL"},
                {"ruleId":"CWE_PROP"},
                {"ruleId":"OVERRIDE","properties":{"owasp":["A05:2021 - Security Misconfiguration"]}},
                {"ruleId":"TAXA","taxa":[{"id":"CWE-502"}]},
                {"ruleId":"PLAIN","properties":{"tags":["CWE-22: Path Traversal"]}}
            ]}"#,
        ))
        .expect("read");
        let categories: Vec<Option<&str>> = report.runs[0]
            .results
            .as_ref()
            .expect("results")
            .iter()
            .map(|f| f.owasp_category.as_deref())
            .collect();
        assert_eq!(
            categories,
            [
                Some("A03"),
                Some("A10"),
                Some("A03"),
                Some("A05"),
                Some("A08"),
                Some("A01"),
            ]
        );
    }
}
