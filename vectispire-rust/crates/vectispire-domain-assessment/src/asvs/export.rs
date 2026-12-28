//! CSV and JSON export formatting for a project's OWASP ASVS 5.0 assessment.

use vectispire_contracts::asvs::{AsvsDecisionStatus, AsvsProjectView, AsvsSuggestionKind};

/// Exports a project's ASVS 5.0 evaluation as RFC 4180 CSV with spreadsheet formula-injection
/// neutralisation (`=`, `+`, `-`, `@`, `\t`, `\r` prefixed with `'`).
#[must_use]
pub fn to_csv(view: &AsvsProjectView) -> String {
    let mut out = String::from(
        "project,standard_version,target_level,chapter_id,chapter_name,section_id,section_name,req_id,level,description,decision,measured,divergence,open_findings,linked_tests,suggestion,suggestion_supported,suggestion_rationale,comment,evidence_url,decided_by,decided_at\n",
    );
    for req in &view.requirements {
        let decision = req
            .decision
            .as_ref()
            .map(|d| d.status.as_str())
            .unwrap_or_else(|| AsvsDecisionStatus::NotAssessed.wire_name());
        let comment = req
            .decision
            .as_ref()
            .and_then(|d| d.comment.as_deref())
            .unwrap_or("");
        let evidence_url = req
            .decision
            .as_ref()
            .and_then(|d| d.evidence_url.as_deref())
            .unwrap_or("");
        let decided_by = req
            .decision
            .as_ref()
            .map(|d| d.decided_by.as_str())
            .unwrap_or("");
        let decided_at = req
            .decision
            .as_ref()
            .map(|d| d.decided_at.to_string())
            .unwrap_or_default();
        let (suggestion_kind, suggestion_supported, suggestion_rationale) = match &req.suggestion {
            Some(s) => (
                suggestion_word(s.kind),
                if s.supported { "true" } else { "false" },
                s.rationale.as_str(),
            ),
            None => ("", "", ""),
        };

        let fields: [&str; 22] = [
            &view.project_name,
            &view.standard_version,
            view.target_level.wire_name(),
            &req.chapter_id,
            &req.chapter_name,
            &req.section_id,
            &req.section_name,
            &req.req_id,
            req.level.wire_name(),
            &req.description,
            decision,
            req.measured.wire_name(),
            req.divergence.wire_name(),
            &req.findings.len().to_string(),
            &req.tests.len().to_string(),
            suggestion_kind,
            suggestion_supported,
            suggestion_rationale,
            comment,
            evidence_url,
            decided_by,
            &decided_at,
        ];
        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_csv_cell(&mut out, field);
        }
        out.push('\n');
    }
    out
}

const fn suggestion_word(kind: AsvsSuggestionKind) -> &'static str {
    kind.wire_name()
}

fn push_csv_cell(out: &mut String, value: &str) {
    let safe_prefix = value
        .as_bytes()
        .first()
        .is_some_and(|b| matches!(b, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r'));
    let needs_quotes = safe_prefix
        || value
            .bytes()
            .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quotes {
        out.push_str(value);
        return;
    }
    out.push('"');
    if safe_prefix {
        out.push('\'');
    }
    for ch in value.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}
