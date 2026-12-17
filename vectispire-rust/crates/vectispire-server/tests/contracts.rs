//! The external-contract list (`contracts/external-routes.txt`) names only routes in `contracts/openapi.json`:
//! a typo there would leave a real contract unprotected while looking listed.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

const LIST: &str = include_str!("../../../contracts/external-routes.txt");
const OPENAPI: &str = include_str!("../../../contracts/openapi.json");

/// Normalises parameter names (`{scanId}` / `{scan_id}`) and trailing suffixed captures
/// (`{keyId}.pub` / `{file}`) so `external-routes.txt` compares cleanly against `openapi.json`.
fn shape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        out.push_str("{}");
        let tail = &after[close + 1..];
        // A trailing `.ext` after a capture (`{keyId}.pub`, `{token}.svg`) is served as `{file}`.
        if tail.starts_with('.') && !tail.contains('/') {
            return out;
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

#[test]
fn every_external_route_exists_in_the_openapi_contract() {
    let openapi: serde_json::Value = serde_json::from_str(OPENAPI).expect("openapi.json");
    let paths = openapi["paths"].as_object().expect("paths");
    let shaped: BTreeMap<String, &serde_json::Value> =
        paths.iter().map(|(k, v)| (shape(k), v)).collect();
    let mut seen = BTreeSet::new();
    for line in LIST
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [method, path, family] = fields[..] else {
            panic!("malformed line: {line}")
        };
        assert!(
            ["agent", "ci", "inbound"].contains(&family),
            "unknown family in: {line}"
        );
        let operations = shaped
            .get(&shape(path))
            .unwrap_or_else(|| panic!("{path} is not in openapi.json"));
        assert!(
            operations.get(method.to_lowercase()).is_some(),
            "{method} {path} is not in openapi.json"
        );
        assert!(
            seen.insert((method, path)),
            "{method} {path} is listed twice"
        );
    }
    assert!(seen.len() > 60, "the list was read: {} routes", seen.len());
}
