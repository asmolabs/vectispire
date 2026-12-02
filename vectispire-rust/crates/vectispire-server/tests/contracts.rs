//! The external-contract list (`contracts/external-routes.txt`) names only routes the Java contract
//! has: a typo there would leave a real contract unprotected while looking listed.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

const LIST: &str = include_str!("../../../contracts/external-routes.txt");
const OPENAPI: &str = include_str!("../../../../vectispire-angular/openapi.json");

#[test]
fn every_external_route_exists_in_the_java_contract() {
    let openapi: serde_json::Value = serde_json::from_str(OPENAPI).expect("openapi.json");
    let paths = openapi["paths"].as_object().expect("paths");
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
        // The probe is Spring Actuator's, outside the generated contract.
        if path != "/actuator/health" {
            let operations = paths
                .get(path)
                .unwrap_or_else(|| panic!("{path} is not in openapi.json"));
            assert!(
                operations.get(method.to_lowercase()).is_some(),
                "{method} {path} is not in openapi.json"
            );
        }
        assert!(
            seen.insert((method, path)),
            "{method} {path} is listed twice"
        );
    }
    assert!(seen.len() > 60, "the list was read: {} routes", seen.len());
}
