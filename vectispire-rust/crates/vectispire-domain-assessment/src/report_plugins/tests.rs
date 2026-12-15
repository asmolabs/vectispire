use super::*;

const IMAGE: &str = "registry.acme.internal/reports/xlsx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn members() -> serde_json::Value {
    serde_json::json!({
        "id": "acme-xlsx",
        "name": "ACME workbook",
        "image": IMAGE,
        "export_schema": 1,
        "output": "r.xlsx",
        "media_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "signature": {"identity": "me@example.com", "issuer": "https://issuer.example"}
    })
}

fn refusal(change: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut value = members();
    change(&mut value);
    serde_json::from_value::<ReportPluginManifest>(value)
        .map_err(|e| e.to_string())
        .and_then(|m| m.validated_for_registration().map_err(|e| e.0))
        .err()
        .unwrap_or_default()
}

#[test]
fn a_sound_manifest_is_registered_and_written_as_jackson_writes_the_record() {
    assert_eq!(refusal(|_| {}), "");
    let manifest: ReportPluginManifest =
        serde_json::from_value(members()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        serde_json::to_string(&manifest).unwrap_or_default(),
        format!(
            "{{\"id\":\"acme-xlsx\",\"name\":\"ACME workbook\",\"image\":\"{IMAGE}\",\"export_schema\":1,\"arguments\":[],\"output\":\"r.xlsx\",\"media_type\":\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\",\"max_output_bytes\":20971520,\"timeout_seconds\":120,\"signature\":{{\"identity\":\"me@example.com\",\"issuer\":\"https://issuer.example\",\"public_key\":null}}}}"
        )
    );
}

#[test]
fn every_rule_refuses_in_javas_words() {
    assert!(refusal(|v| v["media_type"] = "text/html".into()).starts_with("A report plugin produces one of [application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,"));
    assert_eq!(
        refusal(|v| v["export_schema"] = serde_json::Value::Null),
        "A report plugin declares the major of vectispire-project-export it reads (export_schema): it is never handed a document of another."
    );
    assert_eq!(
        refusal(|v| v["export_schema"] = 2.into()),
        "This installation produces vectispire-project-export major 1, not 2: a plugin is never handed a document of another major."
    );
    assert!(
        refusal(|v| v["media_type"] = serde_json::Value::Null)
            .starts_with("A report plugin declares the type of the file it writes (media_type)")
    );
    assert_eq!(
        refusal(|v| v["output"] = " ".into()),
        "A report plugin names the one file it writes in /report/output (output)."
    );
    assert_eq!(
        refusal(|v| v["output"] = "r.xlsm".into()),
        "The output of a plugin producing application/vnd.openxmlformats-officedocument.spreadsheetml.sheet is a file name ending with .xlsx: the name is what a recipient opens."
    );
    assert_eq!(
        refusal(|v| v["max_output_bytes"] = 0.into()),
        "The output's ceiling (max_output_bytes) is 1 to 52428800 bytes."
    );
    assert_eq!(
        refusal(|v| v["timeout_seconds"] = 301.into()),
        "The timeout is between 10 and 300 seconds."
    );
    assert_eq!(
        refusal(|v| v["signature"] = serde_json::Value::Null),
        "A report plugin declares who signed its image — keyless (identity and issuer) or a public key — and there is no waiver: the platform signs what it produces."
    );
    assert_eq!(
        refusal(|v| v["id"] = "Bad".into()),
        "A plugin id is lowercase letters, digits and inner hyphens: documents in the world name it, so it is never renamed nor reused."
    );
}

#[test]
fn a_withdrawal_needs_its_sentence() {
    assert!(withdrawal_justification(Some("bad")).is_err());
    assert_eq!(
        withdrawal_justification(Some(" the renderer leaked the export to its logs ")),
        Ok("the renderer leaked the export to its logs".to_owned())
    );
    let refusal = ReportPluginRefusal::NotPending {
        id: "x".into(),
        digest: "d".into(),
        status: "approved".into(),
    };
    assert_eq!(
        (refusal.code(), refusal.status()),
        ("report-plugin-not-pending", 409)
    );
    assert_eq!(
        refusal.to_string(),
        "Manifest d of \"x\" is not awaiting approval: it is approved."
    );
}
