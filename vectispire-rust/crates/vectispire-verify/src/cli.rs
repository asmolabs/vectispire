//! The command line, shared by `vectispire-verify` and the control plane's `vectispire verify`.

use crate::{AnchorStatus, Inputs, Kind, Report, Verdict};
use std::io::Write;

/// A command line that does not parse (`EX_USAGE`).
pub const USAGE_ERROR: u8 = 64;

pub const USAGE: &str = "\
Verifies a Vectispire document offline, with nothing of the installation but its public key.

usage: vectispire-verify FILE [--key PUBLIC_KEY.pem] [--tsa-cert TSA_OR_CA.pem]... [--anchors ANCHORS.json]
                              [--kind KIND] [--json]

FILE        a scan's evidence package, a project export, the compliance evidence bundle, the transparency
            dossier, the audit dossier, a checklist revision bundle, suggestion export or signed-off
            document (zip), or an audit log as the bundle's section 02 writes it
--key       the installation's document signing key, obtained out of band and pinned
            (GET /api/v1/crypto/public-key.pub) — required for the signed documents
--tsa-cert  the time-stamping authority's certificate, or its CA's, pinned: verifies the audit chain's
            anchors (repeatable; a file may hold several)
--anchors   the anchors document (GET /api/v1/audit-log/anchors) beside a bare audit log; the bundle
            carries its own (section 16)
--kind      fail as unreadable unless FILE is this kind of document: scan-evidence, project-export,
            evidence-bundle, transparency-dossier, audit-dossier, checklist-bundle,
            checklist-suggestions, checklist-document or audit-log
--json      the report as JSON

exit status: 0 valid, 1 invalid (altered, or a signature, digest, link or anchor that does not hold),
             2 unreadable input, 64 usage error
";

#[derive(Debug, Default)]
struct Arguments {
    file: Option<String>,
    key: Option<String>,
    tsa: Vec<String>,
    anchors: Option<String>,
    kind: Option<Kind>,
    json: bool,
    help: bool,
}

fn parse(args: &[String]) -> Result<Arguments, String> {
    let mut parsed = Arguments::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let mut value = |name: &str| {
            rest.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match arg.as_str() {
            "--key" => parsed.key = Some(value("--key")?),
            "--tsa-cert" => parsed.tsa.push(value("--tsa-cert")?),
            "--anchors" => parsed.anchors = Some(value("--anchors")?),
            "--kind" => {
                let name = value("--kind")?;
                parsed.kind = Some(Kind::parse(&name).ok_or_else(|| format!("no kind {name:?}"))?);
            }
            "--json" => parsed.json = true,
            "-h" | "--help" => parsed.help = true,
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            file if parsed.file.is_none() => parsed.file = Some(file.to_owned()),
            extra => return Err(format!("one file at a time ({extra:?} is a second)")),
        }
    }
    Ok(parsed)
}

/// Runs the command line `args` (without the program's name), writing the report to `out` and a usage error
/// to `err`; answers the exit status.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let arguments = match parse(args) {
        Ok(arguments) if arguments.help => {
            let _ = out.write_all(USAGE.as_bytes());
            return 0;
        }
        Ok(Arguments { file: None, .. }) => {
            let _ = write!(err, "no file to verify\n\n{USAGE}");
            return USAGE_ERROR;
        }
        Ok(arguments) => arguments,
        Err(reason) => {
            let _ = write!(err, "{reason}\n\n{USAGE}");
            return USAGE_ERROR;
        }
    };
    let file = arguments.file.clone().unwrap_or_default();
    let report = report(&file, &arguments);
    let written = if arguments.json {
        serde_json::to_string_pretty(&report)
            .map_err(std::io::Error::other)
            .and_then(|json| writeln!(out, "{json}"))
    } else {
        out.write_all(human(&report).as_bytes())
    };
    if written.is_err() {
        return Verdict::Unreadable.exit_code();
    }
    report.verdict.exit_code()
}

fn report(file: &str, arguments: &Arguments) -> Report {
    let unreadable = |detail: String| Report::new(file).unreadable(detail);
    let bytes = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) => return unreadable(format!("{file} cannot be read ({e})")),
    };
    let public_key = match arguments
        .key
        .as_deref()
        .map(std::fs::read_to_string)
        .transpose()
    {
        Ok(key) => key,
        Err(e) => return unreadable(format!("the public key cannot be read ({e})")),
    };
    let mut tsa_certificates = Vec::new();
    for path in &arguments.tsa {
        match std::fs::read_to_string(path) {
            Ok(pem) => {
                let found = vectispire_crypto::timestamp::certificates_from_pem(&pem);
                if found.is_empty() {
                    return unreadable(format!("{path} holds no PEM certificate"));
                }
                tsa_certificates.extend(found);
            }
            Err(e) => return unreadable(format!("{path} cannot be read ({e})")),
        }
    }
    let anchors = match arguments.anchors.as_deref().map(std::fs::read).transpose() {
        Ok(anchors) => anchors,
        Err(e) => return unreadable(format!("the anchors document cannot be read ({e})")),
    };
    crate::verify(
        file,
        &bytes,
        &Inputs {
            public_key,
            tsa_certificates,
            anchors,
            expected: arguments.kind,
        },
    )
}

/// The report for a reader: each check, then the verdict.
#[must_use]
pub fn human(report: &Report) -> String {
    let mut text = format!("{} — {}\n", report.file, report.kind.name());
    for check in &report.checks {
        text.push_str(&format!(
            "  {}  {}: {}\n",
            if check.ok { "ok  " } else { "FAIL" },
            check.name,
            check.detail
        ));
    }
    if let Some(log) = &report.audit_log {
        text.push_str(&format!(
            "  audit log: {} entries, {} verified, {} erased, {} from before the chain; head {}\n",
            log.entries,
            log.verified,
            log.erased,
            log.unverifiable,
            if log.heads.is_empty() {
                "none".to_owned()
            } else {
                log.heads.join(", ")
            }
        ));
    }
    if let Some(link) = &report.first_broken_link {
        text.push_str(&format!(
            "  first broken link: entry {} (position {}): {}\n",
            link.entry, link.position, link.reason
        ));
    }
    let unchecked = report
        .anchors
        .iter()
        .filter(|a| a.status == AnchorStatus::Unchecked)
        .count();
    if unchecked > 0 {
        text.push_str(&format!(
            "  note: {unchecked} anchor(s) held against the log but not verified — no TSA certificate pinned\n"
        ));
    }
    text.push_str(&format!(
        "{}\n",
        match report.verdict {
            Verdict::Valid => "VALID",
            Verdict::Invalid => "INVALID",
            Verdict::Unreadable => "UNREADABLE",
        }
    ));
    text
}
