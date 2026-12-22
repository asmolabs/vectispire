//! The antivirus on uploads (ASVS V5.4.3): ClamAV's clamd scans every file a person or a pipeline uploads, before
//! anything of it is parsed or stored — `VECTISPIRE_CLAMAV_ADDRESS` (`host[:port]`).
//!
//! **Every upload, not only the proofs** ([`UploadKind::ALL`]): the checklist proofs are the files served back, but
//! the workbook and the build SBOM are stored too, and the imports are parsed by Vectispire's readers. The cost is
//! a local stream of at most 32 MiB per upload, and a stream per file of a rule set (about a millisecond each). Not scanned: the agent's result (the agent's own output, signed by
//! its key — a repository of malware samples must still be scannable) and the tracker webhook's JSON event, which
//! are no files anybody chose.
//!
//! **Fails closed once configured.** clamd unreachable, slow, erroring or answering something else: the upload is
//! refused 503 `antivirus-unavailable`, and nothing is stored. A file clamd finds malware in: 422 `upload-infected`
//! naming the signature, nothing stored, audited `UPLOAD_INFECTED`, which the SIEM receives as
//! `MALWARE_UPLOAD_REFUSED`. **Checked at start** ([`start`]): `PING`, then a stream of the largest upload scanned —
//! clamd past its `StreamMaxLength` would refuse it, and with `AlertExceedsMax` past its `MaxFileSize` would flag it —
//! so a configuration that would refuse a legitimate upload stops the start rather than a person's upload.
//!
//! **Not configured**: uploads are accepted unscanned, as before, and the start says so in the log. The health
//! probe does not report clamd: an instance whose clamd stopped still serves everything but uploads, which say why.

pub mod clamd;

use crate::auth::{Admission, Caller, Requirement};
use crate::config::ConfigError;
use crate::error::{ApiError, ApiResult};
use crate::outbound::OutboundGuard;
use crate::state::AppState;
use axum::http::StatusCode;
use clamd::{Clamd, ClamdError, ClamdSettings, Verdict};
use std::sync::Arc;
use std::time::Duration;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::problem::ProblemCode;
use vectispire_kernel::digest::sha256_hex;

/// `VECTISPIRE_CLAMAV_ADDRESS`.
pub(crate) const ADDRESS: &str = "VECTISPIRE_CLAMAV_ADDRESS";
/// `VECTISPIRE_CLAMAV_CONNECT_TIMEOUT`, a duration (`5s`, `PT5S`).
pub(crate) const CONNECT_TIMEOUT: &str = "VECTISPIRE_CLAMAV_CONNECT_TIMEOUT";
/// `VECTISPIRE_CLAMAV_SCAN_TIMEOUT`, a duration.
pub(crate) const SCAN_TIMEOUT: &str = "VECTISPIRE_CLAMAV_SCAN_TIMEOUT";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How many files of one upload are streamed to clamd at once — a rule set's thousands — each on a connection of
/// its own: enough to keep clamd's threads busy, few enough that one upload does not take them all (clamd's
/// `MaxThreads` is ten by default).
pub(crate) const LANES: usize = 4;

/// The most one upload's scanning may take, all its files together: under the long request deadline
/// (`pipeline::LONG_ROUTES`, ten minutes by default). Each file has the scan timeout besides; eight thousand files
/// at that timeout one after the other would have been days.
pub(crate) const UPLOAD_BUDGET: Duration = Duration::from_secs(5 * 60);

// `sweep_files` joins its lanes by name.
const _: () = assert!(LANES == 4);
/// Under the standard request deadline (60 s), so a slow clamd is answered as the antivirus's 503 on the routes that
/// have no longer one; a 32 MiB stream takes clamd a few seconds.
const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(50);

/// What an upload is — the route it arrives on, its ceiling, and how the refusal names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadKind {
    SarifReport,
    CoverageReport,
    TestReport,
    BuildSbom,
    VexDocument,
    RuleSet,
    ChecklistWorkbook,
    /// A checklist package's workbook, decoded: what is scanned is the file, not the JSON around it.
    ChecklistPackage,
    ChecklistProof,
}

impl UploadKind {
    /// Every upload route — each one scanned.
    pub(crate) const ALL: [Self; 9] = [
        Self::SarifReport,
        Self::CoverageReport,
        Self::TestReport,
        Self::BuildSbom,
        Self::VexDocument,
        Self::RuleSet,
        Self::ChecklistWorkbook,
        Self::ChecklistPackage,
        Self::ChecklistProof,
    ];

    #[must_use]
    pub const fn route(self) -> &'static str {
        match self {
            Self::SarifReport => "POST /api/v1/repositories/{id}/sarif-imports",
            Self::CoverageReport => "POST /api/v1/repositories/{id}/coverage-imports",
            Self::TestReport => "POST /api/v1/repositories/{id}/test-report-imports",
            Self::BuildSbom => "POST /api/v1/repositories/{id}/build-sbom-imports",
            Self::VexDocument => "POST /api/v1/vex/ingest",
            Self::RuleSet => "POST /api/v1/rule-sets",
            Self::ChecklistWorkbook => "POST /api/v1/checklist-templates/{slug}/versions",
            Self::ChecklistPackage => "POST /api/v1/checklist-packages",
            Self::ChecklistProof => {
                "POST /api/v1/projects/{id}/checklists/{revision}/items/{item}/evidence/files"
            }
        }
    }

    /// The most clamd is sent in one stream for an upload of this kind: the route's ceiling — for a rule set, one
    /// of its files, each scanned on its own.
    #[must_use]
    pub const fn ceiling(self) -> usize {
        use vectispire_domain::imports::ceilings;
        match self {
            Self::SarifReport => ceilings::SARIF,
            Self::CoverageReport => ceilings::COVERAGE,
            Self::TestReport => ceilings::TEST_REPORT,
            Self::BuildSbom => ceilings::SBOM,
            Self::VexDocument => vectispire_domain::vex_ingest::BODY_LIMIT,
            Self::RuleSet => vectispire_domain::rule_set::MAX_FILE_BYTES,
            Self::ChecklistWorkbook | Self::ChecklistPackage => {
                vectispire_domain::checklists::template::WORKBOOK_LIMIT
            }
            Self::ChecklistProof => crate::routes::project_checklists::EVIDENCE_LIMIT,
        }
    }

    /// The upload's name in a sentence.
    #[must_use]
    pub(crate) const fn described(self) -> &'static str {
        match self {
            Self::SarifReport => "SARIF report",
            Self::CoverageReport => "coverage report",
            Self::TestReport => "test report",
            Self::BuildSbom => "build SBOM",
            Self::VexDocument => "VEX document",
            Self::RuleSet => "rule set",
            Self::ChecklistWorkbook => "checklist workbook",
            Self::ChecklistPackage => "checklist package's workbook",
            Self::ChecklistProof => "checklist proof",
        }
    }

    /// The upload clamd must accept whole: the largest ceiling of all — what the start streams to it.
    #[must_use]
    pub fn largest() -> Self {
        Self::ALL
            .into_iter()
            .max_by_key(|kind| kind.ceiling())
            .unwrap_or(Self::ChecklistProof)
    }
}

/// One upload, as the refusal and the audit entry name it.
#[derive(Debug, Clone)]
pub(crate) struct Upload {
    pub kind: UploadKind,
    /// The audit entry's resource: the repository, the template's version, the checklist…
    pub resource: String,
}

impl Upload {
    #[must_use]
    pub(crate) fn new(kind: UploadKind, resource: impl Into<String>) -> Self {
        Self {
            kind,
            resource: resource.into(),
        }
    }
}

/// One file of an upload, **scanned on its own**: an engine recognises a file's type, and signatures such as
/// EICAR's, from the file's first bytes, which a file appended to another no longer has.
#[derive(Debug, Clone, Copy)]
pub(crate) struct File<'a> {
    /// The name the uploader gave it, when it has one.
    pub name: Option<&'a str>,
    pub content: &'a [u8],
}

impl<'a> File<'a> {
    #[must_use]
    pub(crate) const fn new(content: &'a [u8]) -> Self {
        Self {
            name: None,
            content,
        }
    }

    #[must_use]
    pub(crate) const fn named(name: &'a str, content: &'a [u8]) -> Self {
        Self {
            name: Some(name),
            content,
        }
    }
}

/// This deployment's antivirus.
#[derive(Debug, Clone, Default)]
pub enum Antivirus {
    /// `VECTISPIRE_CLAMAV_ADDRESS` unset: uploads are not scanned.
    #[default]
    Off,
    /// clamd, checked at start.
    ClamAv(Arc<Clamd>),
}

impl Antivirus {
    #[must_use]
    pub const fn active(&self) -> bool {
        matches!(self, Self::ClamAv(_))
    }
}

/// `VECTISPIRE_CLAMAV_*`: `None` when no address is set (or a blank one). Read by [`crate::config`].
///
/// # Errors
/// An address that is not `host[:port]` — a URL, a path, a port outside 1–65535 — or a timeout that is not a
/// positive duration, naming the variable.
pub(crate) fn settings(
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<ClamdSettings>, ConfigError> {
    let Some(raw) = env(ADDRESS).filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    let (host, port) = host_and_port(raw.trim()).ok_or_else(|| ConfigError::Invalid {
        name: ADDRESS,
        reason: format!(
            "{raw:?} is not host[:port] — clamd's TCP address, such as clamav:3310 (no scheme, no path; clamd speaks no TLS)"
        ),
    })?;
    Ok(Some(ClamdSettings {
        host,
        port,
        connect_timeout: timeout(env, CONNECT_TIMEOUT)?.unwrap_or(DEFAULT_CONNECT_TIMEOUT),
        scan_timeout: timeout(env, SCAN_TIMEOUT)?.unwrap_or(DEFAULT_SCAN_TIMEOUT),
    }))
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`; the port 3310 when absent.
fn host_and_port(text: &str) -> Option<(String, u16)> {
    if text.contains(['/', '@', '?', '#']) || text.chars().any(char::is_whitespace) {
        return None;
    }
    let (host, port) = if let Some(bracketed) = text.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']')?;
        match rest {
            "" => (host, None),
            _ => (host, Some(rest.strip_prefix(':')?)),
        }
    } else {
        match text.split_once(':') {
            // A bare IPv6 address has more than one colon: written without brackets, its port cannot be told apart.
            Some((_, rest)) if rest.contains(':') => return None,
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    let port = match port {
        None => clamd::DEFAULT_PORT,
        Some(port) => port.parse::<u16>().ok().filter(|&p| p > 0)?,
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

fn timeout(
    env: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<Duration>, ConfigError> {
    crate::config::spring_duration(env, name)?
        .map(|duration| {
            u64::try_from(duration.whole_milliseconds())
                .ok()
                .filter(|&ms| ms > 0)
                .map(Duration::from_millis)
                .ok_or_else(|| ConfigError::Invalid {
                    name,
                    reason: "must be a positive duration".to_owned(),
                })
        })
        .transpose()
}

/// Why the start stops: clamd is configured and would not scan every upload.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartRefused {
    #[error(
        "ClamAV is configured ({ADDRESS}) and does not answer: {0}. Refusing to start rather than refuse every upload: start clamd (on the control plane's private network — it speaks no TLS), or unset {ADDRESS} deliberately."
    )]
    Unanswered(ClamdError),
    #[error(
        "ClamAV at {address} would refuse the largest upload Vectispire accepts — {bytes} bytes, on {route}: raise clamd's StreamMaxLength to at least {bytes} bytes (clamd.conf, or CLAMD_CONF_StreamMaxLength in the clamav/clamav image)."
    )]
    StreamTooShort {
        address: String,
        bytes: usize,
        route: &'static str,
    },
    #[error(
        "ClamAV at {address} would not scan an upload of {bytes} bytes whole (it answered {signature}): raise clamd's MaxFileSize and MaxScanSize to at least {bytes} bytes."
    )]
    Incomplete {
        address: String,
        bytes: usize,
        signature: String,
    },
}

/// The sentence, not the structure: `main` returns this error, and Rust prints a returned error with `Debug`.
impl std::fmt::Debug for StartRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// The deployment's antivirus: [`Antivirus::Off`] without settings; otherwise clamd, once it answered `PONG` and
/// accepted a stream as long as the largest upload ([`UploadKind::largest`]).
///
/// # Errors
/// [`StartRefused`]: clamd configured and not answering, or configured too small for an upload Vectispire accepts.
pub async fn start(
    settings: Option<ClamdSettings>,
    guard: OutboundGuard,
) -> Result<Antivirus, StartRefused> {
    let Some(settings) = settings else {
        return Ok(Antivirus::Off);
    };
    let clamd = Clamd::new(settings, guard);
    let largest = UploadKind::largest();
    verify(&clamd, largest.ceiling(), largest.route()).await?;
    Ok(Antivirus::ClamAv(Arc::new(clamd)))
}

/// `PING`, then `bytes` zeros — the largest upload, which arrives on `route` — that a clamd able to scan it whole
/// answers `OK`.
///
/// # Errors
/// As [`start`].
pub async fn verify(clamd: &Clamd, bytes: usize, route: &'static str) -> Result<(), StartRefused> {
    clamd.ping().await.map_err(StartRefused::Unanswered)?;
    let probe = vec![0_u8; bytes];
    match clamd.scan(&[&probe]).await {
        Ok(Verdict::Clean) => Ok(()),
        Ok(Verdict::Infected(signature)) => Err(StartRefused::Incomplete {
            address: clamd.settings().address(),
            bytes,
            signature: signature.to_string(),
        }),
        Err(ClamdError::StreamTooLong { .. }) => Err(StartRefused::StreamTooShort {
            address: clamd.settings().address(),
            bytes,
            route,
        }),
        Err(other) => Err(StartRefused::Unanswered(other)),
    }
}

/// Scans each of `files` — the upload's one file, or a rule set's files — as `upload` describes, **before anything of
/// it is parsed or stored**, stopping at the first that is not clean. Nothing to do without an antivirus.
///
/// **Bounded as a whole**: [`LANES`] files at a time, the upload within [`UPLOAD_BUDGET`]. A rule set's eight thousand
/// files were streamed one after the other, each on a new connection with its own fifty seconds: a slow clamd held
/// the request for days past any deadline.
///
/// # Errors
/// 422 `upload-infected` with the signature, audited `UPLOAD_INFECTED` in the caller's name; 503
/// `antivirus-unavailable` when clamd gave no verdict, or not within the budget, its cause in the log only.
pub(crate) async fn screen<R: Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    upload: &Upload,
    files: &[File<'_>],
) -> ApiResult<()> {
    let Antivirus::ClamAv(clamd) = &state.egress.antivirus else {
        return Ok(());
    };
    match sweep_files(clamd, files, UPLOAD_BUDGET).await {
        Swept::Clean => Ok(()),
        Swept::Infected(index, signature) => {
            let file = files.get(index).copied().unwrap_or(File::new(&[]));
            Err(infected(state, caller, upload, &file, &signature).await)
        }
        Swept::NoVerdict(failure) => Err(unavailable(upload, &failure)),
    }
}

/// What scanning an upload's files came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Swept {
    Clean,
    /// The file at this index holds this signature.
    Infected(usize, clamd::Signature),
    NoVerdict(ClamdError),
}

/// Every file through `clamd`, [`LANES`] at a time, within `budget`; the first that is not clean stops the others.
/// Of an infected file and a failure found together, the infected file is answered: it is the refusal that says
/// more, and the one audited.
pub(crate) async fn sweep_files(clamd: &Clamd, files: &[File<'_>], budget: Duration) -> Swept {
    use std::sync::atomic::{AtomicBool, Ordering};
    let stop = AtomicBool::new(false);
    let lane = |first: usize| {
        let stop = &stop;
        async move {
            for (index, file) in files.iter().enumerate().skip(first).step_by(LANES) {
                if stop.load(Ordering::Relaxed) {
                    return Swept::Clean;
                }
                let swept = match clamd.scan(&[file.content]).await {
                    Ok(Verdict::Clean) => continue,
                    Ok(Verdict::Infected(signature)) => Swept::Infected(index, signature),
                    Err(failure) => Swept::NoVerdict(failure),
                };
                stop.store(true, Ordering::Relaxed);
                return swept;
            }
            Swept::Clean
        }
    };
    let lanes = async {
        let (a, b, c, d) = tokio::join!(lane(0), lane(1), lane(2), lane(3));
        let found = [a, b, c, d];
        found
            .iter()
            .find(|swept| matches!(swept, Swept::Infected(..)))
            .or_else(|| {
                found
                    .iter()
                    .find(|swept| matches!(swept, Swept::NoVerdict(_)))
            })
            .cloned()
            .unwrap_or(Swept::Clean)
    };
    tokio::time::timeout(budget, lanes)
        .await
        .unwrap_or_else(|_| {
            Swept::NoVerdict(ClamdError::TimedOut {
                address: clamd.settings().address(),
                step: clamd::Step::Exchange,
                limit: budget,
            })
        })
}

/// The refusal of a file clamd found `signature` in, audited — through the entry, the SIEM's event.
async fn infected<R: Requirement, A: Admission>(
    state: &AppState,
    caller: &Caller<R, A>,
    upload: &Upload,
    file: &File<'_>,
    signature: &clamd::Signature,
) -> ApiError {
    let named = file
        .name
        .map(|name| {
            format!(
                " \"{}\"",
                vectispire_domain::checklists::text::clip(name, 100)
            )
        })
        .unwrap_or_default();
    let what = upload.kind.described();
    tracing::warn!(
        kind = what,
        resource = upload.resource,
        %signature,
        actor = caller.actor(),
        "antivirus: an upload refused, malware found"
    );
    let where_found = if upload.kind == UploadKind::RuleSet {
        format!("A file{named} of a rule set")
    } else {
        format!("A {what}{named}")
    };
    state
        .audit(caller.record(
            AuditOperation::UploadInfected,
            upload.resource.clone(),
            format!(
                "{where_found}, {} bytes, sha256 {}, refused: ClamAV found {signature}. Nothing was stored.",
                file.content.len(),
                sha256_hex(file.content)
            ),
        ))
        .await;
    let mut refused = ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        ProblemCode::UploadInfected,
        format!(
            "The antivirus found {signature} in this {what}: it was refused, and nothing was stored."
        ),
    );
    refused
        .members
        .insert("signature".to_owned(), signature.as_str().into());
    refused
}

/// The refusal of an upload clamd gave no verdict on: the cause in the log, never to the client.
fn unavailable(upload: &Upload, failure: &ClamdError) -> ApiError {
    tracing::error!(
        %failure,
        kind = upload.kind.described(),
        resource = upload.resource,
        "antivirus: an upload refused, ClamAV gave no verdict"
    );
    ApiError {
        retry_after_seconds: Some(30),
        ..ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::AntivirusUnavailable,
            format!(
                "The antivirus (ClamAV) could not scan this {}, so it was not accepted and nothing was stored. Try again later; if it persists, an operator should check ClamAV.",
                upload.kind.described()
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    fn read(vars: &[(&str, &str)]) -> Result<Option<ClamdSettings>, String> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        settings(&|name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()))
            .map_err(|e| e.to_string())
    }

    #[test]
    fn the_address_and_the_timeouts_are_read_and_refused_at_start() {
        assert_eq!(read(&[]), Ok(None));
        assert_eq!(read(&[(ADDRESS, "  ")]), Ok(None));
        let read_one = |value: &str| read(&[(ADDRESS, value)]).map(|s| s.map(|s| (s.host, s.port)));
        assert_eq!(read_one("clamav"), Ok(Some(("clamav".to_owned(), 3310))));
        assert_eq!(
            read_one(" clamav:3311 "),
            Ok(Some(("clamav".to_owned(), 3311)))
        );
        assert_eq!(
            read_one("10.0.0.5:3310"),
            Ok(Some(("10.0.0.5".to_owned(), 3310)))
        );
        assert_eq!(
            read_one("[fd00::5]"),
            Ok(Some(("fd00::5".to_owned(), 3310)))
        );
        assert_eq!(
            read_one("[fd00::5]:3312"),
            Ok(Some(("fd00::5".to_owned(), 3312)))
        );
        for refused in [
            "tcp://clamav:3310",
            "clamav:3310/",
            "clamav:0",
            "clamav:65536",
            "clamav:port",
            ":3310",
            "fd00::5",
            "[fd00::5",
            "[fd00::5]3310",
            "user@clamav:3310",
            "clam av:3310",
        ] {
            let outcome = read_one(refused);
            assert!(
                outcome
                    .as_ref()
                    .is_err_and(|e| e.starts_with("VECTISPIRE_CLAMAV_ADDRESS: ")),
                "{refused}: {outcome:?}"
            );
        }
        let defaults = read(&[(ADDRESS, "clamav")]).unwrap().unwrap();
        assert_eq!(
            (defaults.connect_timeout, defaults.scan_timeout),
            (DEFAULT_CONNECT_TIMEOUT, DEFAULT_SCAN_TIMEOUT)
        );
        let set = read(&[
            (ADDRESS, "clamav"),
            (CONNECT_TIMEOUT, "2s"),
            (SCAN_TIMEOUT, "PT2M"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            (set.connect_timeout, set.scan_timeout),
            (Duration::from_secs(2), Duration::from_secs(120))
        );
        for (name, value) in [(CONNECT_TIMEOUT, "0"), (SCAN_TIMEOUT, "soon")] {
            let outcome = read(&[(ADDRESS, "clamav"), (name, value)]);
            assert!(
                outcome.as_ref().is_err_and(|e| e.starts_with(name)),
                "{name}={value}: {outcome:?}"
            );
        }
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// A clamd of many connections: each stream answered after `delay` — `FOUND` for a file reading `EICAR`, never
    /// when `silent` — and the most connections it held at once counted.
    async fn many(delay: Duration, silent: bool) -> (Clamd, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let (open, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let held = Arc::clone(&most);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let (open, most) = (Arc::clone(&open), Arc::clone(&most));
                tokio::spawn(async move {
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    let mut command = [0_u8; 10];
                    let _ = socket.read_exact(&mut command).await;
                    let mut content = Vec::new();
                    while let Ok(length) = socket.read_u32().await {
                        if length == 0 {
                            break;
                        }
                        let mut chunk = vec![0; length as usize];
                        let _ = socket.read_exact(&mut chunk).await;
                        content.extend_from_slice(&chunk);
                    }
                    tokio::time::sleep(if silent {
                        Duration::from_secs(60)
                    } else {
                        delay
                    })
                    .await;
                    let reply: &[u8] = if content == b"EICAR" {
                        b"stream: Eicar-Signature FOUND\0"
                    } else {
                        b"stream: OK\0"
                    };
                    let _ = socket.write_all(reply).await;
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        let clamd = Clamd::new(
            ClamdSettings {
                host: "127.0.0.1".to_owned(),
                port,
                connect_timeout: Duration::from_secs(2),
                scan_timeout: Duration::from_secs(30),
            },
            crate::outbound::Outbound::unrestricted().guard,
        );
        (clamd, held)
    }

    #[tokio::test]
    async fn an_upload_s_files_are_scanned_a_few_at_a_time() {
        let (clamd, most) = many(Duration::from_millis(40), false).await;
        let contents: Vec<Vec<u8>> = (0..40).map(|i| format!("rule {i}").into_bytes()).collect();
        let files: Vec<File<'_>> = contents.iter().map(|c| File::new(c)).collect();
        let started = std::time::Instant::now();
        let swept = sweep_files(&clamd, &files, Duration::from_secs(20)).await;
        assert_eq!(swept, Swept::Clean);
        assert_eq!(most.load(Ordering::SeqCst), LANES, "lanes, and no more");
        // Forty files of forty milliseconds: one after the other, 1.6 s; four at a time, about 0.4 s.
        assert!(
            started.elapsed() < Duration::from_millis(1_200),
            "{:?}",
            started.elapsed()
        );

        let mut infected = contents.clone();
        infected[17] = b"EICAR".to_vec();
        let files: Vec<File<'_>> = infected.iter().map(|c| File::new(c)).collect();
        match sweep_files(&clamd, &files, Duration::from_secs(20)).await {
            Swept::Infected(index, signature) => {
                assert_eq!((index, signature.as_str()), (17, "Eicar-Signature"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_upload_past_its_budget_has_no_verdict() {
        let (clamd, _) = many(Duration::ZERO, true).await;
        let contents: Vec<Vec<u8>> = (0..8).map(|i| vec![i; 10]).collect();
        let files: Vec<File<'_>> = contents.iter().map(|c| File::new(c)).collect();
        let started = std::time::Instant::now();
        let swept = sweep_files(&clamd, &files, Duration::from_millis(300)).await;
        assert!(
            matches!(
                swept,
                Swept::NoVerdict(ClamdError::TimedOut { limit, .. }) if limit == Duration::from_millis(300)
            ),
            "{swept:?}"
        );
        // The budget, not the thirty seconds each file is allowed.
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn every_upload_route_is_listed_once_with_its_handlers_ceiling() {
        let routes: std::collections::HashSet<&str> =
            UploadKind::ALL.iter().map(|kind| kind.route()).collect();
        assert_eq!(routes.len(), UploadKind::ALL.len());
        // The largest is what the start sends clamd: an import of 32 MiB. A rule set is scanned file by file.
        assert_eq!(UploadKind::largest().ceiling(), 32 * 1024 * 1024);
        assert_eq!(UploadKind::RuleSet.ceiling(), 512 * 1024);
        assert!(
            UploadKind::ALL
                .iter()
                .all(|kind| kind.ceiling() <= UploadKind::largest().ceiling())
        );
    }
}
