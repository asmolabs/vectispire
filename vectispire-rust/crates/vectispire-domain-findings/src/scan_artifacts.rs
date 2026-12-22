//! What a scan produced — Java's `ScanArtifacts` and the records it holds — read from the body of
//! `POST /api/v1/agent/jobs/{scanId}/result` **exactly as the control plane's Jackson reads it**: an
//! agent of the previous release sends this document (decision 0043 §2).
//!
//! **Absent is not empty** (decision 0007). Every analyzer's result is an `Option<Vec<_>>`: `None` is
//! "the step did not run" and leaves its backlog alone, `Some(vec![])` is "ran, found nothing" and
//! resolves it. JSON `null`, a missing field and an older agent's silence are all `None`; so is an SBOM
//! written as `null`, which Jackson would otherwise have read as a present `NullNode`.
//!
//! **Read once, into what ingestion needs.** Where the JVM accepted a body and then failed on it while
//! writing — a `null` element in a list, a vulnerability with no severity, a plugin that ran under a
//! blank id, a duration whose milliseconds overflow — the answer was a 500 after the read; here the
//! body is refused as unreadable, so that holding a [`ScanArtifacts`] means ingesting it cannot fail.

mod duration;
pub(crate) mod jackson;
mod write;

pub use duration::ScanDuration;

use crate::issue::{Severity, ToolKey};
use crate::rules::Language;
use jackson::{Read, field};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use vectispire_kernel::text::{java_strip, java_trim};
use vectispire_kernel::wire_enum;

/// The largest result body the control plane reads — Java's ceiling on
/// `POST /api/v1/agent/jobs/{scanId}/result`. A large image's SBOM runs to tens of megabytes; past
/// this the body is refused before it is read, and the agent does not send it.
pub const MAX_RESULT_BYTES: usize = 256 * 1024 * 1024;

/// The body is not a document the JVM would have ingested.
///
/// Its sentence is the route's answer, Java's, word for word; [`Self::reason`] says where and why,
/// for the log only — never echoed to the agent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The result body is not a readable ScanArtifacts document.")]
pub struct UnreadableArtifacts {
    path: Vec<Segment>,
    problem: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Field(&'static str),
    Index(usize),
}

/// The internal name: every reading function fails with one, and the path is added on the way out.
pub(crate) type Unreadable = UnreadableArtifacts;

impl UnreadableArtifacts {
    pub(crate) fn new(problem: &'static str) -> Self {
        Self {
            path: Vec::new(),
            problem,
        }
    }

    fn at(mut self, name: &'static str) -> Self {
        self.path.push(Segment::Field(name));
        self
    }

    pub(crate) fn at_index(mut self, index: usize) -> Self {
        self.path.push(Segment::Index(index));
        self
    }

    /// `dependencies[3].severity: not one of the values accepted for the enum` — for the log.
    #[must_use]
    pub fn reason(&self) -> String {
        let mut path = String::new();
        for segment in self.path.iter().rev() {
            match segment {
                Segment::Field(name) => {
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(name);
                }
                Segment::Index(index) => path.push_str(&format!("[{index}]")),
            }
        }
        if path.is_empty() {
            self.problem.to_owned()
        } else {
            format!("{path}: {}", self.problem)
        }
    }
}

/// A scan's result. `None` is "did not run"; see the module's documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanArtifacts {
    pub sbom: Option<Sbom>,
    /// What the root manifest says the tree is; absent is an ordinary outcome, not a failure.
    pub project: Option<Project>,
    /// The census's languages, **as names**: a newer executor's language this version does not know
    /// is carried, and dropped when the scan's column is written. Absent is "unknown", never "none".
    pub languages: Option<BTreeSet<String>>,
    pub dependencies: Option<Vec<DependencyFinding>>,
    pub secrets: Option<Vec<SecretFinding>>,
    pub iac: Option<Vec<IacFinding>>,
    pub sast: Option<Vec<SastFinding>>,
    pub api_endpoints: Option<Vec<ApiEndpoint>>,
    pub api_contracts: Option<Vec<ApiContract>>,
    /// What became of each plugin; empty when none was asked for, or from an agent older than plugins.
    pub plugins: Vec<PluginStep>,
    pub failures: Vec<Failure>,
    /// `None` when the agent sent none: the scan's duration is then unknown, not zero.
    pub duration: Option<ScanDuration>,
    /// How the scan was made (decision 0049) — `None` from an executor that reported none, an agent older
    /// than the record among them, which the scan then states as "not reported", never as an evidence with
    /// no scanner run (`crate::scan_evidence`).
    pub evidence: Option<crate::scan_evidence::ScanEvidence>,
    /// The source excerpts the project asked for a model (decision 0051 §4): `None` when not asked, when the
    /// step failed, or from an agent older than it — absent, never "the tree has nothing to show".
    pub asvs_excerpts: Option<crate::asvs_excerpts::AsvsExcerpts>,
}

/// The cataloguer's document, whatever its shape — present means it printed something other than
/// `null`.
#[derive(Debug, Clone, PartialEq)]
pub struct Sbom(Value);

impl Sbom {
    /// The cataloguer's output, **believed only when it is a catalogue** — Java's
    /// `DependencyScanner.catalogue`. JSON of another shape handed on as the scan's SBOM read as an image
    /// holding no package, and the licence rule resolved every licence issue on it: `None`, and the
    /// step that printed it says so.
    #[must_use]
    pub fn catalogue(document: Value) -> Option<Self> {
        let sbom = Self(document);
        sbom.is_catalogue().then_some(sbom)
    }

    /// The document as it arrived.
    #[must_use]
    pub const fn document(&self) -> &Value {
        &self.0
    }

    /// `Sbom.isCatalogue`: an object carrying an `artifacts` array — what Syft writes, even for an
    /// empty tree. Anything else is no catalogue: read as one, it would be an image holding no package,
    /// and the licence and end-of-life rules would resolve their backlogs on a file the cataloguer
    /// never wrote.
    #[must_use]
    pub fn is_catalogue(&self) -> bool {
        self.0.get("artifacts").is_some_and(Value::is_array)
    }

    /// `t_scan.sbom`: the document as Jackson's `JsonNode.toString()` writes it — compact, Java's
    /// escapes and number forms, its object members in the order they arrived in (the workspace builds
    /// `serde_json` with `preserve_order`; without it they would come out sorted — the same document,
    /// not the same bytes).
    #[must_use]
    pub fn column(&self) -> String {
        vectispire_kernel::jackson_json::to_jackson_string(&self.0)
    }
}

/// `ProjectManifest.Project`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// `maven`, `gradle`, `npm`, `python` — the JSON's `type`.
    pub kind: Option<String>,
    pub version: Option<String>,
}

/// `DependencyScanner.DependencyFinding`: one vulnerability in one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyFinding {
    pub identifier: Option<String>,
    /// Required: the JVM wrote `severity().wireName()` and failed on a missing one.
    pub severity: Severity,
    pub package_name: Option<String>,
    pub installed_version: Option<String>,
    pub fix_versions: Option<String>,
    pub description: Option<String>,
    pub reference_url: Option<String>,
    pub purl: Option<String>,
}

/// `SecretsScanner.SecretFinding`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFinding {
    pub rule: Option<String>,
    pub description: Option<String>,
    pub file: Option<String>,
    /// A primitive `int` in Java: a missing line is `0`.
    pub line: i32,
    pub fingerprint: Option<String>,
    /// The in-source suppression its author wrote over it (`gitleaks:allow`, `# nosemgrep`,
    /// `#checkov:skip=…`), or `None`. **Never in the fingerprint**: the finding is the one it would be
    /// without the comment, reported rather than dropped, so that a person decides and not the commit.
    pub suppressed_in_source: Option<String>,
}

/// `IacScanner.IacFinding`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IacFinding {
    pub check_id: Option<String>,
    pub check_name: Option<String>,
    pub file: Option<String>,
    pub line: i32,
    pub guideline: Option<String>,
    pub resource: Option<String>,
    /// See [`SecretFinding::suppressed_in_source`].
    pub suppressed_in_source: Option<String>,
}

/// `SastScanner.SastFinding`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SastFinding {
    pub rule_id: Option<String>,
    /// `security` sends it to the security backlog; anything else, absent included, to quality.
    pub category: Option<String>,
    /// Required, as for a vulnerability.
    pub severity: Severity,
    /// `LOW` drops the severity one rank.
    pub confidence: Option<String>,
    pub file: Option<String>,
    pub line: i32,
    pub message: Option<String>,
    pub owasp_category: Option<String>,
    /// Canonical comma-separated CWE list (`CWE-22,CWE-89`), optional on the wire for agent compatibility.
    pub cwes: Option<String>,
    /// Canonical comma-separated ASVS requirement IDs (`V1.2.4`), optional on the wire.
    pub asvs_refs: Option<String>,
    /// See [`SecretFinding::suppressed_in_source`].
    pub suppressed_in_source: Option<String>,
}

/// `SarifFinding`: one result of a plugin's report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifFinding {
    pub rule_id: Option<String>,
    /// Absent from a body that carries none; ingestion then files it as medium.
    pub severity: Option<Severity>,
    pub file: Option<String>,
    pub line: Option<i32>,
    pub message: Option<String>,
    /// OWASP 2021 category (`A01`…`A10`) read from the plugin's SARIF metadata or CWE; never inferred.
    pub owasp_category: Option<String>,
    /// Canonical comma-separated CWE list (`CWE-22,CWE-89`), optional on the wire.
    pub cwes: Option<String>,
    /// Canonical comma-separated ASVS requirement IDs (`V1.2.4`), optional on the wire.
    pub asvs_refs: Option<String>,
}

/// What became of one plugin — `PluginStep`, discriminated on the wire by `state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginStep {
    /// Ran, and its report was read: its findings, possibly none — none resolves this plugin's issues.
    Produced(Produced),
    /// None of its languages is in the tree: its issues stay, and nothing failed.
    NotApplicable {
        plugin_id: Option<String>,
        manifest_digest: Option<String>,
        /// What it declares, none of which the census found — Java's `EnumSet` order.
        languages: BTreeSet<Language>,
    },
    /// Should have run and produced no usable report: its issues stay, and the scan failed it.
    Absent {
        plugin_id: Option<String>,
        manifest_digest: Option<String>,
        reason: Option<String>,
    },
    /// The executor would not start it for want of a verified signer.
    Refused {
        plugin_id: Option<String>,
        manifest_digest: Option<String>,
        /// `None` for a refusal a newer executor names: still a refusal.
        refusal: Option<Refusal>,
        reason: Option<String>,
    },
}

/// A plugin that ran. Its id is never blank: the JVM built its tool key while ingesting and failed
/// on a blank one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Produced {
    /// As the agent wrote it — the findings' `source`.
    pub plugin_id: String,
    /// `plugin:<id, stripped>` — the scope its findings are resolved in.
    pub tool: ToolKey,
    pub manifest_digest: Option<String>,
    pub tool_name: Option<String>,
    pub tool_version: Option<String>,
    pub findings: Vec<SarifFinding>,
    /// `None` from an executor older than the field, or naming one this version does not know.
    pub signature: Option<Signature>,
}

wire_enum! {
    /// What the executor established about who built the plugin's image.
    pub enum Signature {
        Verified => "verified",
        Waived => "waived",
        NotRequired => "not_required",
    }
}

wire_enum! {
    /// Why an executor would not start a plugin.
    pub enum Refusal {
        Unsigned => "unsigned",
        SignatureUnverified => "signature_unverified",
        RegistryAuthenticationRequired => "registry_authentication_required",
    }
}

/// A step that broke, named as an operator would recognize it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub step: Option<String>,
    pub reason: Option<String>,
}

pub use vectispire_contracts::scan_artifacts::ApiVisibility;

/// `ApiEndpoint`, normalised as its constructor does: the method upper-cased, the path never blank
/// and always rooted, the visibility `UNKNOWN` when absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiEndpoint {
    pub method: Option<String>,
    pub path: String,
    pub auth_required: bool,
    pub auth_type: Option<String>,
    pub visibility: ApiVisibility,
    pub file_path: Option<String>,
    pub line_number: Option<i32>,
    pub framework: Option<String>,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Option<String>,
}

/// `ApiContract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiContract {
    pub contract_path: Option<String>,
    pub format: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub endpoints_count: i32,
    /// `null` elements are kept, as the JVM keeps them.
    pub declared_paths: Vec<Option<String>>,
}

impl ApiEndpoint {
    /// `ApiEndpoint.isSensitivePath()`: a path naming an administration, an actuator, a debug, an
    /// internal, a metrics, an environment or a health surface, case-folded.
    #[must_use]
    pub fn is_sensitive_path(&self) -> bool {
        let lower = self.path.to_lowercase();
        [
            "/admin",
            "/actuator",
            "/debug",
            "/internal",
            "/metrics",
            "/env",
            "/health",
        ]
        .iter()
        .any(|surface| lower.contains(surface))
    }

    /// An endpoint as `ApiEndpoint`'s constructor builds it: the method upper-cased, a blank path `/`,
    /// a path rooted. The discovery deduplicates on the normalised method and path, so they are
    /// normalised here, where the value is made, and nowhere else.
    #[expect(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        method: Option<&str>,
        path: Option<&str>,
        auth_required: bool,
        auth_type: Option<&str>,
        visibility: ApiVisibility,
        file_path: Option<&str>,
        line_number: Option<i32>,
        framework: Option<&str>,
        operation_id: Option<&str>,
        summary: Option<&str>,
        tags: Option<&str>,
    ) -> Self {
        let path = path
            .filter(|path| !java_strip(path).is_empty())
            .unwrap_or("/");
        Self {
            method: method.map(str::to_uppercase),
            path: if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            },
            auth_required,
            auth_type: auth_type.map(str::to_owned),
            visibility,
            file_path: file_path.map(str::to_owned),
            line_number,
            framework: framework.map(str::to_owned),
            operation_id: operation_id.map(str::to_owned),
            summary: summary.map(str::to_owned),
            tags: tags.map(str::to_owned),
        }
    }
}

impl Produced {
    /// A plugin that ran, under the id it ran as — its tool key derived from it, as ingestion scopes
    /// its findings. A blank id is refused: the JVM failed on it while ingesting.
    pub fn new(
        plugin_id: String,
        manifest_digest: Option<String>,
        findings: Vec<SarifFinding>,
        signature: Option<Signature>,
    ) -> Result<Self, crate::issue::BlankToolKeyPart> {
        Ok(Self {
            tool: ToolKey::plugin(&plugin_id)?,
            plugin_id,
            manifest_digest,
            tool_name: None,
            tool_version: None,
            findings,
            signature,
        })
    }
}

const BYTE_ORDER_MARK: &[u8; 3] = b"\xEF\xBB\xBF";

impl ScanArtifacts {
    /// The body as the JVM's mapper reads it.
    ///
    /// Jackson's leniencies are kept, since an agent of the previous release may rely on any of them:
    /// unknown fields are ignored, a field given twice keeps its last value, whatever follows the
    /// document is never read (`{…} trailing` is accepted), a UTF-8 byte-order mark is skipped, and a
    /// scalar is coerced as `jackson` describes. What is not the same is written in `ARCHITECTURE.md`.
    pub fn read(body: &[u8]) -> Result<Self, UnreadableArtifacts> {
        let body = body.strip_prefix(BYTE_ORDER_MARK).unwrap_or(body);
        Self::from_first(
            serde_json::Deserializer::from_slice(body)
                .into_iter::<Value>()
                .next(),
        )
    }

    /// [`Self::read`] for a body that was not kept in memory: a result runs to 256 MiB, and the control
    /// plane spools it to a file. The same document is read from the same bytes — `the_two_readings_agree`
    /// holds them to it.
    ///
    /// # Errors
    /// The outer error is the reader's — the file could not be read, which is this side's failure and not
    /// the agent's; the inner one is [`Self::read`]'s.
    pub fn read_from(
        mut reader: impl std::io::Read,
    ) -> std::io::Result<Result<Self, UnreadableArtifacts>> {
        // The first bytes, to skip a byte-order mark: a short read is not the end, so read until three
        // are there or nothing follows.
        let mut start = [0_u8; BYTE_ORDER_MARK.len()];
        let mut held = 0;
        while held < start.len() {
            match reader.read(&mut start[held..]) {
                Ok(0) => break,
                Ok(read) => held += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        let start = if start[..held] == *BYTE_ORDER_MARK {
            &[][..]
        } else {
            &start[..held]
        };
        let first = serde_json::Deserializer::from_reader(std::io::Read::chain(start, reader))
            .into_iter::<Value>()
            .next();
        match first {
            Some(Err(error)) if error.is_io() => Err(error.into()),
            first => Ok(Self::from_first(first)),
        }
    }

    /// The first document of the body, whatever follows it never read.
    fn from_first(first: Option<serde_json::Result<Value>>) -> Result<Self, UnreadableArtifacts> {
        let document = first
            .ok_or_else(|| Unreadable::new("no content"))?
            .map_err(|_| Unreadable::new("not JSON"))?;
        match document {
            Value::Object(object) => Self::from_object(&object),
            // `null` read as no document, and the JVM failed on it while writing: a 500 there.
            Value::Null => Err(Unreadable::new("a null document")),
            _ => Err(Unreadable::new("not an object")),
        }
    }

    fn from_object(object: &Map<String, Value>) -> Read<Self> {
        let named = |name: &'static str| field(object, name);
        let within = |name: &'static str| move |e: Unreadable| e.at(name);
        Ok(Self {
            sbom: match named("sbom") {
                None | Some(Value::Null) => None,
                Some(document) => Some(Sbom(document.clone())),
            },
            project: jackson::record(named("project"))
                .and_then(|record| record.map(Project::read).transpose())
                .map_err(within("project"))?,
            languages: read_languages(named("languages")).map_err(within("languages"))?,
            dependencies: required_elements(named("dependencies"), DependencyFinding::read)
                .map_err(within("dependencies"))?,
            secrets: required_elements(named("secrets"), SecretFinding::read)
                .map_err(within("secrets"))?,
            iac: required_elements(named("iac"), IacFinding::read).map_err(within("iac"))?,
            sast: required_elements(named("sast"), SastFinding::read).map_err(within("sast"))?,
            api_endpoints: required_elements(named("apiEndpoints"), ApiEndpoint::read)
                .map_err(within("apiEndpoints"))?,
            api_contracts: required_elements(named("apiContracts"), ApiContract::read)
                .map_err(within("apiContracts"))?,
            plugins: read_plugins(named("plugins")).map_err(within("plugins"))?,
            failures: required_elements(named("failures"), Failure::read)
                .map_err(within("failures"))?
                .unwrap_or_default(),
            duration: duration::read(named("duration")).map_err(within("duration"))?,
            evidence: crate::scan_evidence::read(named("evidence"))
                .map_err(|unreadable| Unreadable::new(unreadable.0).at("evidence"))?,
            asvs_excerpts: crate::asvs_excerpts::AsvsExcerpts::from_value(named("asvsExcerpts")),
        })
    }

    /// Whether no analysis produced anything — `observedNothing()`. A plugin that ran counts; one
    /// that was not applicable looked at nothing. The SBOM, the manifest and the API inventory
    /// describe the target and observe nothing.
    #[must_use]
    pub fn observed_nothing(&self) -> bool {
        self.dependencies.is_none()
            && self.secrets.is_none()
            && self.iac.is_none()
            && self.sast.is_none()
            && !self
                .plugins
                .iter()
                .any(|step| matches!(step, PluginStep::Produced(_)))
    }
}

/// A list of records whose `null` element the JVM read and then failed on while writing: refused.
fn required_elements<'a, T>(
    value: Option<&'a Value>,
    read: impl Fn(&'a Map<String, Value>) -> Read<T>,
) -> Read<Option<Vec<T>>> {
    jackson::list(value, |element| {
        jackson::record(Some(element))?
            .ok_or_else(|| Unreadable::new("a null element, on which the JVM failed while writing"))
            .and_then(&read)
    })
}

/// `Optional<Set<String>>`: names as Jackson coerces them, `null` ones dropped.
fn read_languages(value: Option<&Value>) -> Read<Option<BTreeSet<String>>> {
    jackson::list(value, |element| jackson::string(Some(element)))
        .map(|names| names.map(|names| names.into_iter().flatten().collect()))
}

/// `List<PluginStep>`: `null` and absent are none, a `null` step is dropped.
fn read_plugins(value: Option<&Value>) -> Read<Vec<PluginStep>> {
    let steps = jackson::list(value, |element| match element {
        Value::Null => Ok(None),
        Value::Object(object) => PluginStep::read(object).map(Some),
        _ => Err(Unreadable::new("a plugin step without its state")),
    })?;
    Ok(steps.unwrap_or_default().into_iter().flatten().collect())
}

/// `Language.fromWireName`: trimmed and lower-cased, then exact.
pub(crate) fn language_named(name: &str) -> Option<Language> {
    Language::from_wire(&java_trim(name).to_lowercase())
}

/// What the JVM reads as a missing `severity` before failing on it.
fn severity_of(object: &Map<String, Value>) -> Read<Option<Severity>> {
    /// Java's declaration order, which is also the ordinals Jackson accepts.
    const NAMES: [&str; 6] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"];
    let index = jackson::enumeration(field(object, "severity"), &NAMES)?;
    Ok(index.and_then(|index| Severity::ALL.get(index).copied()))
}

fn required_severity(object: &Map<String, Value>) -> Read<Severity> {
    severity_of(object)?
        .ok_or_else(|| Unreadable::new("no severity, on which the JVM failed while writing"))
}

/// Rust's own member, from 2.0.0: absent from an agent that does not send it, which reads as "no
/// suppression" — the finding was reported, which is what matters.
pub(crate) const SUPPRESSED_IN_SOURCE: &str = "suppressedInSource";

fn text(object: &Map<String, Value>, name: &'static str) -> Read<Option<String>> {
    jackson::string(field(object, name)).map_err(|e| e.at(name))
}

fn int(object: &Map<String, Value>, name: &'static str) -> Read<i32> {
    jackson::int(field(object, name)).map_err(|e| e.at(name))
}

impl Project {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            kind: text(object, "type")?,
            version: text(object, "version")?,
        })
    }
}

impl DependencyFinding {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            identifier: text(object, "identifier")?,
            severity: required_severity(object).map_err(|e| e.at("severity"))?,
            package_name: text(object, "packageName")?,
            installed_version: text(object, "installedVersion")?,
            fix_versions: text(object, "fixVersions")?,
            description: text(object, "description")?,
            reference_url: text(object, "referenceUrl")?,
            purl: text(object, "purl")?,
        })
    }
}

impl SecretFinding {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            rule: text(object, "rule")?,
            description: text(object, "description")?,
            file: text(object, "file")?,
            line: int(object, "line")?,
            fingerprint: text(object, "fingerprint")?,
            suppressed_in_source: text(object, SUPPRESSED_IN_SOURCE)?,
        })
    }
}

impl IacFinding {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            check_id: text(object, "checkId")?,
            check_name: text(object, "checkName")?,
            file: text(object, "file")?,
            line: int(object, "line")?,
            guideline: text(object, "guideline")?,
            resource: text(object, "resource")?,
            suppressed_in_source: text(object, SUPPRESSED_IN_SOURCE)?,
        })
    }
}

impl SastFinding {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            rule_id: text(object, "ruleId")?,
            category: text(object, "category")?,
            severity: required_severity(object).map_err(|e| e.at("severity"))?,
            confidence: text(object, "confidence")?,
            file: text(object, "file")?,
            line: int(object, "line")?,
            message: text(object, "message")?,
            owasp_category: text(object, "owaspCategory")?,
            cwes: text(object, "cwes")?,
            asvs_refs: text(object, "asvsRefs")?,
            suppressed_in_source: text(object, SUPPRESSED_IN_SOURCE)?,
        })
    }
}

impl SarifFinding {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            rule_id: text(object, "ruleId")?,
            severity: severity_of(object).map_err(|e| e.at("severity"))?,
            file: text(object, "file")?,
            line: jackson::integer(field(object, "line")).map_err(|e| e.at("line"))?,
            message: text(object, "message")?,
            owasp_category: text(object, "owaspCategory")?,
            cwes: text(object, "cwes")?,
            asvs_refs: text(object, "asvsRefs")?,
        })
    }
}

impl Failure {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            step: text(object, "step")?,
            reason: text(object, "reason")?,
        })
    }
}

impl ApiEndpoint {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        const VISIBILITIES: [ApiVisibility; 3] = [
            ApiVisibility::Public,
            ApiVisibility::Internal,
            ApiVisibility::Unknown,
        ];
        let names = VISIBILITIES.map(ApiVisibility::wire_name);
        let visibility = jackson::enumeration(field(object, "visibility"), &names)
            .map_err(|e| e.at("visibility"))?
            .and_then(|index| VISIBILITIES.get(index).copied())
            .unwrap_or(ApiVisibility::Unknown);
        let path = text(object, "path")?
            .filter(|path| !java_strip(path).is_empty())
            .unwrap_or_else(|| "/".to_owned());
        Ok(Self {
            method: text(object, "method")?.map(|method| method.to_uppercase()),
            path: if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            },
            auth_required: jackson::boolean(field(object, "authRequired"))
                .map_err(|e| e.at("authRequired"))?,
            auth_type: text(object, "authType")?,
            visibility,
            file_path: text(object, "filePath")?,
            line_number: jackson::integer(field(object, "lineNumber"))
                .map_err(|e| e.at("lineNumber"))?,
            framework: text(object, "framework")?,
            operation_id: text(object, "operationId")?,
            summary: text(object, "summary")?,
            tags: text(object, "tags")?,
        })
    }
}

impl ApiContract {
    fn read(object: &Map<String, Value>) -> Read<Self> {
        Ok(Self {
            contract_path: text(object, "contractPath")?,
            format: text(object, "format")?,
            title: text(object, "title")?,
            version: text(object, "version")?,
            endpoints_count: int(object, "endpointsCount")?,
            declared_paths: jackson::list(field(object, "declaredPaths"), |element| {
                jackson::string(Some(element))
            })
            .map_err(|e| e.at("declaredPaths"))?
            .unwrap_or_default(),
        })
    }
}

impl PluginStep {
    /// The step's `state` picks its record — exactly one of the four names, nothing coerced.
    ///
    /// Given twice, the JVM takes the **first** `state` (the type id is read before the record) where
    /// `serde_json` keeps the last; no executor writes the field twice.
    fn read(object: &Map<String, Value>) -> Read<Self> {
        let state = match field(object, "state") {
            Some(Value::String(state)) => state.as_str(),
            _ => return Err(Unreadable::new("a plugin step without its state")),
        };
        let plugin_id = text(object, "pluginId")?;
        let manifest_digest = text(object, "manifestDigest")?;
        match state {
            "produced" => Self::produced(object, plugin_id, manifest_digest),
            "not_applicable" => Ok(Self::NotApplicable {
                plugin_id,
                manifest_digest,
                languages: jackson::list(field(object, "languages"), |element| {
                    jackson::creator_string(Some(element))?
                        .as_deref()
                        .and_then(language_named)
                        .ok_or_else(|| Unreadable::new("a language this version does not know"))
                })
                .map_err(|e| e.at("languages"))?
                .unwrap_or_default()
                .into_iter()
                .collect(),
            }),
            "absent" => Ok(Self::Absent {
                plugin_id,
                manifest_digest,
                reason: text(object, "reason")?,
            }),
            "refused" => Ok(Self::Refused {
                plugin_id,
                manifest_digest,
                refusal: jackson::creator_string(field(object, "refusal"))
                    .map_err(|e| e.at("refusal"))?
                    .as_deref()
                    .and_then(Refusal::from_wire),
                reason: text(object, "reason")?,
            }),
            _ => Err(Unreadable::new("a plugin state this version does not know")),
        }
    }

    /// A `produced` step whose findings did not arrive is **absent**, never empty: read as "ran,
    /// found nothing", it would resolve the plugin's whole backlog on the target.
    fn produced(
        object: &Map<String, Value>,
        plugin_id: Option<String>,
        manifest_digest: Option<String>,
    ) -> Read<Self> {
        let tool_name = text(object, "toolName")?;
        let tool_version = text(object, "toolVersion")?;
        let signature = jackson::creator_string(field(object, "signature"))
            .map_err(|e| e.at("signature"))?
            .as_deref()
            .and_then(Signature::from_wire);
        let Some(findings) = required_elements(field(object, "findings"), SarifFinding::read)
            .map_err(|e| e.at("findings"))?
        else {
            return Ok(Self::Absent {
                plugin_id,
                manifest_digest,
                reason: Some(
                    "the executor reported the plugin as run without a list of findings".to_owned(),
                ),
            });
        };
        let plugin_id = plugin_id.unwrap_or_default();
        let tool = ToolKey::plugin(&plugin_id)
            .map_err(|_| Unreadable::new("a plugin that ran under a blank id"))
            .map_err(|e| e.at("pluginId"))?;
        Ok(Self::Produced(Produced {
            plugin_id,
            tool,
            manifest_digest,
            tool_name,
            tool_version,
            findings,
            signature,
        }))
    }

    #[must_use]
    pub fn plugin_id(&self) -> Option<&str> {
        match self {
            Self::Produced(produced) => Some(&produced.plugin_id),
            Self::NotApplicable { plugin_id, .. }
            | Self::Absent { plugin_id, .. }
            | Self::Refused { plugin_id, .. } => plugin_id.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests;
