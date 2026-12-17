//! The result body as **the Java agent's mapper writes it** — `JsonMapper` with `Jdk8Module` and
//! `JavaTimeModule`, the records' component order, an empty `Optional` as `null`, a `Duration` as
//! ISO-8601 text. The agent signs these bytes, and a Java control plane reads them with Jackson, so
//! they are a protocol contract: proven byte for byte against Jackson 2.22.4 (`parity/AgentWire.java`).
//!
//! Each record is a private struct below, its fields in the record's component order, written through
//! [`vectispire_kernel::jackson_json`]. Absent and empty stay apart on the wire (decision 0007): `None` is written
//! `null`, "did not look"; `Some(vec![])` is `[]`, "looked, found nothing".

use super::{
    ApiContract, ApiEndpoint, DependencyFinding, Failure, IacFinding, PluginStep, Project,
    SarifFinding, SastFinding, ScanArtifacts, SecretFinding,
};
use crate::issue::Severity;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use vectispire_kernel::jackson_json::to_jackson_string;

/// `Severity` has no `@JsonValue`: Jackson writes the constant's name.
const fn java_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Negligible => "NEGLIGIBLE",
        Severity::Unknown => "UNKNOWN",
    }
}

fn each<'a, T, W: From<&'a T>>(values: &'a [T]) -> Vec<W> {
    values.iter().map(W::from).collect()
}

impl ScanArtifacts {
    /// The body of `POST /api/v1/agent/jobs/{scanId}/result`, as the Java agent writes it. Reading it
    /// back with [`Self::read`] gives this value again.
    ///
    /// `languages` is a `Set` in Java, written in whatever order its hash set iterates; here, sorted.
    #[must_use]
    pub fn to_body(&self) -> String {
        to_jackson_string(&Body::from(self))
    }
}

/// `ScanArtifacts`.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct Body<'a> {
    sbom: Option<&'a Value>,
    project: Option<ProjectRecord<'a>>,
    languages: Option<&'a BTreeSet<String>>,
    dependencies: Option<Vec<DependencyRecord<'a>>>,
    secrets: Option<Vec<SecretRecord<'a>>>,
    iac: Option<Vec<IacRecord<'a>>>,
    sast: Option<Vec<SastRecord<'a>>>,
    api_endpoints: Option<Vec<EndpointRecord<'a>>>,
    api_contracts: Option<Vec<ContractRecord<'a>>>,
    plugins: Vec<PluginRecord<'a>>,
    failures: Vec<FailureRecord<'a>>,
    duration: Option<String>,
    /// `crate::scan_evidence::write`'s form; `null` when the executor recorded none.
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<serde_json::Map<String, Value>>")
    )]
    evidence: Option<Value>,
    /// Decision 0051 §4's excerpts — left out when absent, so a body without them is the bytes it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<serde_json::Map<String, Value>>")
    )]
    asvs_excerpts: Option<Value>,
}

impl<'a> From<&'a ScanArtifacts> for Body<'a> {
    fn from(artifacts: &'a ScanArtifacts) -> Self {
        Self {
            sbom: artifacts.sbom.as_ref().map(super::Sbom::document),
            project: artifacts.project.as_ref().map(Into::into),
            languages: artifacts.languages.as_ref(),
            dependencies: artifacts.dependencies.as_deref().map(each),
            secrets: artifacts.secrets.as_deref().map(each),
            iac: artifacts.iac.as_deref().map(each),
            sast: artifacts.sast.as_deref().map(each),
            api_endpoints: artifacts.api_endpoints.as_deref().map(each),
            api_contracts: artifacts.api_contracts.as_deref().map(each),
            plugins: each(&artifacts.plugins),
            failures: each(&artifacts.failures),
            duration: artifacts.duration.map(super::ScanDuration::to_iso8601),
            evidence: artifacts.evidence.as_ref().map(crate::scan_evidence::write),
            asvs_excerpts: artifacts
                .asvs_excerpts
                .as_ref()
                .map(crate::asvs_excerpts::AsvsExcerpts::to_value),
        }
    }
}

/// `ProjectManifest.Project`.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ProjectRecord<'a> {
    #[serde(rename = "type")]
    kind: Option<&'a str>,
    version: Option<&'a str>,
}

impl<'a> From<&'a Project> for ProjectRecord<'a> {
    fn from(project: &'a Project) -> Self {
        Self {
            kind: project.kind.as_deref(),
            version: project.version.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct DependencyRecord<'a> {
    identifier: Option<&'a str>,
    severity: &'static str,
    package_name: Option<&'a str>,
    installed_version: Option<&'a str>,
    fix_versions: Option<&'a str>,
    description: Option<&'a str>,
    reference_url: Option<&'a str>,
    purl: Option<&'a str>,
}

impl<'a> From<&'a DependencyFinding> for DependencyRecord<'a> {
    fn from(f: &'a DependencyFinding) -> Self {
        Self {
            identifier: f.identifier.as_deref(),
            severity: java_name(f.severity),
            package_name: f.package_name.as_deref(),
            installed_version: f.installed_version.as_deref(),
            fix_versions: f.fix_versions.as_deref(),
            description: f.description.as_deref(),
            reference_url: f.reference_url.as_deref(),
            purl: f.purl.as_deref(),
        }
    }
}

/// `suppressedInSource` is Rust's own member, which the Java agent never wrote: written only when
/// present, so a finding without one is the same bytes as before it existed.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct SecretRecord<'a> {
    rule: Option<&'a str>,
    description: Option<&'a str>,
    file: Option<&'a str>,
    line: i32,
    fingerprint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed_in_source: Option<&'a str>,
}

impl<'a> From<&'a SecretFinding> for SecretRecord<'a> {
    fn from(f: &'a SecretFinding) -> Self {
        Self {
            rule: f.rule.as_deref(),
            description: f.description.as_deref(),
            file: f.file.as_deref(),
            line: f.line,
            fingerprint: f.fingerprint.as_deref(),
            suppressed_in_source: f.suppressed_in_source.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct IacRecord<'a> {
    check_id: Option<&'a str>,
    check_name: Option<&'a str>,
    file: Option<&'a str>,
    line: i32,
    guideline: Option<&'a str>,
    resource: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed_in_source: Option<&'a str>,
}

impl<'a> From<&'a IacFinding> for IacRecord<'a> {
    fn from(f: &'a IacFinding) -> Self {
        Self {
            check_id: f.check_id.as_deref(),
            check_name: f.check_name.as_deref(),
            file: f.file.as_deref(),
            line: f.line,
            guideline: f.guideline.as_deref(),
            resource: f.resource.as_deref(),
            suppressed_in_source: f.suppressed_in_source.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct SastRecord<'a> {
    rule_id: Option<&'a str>,
    category: Option<&'a str>,
    severity: &'static str,
    confidence: Option<&'a str>,
    file: Option<&'a str>,
    line: i32,
    message: Option<&'a str>,
    owasp_category: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwes: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asvs_refs: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressed_in_source: Option<&'a str>,
}

impl<'a> From<&'a SastFinding> for SastRecord<'a> {
    fn from(f: &'a SastFinding) -> Self {
        Self {
            rule_id: f.rule_id.as_deref(),
            category: f.category.as_deref(),
            severity: java_name(f.severity),
            confidence: f.confidence.as_deref(),
            file: f.file.as_deref(),
            line: f.line,
            message: f.message.as_deref(),
            owasp_category: f.owasp_category.as_deref(),
            cwes: f.cwes.as_deref(),
            asvs_refs: f.asvs_refs.as_deref(),
            suppressed_in_source: f.suppressed_in_source.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct SarifRecord<'a> {
    rule_id: Option<&'a str>,
    severity: Option<&'static str>,
    file: Option<&'a str>,
    line: Option<i32>,
    message: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owasp_category: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwes: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asvs_refs: Option<&'a str>,
}

impl<'a> From<&'a SarifFinding> for SarifRecord<'a> {
    fn from(f: &'a SarifFinding) -> Self {
        Self {
            rule_id: f.rule_id.as_deref(),
            severity: f.severity.map(java_name),
            file: f.file.as_deref(),
            line: f.line,
            message: f.message.as_deref(),
            owasp_category: f.owasp_category.as_deref(),
            cwes: f.cwes.as_deref(),
            asvs_refs: f.asvs_refs.as_deref(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct EndpointRecord<'a> {
    method: Option<&'a str>,
    path: &'a str,
    auth_required: bool,
    auth_type: Option<&'a str>,
    visibility: &'static str,
    file_path: Option<&'a str>,
    line_number: Option<i32>,
    framework: Option<&'a str>,
    operation_id: Option<&'a str>,
    summary: Option<&'a str>,
    tags: Option<&'a str>,
    /// Not a component: Java's record has `isSensitivePath()`, which Jackson writes as a property after
    /// the components. A Java control plane ignores it on reading; the agent writes it.
    sensitive_path: bool,
}

impl<'a> From<&'a ApiEndpoint> for EndpointRecord<'a> {
    fn from(e: &'a ApiEndpoint) -> Self {
        Self {
            method: e.method.as_deref(),
            path: &e.path,
            auth_required: e.auth_required,
            auth_type: e.auth_type.as_deref(),
            visibility: e.visibility.wire_name(),
            file_path: e.file_path.as_deref(),
            line_number: e.line_number,
            framework: e.framework.as_deref(),
            operation_id: e.operation_id.as_deref(),
            summary: e.summary.as_deref(),
            tags: e.tags.as_deref(),
            sensitive_path: e.is_sensitive_path(),
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct ContractRecord<'a> {
    contract_path: Option<&'a str>,
    format: Option<&'a str>,
    title: Option<&'a str>,
    version: Option<&'a str>,
    endpoints_count: i32,
    declared_paths: &'a [Option<String>],
}

impl<'a> From<&'a ApiContract> for ContractRecord<'a> {
    fn from(c: &'a ApiContract) -> Self {
        Self {
            contract_path: c.contract_path.as_deref(),
            format: c.format.as_deref(),
            title: c.title.as_deref(),
            version: c.version.as_deref(),
            endpoints_count: c.endpoints_count,
            declared_paths: &c.declared_paths,
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FailureRecord<'a> {
    step: Option<&'a str>,
    reason: Option<&'a str>,
}

impl<'a> From<&'a Failure> for FailureRecord<'a> {
    fn from(f: &'a Failure) -> Self {
        Self {
            step: f.step.as_deref(),
            reason: f.reason.as_deref(),
        }
    }
}

/// `@JsonTypeInfo(property = "state")`: the discriminator first, then the record's components — what
/// serde's internally tagged enum writes.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "snake_case")]
enum PluginRecord<'a> {
    #[serde(rename_all = "camelCase")]
    Produced {
        plugin_id: &'a str,
        manifest_digest: Option<&'a str>,
        tool_name: Option<&'a str>,
        tool_version: Option<&'a str>,
        findings: Vec<SarifRecord<'a>>,
        signature: Option<&'static str>,
    },
    #[serde(rename_all = "camelCase")]
    NotApplicable {
        plugin_id: Option<&'a str>,
        manifest_digest: Option<&'a str>,
        languages: Vec<&'static str>,
    },
    #[serde(rename_all = "camelCase")]
    Absent {
        plugin_id: Option<&'a str>,
        manifest_digest: Option<&'a str>,
        reason: Option<&'a str>,
    },
    #[serde(rename_all = "camelCase")]
    Refused {
        plugin_id: Option<&'a str>,
        manifest_digest: Option<&'a str>,
        refusal: Option<&'static str>,
        reason: Option<&'a str>,
    },
}

impl<'a> From<&'a PluginStep> for PluginRecord<'a> {
    fn from(step: &'a PluginStep) -> Self {
        match step {
            PluginStep::Produced(produced) => Self::Produced {
                plugin_id: &produced.plugin_id,
                manifest_digest: produced.manifest_digest.as_deref(),
                tool_name: produced.tool_name.as_deref(),
                tool_version: produced.tool_version.as_deref(),
                findings: each(&produced.findings),
                signature: produced.signature.map(super::Signature::wire_name),
            },
            PluginStep::NotApplicable {
                plugin_id,
                manifest_digest,
                languages,
            } => Self::NotApplicable {
                plugin_id: plugin_id.as_deref(),
                manifest_digest: manifest_digest.as_deref(),
                languages: languages.iter().map(|l| l.wire_name()).collect(),
            },
            PluginStep::Absent {
                plugin_id,
                manifest_digest,
                reason,
            } => Self::Absent {
                plugin_id: plugin_id.as_deref(),
                manifest_digest: manifest_digest.as_deref(),
                reason: reason.as_deref(),
            },
            PluginStep::Refused {
                plugin_id,
                manifest_digest,
                refusal,
                reason,
            } => Self::Refused {
                plugin_id: plugin_id.as_deref(),
                manifest_digest: manifest_digest.as_deref(),
                refusal: refusal.map(super::Refusal::wire_name),
                reason: reason.as_deref(),
            },
        }
    }
}
