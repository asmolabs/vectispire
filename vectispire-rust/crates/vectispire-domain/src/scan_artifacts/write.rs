//! The result body as **the Java agent's mapper writes it** — `JsonMapper` with `Jdk8Module` and
//! `JavaTimeModule`, the records' component order, an empty `Optional` as `null`, a `Duration` as
//! ISO-8601 text. The agent signs these bytes, and a Java control plane reads them with Jackson, so
//! they are a protocol contract: proven byte for byte against Jackson 2.22.4 (`parity/AgentWire.java`).
//!
//! Absent and empty stay apart on the wire (decision 0007): `None` is written `null`, "did not look";
//! `Some(vec![])` is `[]`, "looked, found nothing".

use super::jackson::{write_string, write_value};
use super::{
    ApiContract, ApiEndpoint, DependencyFinding, Failure, IacFinding, PluginStep, Project,
    SUPPRESSED_IN_SOURCE, SarifFinding, SastFinding, ScanArtifacts, SecretFinding,
};
use crate::issue::Severity;

/// One JSON object being written: members separated as they come.
struct Object<'a> {
    out: &'a mut String,
    empty: bool,
}

impl<'a> Object<'a> {
    fn open(out: &'a mut String) -> Self {
        out.push('{');
        Self { out, empty: true }
    }

    fn name(&mut self, name: &str) -> &mut String {
        if !self.empty {
            self.out.push(',');
        }
        self.empty = false;
        write_string(self.out, name);
        self.out.push(':');
        self.out
    }

    fn text(&mut self, name: &str, value: Option<&str>) -> &mut Self {
        let out = self.name(name);
        match value {
            Some(text) => write_string(out, text),
            None => out.push_str("null"),
        }
        self
    }

    /// A member written only when present. For Rust's own members, which the Java agent never wrote: a
    /// finding without one is the same bytes as before they existed.
    fn text_if_present(&mut self, name: &str, value: Option<&str>) -> &mut Self {
        if let Some(text) = value {
            write_string(self.name(name), text);
        }
        self
    }

    fn int(&mut self, name: &str, value: i32) -> &mut Self {
        self.name(name).push_str(&value.to_string());
        self
    }

    fn integer(&mut self, name: &str, value: Option<i32>) -> &mut Self {
        let text = value.map_or_else(|| "null".to_owned(), |v| v.to_string());
        self.name(name).push_str(&text);
        self
    }

    fn flag(&mut self, name: &str, value: bool) -> &mut Self {
        self.name(name)
            .push_str(if value { "true" } else { "false" });
        self
    }

    /// A list, or `null` when absent.
    fn list<T>(
        &mut self,
        name: &str,
        values: Option<&[T]>,
        write: impl Fn(&mut String, &T),
    ) -> &mut Self {
        let out = self.name(name);
        match values {
            None => out.push_str("null"),
            Some(values) => array(out, values, write),
        }
        self
    }

    fn close(&mut self) {
        self.out.push('}');
    }
}

fn array<T>(out: &mut String, values: &[T], write: impl Fn(&mut String, &T)) {
    out.push('[');
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write(out, value);
    }
    out.push(']');
}

fn text_element(out: &mut String, value: &Option<String>) {
    match value {
        Some(text) => write_string(out, text),
        None => out.push_str("null"),
    }
}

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

impl ScanArtifacts {
    /// The body of `POST /api/v1/agent/jobs/{scanId}/result`, as the Java agent writes it. Reading it
    /// back with [`Self::read`] gives this value again.
    ///
    /// `languages` is a `Set` in Java, written in whatever order its hash set iterates; here, sorted.
    #[must_use]
    pub fn to_body(&self) -> String {
        let mut out = String::new();
        let mut object = Object::open(&mut out);
        {
            let slot = object.name("sbom");
            match &self.sbom {
                Some(sbom) => write_value(slot, sbom.document()),
                None => slot.push_str("null"),
            }
        }
        {
            let slot = object.name("project");
            match &self.project {
                Some(project) => project.write(slot),
                None => slot.push_str("null"),
            }
        }
        {
            let slot = object.name("languages");
            match &self.languages {
                Some(names) => {
                    let names: Vec<&String> = names.iter().collect();
                    array(slot, &names, |out, name| write_string(out, name));
                }
                None => slot.push_str("null"),
            }
        }
        object
            .list("dependencies", self.dependencies.as_deref(), |out, f| {
                f.write(out);
            })
            .list("secrets", self.secrets.as_deref(), |out, f| f.write(out))
            .list("iac", self.iac.as_deref(), |out, f| f.write(out))
            .list("sast", self.sast.as_deref(), |out, f| f.write(out))
            .list("apiEndpoints", self.api_endpoints.as_deref(), |out, e| {
                e.write(out);
            })
            .list("apiContracts", self.api_contracts.as_deref(), |out, c| {
                c.write(out);
            })
            .list("plugins", Some(&self.plugins[..]), |out, p| p.write(out))
            .list("failures", Some(&self.failures[..]), |out, f| f.write(out))
            .text(
                "duration",
                self.duration
                    .map(super::ScanDuration::to_iso8601)
                    .as_deref(),
            )
            .close();
        out
    }
}

impl Project {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("type", self.kind.as_deref())
            .text("version", self.version.as_deref())
            .close();
    }
}

impl DependencyFinding {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("identifier", self.identifier.as_deref())
            .text("severity", Some(java_name(self.severity)))
            .text("packageName", self.package_name.as_deref())
            .text("installedVersion", self.installed_version.as_deref())
            .text("fixVersions", self.fix_versions.as_deref())
            .text("description", self.description.as_deref())
            .text("referenceUrl", self.reference_url.as_deref())
            .text("purl", self.purl.as_deref())
            .close();
    }
}

impl SecretFinding {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("rule", self.rule.as_deref())
            .text("description", self.description.as_deref())
            .text("file", self.file.as_deref())
            .int("line", self.line)
            .text("fingerprint", self.fingerprint.as_deref())
            .text_if_present(SUPPRESSED_IN_SOURCE, self.suppressed_in_source.as_deref())
            .close();
    }
}

impl IacFinding {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("checkId", self.check_id.as_deref())
            .text("checkName", self.check_name.as_deref())
            .text("file", self.file.as_deref())
            .int("line", self.line)
            .text("guideline", self.guideline.as_deref())
            .text("resource", self.resource.as_deref())
            .text_if_present(SUPPRESSED_IN_SOURCE, self.suppressed_in_source.as_deref())
            .close();
    }
}

impl SastFinding {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("ruleId", self.rule_id.as_deref())
            .text("category", self.category.as_deref())
            .text("severity", Some(java_name(self.severity)))
            .text("confidence", self.confidence.as_deref())
            .text("file", self.file.as_deref())
            .int("line", self.line)
            .text("message", self.message.as_deref())
            .text("owaspCategory", self.owasp_category.as_deref())
            .text_if_present(SUPPRESSED_IN_SOURCE, self.suppressed_in_source.as_deref())
            .close();
    }
}

impl SarifFinding {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("ruleId", self.rule_id.as_deref())
            .text("severity", self.severity.map(java_name))
            .text("file", self.file.as_deref())
            .integer("line", self.line)
            .text("message", self.message.as_deref())
            .close();
    }
}

impl ApiEndpoint {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("method", self.method.as_deref())
            .text("path", Some(&self.path))
            .flag("authRequired", self.auth_required)
            .text("authType", self.auth_type.as_deref())
            .text("visibility", Some(self.visibility.wire_name()))
            .text("filePath", self.file_path.as_deref())
            .integer("lineNumber", self.line_number)
            .text("framework", self.framework.as_deref())
            .text("operationId", self.operation_id.as_deref())
            .text("summary", self.summary.as_deref())
            .text("tags", self.tags.as_deref())
            // Not a component: Java's record has `isSensitivePath()`, which Jackson writes as a property
            // after the components. A Java control plane ignores it on reading; the agent writes it.
            .flag("sensitivePath", self.is_sensitive_path())
            .close();
    }
}

impl ApiContract {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("contractPath", self.contract_path.as_deref())
            .text("format", self.format.as_deref())
            .text("title", self.title.as_deref())
            .text("version", self.version.as_deref())
            .int("endpointsCount", self.endpoints_count)
            .list(
                "declaredPaths",
                Some(&self.declared_paths[..]),
                text_element,
            )
            .close();
    }
}

impl Failure {
    fn write(&self, out: &mut String) {
        Object::open(out)
            .text("step", self.step.as_deref())
            .text("reason", self.reason.as_deref())
            .close();
    }
}

impl PluginStep {
    /// `@JsonTypeInfo(property = "state")`: the discriminator first, then the record's components.
    fn write(&self, out: &mut String) {
        let mut object = Object::open(out);
        match self {
            Self::Produced(produced) => {
                object
                    .text("state", Some("produced"))
                    .text("pluginId", Some(&produced.plugin_id))
                    .text("manifestDigest", produced.manifest_digest.as_deref())
                    .text("toolName", produced.tool_name.as_deref())
                    .text("toolVersion", produced.tool_version.as_deref())
                    .list("findings", Some(&produced.findings[..]), |out, f| {
                        f.write(out);
                    })
                    .text(
                        "signature",
                        produced.signature.map(super::Signature::wire_name),
                    );
            }
            Self::NotApplicable {
                plugin_id,
                manifest_digest,
                languages,
            } => {
                let names: Vec<&str> = languages.iter().map(|l| l.wire_name()).collect();
                object
                    .text("state", Some("not_applicable"))
                    .text("pluginId", plugin_id.as_deref())
                    .text("manifestDigest", manifest_digest.as_deref())
                    .list("languages", Some(&names[..]), |out, name| {
                        write_string(out, name);
                    });
            }
            Self::Absent {
                plugin_id,
                manifest_digest,
                reason,
            } => {
                object
                    .text("state", Some("absent"))
                    .text("pluginId", plugin_id.as_deref())
                    .text("manifestDigest", manifest_digest.as_deref())
                    .text("reason", reason.as_deref());
            }
            Self::Refused {
                plugin_id,
                manifest_digest,
                refusal,
                reason,
            } => {
                object
                    .text("state", Some("refused"))
                    .text("pluginId", plugin_id.as_deref())
                    .text("manifestDigest", manifest_digest.as_deref())
                    .text("refusal", refusal.map(super::Refusal::wire_name))
                    .text("reason", reason.as_deref());
            }
        }
        object.close();
    }
}
