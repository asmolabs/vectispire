//! A CycloneDX JSON SBOM a build produced — Java's `BuildSbom` (decision 0039): what completes the
//! scanner's inventory, since the build resolved the versions and the transitive libraries a source tree
//! does not state.
//!
//! The guards: the route's ceiling; [`super::strict_json`]'s bounds; 50,000 components, nested ones
//! included; **no link followed** — `externalReferences`, a `bom-link`, a `$schema` are never fetched,
//! and a component held by reference elsewhere is simply not in the document; CycloneDX 1.4 to 1.6,
//! JSON, said by `bomFormat` and `specVersion`, never guessed. **Absent is not empty**: a BOM without
//! `components` listed nothing it can be held to; an empty array is a build with no dependency. A
//! value its column cannot hold is refused rather than cut — a clipped purl names another package.

use super::strict_json::{self, Unreadable, elements, get, text};
use super::{InvalidReport, has_iso_control, utf16_len};
use crate::inventory::completion::Stated;
use serde_json::Value;
use std::collections::HashMap;

/// The CycloneDX versions read: 1.4 is the oldest the Maven and Gradle plugins still write by default.
pub const SPEC_VERSIONS: [&str; 3] = ["1.4", "1.5", "1.6"];
/// Ten times the largest aggregate BOM measured, and a ceiling.
pub const MAX_COMPONENTS: usize = 50_000;
pub const MAX_NAME: usize = 255;
pub const MAX_VERSION: usize = 255;
pub const MAX_PURL: usize = 500;
pub const MAX_TYPE: usize = 50;
pub const MAX_LICENSE: usize = 255;
pub const MAX_TOOL: usize = 200;

/// A build's SBOM: its spec version, the tool that wrote it, and each package it listed once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSbom {
    pub spec_version: String,
    pub tool: Option<String>,
    /// In the order listed, a package listed twice kept at its first mention. `purl` canonical: a
    /// Maven purl's default `type=jar` qualifier dropped, so the plugin's and the scanner's are one.
    pub components: Vec<Stated>,
}

fn refused(sentence: impl Into<String>) -> InvalidReport {
    InvalidReport(sentence.into())
}

impl BuildSbom {
    /// Reads a document; refused in words meant for the pipeline that produced it.
    pub fn read(document: &[u8], max_bytes: usize) -> Result<Self, InvalidReport> {
        if document.is_empty() {
            return Err(refused("The SBOM is empty."));
        }
        if document.len() > max_bytes {
            return Err(refused(format!(
                "The SBOM is larger than the {max_bytes} bytes accepted."
            )));
        }
        let root = match strict_json::read(document) {
            Ok(root) => root,
            Err(Unreadable::Trailing) => {
                return Err(refused("The SBOM carries content after its end."));
            }
            Err(Unreadable::Syntax(why)) => {
                return Err(refused(format!("The SBOM is not readable JSON: {why}")));
            }
        };
        let Some(root @ Value::Object(_)) = root.as_ref() else {
            return Err(refused("A CycloneDX SBOM is a JSON object."));
        };
        if crate::scan_artifacts::jackson::as_text(get(Some(root), "bomFormat")).as_deref()
            != Some("CycloneDX")
        {
            return Err(refused(
                "Only CycloneDX JSON is read: the document's \"bomFormat\" is not \"CycloneDX\".",
            ));
        }
        let spec = match get(Some(root), "specVersion") {
            Some(Value::String(spec)) => spec.clone(),
            _ => String::new(),
        };
        if !SPEC_VERSIONS.contains(&spec.as_str()) {
            let shown = if utf16_len(&spec) > 20 {
                format!("{}…", crate::text::truncate_utf16(&spec, 20))
            } else {
                spec
            };
            return Err(refused(format!(
                "CycloneDX 1.4, 1.5 and 1.6 are read; this document says specVersion \"{shown}\"."
            )));
        }
        let listed = match get(Some(root), "components") {
            None | Some(Value::Null) => {
                return Err(refused(
                    "The SBOM has no \"components\": a document that lists nothing is not one that found nothing.",
                ));
            }
            Some(Value::Array(listed)) => listed,
            Some(_) => {
                return Err(refused(
                    "The \"components\" of a CycloneDX SBOM are an array.",
                ));
            }
        };
        let mut read = Read::default();
        let mut budget = MAX_COMPONENTS;
        walk(listed, &mut read, &mut budget, "components")?;
        Ok(Self {
            spec_version: spec,
            tool: tool(get(get(Some(root), "metadata"), "tools")),
            components: read.components,
        })
    }
}

/// The components read so far, each package once.
#[derive(Default)]
struct Read {
    seen: HashMap<String, ()>,
    components: Vec<Stated>,
}

/// The components of an array and of every component nested in it.
fn walk(
    array: &[Value],
    read: &mut Read,
    budget: &mut usize,
    where_: &str,
) -> Result<(), InvalidReport> {
    for (index, node) in array.iter().enumerate() {
        let at = format!("{where_}[{index}]");
        *budget = budget.checked_sub(1).ok_or_else(|| {
            refused(format!(
                "The SBOM lists more than {MAX_COMPONENTS} components."
            ))
        })?;
        if !node.is_object() {
            return Err(refused(format!("Component {at} is not a JSON object.")));
        }
        let component = component(node, &at)?;
        // Listed twice — an aggregate BOM naming a library under two modules — is one component.
        let key = match &component.purl {
            Some(purl) => format!("purl:{purl}"),
            None => format!(
                "name:{}@{}",
                component.name,
                component.version.as_deref().unwrap_or("null")
            ),
        };
        if read.seen.insert(key, ()).is_none() {
            read.components.push(component);
        }
        match get(Some(node), "components") {
            None | Some(Value::Null) => {}
            Some(Value::Array(nested)) => walk(nested, read, budget, &format!("{at}.components"))?,
            Some(_) => {
                return Err(refused(format!(
                    "The \"components\" of {at} are not an array."
                )));
            }
        }
    }
    Ok(())
}

fn component(node: &Value, at: &str) -> Result<Stated, InvalidReport> {
    let name =
        text(Some(node), "name").ok_or_else(|| refused(format!("Component {at} has no name.")))?;
    let version = text(Some(node), "version");
    let purl = text(Some(node), "purl").map(|purl| canonical_purl(&purl));
    let kind = text(Some(node), "type").map(|kind| kind.to_lowercase());
    let license = license(get(Some(node), "licenses"));
    bounded(Some(&name), MAX_NAME, &format!("{at}'s name"))?;
    bounded(version.as_deref(), MAX_VERSION, &format!("{at}'s version"))?;
    bounded(purl.as_deref(), MAX_PURL, &format!("{at}'s purl"))?;
    bounded(kind.as_deref(), MAX_TYPE, &format!("{at}'s type"))?;
    bounded(license.as_deref(), MAX_LICENSE, &format!("{at}'s licences"))?;
    if purl.as_deref().is_some_and(|p| !p.starts_with("pkg:")) {
        return Err(refused(format!(
            "The purl of {at} does not begin with \"pkg:\"."
        )));
    }
    Ok(Stated {
        name,
        version,
        purl,
        kind,
        license,
    })
}

/// The declared licences, as the scanner's are read: an SPDX identifier, else a name, else an
/// expression, each once, joined by `OR`; `None` where none is declared — unknown, never permissive.
fn license(licenses: Option<&Value>) -> Option<String> {
    let Some(Value::Array(choices)) = licenses else {
        return None;
    };
    let mut values: Vec<String> = Vec::new();
    for choice in choices {
        let license = get(Some(choice), "license");
        let value = text(license, "id")
            .or_else(|| text(license, "name"))
            .or_else(|| text(Some(choice), "expression"));
        if let Some(value) = value.filter(|v| !values.contains(v)) {
            values.push(value);
        }
    }
    (!values.is_empty()).then(|| values.join(" OR "))
}

/// The tool that wrote the document: `metadata.tools` is an array in 1.4, and in 1.5 and 1.6 either
/// that (deprecated) or an object whose `components` are the tools.
fn tool(tools: Option<&Value>) -> Option<String> {
    let list = match tools {
        Some(object @ Value::Object(_)) => get(Some(object), "components"),
        other => other,
    };
    elements(list).into_iter().find_map(|tool| {
        let name = text(Some(tool), "name")?;
        let group = text(Some(tool), "group")
            .or_else(|| text(Some(tool), "vendor"))
            .map_or_else(String::new, |group| format!("{group} "));
        let version = text(Some(tool), "version").map_or_else(String::new, |v| format!(" {v}"));
        let named = format!("{group}{name}{version}");
        Some(crate::text::truncate_utf16(&named, MAX_TOOL).to_owned())
    })
}

/// A purl with the qualifier the Maven type defaults to taken out — `type=jar` is what a Maven purl
/// means when it says nothing, and the scanner says nothing. Any other qualifier stays: a classifier
/// names another artifact.
#[must_use]
pub fn canonical_purl(purl: &str) -> String {
    if !purl.starts_with("pkg:maven/") {
        return purl.to_owned();
    }
    let (head, subpath) = purl
        .find('#')
        .map_or((purl, ""), |hash| purl.split_at(hash));
    let Some((base, qualifiers)) = head.split_once('?') else {
        return purl.to_owned();
    };
    let kept: Vec<&str> = qualifiers
        .split('&')
        .filter(|q| !q.is_empty() && *q != "type=jar")
        .collect();
    let qualifiers = if kept.is_empty() {
        String::new()
    } else {
        format!("?{}", kept.join("&"))
    };
    format!("{base}{qualifiers}{subpath}")
}

fn bounded(value: Option<&str>, max: usize, what: &str) -> Result<(), InvalidReport> {
    let Some(value) = value else {
        return Ok(());
    };
    if utf16_len(value) > max {
        return Err(refused(format!(
            "Component {what} is longer than {max} characters."
        )));
    }
    if has_iso_control(value) {
        return Err(refused(format!(
            "Component {what} carries a control character."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: usize = 32 * 1024 * 1024;

    fn read(document: &str) -> Result<BuildSbom, InvalidReport> {
        BuildSbom::read(document.as_bytes(), CAP)
    }

    fn refused(document: &str) -> String {
        read(document).expect_err("refused").0
    }

    fn bom(spec: &str, components: &str) -> String {
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"{spec}","version":1,"metadata":{{"tools":{{"components":[{{"type":"application","group":"org.cyclonedx","name":"cyclonedx-maven-plugin","version":"2.9.1"}}]}},"component":{{"type":"application","name":"ledger","version":"1.4.0"}}}},"components":{components}}}"#
        )
    }

    fn stated(
        name: &str,
        version: Option<&str>,
        purl: Option<&str>,
        kind: &str,
        license: Option<&str>,
    ) -> Stated {
        Stated {
            name: name.to_owned(),
            version: version.map(str::to_owned),
            purl: purl.map(str::to_owned),
            kind: Some(kind.to_owned()),
            license: license.map(str::to_owned),
        }
    }

    #[test]
    fn keeps_each_components_name_version_canonical_purl_type_and_licences() {
        let sbom = read(&bom(
            "1.6",
            r#"[{"type":"library","group":"org.springframework","name":"spring-core","version":"6.1.14",
                 "purl":"pkg:maven/org.springframework/spring-core@6.1.14?type=jar",
                 "licenses":[{"license":{"id":"Apache-2.0"}}],
                 "externalReferences":[{"type":"bom","url":"https://example.invalid/never-fetched.json"}],
                 "components":[{"type":"library","name":"shaded-asm","version":"9.7",
                                "purl":"pkg:maven/org.ow2.asm/asm@9.7?classifier=shaded&type=jar"}]},
                {"type":"library","name":"logback-classic","version":"1.5.8",
                 "purl":"pkg:maven/ch.qos.logback/logback-classic@1.5.8?type=jar",
                 "licenses":[{"license":{"id":"EPL-1.0"}},{"license":{"name":"GNU Lesser General Public License"}}]},
                {"type":"library","name":"internal-tool","licenses":[{"expression":"MIT OR Apache-2.0"}]}]"#,
        ))
        .expect("read");
        assert_eq!(sbom.spec_version, "1.6");
        assert_eq!(
            sbom.tool.as_deref(),
            Some("org.cyclonedx cyclonedx-maven-plugin 2.9.1")
        );
        assert_eq!(
            sbom.components,
            [
                stated(
                    "spring-core",
                    Some("6.1.14"),
                    Some("pkg:maven/org.springframework/spring-core@6.1.14"),
                    "library",
                    Some("Apache-2.0")
                ),
                stated(
                    "shaded-asm",
                    Some("9.7"),
                    Some("pkg:maven/org.ow2.asm/asm@9.7?classifier=shaded"),
                    "library",
                    None
                ),
                stated(
                    "logback-classic",
                    Some("1.5.8"),
                    Some("pkg:maven/ch.qos.logback/logback-classic@1.5.8"),
                    "library",
                    Some("EPL-1.0 OR GNU Lesser General Public License")
                ),
                stated(
                    "internal-tool",
                    None,
                    None,
                    "library",
                    Some("MIT OR Apache-2.0")
                ),
            ]
        );
    }

    #[test]
    fn older_shapes_and_a_package_listed_twice() {
        let sbom = read(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"vendor":"CycloneDX","name":"cyclonedx-gradle-plugin","version":"1.10.0"}]},"components":[
                {"name":"a","version":"1","purl":"pkg:maven/g/a@1"},
                {"name":"a","version":"1","purl":"pkg:maven/g/a@1?type=jar"}]}"#,
        )
        .expect("read");
        assert_eq!(
            sbom.tool.as_deref(),
            Some("CycloneDX cyclonedx-gradle-plugin 1.10.0")
        );
        assert_eq!(sbom.components.len(), 1);
        assert!(read(&bom("1.5", "[]")).expect("read").components.is_empty());
    }

    #[test]
    fn what_is_not_cyclonedx_json() {
        assert!(
            refused(r#"{"artifacts":[],"schema":{"version":"16.0.0"}}"#)
                .contains("Only CycloneDX JSON is read")
        );
        assert!(refused(r#"{"spdxVersion":"SPDX-2.3"}"#).contains("bomFormat"));
        assert!(refused(&bom("1.3", "[]")).contains("specVersion \"1.3\""));
        assert!(read(&bom("2.0", "[]")).is_err());
        assert!(
            refused(r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>"#)
                .contains("not readable JSON")
        );
        assert!(refused("[]").contains("JSON object"));
    }

    #[test]
    fn absent_is_not_empty_and_a_component_needs_a_name() {
        assert!(
            refused(r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#)
                .contains("no \"components\"")
        );
        assert!(refused(&bom("1.6", "{}")).contains("are an array"));
        assert!(refused(&bom("1.6", r#"[{"version":"1"}]"#)).contains("components[0] has no name"));
    }

    #[test]
    fn the_guards() {
        let doc = bom("1.6", "[]");
        assert!(
            BuildSbom::read(doc.as_bytes(), 10)
                .unwrap_err()
                .0
                .contains("larger than the 10 bytes")
        );
        let many: Vec<String> = (0..=MAX_COMPONENTS)
            .map(|i| format!(r#"{{"name":"c{i}"}}"#))
            .collect();
        assert!(
            refused(&bom("1.6", &format!("[{}]", many.join(","))))
                .contains("more than 50000 components")
        );
        assert!(
            refused(&bom(
                "1.6",
                &format!(r#"[{{"name":"{}"}}]"#, "n".repeat(256))
            ))
            .contains("longer than 255")
        );
        assert!(
            refused(&bom(
                "1.6",
                &format!(r#"[{{"name":"a","purl":"pkg:npm/{}"}}]"#, "p".repeat(500))
            ))
            .contains("purl is longer than 500")
        );
        assert!(
            refused(&bom(
                "1.6",
                r#"[{"name":"a","purl":"https://example.invalid/a"}]"#
            ))
            .contains("pkg:")
        );
        assert!(refused(&bom("1.6", r#"[{"name":"a\u0000b"}]"#)).contains("control character"));
        assert!(refused(r#"{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#)
            .contains("not readable JSON"));
        assert!(refused(&format!("{doc}{{}}")).contains("after its end"));
        assert!(refused("").contains("empty"));
    }

    #[test]
    fn the_ledger_fixture_reads_as_javas_test_reads_it() {
        let sbom = BuildSbom::read(
            include_bytes!("../../../../../vectispire-java/vectispire-core/src/test/resources/build-sbom/cyclonedx-maven-ledger.json"),
            CAP,
        )
        .expect("read");
        assert_eq!(sbom.spec_version, "1.6");
        assert_eq!(
            sbom.tool.as_deref(),
            Some("org.cyclonedx cyclonedx-maven-plugin 2.9.1")
        );
        assert_eq!(sbom.components.len(), 10);
    }
}
