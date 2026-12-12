//! The vulnerability advisor — Java's `AiAdvisorService` and `AiVulnerabilityAdvice`.
//!
//! **This is the product's own explanation**, [`Advice::deterministic`]: what answers while model review is
//! off (`ai_review_enabled`, off by default), when the model cannot be reached, or when its answer is not
//! the JSON object asked for. The model's own advice is read by [`crate::ai::model_advice`].
//!
//! **Nothing in the advice that was not read**: the component, the fixed version recorded, the KEV listing
//! and the EPSS score, or "unknown". **Never `not_affected`**: an exemption stays a person's decision. An
//! upgrade command only for the ecosystem the purl names, and only when its parts are safe to paste into a
//! shell.

use crate::threat_intel::{Exploitation, KevListing};
use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// The reader's language, as the screen names it.
    pub enum AdviceLanguage {
        English => "en",
        French => "fr",
    }
}

/// A language the interface is not read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("language must be one of en, fr.")]
pub struct UnknownLanguage;

impl AdviceLanguage {
    /// English when none is given.
    ///
    /// # Errors
    /// [`UnknownLanguage`].
    pub fn parse(code: Option<&str>) -> Result<Self, UnknownLanguage> {
        match code
            .map(vectispire_kernel::text::java_trim)
            .filter(|c| !c.is_empty())
        {
            None => Ok(Self::English),
            Some(asked) => Self::from_wire(&asked.to_lowercase()).ok_or(UnknownLanguage),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RemediationAdvice {
    pub fix_action: String,
    pub suggested_version: Option<String>,
    pub code_snippet_or_diff: String,
    pub cli_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct VexSuggestion {
    /// `affected` or `under_investigation` — never `not_affected`.
    pub status: String,
    pub justification: Option<String>,
    pub impact_statement: String,
    pub action_statement: String,
}

/// The values the sentences were built from, so a screen rebuilds them in the reader's language.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Deterministic {
    pub package_name: Option<String>,
    pub current_version: Option<String>,
    pub target_version: Option<String>,
    pub kev: KevListing,
    pub exploit_probability: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Advice {
    pub identifier: String,
    pub title: String,
    pub summary_explanation: String,
    pub exploit_mechanics: String,
    pub exposure_assessment: String,
    pub remediation: RemediationAdvice,
    pub vex_suggestion: VexSuggestion,
    pub references: Vec<String>,
    /// The values this product's own explanation was built from, for a screen to rebuild it in its reader's
    /// language; `null` on a model's advice — a model wrote the prose, and nothing should be rendered over it.
    pub deterministic: Option<Deterministic>,
}

/// What the advice is about: an issue the caller sees, or an identifier alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub identifier: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub fix_version: Option<String>,
    pub purl: Option<String>,
    /// Whether a visible issue carries it — only then may a listed CVE be called `affected`.
    pub carried_by_an_issue: bool,
}

fn present(value: Option<&str>) -> Option<String> {
    value
        .filter(|v| !vectispire_kernel::text::java_strip(v).is_empty())
        .map(|v| vectispire_kernel::text::java_trim(v).to_owned())
}

/// `AiVulnerabilityAdvice.percent`: a probability as a percentage to three decimals at most, half up,
/// trailing zeros stripped — `BigDecimal.valueOf(p × 100).setScale(3, HALF_UP)`.
#[must_use]
pub fn percent(probability: f64) -> String {
    let value = probability * 100.0;
    // The shortest decimal that reads back as the double, as `Double.toString` writes it.
    let text = format!("{value}");
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text.as_str()), |d| (true, d));
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let mut kept: Vec<u8> = format!("{whole}{:0<3}", &fraction[..fraction.len().min(3)])
        .bytes()
        .map(|b| b - b'0')
        .collect();
    if fraction.as_bytes().get(3).is_some_and(|d| *d >= b'5') {
        let mut i = kept.len();
        loop {
            if i == 0 {
                kept.insert(0, 1);
                break;
            }
            i -= 1;
            if kept[i] == 9 {
                kept[i] = 0;
            } else {
                kept[i] += 1;
                break;
            }
        }
    }
    let split = kept.len() - 3;
    let whole: String = kept[..split].iter().map(|d| char::from(b'0' + d)).collect();
    let fraction: String = kept[split..].iter().map(|d| char::from(b'0' + d)).collect();
    let whole = whole.trim_start_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    let fraction = fraction.trim_end_matches('0');
    let body = if fraction.is_empty() {
        whole.to_owned()
    } else {
        format!("{whole}.{fraction}")
    };
    if negative && body != "0" {
        format!("-{body}")
    } else {
        body
    }
}

/// NVD's and FIRST's pages, for a CVE only.
#[must_use]
pub fn references(identifier: Option<&str>) -> Vec<String> {
    if !Exploitation::names_a_cve(identifier) {
        return Vec::new();
    }
    let id = vectispire_kernel::text::java_trim(identifier.unwrap_or_default()).to_uppercase();
    vec![
        format!("https://nvd.nist.gov/vuln/detail/{id}"),
        "https://www.first.org/epss".to_owned(),
    ]
}

/// An upgrade command and its descriptor, for the ecosystem a purl names — `Ecosystem.upgradeOf`.
#[must_use]
pub fn upgrade(purl: Option<&str>, version: Option<&str>) -> Option<(String, String)> {
    let version = vectispire_kernel::text::java_trim(version?);
    let one_version = version
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_' | '~' | '-'));
    if !one_version {
        return None;
    }
    let (kind, namespace, name) = coordinates(purl?)?;
    let qualified = |sep: &str| {
        namespace
            .as_ref()
            .map_or_else(|| name.clone(), |ns| format!("{ns}{sep}{name}"))
    };
    Some(match kind.as_str() {
        "maven" => {
            let group = namespace.as_ref()?;
            (
                format!(
                    "mvn versions:use-dep-version -Dincludes={group}:{name} -DdepVersion={version} -DforceVersion=true"
                ),
                format!(
                    "<dependency>\n    <groupId>{group}</groupId>\n    <artifactId>{name}</artifactId>\n    <version>{version}</version>\n</dependency>"
                ),
            )
        }
        "npm" => (
            format!("npm install {}@{version}", qualified("/")),
            String::new(),
        ),
        "pypi" => (format!("pip install \"{name}=={version}\""), String::new()),
        "cargo" => (
            format!("cargo update -p {name} --precise {version}"),
            String::new(),
        ),
        "nuget" => (
            format!("dotnet add package {name} --version {version}"),
            String::new(),
        ),
        "composer" => (
            format!("composer require {}:{version}", qualified("/")),
            String::new(),
        ),
        "golang" => {
            let tagged = if version.starts_with('v') {
                version.to_owned()
            } else {
                format!("v{version}")
            };
            (format!("go get {}@{tagged}", qualified("/")), String::new())
        }
        _ => return None,
    })
}

fn safe_part(part: &str) -> bool {
    part.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '@')
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '/' | '@' | '-'))
}

/// `URLDecoder.decode` with `+` kept: `%XX` sequences as UTF-8, a malformed one refusing the part.
fn decode(part: &str) -> Option<String> {
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = part.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8_lossy(&out).into_owned();
    (!vectispire_kernel::text::java_strip(&decoded).is_empty()).then_some(decoded)
}

fn coordinates(purl: &str) -> Option<(String, Option<String>, String)> {
    let mut value = vectispire_kernel::text::java_trim(purl)
        .strip_prefix("pkg:")?
        .to_owned();
    for separator in ['#', '?'] {
        if let Some(cut) = value.find(separator) {
            value.truncate(cut);
        }
    }
    if let Some(at) = value.rfind('@')
        && at > 0
    {
        value.truncate(at);
    }
    // `String.split` drops trailing empty pieces.
    let mut parts: Vec<&str> = value.split('/').collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    if parts.len() < 2 {
        return None;
    }
    let kind = parts[0].to_lowercase();
    let name = decode(parts[parts.len() - 1])?;
    let namespace = if parts.len() > 2 {
        Some(decode(&parts[1..parts.len() - 1].join("/"))?)
    } else {
        None
    };
    if !safe_part(&name) || namespace.as_deref().is_some_and(|ns| !safe_part(ns)) {
        return None;
    }
    Some((kind, namespace, name))
}

impl Advice {
    /// The explanation this product writes itself.
    #[must_use]
    pub fn deterministic(subject: &Subject, exploitation: Exploitation) -> Self {
        let id = present(subject.identifier.as_deref()).map_or_else(
            || "an unidentified vulnerability".to_owned(),
            |_| subject.identifier.clone().unwrap_or_default(),
        );
        let package = present(subject.package_name.as_deref());
        let version = present(subject.package_version.as_deref());
        let target = present(subject.fix_version.as_deref());
        let shown_version = version.as_deref().unwrap_or("unknown");
        let summary = package.as_ref().map_or_else(
            || format!("Vulnerability {id}: the affected component is unknown."),
            |p| {
                format!(
                    "Vulnerability {id} is reported in component '{p}', version {shown_version}."
                )
            },
        );
        let kev = match exploitation.kev {
            KevListing::Listed => {
                "Listed in the CISA KEV catalogue: exploitation in the wild has been reported."
            }
            KevListing::NotListed => "Not listed in the CISA KEV catalogue in use.",
            KevListing::Unknown => {
                "Exploitation in the wild is unknown: no synchronised CISA KEV catalogue answers for this identifier."
            }
        };
        let epss = exploitation.epss.map_or_else(
            || "EPSS probability: unknown.".to_owned(),
            |p| format!("EPSS probability: {}%.", percent(p)),
        );
        let fix_action = match (&target, &package) {
            (None, _) => "No fixed version is recorded for this vulnerability.".to_owned(),
            (Some(t), None) => format!("Upgrade the affected component to {t}."),
            (Some(t), Some(p)) => format!("Upgrade '{p}' from version {shown_version} to {t}."),
        };
        let (command, snippet) =
            upgrade(subject.purl.as_deref(), target.as_deref()).unwrap_or_default();
        let affected = subject.carried_by_an_issue && exploitation.kev == KevListing::Listed;
        Self {
            identifier: id.clone(),
            title: package.as_ref().map_or_else(
                || format!("Analysis and remediation for {id}"),
                |p| format!("Analysis and remediation for {id} in {p}"),
            ),
            summary_explanation: summary,
            exploit_mechanics: format!("{kev} {epss}"),
            exposure_assessment: "EXPOSURE NOT ASSESSED: Vectispire does not analyse whether your code calls this \
                                  component. Check whether any user flow reaches this library's functions."
                .to_owned(),
            remediation: RemediationAdvice {
                fix_action,
                suggested_version: target.clone(),
                code_snippet_or_diff: snippet,
                cli_command: command,
            },
            vex_suggestion: VexSuggestion {
                status: if affected { "affected" } else { "under_investigation" }.to_owned(),
                justification: None,
                impact_statement: target.as_ref().map_or_else(
                    || format!("Vulnerability {id} is under analysis; no fixed version is recorded."),
                    |t| format!("Vulnerability {id} is under analysis so the upgrade to {t} can be planned."),
                ),
                action_statement: target.as_ref().map_or_else(
                    || "No fixed version is recorded: follow the advisory for a mitigation.".to_owned(),
                    |t| format!("Apply the fix by upgrading to version {t}."),
                ),
            },
            references: references(subject.identifier.as_deref()),
            deterministic: Some(Deterministic {
                package_name: package,
                current_version: version,
                target_version: target,
                kev: exploitation.kev,
                exploit_probability: exploitation.epss,
            }),
        }
    }
}

/// The advisor's status, as the screen reads it. **No address**: where the model lives is not the
/// screen's business, nor any signed-in account's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AdvisorStatus {
    pub enabled: bool,
    pub provider_enabled: bool,
    pub selected_model: String,
    pub available_models: Vec<String>,
}

/// `AiReview.FALLBACK_MODEL_SUGGESTIONS` and `OPENAI_MODEL_SUGGESTIONS`: never presented as installed.
#[must_use]
pub fn model_suggestions(openai: bool) -> Vec<String> {
    let names: &[&str] = if openai {
        &["gpt-4o-mini", "gpt-4o"]
    } else {
        &["gemma4:12b-it-qat", "gemma4:e4b-it-qat"]
    };
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_percentage_is_three_decimals_half_up_stripped() {
        assert_eq!(percent(0.00043), "0.043");
        assert_eq!(percent(0.5), "50");
        assert_eq!(percent(0.123_456), "12.346");
        assert_eq!(percent(0.0), "0");
        assert_eq!(percent(1.0), "100");
        assert_eq!(percent(0.000_005), "0.001");
        assert_eq!(percent(0.000_004), "0");
    }

    #[test]
    fn an_upgrade_is_offered_only_for_a_safe_purl_of_a_known_ecosystem() {
        assert_eq!(
            upgrade(Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"), Some("2.17.1")).map(|u| u.0),
            Some(
                "mvn versions:use-dep-version -Dincludes=org.apache.logging.log4j:log4j-core -DdepVersion=2.17.1 \
                 -DforceVersion=true"
                    .into()
            )
        );
        assert_eq!(
            upgrade(Some("pkg:npm/%40angular/core@1.0.0"), Some("1.2.3")).map(|u| u.0),
            Some("npm install @angular/core@1.2.3".into())
        );
        assert_eq!(
            upgrade(Some("pkg:golang/golang.org/x/net"), Some("0.17.0")).map(|u| u.0),
            Some("go get golang.org/x/net@v0.17.0".into())
        );
        assert_eq!(upgrade(Some("pkg:npm/evil%3Brm"), Some("1.0.0")), None);
        assert_eq!(upgrade(Some("pkg:npm/x"), Some("1.0; rm -rf")), None);
        assert_eq!(upgrade(Some("pkg:maven/x"), Some("1.0")), None);
        assert_eq!(upgrade(Some("pkg:deb/debian/openssl"), Some("1.0")), None);
    }

    #[test]
    fn the_advice_says_what_is_unknown_and_never_exempts() {
        let subject = Subject {
            identifier: Some("CVE-2021-44228".into()),
            package_name: None,
            package_version: None,
            fix_version: None,
            purl: None,
            carried_by_an_issue: false,
        };
        let listed = Exploitation {
            kev: KevListing::Listed,
            epss: Some(0.97),
        };
        let advice = Advice::deterministic(&subject, listed);
        assert_eq!(advice.vex_suggestion.status, "under_investigation");
        assert_eq!(
            advice.summary_explanation,
            "Vulnerability CVE-2021-44228: the affected component is unknown."
        );
        assert_eq!(
            advice.remediation.fix_action,
            "No fixed version is recorded for this vulnerability."
        );
        assert!(advice.exploit_mechanics.ends_with("EPSS probability: 97%."));
        assert_eq!(advice.references.len(), 2);
        let carried = Advice::deterministic(
            &Subject {
                carried_by_an_issue: true,
                package_name: Some("log4j-core".into()),
                fix_version: Some("2.17.1".into()),
                ..subject
            },
            listed,
        );
        assert_eq!(carried.vex_suggestion.status, "affected");
        assert_eq!(
            carried.remediation.fix_action,
            "Upgrade 'log4j-core' from version unknown to 2.17.1."
        );
        assert_eq!(
            AdviceLanguage::parse(Some(" FR ")),
            Ok(AdviceLanguage::French)
        );
        assert_eq!(AdviceLanguage::parse(Some("de")), Err(UnknownLanguage));
    }
}
