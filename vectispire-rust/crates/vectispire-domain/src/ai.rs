//! The model client's rules — Java's `AiReviewService`, `AiReview` and `AiProvider`, everything of them
//! that is not I/O: which settings are read and how, what is sent, how an answer is read, and what the
//! connection test says.
//!
//! **What may leave the installation is a security property.** Two features call a model: the OWASP
//! report, whose user message is the digest of findings ([`crate::owasp::review::digest`]) and never source
//! code; and the advisor, whose prompt carries six facts about one issue the caller may see — identifier,
//! package, version, fixed version, KEV listing, EPSS — with an unknown said as `unknown`. Nothing else is
//! put in a request body, and the address is checked by the outbound guard at every call
//! (`InternalRequired` unless a person acknowledged a public endpoint).
//!
//! **The provider is read once per call, and a disabled provider is refused, never swapped**: a review
//! moved without a word from the Ollama the operator runs to OpenAI's hosted API would send the findings to
//! a third party nobody chose for them.

use crate::advisor::{Advice, AdviceLanguage, RemediationAdvice, VexSuggestion, references};
use crate::integrations::Integration;
use crate::outbound::Policy;
use crate::settings::{AiProvider, DEFAULT_OLLAMA_URL, DEFAULT_OPENAI_URL, Setting, Snapshot};
use crate::threat_intel::{Exploitation, KevListing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vectispire_kernel::text::java_trim;

/// `AiReview.DEFAULT_MODEL`.
pub const DEFAULT_MODEL: &str = "gemma4:12b-it-qat";
/// `AiReview.DEFAULT_TIMEOUT_SECONDS`: generous on purpose — too short costs every report.
pub const DEFAULT_TIMEOUT_SECONDS: i64 = 300;

/// Every refusal of a disabled provider opens with this.
pub const UNAVAILABLE: &str =
    "AI unavailable — provider disabled. Nothing is sent to the other provider in its place.";

/// The model configuration as one call reads it — once, and held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSettings {
    /// `ai_review_enabled`.
    pub enabled: bool,
    pub provider: AiProvider,
    /// The provider's endpoint, trimmed, or its default when blank.
    pub url: String,
    pub model: String,
    pub timeout_seconds: i64,
    /// `ai_review_allow_remote_url`: a public endpoint was acknowledged.
    pub allow_remote: bool,
    /// The stored API key, sealed; empty when none.
    pub sealed_openai_key: String,
    /// The provider's integration is on (decision 0040).
    pub provider_enabled: bool,
}

fn configured(snapshot: &Snapshot, setting: Setting, default: &str) -> String {
    let value = java_trim(snapshot.value(setting));
    if value.is_empty() {
        default.to_owned()
    } else {
        value.to_owned()
    }
}

impl ModelSettings {
    /// Read as `SettingsService` reads them: `true` exactly, the catalogue's default where no row, an
    /// unreadable or non-positive timeout read as the default.
    #[must_use]
    pub fn of(snapshot: &Snapshot) -> Self {
        let provider = AiProvider::of(snapshot.value(Setting::AiReviewProvider));
        let timeout =
            crate::sla::java_parse_int(java_trim(snapshot.value(Setting::AiReviewTimeoutSeconds)))
                .or_else(|| {
                    crate::sla::java_parse_int(Setting::AiReviewTimeoutSeconds.default_value())
                })
                .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
        Self {
            enabled: snapshot.value(Setting::AiReviewEnabled) == "true",
            url: match provider {
                AiProvider::Openai => {
                    configured(snapshot, Setting::AiReviewOpenaiUrl, DEFAULT_OPENAI_URL)
                }
                AiProvider::Ollama => {
                    configured(snapshot, Setting::AiReviewOllamaUrl, DEFAULT_OLLAMA_URL)
                }
            },
            model: configured(snapshot, Setting::AiReviewModel, DEFAULT_MODEL),
            timeout_seconds: if timeout > 0 {
                timeout
            } else {
                DEFAULT_TIMEOUT_SECONDS
            },
            allow_remote: snapshot.value(Setting::AiReviewAllowRemoteUrl) == "true",
            sealed_openai_key: java_trim(snapshot.value(Setting::AiReviewOpenaiKey)).to_owned(),
            provider_enabled: snapshot.integration_on(&provider.integration_key()),
            provider,
        }
    }

    /// The guard's policy: a public endpoint only once somebody acknowledged it.
    #[must_use]
    pub const fn policy(&self) -> Policy {
        if self.allow_remote {
            Policy::InternalAllowed
        } else {
            Policy::InternalRequired
        }
    }

    /// The registry's row of the configured provider.
    #[must_use]
    pub const fn integration(&self) -> Integration {
        match self.provider {
            AiProvider::Ollama => Integration::AiOllama,
            AiProvider::Openai => Integration::AiOpenai,
        }
    }

    /// The label the guard's refusals open with: `ollama URL`, `openai URL` (the wire name, as Java's
    /// `validatedUrl` writes it).
    #[must_use]
    pub fn url_label(&self) -> String {
        format!("{} URL", self.provider.wire_name())
    }

    /// The endpoint, refused when it carries a query or a fragment: every call appends its path to it.
    ///
    /// # Errors
    /// [`NotApiRoot`].
    pub fn api_root(&self) -> Result<&str, NotApiRoot> {
        if self.url.contains(['?', '#']) {
            Err(NotApiRoot(self.provider))
        } else {
            Ok(&self.url)
        }
    }

    /// A key is stored — read without decrypting it: an undecryptable key is still one.
    #[must_use]
    pub const fn has_openai_key(&self) -> bool {
        !self.sealed_openai_key.is_empty()
    }

    /// `availableModels`'s fallback: never presented as installed.
    #[must_use]
    pub fn suggestions(&self) -> Vec<String> {
        crate::advisor::model_suggestions(self.provider == AiProvider::Openai)
    }
}

/// An endpoint that is not a bare API root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The {} URL carries a query or a fragment; it must be the API root alone.", .0.wire_name())]
pub struct NotApiRoot(pub AiProvider);

/// `url.replaceAll("/+$", "")`.
#[must_use]
pub fn without_trailing_slashes(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// Where the provider lists its models: Ollama what is installed, OpenAI what the account may call.
#[must_use]
pub const fn models_path(provider: AiProvider) -> &'static str {
    match provider {
        AiProvider::Openai => "/models",
        AiProvider::Ollama => "/api/tags",
    }
}

/// Where one exchange is posted.
#[must_use]
pub const fn chat_path(provider: AiProvider) -> &'static str {
    match provider {
        AiProvider::Openai => "/chat/completions",
        AiProvider::Ollama => "/api/chat",
    }
}

/// One message of an exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Message {
    pub role: String,
    pub content: String,
}

impl Message {
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_owned(),
            content: content.into(),
        }
    }

    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_owned(),
            content: content.into(),
        }
    }
}

/// The request body: the model and the messages, and Ollama's `stream: false` — the only difference
/// between the two protocols in what is sent.
#[must_use]
pub fn chat_body(provider: AiProvider, model: &str, messages: &[Message]) -> Value {
    match provider {
        AiProvider::Openai => json!({"model": model, "messages": messages}),
        AiProvider::Ollama => json!({"model": model, "messages": messages, "stream": false}),
    }
}

/// A checklist suggestion's call (decision 0051 §6): the same body, with temperature 0, a fixed seed and JSON
/// asked for — what neither the report nor the advisor sends. Even so, the same input is not guaranteed to give
/// the same output.
#[must_use]
pub fn chat_body_fixed(
    provider: AiProvider,
    model: &str,
    messages: &[Message],
    temperature: f64,
    seed: i64,
) -> Value {
    match provider {
        AiProvider::Openai => {
            json!({"model": model, "messages": messages, "temperature": temperature,
            "seed": seed, "response_format": {"type": "json_object"}})
        }
        AiProvider::Ollama => {
            json!({"model": model, "messages": messages, "stream": false, "format": "json",
            "options": {"temperature": temperature, "seed": seed}})
        }
    }
}

/// The model's identity as an answer states it: the dated identifier an OpenAI-compatible API returns
/// (`model`); Ollama's answer names only the tag, so its digest is read from the catalogue
/// ([`model_digest`]).
#[must_use]
pub fn answered_model(provider: AiProvider, body: &str) -> Option<String> {
    match provider {
        AiProvider::Openai => serde_json::from_str::<Value>(body)
            .ok()?
            .get("model")?
            .as_str()
            .filter(|m| !m.is_empty())
            .map(str::to_owned),
        AiProvider::Ollama => None,
    }
}

/// The digest Ollama's catalogue lists for `model` — the weights a tag points at today, which an operator may
/// move: a tag is a name, the digest an identity.
#[must_use]
pub fn model_digest(payload: &Value, model: &str) -> Option<String> {
    payload
        .get("models")?
        .as_array()?
        .iter()
        .find(|m| m.get("name").and_then(Value::as_str) == Some(model))?
        .get("digest")?
        .as_str()
        .filter(|d| !d.is_empty())
        .map(|d| format!("{model}@sha256:{}", d.trim_start_matches("sha256:")))
}

/// `JsonNode.asText(default)`: text as itself, a number or a boolean as its text, anything else the default.
fn as_text(value: Option<&Value>, default: &str) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Array(_) | Value::Object(_)) => String::new(),
        Some(Value::Null) | None => default.to_owned(),
    }
}

/// An answer that is not JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0} answered with something that is not JSON")]
pub struct NotJson(pub &'static str);

/// The assistant's text, where each protocol puts it — the wrong place reads `""`, indistinguishable from a
/// model that answered nothing, so each is read where it is.
///
/// # Errors
/// [`NotJson`].
pub fn read_chat(provider: AiProvider, body: &str) -> Result<String, NotJson> {
    let root: Value = serde_json::from_str(body).map_err(|_| NotJson(provider.wire_name()))?;
    let content = match provider {
        AiProvider::Openai => root
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content")),
        AiProvider::Ollama => root.get("message").and_then(|m| m.get("content")),
    };
    Ok(as_text(content, ""))
}

/// The model names a catalogue lists: Ollama's `models[].name`, OpenAI's `data[].id`; empty ones dropped.
#[must_use]
pub fn read_models(provider: AiProvider, payload: &Value) -> Vec<String> {
    let (list, field) = match provider {
        AiProvider::Openai => ("data", "id"),
        AiProvider::Ollama => ("models", "name"),
    };
    payload
        .get(list)
        .and_then(Value::as_array)
        .map(|models| {
            models
                .iter()
                .map(|m| as_text(m.get(field), ""))
                .filter(|name| !name.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------------------------------- the advisor

/// What the advisor tells the model about one issue — six facts, an unknown said as such.
#[derive(Debug, Clone, PartialEq)]
pub struct AdviceFacts {
    /// The issue's identifier, or `VULN-<id>`.
    pub id: String,
    pub package: Option<String>,
    pub version: Option<String>,
    pub fix: Option<String>,
    pub exploitation: Exploitation,
}

/// `present`: absent or blank is absent; otherwise trimmed as Java's `trim` does.
fn present(value: Option<&str>) -> Option<String> {
    value
        .filter(|v| !vectispire_kernel::text::java_strip(v).is_empty())
        .map(|v| java_trim(v).to_owned())
}

impl AdviceFacts {
    /// The facts of one issue the caller may see: its identifier (or `VULN-<id>`), its component and
    /// fixed version as recorded, and what the feeds say of its exploitation.
    #[must_use]
    pub fn of(issue: &crate::issue_view::IssueView, exploitation: Exploitation) -> Self {
        Self {
            id: issue
                .identifier
                .clone()
                .unwrap_or_else(|| format!("VULN-{}", issue.id)),
            package: present(issue.package_name.as_deref()),
            version: present(issue.package_version.as_deref()),
            fix: present(issue.fix_versions.as_deref()),
            exploitation,
        }
    }
}

impl AdviceLanguage {
    /// The language's name as the (English) prompt spells it.
    #[must_use]
    pub const fn english_name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::French => "French",
        }
    }
}

const ADVICE_SYSTEM: &str =
    "You are an AppSec assistant. Respond ONLY with valid JSON without markdown wrapping.";

/// The two messages of an explanation. **`not_affected` is not among the choices offered**: nothing
/// establishes whether the code calls the package, and a model offered the option produces a plausible,
/// unfounded exemption.
#[must_use]
pub fn advice_messages(facts: &AdviceFacts, language: AdviceLanguage) -> Vec<Message> {
    let or_unknown = |v: &Option<String>| v.clone().unwrap_or_else(|| "unknown".to_owned());
    let kev = match facts.exploitation.kev {
        KevListing::Listed => "listed in the CISA KEV catalogue",
        KevListing::NotListed => "not listed in the CISA KEV catalogue",
        KevListing::Unknown => "unknown",
    };
    let epss = facts.exploitation.epss.map_or_else(
        || "unknown".to_owned(),
        vectispire_kernel::jackson_json::java_double_text,
    );
    let prompt = format!(
        "Explain this vulnerability in {} for a developer: CVE: {}, Package: {}, Version: {}, Fixed: {}, KEV: {kev}, EPSS: {epss}. \
A value given as unknown is unknown: say so, and never estimate it. \
Nothing has established whether the application invokes the vulnerable code: say so in `exposure`, and say what to check, never that it is or is not invoked. \
Respond ONLY with valid JSON: {{\"summary\":\"...\",\"mechanics\":\"...\",\"exposure\":\"...\",\"fix_action\":\"...\",\"cli_command\":\"...\",\"code_snippet\":\"...\",\"vex_status\":\"affected|under_investigation\",\"vex_statement\":\"...\"}}",
        language.english_name(),
        facts.id,
        or_unknown(&facts.package),
        or_unknown(&facts.version),
        or_unknown(&facts.fix),
    );
    vec![Message::system(ADVICE_SYSTEM), Message::user(prompt)]
}

/// Java's `\s`.
const JAVA_SPACE: [char; 6] = [' ', '\t', '\n', '\u{0B}', '\u{0C}', '\r'];

/// A fence the model wrapped its answer in despite the instruction, stripped: `^```[a-zA-Z]*\s*` and
/// `` ```\s*$ ``, then trimmed.
#[must_use]
pub fn unfenced(text: &str) -> String {
    let Some(rest) = text.strip_prefix("```") else {
        return text.to_owned();
    };
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let rest = rest.trim_start_matches(JAVA_SPACE);
    let trailing = rest.trim_end_matches(JAVA_SPACE);
    let rest = trailing.strip_suffix("```").unwrap_or(rest);
    java_trim(rest).to_owned()
}

/// The model's advice, read; `None` when its answer is not a JSON object — the product's own explanation
/// answers instead.
#[must_use]
pub fn model_advice(facts: &AdviceFacts, identifier: Option<&str>, answer: &str) -> Option<Advice> {
    let text = if answer.starts_with("```") {
        unfenced(answer)
    } else {
        answer.to_owned()
    };
    let parsed: Value = serde_json::from_str(&text).ok()?;
    let object = parsed.as_object()?;
    let field = |name: &str, default: &str| as_text(object.get(name), default);
    let id = &facts.id;
    let fix = facts.fix.clone();
    Some(Advice {
        identifier: id.clone(),
        title: facts.package.as_ref().map_or_else(
            || format!("Model analysis for {id}"),
            |p| format!("Model analysis for {id} ({p})"),
        ),
        summary_explanation: field("summary", ""),
        exploit_mechanics: field("mechanics", ""),
        exposure_assessment: field("exposure", ""),
        remediation: RemediationAdvice {
            fix_action: field(
                "fix_action",
                &fix.as_ref().map_or_else(
                    || "No fixed version is recorded for this vulnerability.".to_owned(),
                    |f| format!("Upgrade to {f}."),
                ),
            ),
            suggested_version: fix.clone(),
            code_snippet_or_diff: field("code_snippet", ""),
            cli_command: field("cli_command", ""),
        },
        vex_suggestion: VexSuggestion {
            // A model answering `not_affected` anyway has produced the exemption the prompt withholds.
            status: if field("vex_status", "") == "affected" {
                "affected"
            } else {
                "under_investigation"
            }
            .to_owned(),
            // No justification, whatever the model says.
            justification: None,
            impact_statement: field("vex_statement", ""),
            action_statement: fix.as_ref().map_or_else(
                || "No fixed version is recorded: follow the advisory for a mitigation.".to_owned(),
                |f| format!("Apply the fix by upgrading to version {f}."),
            ),
        },
        references: references(identifier),
        // A model wrote the prose: nothing for a screen to rebuild in another language.
        deterministic: None,
    })
}

// ------------------------------------------------------------------------- the connection test

/// `POST /api/v1/settings/ollama-test`: what the configured endpoint answers. **The URL is an
/// administrator's to read**: a security lead gets `null` and sentences naming no host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndpointCheck {
    /// The host answered at all.
    pub reachable: bool,
    /// The configured model is among those it holds — apart from `reachable`: a reachable Ollama
    /// without the model is the commonest misconfiguration.
    pub model_installed: bool,
    pub model: String,
    pub url: Option<String>,
    pub models: Vec<String>,
    pub detail: String,
    pub provider: AiProvider,
    /// A destination outside is permitted — not "the code left".
    pub remote_allowed: bool,
}

/// The reader's view of the endpoint: named to an administrator, described otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    Administrator,
    SecurityLead,
}

impl EndpointCheck {
    fn answer(settings: &ModelSettings, reader: Reader, url: &str) -> Self {
        Self {
            reachable: false,
            model_installed: false,
            model: settings.model.clone(),
            url: (reader == Reader::Administrator).then(|| url.to_owned()),
            models: Vec::new(),
            detail: String::new(),
            provider: settings.provider,
            remote_allowed: settings.allow_remote,
        }
    }

    /// The guard refused the endpoint: the reason quotes the address, so only an administrator reads it.
    #[must_use]
    pub fn refused(settings: &ModelSettings, reader: Reader, reason: &str) -> Self {
        Self {
            detail: match reader {
                Reader::Administrator => reason.to_owned(),
                Reader::SecurityLead => "The configured URL is refused by the outbound policy; an administrator can see why.".to_owned(),
            },
            ..Self::answer(settings, reader, &settings.url)
        }
    }

    fn place(reader: Reader, url: &str) -> String {
        match reader {
            Reader::Administrator => url.to_owned(),
            Reader::SecurityLead => "the configured endpoint".to_owned(),
        }
    }

    /// OpenAI with no key: checked before the call, whose 401 would read as "unreachable".
    #[must_use]
    pub fn no_key(settings: &ModelSettings, reader: Reader, url: &str) -> Self {
        Self {
            detail: format!(
                "No API key is stored for {}. Set one, or point this at a local endpoint that authenticates nobody.",
                Self::place(reader, url)
            ),
            ..Self::answer(settings, reader, url)
        }
    }

    /// What the catalogue answered: the suggestions back mean the host did not.
    #[must_use]
    pub fn listed(
        settings: &ModelSettings,
        reader: Reader,
        url: &str,
        models: Vec<String>,
    ) -> Self {
        let name = match settings.provider {
            AiProvider::Ollama => "Ollama",
            AiProvider::Openai => "OpenAI",
        };
        let reachable = models != model_suggestions_of(AiProvider::Ollama)
            && models != model_suggestions_of(AiProvider::Openai);
        if !reachable {
            return Self {
                detail: format!(
                    "No answer from {}. Is {name} running, and reachable from this process?",
                    Self::place(reader, url)
                ),
                ..Self::answer(settings, reader, url)
            };
        }
        let installed = models.contains(&settings.model);
        Self {
            reachable: true,
            model_installed: installed,
            detail: if installed {
                format!("Reachable, and \"{}\" is available.", settings.model)
            } else {
                format!(
                    "Reachable, but \"{}\" is not available there. Pick one of the {} it offers.",
                    settings.model,
                    models.len()
                )
            },
            models,
            ..Self::answer(settings, reader, url)
        }
    }
}

fn model_suggestions_of(provider: AiProvider) -> Vec<String> {
    crate::advisor::model_suggestions(provider == AiProvider::Openai)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_protocol_is_read_where_it_answers() {
        assert_eq!(
            read_chat(
                AiProvider::Openai,
                r#"{"choices":[{"message":{"content":"hi"}}]}"#
            ),
            Ok("hi".to_owned())
        );
        assert_eq!(
            read_chat(AiProvider::Ollama, r#"{"message":{"content":"yo"}}"#),
            Ok("yo".to_owned())
        );
        assert_eq!(
            read_chat(AiProvider::Ollama, r#"{"choices":[]}"#),
            Ok(String::new())
        );
        assert!(read_chat(AiProvider::Ollama, "<html>").is_err());
        assert_eq!(
            chat_body(AiProvider::Ollama, "m", &[Message::user("x")])["stream"],
            json!(false)
        );
        assert!(
            chat_body(AiProvider::Openai, "m", &[])
                .get("stream")
                .is_none()
        );
    }

    #[test]
    fn a_fence_is_stripped() {
        assert_eq!(unfenced("```json\n{\"a\":1}\n```  "), "{\"a\":1}");
        assert_eq!(unfenced("```{}```"), "{}");
    }

    #[test]
    fn the_model_never_exempts_and_never_justifies() {
        let facts = AdviceFacts {
            id: "CVE-2026-1".into(),
            package: Some("lib".into()),
            version: None,
            fix: Some("2.0".into()),
            exploitation: Exploitation {
                kev: KevListing::Unknown,
                epss: None,
            },
        };
        let advice = model_advice(
            &facts,
            Some("CVE-2026-1"),
            r#"{"summary":"s","vex_status":"not_affected","vex_statement":"v"}"#,
        )
        .expect("an object");
        assert_eq!(advice.vex_suggestion.status, "under_investigation");
        assert_eq!(advice.vex_suggestion.justification, None);
        assert_eq!(advice.remediation.fix_action, "Upgrade to 2.0.");
        assert_eq!(advice.title, "Model analysis for CVE-2026-1 (lib)");
        assert!(advice.deterministic.is_none());
        assert!(model_advice(&facts, None, "[1,2]").is_none());
    }
}
