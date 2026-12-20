//! What an agent is handed when it claims a scan — Java's `ScanDispatcher.AgentTask` and `ScanTask`.
//! **An external contract**: the agent of the previous release reads this JSON, so the field names,
//! the `kind` tag, the steps' upper-case spellings and every `null` are Jackson's.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vectispire_kernel::secret::Secret;

/// One claimed scan, at the attempt the claim counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AgentTask {
    pub scan_id: i64,
    pub attempt: i32,
    pub task: ScanTask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ScanTask {
    pub target: Target,
    /// Set by the control plane, never looked up by the executor: two agents scanning one target
    /// run the same rules. `None` when no rule set is active.
    pub rules_hash: Option<String>,
    /// In declaration order, as Java's `EnumSet` writes them — whatever order they were added in.
    pub steps: BTreeSet<Step>,
    pub plugins: Vec<PluginRef>,
    /// The project asks its scans for the source excerpts a model is shown (decision 0051 §4). **Not a
    /// [`Step`]**: an agent of the previous release would refuse a task naming a step it does not know, and
    /// ignores this field — it reports no excerpts, read as absent. Written only when set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asvs_excerpts: bool,
}

/// Declaration order is the wire order (`Ord` is derived from it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
// Named in the contract: compliance's history has a `Step` of its own, and the number schemars would append to
// the second one met follows the order the routes are read in.
#[cfg_attr(feature = "schema", schemars(rename = "ScanStep"))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Step {
    Dependencies,
    Secrets,
    Iac,
    Sast,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Target {
    Repository(RepositoryTarget),
    Image(ImageTarget),
}

/// `Debug` leaves the credentials out: a task is logged more easily than it is read.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RepositoryTarget {
    pub url: String,
    pub branch: String,
    /// `""` for the whole tree, never absent.
    pub sub_path: String,
    /// On the wire, sealed for the agent's verified key, or absent: never in the clear (decision 0031). Only the
    /// built-in worker's task holds it opened, in the control plane's own process, and moves it straight into its
    /// executor's credentials.
    pub private_key: Option<Secret>,
    pub https: Option<HttpsCredential>,
}

impl std::fmt::Debug for RepositoryTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepositoryTarget")
            .field("url", &crate::target::redact_url(&self.url))
            .field("branch", &self.branch)
            .field("sub_path", &self.sub_path)
            .field("private_key", &self.private_key)
            .field("https", &self.https.as_ref().map(|h| &h.host))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HttpsCredential {
    pub host: String,
    /// `None` when the forge wants none, which is not the empty name.
    pub username: Option<String>,
    /// Sealed for the agent on the wire; opened only in the built-in worker's own process.
    pub token: Secret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImageTarget {
    pub reference: ImageReference,
    /// The variant to pull (`linux/amd64`…): the control plane's choice — what runs in production —
    /// not the scanning machine's.
    pub platform: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ImageReference {
    pub registry: Option<String>,
    pub image_name: String,
    pub tag: String,
}

/// A report plugin the scan runs, by id and manifest digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PluginRef {
    pub id: String,
    pub digest: String,
    pub runs_unsigned: bool,
}

impl ScanTask {
    /// An image is pulled from a registry, so its task carries no credential and no rules: its one
    /// step is the dependencies.
    #[must_use]
    pub fn image(reference: ImageReference, platform: Option<String>) -> Self {
        Self {
            target: Target::Image(ImageTarget {
                reference,
                platform,
            }),
            rules_hash: None,
            steps: BTreeSet::from([Step::Dependencies]),
            plugins: Vec::new(),
            asvs_excerpts: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_image_task_is_written_as_jackson_writes_it() {
        let task = AgentTask {
            scan_id: 7,
            attempt: 1,
            task: ScanTask::image(
                ImageReference {
                    registry: None,
                    image_name: "team/api".into(),
                    tag: "1.0".into(),
                },
                None,
            ),
        };
        assert_eq!(
            serde_json::to_value(&task).unwrap(),
            json!({"scanId": 7, "attempt": 1, "task": {
                "target": {"kind": "image", "reference": {"registry": null, "imageName": "team/api", "tag": "1.0"}, "platform": null},
                "rulesHash": null, "steps": ["DEPENDENCIES"], "plugins": []}})
        );
    }

    #[test]
    fn steps_go_out_in_declaration_order_and_credentials_stay_out_of_debug() {
        let target = RepositoryTarget {
            url: "https://user:tok@git.example/a.git".into(),
            branch: "main".into(),
            sub_path: String::new(),
            private_key: Some("-----BEGIN".into()),
            https: None,
        };
        let task = ScanTask {
            asvs_excerpts: false,
            target: Target::Repository(target.clone()),
            rules_hash: Some("abc".into()),
            steps: [Step::Sast, Step::Iac, Step::Dependencies, Step::Secrets]
                .into_iter()
                .collect(),
            plugins: vec![PluginRef {
                id: "p".into(),
                digest: "d".into(),
                runs_unsigned: false,
            }],
        };
        let written = serde_json::to_value(&task).unwrap();
        assert_eq!(
            written["steps"],
            json!(["DEPENDENCIES", "SECRETS", "IAC", "SAST"])
        );
        assert_eq!(written["target"]["kind"], "repository");
        assert_eq!(written["target"]["subPath"], "");
        assert_eq!(written["plugins"][0]["runsUnsigned"], false);
        let shown = format!("{target:?}");
        assert!(
            !shown.contains("tok") && !shown.contains("BEGIN"),
            "{shown}"
        );
    }
}
