//! The rules Vectispire places into a scan's workspace — Java's `BundledRules` and `RulePlacement`.
//!
//! **Copied into the workspace**, not mounted from where they live: a bind mount is resolved by the
//! daemon, and the workspace is the one path both sides see. **The bundled tree is compiled in**, read in
//! place from the Java tree's resources (decision 0006: Vectispire ships only rules it wrote), so there
//! is no directory to unpack at start, to lock, or to sweep after a crash.
//!
//! **Failing is the point.** A rule set a task names that cannot be obtained, or an operator directory
//! that cannot be read, fails the SAST step — absent — rather than let semgrep run with the bundled rules
//! alone: a shorter list reads as "those issues are gone" and resolves everything the operator's rules
//! found.

use super::workspace::Workspace;
use std::io;
use std::path::Path;
use vectispire_domain::rules::StoredFile;

/// The tree Vectispire ships, by its path in the rule tree. **The gitleaks configuration matters most**:
/// without it the scanner falls back to a `.gitleaks.toml` inside the repository being scanned.
pub const BUNDLED: [(&str, &str); 2] = [
    (
        "gitleaks/gitleaks.toml",
        include_str!(
            "../../../../../vectispire-java/vectispire-common/src/main/resources/rules/gitleaks/gitleaks.toml"
        ),
    ),
    (
        "semgrep/python/dangerous-eval.yaml",
        include_str!(
            "../../../../../vectispire-java/vectispire-common/src/main/resources/rules/semgrep/python/dangerous-eval.yaml"
        ),
    ),
];

/// Where the operator's rules land, beside the bundled ones and never among them: free **only because
/// semgrep runs with `--no-rewrite-rule-ids`** — without it a rule moved between directories is renamed,
/// and its identifier enters every issue's fingerprint.
const OPERATOR_SUBDIR: &str = "operator";

/// The rules could not be placed: the SAST step fails, absent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RulesUnavailable(pub String);

/// Writes the bundled tree into the workspace — **before any scanner**, not only for SAST: gitleaks'
/// configuration must be there even when source analysis is off.
///
/// # Errors
/// The workspace could not be written.
pub fn place_bundled(workspace: &Workspace) -> io::Result<()> {
    let rules = workspace.rules();
    for (path, content) in BUNDLED {
        let target = rules.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, content)?;
    }
    Ok(())
}

/// How a rule set is obtained — over the protocol, on an agent.
pub trait RuleSetSource: Sync {
    fn rule_set(
        &self,
        hash: &str,
    ) -> impl std::future::Future<Output = Result<std::sync::Arc<[StoredFile]>, String>> + Send;
}

/// Places the rule set a task names — or, when it names none, the operator's directory if one is
/// configured. **An uploaded set replaces the directory**, never merges with it: the directory is per
/// executor, and a merge would differ between two agents and make the backlog resolve and reappear as
/// they take turns.
///
/// # Errors
/// See [`RulesUnavailable`].
pub async fn place_rule_set(
    workspace: &Workspace,
    content_hash: Option<&str>,
    source: &impl RuleSetSource,
    environment_directory: Option<&Path>,
) -> Result<(), RulesUnavailable> {
    let Some(hash) = content_hash.filter(|hash| !hash.trim().is_empty()) else {
        return place_operator_rules(workspace, environment_directory);
    };
    let files = source.rule_set(hash).await.map_err(|failure| {
        RulesUnavailable(format!("Rule set {hash} could not be fetched: {failure}"))
    })?;
    if files.is_empty() {
        return Err(RulesUnavailable(format!(
            "Rule set {hash} came back empty; refusing to scan with the bundled rules alone."
        )));
    }
    let directory = operator_directory(workspace);
    let unwritable = |reason: String| {
        RulesUnavailable(format!(
            "Rule set {hash} could not be written into the workspace: {reason}"
        ))
    };
    std::fs::create_dir_all(&directory).map_err(|e| unwritable(e.to_string()))?;
    for file in files.iter() {
        // The **basename**, not the path as given: this content arrives over HTTP, and a guard costing
        // one call is worth more than the argument that it cannot be hostile.
        let name = file.path.rsplit(['/', '\\']).next().unwrap_or_default();
        if name.is_empty() || name == "." || name == ".." {
            return Err(unwritable(format!("\"{}\" names no file", file.path)));
        }
        let content = file
            .content
            .as_deref()
            .ok_or_else(|| unwritable(format!("{name} carries no content")))?;
        std::fs::write(directory.join(name), content).map_err(|e| unwritable(e.to_string()))?;
    }
    Ok(())
}

/// Merges `VECTISPIRE_SEMGREP_RULES_DIR` into the workspace, if one is configured. A configured
/// directory that cannot be read fails, rather than let the scan run with the bundled rules alone.
fn place_operator_rules(
    workspace: &Workspace,
    directory: Option<&Path>,
) -> Result<(), RulesUnavailable> {
    let Some(directory) = directory.filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    let configured = directory.display();
    if !directory.exists() {
        return Err(RulesUnavailable(format!(
            "VECTISPIRE_SEMGREP_RULES_DIR points at {configured}, which cannot be read."
        )));
    }
    if !directory.is_dir() {
        return Err(RulesUnavailable(format!(
            "VECTISPIRE_SEMGREP_RULES_DIR points at {configured}, which is not a directory."
        )));
    }
    copy_tree(directory, &operator_directory(workspace))
        .map_err(|e| RulesUnavailable(format!("could not place rules from {configured}: {e}")))
}

fn operator_directory(workspace: &Workspace) -> std::path::PathBuf {
    workspace.rules().join("semgrep").join(OPERATOR_SUBDIR)
}

/// The operator's tree, its links followed as Java's `Files.walk` and `Files.copy` follow them: the
/// directory is the operator's own, not the audited repository's.
fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct Served(Result<Vec<StoredFile>, String>);

    impl RuleSetSource for Served {
        async fn rule_set(&self, _: &str) -> Result<Arc<[StoredFile]>, String> {
            self.0.clone().map(Into::into)
        }
    }

    fn file(path: &str, content: Option<&str>) -> StoredFile {
        StoredFile {
            path: path.to_owned(),
            original_name: None,
            content: content.map(str::to_owned),
        }
    }

    #[test]
    fn the_bundled_list_is_the_domain_s() {
        let paths: Vec<&str> = BUNDLED.iter().map(|(path, _)| *path).collect();
        assert_eq!(paths, vectispire_domain::rules::BUNDLED);
        assert!(BUNDLED[0].1.contains("useDefault = true"));
    }

    #[tokio::test]
    async fn a_set_is_placed_by_basename_and_an_unobtainable_one_fails_the_step() {
        let workspace = Workspace::create().expect("workspace");
        place_bundled(&workspace).expect("bundled");
        assert!(workspace.rules().join("gitleaks/gitleaks.toml").is_file());
        let served = Served(Ok(vec![file(
            "../../escape/rule-0001.yaml",
            Some("rules: []"),
        )]));
        place_rule_set(&workspace, Some("abc"), &served, None)
            .await
            .expect("placed");
        assert!(
            workspace
                .rules()
                .join("semgrep/operator/rule-0001.yaml")
                .is_file()
        );
        let failed = place_rule_set(&workspace, Some("abc"), &Served(Err("503".into())), None)
            .await
            .expect_err("refused");
        assert_eq!(failed.0, "Rule set abc could not be fetched: 503");
        let empty = place_rule_set(&workspace, Some("abc"), &Served(Ok(vec![])), None)
            .await
            .expect_err("refused");
        assert_eq!(
            empty.0,
            "Rule set abc came back empty; refusing to scan with the bundled rules alone."
        );
        let missing_dir = place_rule_set(
            &workspace,
            None,
            &Served(Ok(vec![])),
            Some(Path::new("/nonexistent/rules")),
        )
        .await
        .expect_err("refused");
        assert_eq!(
            missing_dir.0,
            "VECTISPIRE_SEMGREP_RULES_DIR points at /nonexistent/rules, which cannot be read."
        );
    }
}
