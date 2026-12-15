//! The target lists as `GET /api/v1/repositories` and `GET /api/v1/containers` answer them — Java's
//! `RepositorySummary`, `ContainerSummary` and `ScheduleInForce`. **An external contract**: pipelines
//! and the shipped CLI read these lists by key, and a session and an API key get the same shape.

use crate::schedule::InForce;

pub use vectispire_contracts::target_view::{
    ContainerSummary, LastScan, RepositorySummary, ScheduleInForce,
};

/// `ImageReference.format`: a digest joins with `@`, a tag with `:` — the other way round produces a
/// reference the registry refuses, at pull time, on the agent.
#[must_use]
pub fn image_reference(registry: Option<&str>, image_name: &str, tag: &str) -> String {
    let base = match registry.filter(|r| !r.is_empty()) {
        Some(registry) => format!("{registry}/{image_name}"),
        None => image_name.to_owned(),
    };
    if tag.starts_with("sha256:") {
        format!("{base}@{tag}")
    } else {
        format!("{base}:{tag}")
    }
}

impl From<InForce> for ScheduleInForce {
    fn from(in_force: InForce) -> Self {
        Self {
            mode: in_force.mode,
            interval_minutes: in_force.interval.map(|d| d.whole_minutes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_joins_with_an_at() {
        assert_eq!(image_reference(None, "app", "1.2"), "app:1.2");
        assert_eq!(image_reference(Some(""), "app", "1.2"), "app:1.2");
        assert_eq!(
            image_reference(Some("ghcr.io/org"), "app", "sha256:ab"),
            "ghcr.io/org/app@sha256:ab"
        );
    }
}
