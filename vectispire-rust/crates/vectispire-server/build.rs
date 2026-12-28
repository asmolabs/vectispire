//! Freezes the commit this binary is built from into `VECTISPIRE_BUILD_COMMIT`, which `GET /api/v1/build` and the
//! footer of every screen read (`build_identity`).
//!
//! The version alone does not tell two installations apart: every build between two releases states the same one.
//! The commit is read where the build can know it, in Java's order (`e6d42fb30`, `bc0a7e3a7`): **`GITHUB_SHA`** on a
//! runner — `actions/checkout` may leave no `.git` in a container job, and the image's build is handed it as an
//! argument —, then **`git rev-parse HEAD`** in a checkout, then **`unknown`**. Never a failed build: an image built
//! from a context without `.git` and without the argument is still an image, and says it cannot tell rather than
//! guessing. Anything but a hexadecimal object name is `unknown` too — the value reaches a page and a JSON answer.

use std::path::Path;
use std::process::Command;

const UNKNOWN: &str = "unknown";

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    let commit = std::env::var("GITHUB_SHA")
        .ok()
        .and_then(|sha| object_name(&sha))
        .or_else(|| git(&["rev-parse", "HEAD"]).and_then(|sha| object_name(&sha)));
    watch_head();
    println!(
        "cargo:rustc-env=VECTISPIRE_BUILD_COMMIT={}",
        commit.as_deref().unwrap_or(UNKNOWN)
    );
}

/// A full object name, SHA-1 or SHA-256, lower-cased; anything else is no answer.
fn object_name(raw: &str) -> Option<String> {
    let sha = raw.trim().to_ascii_lowercase();
    (matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())).then_some(sha)
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Rebuilt when `HEAD` moves — a commit on the branch or a checkout of another — so a binary does not keep the
/// commit of an earlier build. Through git's own answer for each path, which a worktree places apart from the
/// main checkout's. Only files that exist are watched: Cargo reruns on every build for a missing one.
fn watch_head() {
    let mut paths = vec!["HEAD".to_owned(), "packed-refs".to_owned()];
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        paths.push(branch);
    }
    for name in paths {
        if let Some(path) = git(&["rev-parse", "--path-format=absolute", "--git-path", &name])
            && Path::new(&path).exists()
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}
