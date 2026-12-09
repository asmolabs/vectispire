//! Embeds two sets of migrations.
//!
//! - **Rust's own** (`schema/`): the baseline — the schema Java's migrations build at the newest version
//!   this tree knows, generated from it and proven equal to it — then each Rust migration after it. This
//!   is what a Rust installation runs.
//! - **Java's Flyway files, frozen** (`java-flyway/`): `vectispire migrate` reads a Java database at any
//!   version they cover, and rebuilds that version on the target before copying into it.
//!
//! **The frozen copy is the authority** for what a Java database at version N holds. It was read in place
//! from `vectispire-java/` while Java still moved, so that two copies could not drift apart; Java is now
//! frozen at 1.0 final for the switch — the database `vectispire migrate` converts is brought to it first —
//! so nothing upstream can move any more, and `vectispire-java/` is to be deleted. The copy is byte for
//! byte Java's (`java-flyway/README.md`); `java_schema`'s tests pin every file's Flyway checksum, so an
//! edit — which would refuse every Java installation's history — fails the build's tests, and
//! `tests/database.rs` compares the history the migrator writes with the real Flyway's on every server.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

const LOCATIONS: [&str; 3] = ["common", "mysql", "postgresql"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let java = manifest.join("java-flyway");
    let rust = manifest.join("schema");

    let mut generated = String::new();
    embed(&mut generated, "JAVA_EMBEDDED", &java)?;
    embed(&mut generated, "RUST_EMBEDDED", &rust)?;
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("migrations.rs"),
        generated,
    )?;
    Ok(())
}

fn embed(
    generated: &mut String,
    name: &str,
    root: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    writeln!(
        generated,
        "/// `(location, file name, content)`, unsorted; the migrator orders them.\npub(crate) const {name}: &[(&str, &str, &str)] = &["
    )?;
    for location in LOCATIONS {
        let directory = root.join(location);
        println!("cargo:rerun-if-changed={}", directory.display());
        if !directory.exists() {
            continue;
        }
        let mut files: Vec<PathBuf> = fs::read_dir(&directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| is_versioned_sql(path))
            .collect();
        files.sort();
        for file in files {
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("a migration's name is not UTF-8")?;
            writeln!(
                generated,
                "    ({location:?}, {name:?}, include_str!({:?})),",
                file.display().to_string()
            )?;
        }
    }
    generated.push_str("];\n");
    Ok(())
}

fn is_versioned_sql(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "sql")
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('V') && n.contains("__"))
}
