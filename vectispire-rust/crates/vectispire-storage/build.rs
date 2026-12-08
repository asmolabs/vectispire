//! Embeds two sets of migrations.
//!
//! - **Rust's own** (`schema/`): the baseline — the schema Java's migrations build at the newest version
//!   this tree knows, generated from it and proven equal to it — then each Rust migration after it. This
//!   is what a Rust installation runs.
//! - **Java's Flyway files, read where Java keeps them**: `vectispire migrate` reads a Java database at any
//!   version they cover, and rebuilds that version on the target before copying into it. Copying them
//!   here would make two authorities for what a Java database at version N holds; the one that drifted
//!   would be found on a customer's database.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

const LOCATIONS: [&str; 3] = ["common", "mysql", "postgresql"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let java =
        manifest.join("../../../vectispire-java/vectispire-core/src/main/resources/db/migration");
    let java = java
        .canonicalize()
        .map_err(|e| format!("the Flyway migrations are not at {}: {e}", java.display()))?;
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
