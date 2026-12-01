//! Embeds the Flyway migrations **from where Java keeps them**.
//!
//! The schema has one authority. Copying the files here would make two, and the copy that drifts
//! is found by whichever engine starts second. Reading them in place means a migration added for
//! the Java control plane reaches this build without anyone remembering to bring it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

const LOCATIONS: [&str; 3] = ["common", "mysql", "postgresql"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let root =
        manifest.join("../../../vectispire-java/vectispire-core/src/main/resources/db/migration");
    let root = root
        .canonicalize()
        .map_err(|e| format!("the Flyway migrations are not at {}: {e}", root.display()))?;

    let mut generated = String::from(
        "/// `(location, file name, content)`, unsorted; the migrator orders them.\npub(crate) const EMBEDDED: &[(&str, &str, &str)] = &[\n",
    );
    for location in LOCATIONS {
        let directory = root.join(location);
        println!("cargo:rerun-if-changed={}", directory.display());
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
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("migrations.rs"),
        generated,
    )?;
    Ok(())
}

fn is_versioned_sql(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "sql")
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('V') && n.contains("__"))
}
