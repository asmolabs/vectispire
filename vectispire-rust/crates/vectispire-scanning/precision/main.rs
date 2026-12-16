//! `vectispire-precision` — **precision measured, not claimed** (lot I §1).
//!
//! Runs Vectispire's own scan, the executor an agent runs, on projects whose flaws are known — OWASP Benchmark,
//! OWASP Juice Shop, OWASP WebGoat, each fetched at a pinned commit — and scores what each scanner found
//! against the project's ground truth: detected, missed and, where the truth has negatives, false positives.
//! Writes `precision-report.json` and `precision-report.md`, with the scanners' versions and image digests as
//! the scans' own evidence recorded them.
//!
//! ```text
//! vectispire-precision [--manifest precision/benchmarks.json] [--out DIR] [--work DIR] [--keep]
//! ```
//!
//! Needs a Docker daemon and the network (the benchmarks, the rule catalogue, the scanner images, the
//! matcher's database). Fails — never skips — when any of them is missing. Run by `.github/workflows/precision.yml`
//! and by `release-rust.yml`, which attaches the report to the release.

// A command-line tool for a person or a CI log: its progress and its refusal go to standard error.
#![allow(clippy::print_stderr)]
#![warn(unreachable_pub)]

mod cwe;
mod manifest;
mod report;
mod rules;
mod run;
mod score;
mod truth;

use std::path::PathBuf;
use std::process::ExitCode;

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    manifest: PathBuf,
    out: PathBuf,
    work: Option<PathBuf>,
    keep: bool,
}

fn arguments(given: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let mut parsed = Arguments {
        manifest: PathBuf::from("precision/benchmarks.json"),
        out: PathBuf::from("precision/out"),
        work: None,
        keep: false,
    };
    let mut given = given;
    while let Some(argument) = given.next() {
        let mut value = |name: &str| {
            given
                .next()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match argument.as_str() {
            "--manifest" => parsed.manifest = value("--manifest")?,
            "--out" => parsed.out = value("--out")?,
            "--work" => parsed.work = Some(value("--work")?),
            "--keep" => parsed.keep = true,
            other => {
                return Err(format!(
                    "unknown argument {other}; usage: vectispire-precision [--manifest FILE] [--out DIR] [--work DIR] [--keep]"
                ));
            }
        }
    }
    Ok(parsed)
}

/// `YYYY-MM-DD` of a count of days since 1970-01-01 — Howard Hinnant's `civil_from_days`, so that the tool
/// needs no calendar crate for the one date it prints.
fn civil(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn today() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0));
    civil(seconds.div_euclid(86_400))
}

async fn measure(arguments: Arguments) -> Result<(), String> {
    let text = std::fs::read_to_string(&arguments.manifest)
        .map_err(|e| format!("{}: {e}", arguments.manifest.display()))?;
    let manifest = manifest::Manifest::parse(&text)?;
    let (work, made) = match &arguments.work {
        Some(work) => (work.clone(), false),
        None => (
            vectispire_scanning::workspace::private_directory(
                &std::env::temp_dir(),
                "vectispire-precision-",
            )
            .map_err(|e| format!("a work directory: {e}"))?,
            true,
        ),
    };
    let run = run::Run::new(run::Paths {
        manifest: arguments.manifest.clone(),
        work: work.clone(),
    })?;
    let measured = run
        .measure(&manifest, today(), &|line| {
            eprintln!("vectispire-precision: {line}")
        })
        .await;
    if made && !arguments.keep {
        vectispire_scanning::workspace::remove_tree(&work);
    }
    let report = measured?;
    std::fs::create_dir_all(&arguments.out)
        .map_err(|e| format!("{}: {e}", arguments.out.display()))?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    let written = |name: &str, content: &str| {
        let path = arguments.out.join(name);
        std::fs::write(&path, content).map_err(|e| format!("{}: {e}", path.display()))
    };
    written("precision-report.json", &format!("{json}\n"))?;
    written("precision-report.md", &report.markdown())?;
    eprintln!(
        "vectispire-precision: written to {}",
        arguments.out.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let arguments = match arguments(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(refused) => {
            eprintln!("vectispire-precision: {refused}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("vectispire-precision: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(measure(arguments)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failed) => {
            eprintln!("vectispire-precision: {failed}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(given: &[&str]) -> Result<Arguments, String> {
        arguments(given.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn the_command_line_has_defaults_and_refuses_what_it_does_not_know() {
        let defaults = parse(&[]).expect("defaults");
        assert_eq!(
            defaults.manifest,
            PathBuf::from("precision/benchmarks.json")
        );
        assert_eq!(defaults.out, PathBuf::from("precision/out"));
        assert!(!defaults.keep && defaults.work.is_none());
        let given = parse(&[
            "--out",
            "o",
            "--work",
            "w",
            "--keep",
            "--manifest",
            "m.json",
        ])
        .expect("given");
        assert_eq!(
            given,
            Arguments {
                manifest: PathBuf::from("m.json"),
                out: PathBuf::from("o"),
                work: Some(PathBuf::from("w")),
                keep: true,
            }
        );
        assert!(parse(&["--out"]).is_err());
        assert!(parse(&["--out", ""]).is_err());
        assert!(parse(&["--skip-juice-shop"]).is_err());
    }

    #[test]
    fn a_day_count_is_a_calendar_date() {
        assert_eq!(civil(0), "1970-01-01");
        assert_eq!(civil(31), "1970-02-01");
        assert_eq!(civil(59), "1970-03-01");
        assert_eq!(civil(11_016), "2000-02-29");
        assert_eq!(civil(20_801), "2026-12-14");
        assert_eq!(civil(-1), "1969-12-31");
    }
}
