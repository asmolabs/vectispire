//! A sentence's `{{name}}`s are a contract between its two languages and the code that fills it: the type checker
//! holds that both languages are written (`words!`), these tests hold that they quote the same names, and that a
//! call of `fill` the source spells out gives every name its template quotes. What they cannot read — a template
//! chosen at run time — `fill`'s debug assertion stops in every rendering test.

#![expect(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use vectispire_domain::settings::Setting;
use vectispire_ui::i18n::{self, Lang, Text, placeholders, setting_words};

/// Every template of the interface: its vocabulary's type name, the word, English, French.
fn every_template() -> Vec<(&'static str, String, &'static str, &'static str)> {
    fn words<W: Copy + std::fmt::Debug>(
        kind: &'static str,
        all: &[W],
        get: impl Fn(W, Lang) -> &'static str,
    ) -> Vec<(&'static str, String, &'static str, &'static str)> {
        all.iter()
            .map(|w| (kind, format!("{w:?}"), get(*w, Lang::En), get(*w, Lang::Fr)))
            .collect()
    }
    let mut all = Vec::new();
    all.extend(words("Text", Text::ALL, Text::get));
    all.extend(words(
        "AccessWords",
        i18n::access::AccessWords::ALL,
        i18n::access::AccessWords::get,
    ));
    all.extend(words(
        "Words",
        i18n::checklists::Words::ALL,
        i18n::checklists::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::configuration::Words::ALL,
        i18n::configuration::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::coverage::Words::ALL,
        i18n::coverage::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::evidence::Words::ALL,
        i18n::evidence::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::exploration::Words::ALL,
        i18n::exploration::Words::get,
    ));
    // Imported as `Gov` where it is used, so its words are told apart from the other screens' `Words`.
    all.extend(words(
        "Gov",
        i18n::governance::Words::ALL,
        i18n::governance::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::integrations::Words::ALL,
        i18n::integrations::Words::get,
    ));
    all.extend(words(
        "FilterWords",
        i18n::issue_filters::FilterWords::ALL,
        i18n::issue_filters::FilterWords::get,
    ));
    all.extend(words(
        "Words",
        i18n::owasp::Words::ALL,
        i18n::owasp::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::posture::Words::ALL,
        i18n::posture::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::scan_evidence::Words::ALL,
        i18n::scan_evidence::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::shell::Words::ALL,
        i18n::shell::Words::get,
    ));
    all.extend(words(
        "Words",
        i18n::approvals::Words::ALL,
        i18n::approvals::Words::get,
    ));
    all.extend(words(
        "ProjectWords",
        i18n::projects::ProjectWords::ALL,
        i18n::projects::ProjectWords::get,
    ));
    all.extend(words("label", Setting::ALL, |s, l| {
        setting_words::label(l, s)
    }));
    all.extend(words("help", Setting::ALL, |s, l| {
        setting_words::help(l, s)
    }));
    all
}

fn names(template: &str) -> BTreeSet<&str> {
    placeholders(template).into_iter().collect()
}

#[test]
fn both_languages_quote_the_same_names() {
    let all = every_template();
    assert!(
        all.len() > 1500,
        "the vocabularies were not walked: {}",
        all.len()
    );
    let differing: Vec<String> = all
        .iter()
        .filter(|(_, _, en, fr)| names(en) != names(fr))
        .map(|(kind, word, en, fr)| {
            format!(
                "{kind}::{word}: English {:?}, French {:?}",
                names(en),
                names(fr)
            )
        })
        .collect();
    assert!(
        differing.is_empty(),
        "the two languages differ:\n{}",
        differing.join("\n")
    );
}

/// A `{{` the scan cannot close is a typo that `fill` would show as written.
#[test]
fn every_placeholder_is_closed_and_named() {
    let broken: Vec<String> = every_template()
        .iter()
        .flat_map(|(kind, word, en, fr)| [(kind, word, en), (kind, word, fr)])
        .filter(|(_, _, text)| {
            text.matches("{{").count() != text.matches("}}").count()
                || placeholders(text).iter().any(|n| {
                    n.is_empty() || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
        })
        .map(|(kind, word, text)| format!("{kind}::{word}: {text}"))
        .collect();
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}

/// The calls `fill(Kind::Word.get(l), &[("name", …), …])` the source spells out, each read for its template's
/// names. A call whose template or values are computed is left to `fill`'s assertion.
#[test]
fn every_fill_the_source_spells_out_gives_each_name_its_value() {
    let mut templates: BTreeMap<(String, String), Vec<&'static str>> = BTreeMap::new();
    for (kind, word, en, fr) in every_template() {
        templates
            .entry((kind.to_owned(), word))
            .or_default()
            .extend([en, fr]);
    }
    let call = regex_lite_call();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut read = 0;
    let mut missing = Vec::new();
    for path in sources(&dir) {
        let source = std::fs::read_to_string(&path).unwrap();
        for at in source.match_indices("fill(").map(|(at, _)| at) {
            let Some((kind, word, given)) = call(&source[at + "fill(".len()..]) else {
                continue;
            };
            let Some(texts) = templates.get(&(kind.clone(), word.clone())) else {
                continue;
            };
            read += 1;
            for text in texts {
                for name in placeholders(text) {
                    if !given.contains(&name.to_owned()) {
                        let file = path.strip_prefix(&dir).unwrap().display();
                        missing.push(format!(
                            "{file}: {kind}::{word} quotes {{{{{name}}}}}, not given"
                        ));
                    }
                }
            }
        }
    }
    assert!(read > 200, "the calls were not read: {read}");
    missing.sort();
    missing.dedup();
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

fn sources(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
    found
}

/// Reads `Kind::Word.get(x), &[("a", …), ("b", …)]` at the start of a `fill(`'s arguments: the kind, the word
/// and the names given. `None` for any other shape.
fn regex_lite_call() -> impl Fn(&str) -> Option<(String, String, Vec<String>)> {
    |args: &str| {
        let args = args.trim_start();
        let get = args.find(".get(")?;
        let path = args[..get].trim();
        if !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ':' || c == '_')
        {
            return None;
        }
        let mut segments = path.rsplit("::");
        let word = segments.next()?.to_owned();
        let kind = segments.next()?.to_owned();
        let after = &args[get..];
        let close = after.find(')')?;
        let rest = after[close + 1..]
            .trim_start()
            .strip_prefix(',')?
            .trim_start();
        let rest = rest.strip_prefix("&[")?;
        // The slice, to its matching bracket.
        let mut depth = 1;
        let end = rest.char_indices().find_map(|(i, c)| {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(i)
        })?;
        let slice = &rest[..end];
        // Each pair's name: a `(` then, past any line break rustfmt made, a string and its comma.
        let given = slice
            .match_indices('(')
            .filter_map(|(at, _)| {
                let after = slice[at + 1..].trim_start().strip_prefix('"')?;
                let close = after.find('"')?;
                after[close + 1..]
                    .trim_start()
                    .starts_with(',')
                    .then(|| after[..close].to_owned())
            })
            .collect();
        Some((kind, word, given))
    }
}
