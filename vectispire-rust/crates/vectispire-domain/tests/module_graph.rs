//! **The domain's top-level modules form a DAG**, across its four area crates: no module reaches, through any
//! chain of `crate::` paths, back into itself. A 17-module cycle had grown here — `password_policy` reading `report::Brand`, `settings`
//! reaching into `notifications` and `tickets` while `tickets::token` read `settings` back, `scope` and
//! `scorecard` each importing the other — and with it no part of the domain could be compiled, understood or
//! moved into a crate of its own without taking the seventeen along. Shared vocabulary lives in a leaf module
//! below its readers (`brand`, `day`, `notification_channel`, `ticket_provider`, `owasp_tag`, …), and an
//! aggregate over several modules sits above them (`evidence_bundle`, `scope_compliance`).
//!
//! The four crates are read as one graph, since each area's root brings the lower areas' modules into scope and a
//! `crate::m` names a module of any area below (which area may depend on which is `area_graph.rs`'s).
//!
//! The graph is read from the sources, as the compiler resolves paths: every `crate::m…` (grouped
//! `crate::{a, b::c}` included), and every `super::…` chain long enough to reach the crate root, outside
//! comments, string literals and test code (`#[cfg(test)]` items, and the files of a `#[cfg(test)] mod x;`).
//! A cycle is reported with each edge and the files that make it.
//!
//! [`ALLOWED`] lists the cycles accepted, each with its reason. It is empty, and should stay so: cut a new
//! cycle by moving the shared type down, never by adding a line there.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Cycles accepted, as the sorted names of their modules, with the reason. None.
const ALLOWED: &[(&[&str], &str)] = &[];

/// A module's references to other top-level modules, with the file of each.
type Graph = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[test]
fn the_top_level_modules_form_a_dag() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let sources: Vec<_> = ["platform", "findings", "assessment", "delivery"]
        .iter()
        .map(|area| crates.join(format!("vectispire-domain-{area}")).join("src"))
        .collect();
    let mut every = BTreeSet::new();
    for src in &sources {
        for module in modules_of(src) {
            assert!(
                every.insert(module.clone()),
                "`{module}` is a module of two areas"
            );
        }
    }
    let mut graph = Graph::new();
    for src in &sources {
        graph.extend(graph_of(src, &every));
    }
    // A reader that finds nothing proves nothing: the graph must carry the edges known to be there.
    assert!(graph.len() > 100, "{} modules read", graph.len());
    for (from, to) in [
        ("account", "password_policy"),
        ("tickets", "settings"),
        ("scorecard", "scope"),
        ("evidence_bundle", "posture"),
    ] {
        assert!(
            graph[from].contains_key(to),
            "the reader misses `{from} -> {to}`"
        );
    }
    let cycles: Vec<String> = cycles_of(&graph)
        .into_iter()
        .filter(|cycle| {
            let names: Vec<&str> = cycle.iter().map(String::as_str).collect();
            !ALLOWED
                .iter()
                .any(|(allowed, _)| *allowed == names.as_slice())
        })
        .map(|cycle| describe(&graph, &cycle))
        .collect();
    assert!(
        cycles.is_empty(),
        "the top-level modules of the domain form {} cycle(s) — move the shared type into a module below \
         both:\n\n{}",
        cycles.len(),
        cycles.join("\n\n")
    );
}

#[test]
fn the_reader_sees_what_the_compiler_resolves() {
    let text = r##"
        use crate::{alpha, beta::{x, y}, gamma::z};
        // use crate::commented;
        /* use crate::blocked; */
        const S: &str = "crate::quoted";
        const R: &str = r#"crate::raw"#;
        fn f<'a>(c: char) -> &'a str { if c == '"' { crate::delta::run() } else { "" } }
        mod inline {
            use super::super::outer;
            use super::sibling;
        }
        #[cfg(test)]
        mod tests { use crate::tested; }
        #[cfg(test)]
        use crate::test_only;
        type T = super::epsilon::E;
        "##;
    let refs = references(&strip_tests(&strip(text)), 1);
    let expected: BTreeSet<String> = ["alpha", "beta", "gamma", "delta", "epsilon", "outer"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(refs, expected);
}

/// The top-level modules of one crate: the files and directories under its `src/`.
fn modules_of(src: &Path) -> BTreeSet<String> {
    std::fs::read_dir(src)
        .expect("src/ reads")
        .filter_map(|entry| {
            let path = entry.expect("an entry").path();
            let name = path.file_stem()?.to_str()?.to_owned();
            (name != "lib" && name != "main").then_some(name)
        })
        .collect()
}

/// One crate's modules, each with its references to any of `modules` (its own and the lower areas').
fn graph_of(src: &Path, modules: &BTreeSet<String>) -> Graph {
    let files = rust_files(src);
    let excluded: BTreeSet<PathBuf> = files.iter().flat_map(|file| test_modules(file)).collect();
    let mut graph: Graph = modules_of(src)
        .into_iter()
        .map(|module| (module, BTreeMap::new()))
        .collect();
    for file in &files {
        let relative = file.strip_prefix(src).expect("under src/");
        let mut segments: Vec<String> = relative
            .with_extension("")
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        if segments == ["lib"] || is_under(file, &excluded) {
            continue;
        }
        if segments.last().is_some_and(|last| last == "mod") {
            segments.pop();
        }
        let top = segments[0].clone();
        let text = std::fs::read_to_string(file).expect("a source reads");
        for target in references(&strip_tests(&strip(&text)), segments.len()) {
            if target != top && modules.contains(&target) {
                graph
                    .get_mut(&top)
                    .expect("a module")
                    .entry(target)
                    .or_default()
                    .insert(relative.display().to_string());
            }
        }
    }
    graph
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("a directory reads") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// The paths (without extension) of the modules a file declares as `#[cfg(test)] mod x;`.
fn test_modules(file: &Path) -> Vec<PathBuf> {
    let text = strip(&std::fs::read_to_string(file).expect("a source reads"));
    let name = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let here = if name == "lib" || name == "mod" || name == "main" {
        file.parent().expect("a parent").to_path_buf()
    } else {
        file.with_extension("")
    };
    let mut found = Vec::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("#[cfg(test)]") {
        rest = &rest[at + "#[cfg(test)]".len()..];
        let mut item = rest.trim_start();
        while item.starts_with("#[") {
            item = item[item.find(']').map_or(item.len(), |end| end + 1)..].trim_start();
        }
        let item = item.strip_prefix("pub ").unwrap_or(item);
        if let Some(declared) = item.strip_prefix("mod ") {
            let ident: String = declared
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if declared[ident.len()..].trim_start().starts_with(';') {
                found.push(here.join(ident));
            }
        }
    }
    found
}

fn is_under(file: &Path, excluded: &BTreeSet<PathBuf>) -> bool {
    let stem = file.with_extension("");
    let stem = if stem.file_name().is_some_and(|n| n == "mod") {
        stem.parent().expect("a parent").to_path_buf()
    } else {
        stem
    };
    excluded.iter().any(|module| stem.starts_with(module))
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The source with its comments removed and every string and character literal emptied.
fn strip(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let after_ident = i > 0 && is_ident(chars[i - 1]);
        if c == '/' && at(i + 1) == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && at(i + 1) == '*' {
            let mut depth = 1;
            i += 2;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else if !after_ident && (c == 'r' || (c == 'b' && at(i + 1) == 'r')) && {
            let mut j = i + if c == 'b' { 2 } else { 1 };
            while at(j) == '#' {
                j += 1;
            }
            at(j) == '"'
        } {
            // A raw string: closed by `"` and as many `#` as opened it.
            let mut j = i + if c == 'b' { 2 } else { 1 };
            let mut hashes = 0;
            while at(j) == '#' {
                hashes += 1;
                j += 1;
            }
            j += 1;
            while j < chars.len() && !(chars[j] == '"' && (1..=hashes).all(|k| at(j + k) == '#')) {
                j += 1;
            }
            i = j + 1 + hashes;
            out.push_str("\"\"");
        } else if c == '"' || (c == 'b' && at(i + 1) == '"' && !after_ident) {
            i += if c == 'b' { 2 } else { 1 };
            while i < chars.len() && chars[i] != '"' {
                i += if chars[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.push_str("\"\"");
        } else if c == '\'' && at(i + 1) == '\\' {
            i += 3;
            while i < chars.len() && chars[i] != '\'' {
                i += 1;
            }
            i += 1;
            out.push_str("' '");
        } else if c == '\'' && at(i + 2) == '\'' {
            i += 3;
            out.push_str("' '");
        } else {
            // A lifetime's quote, or anything else.
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The source without its `#[cfg(test)]` items (stripped text: no brace hides in a literal).
fn strip_tests(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..at]);
        let item = &rest[at..];
        let mut depth = 0usize;
        let mut end = item.len();
        for (i, c) in item.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                ';' if depth == 0 => {
                    end = i + 1;
                    break;
                }
                _ => {}
            }
        }
        rest = &item[end..];
    }
    out.push_str(rest);
    out
}

/// The first segment of every path that reaches the crate root, in a file `depth` modules below it.
fn references(text: &str, depth: usize) -> BTreeSet<String> {
    let chars: Vec<char> = text.chars().collect();
    let word_at = |i: usize, word: &str| {
        word.chars()
            .enumerate()
            .all(|(k, c)| chars.get(i + k) == Some(&c))
            && !chars.get(i + word.len()).copied().is_some_and(is_ident)
    };
    let mut found = BTreeSet::new();
    // The braces of each inline `mod x {` still open, and the depth of braces overall.
    let mut inline_mods: Vec<usize> = Vec::new();
    let mut braces = 0usize;
    let mut pending_mod = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let starts_word = i == 0 || !(is_ident(chars[i - 1]) || chars[i - 1] == ':');
        match c {
            '{' => {
                braces += 1;
                if pending_mod {
                    inline_mods.push(braces);
                    pending_mod = false;
                }
            }
            '}' => {
                if inline_mods.last() == Some(&braces) {
                    inline_mods.pop();
                }
                braces = braces.saturating_sub(1);
            }
            ';' => pending_mod = false,
            _ => {}
        }
        if starts_word && word_at(i, "mod") {
            pending_mod = true;
        }
        let path_start =
            if starts_word && (word_at(i, "crate") || (c == '$' && word_at(i + 1, "crate"))) {
                let at = i + if c == '$' { 6 } else { 5 };
                (chars.get(at) == Some(&':') && chars.get(at + 1) == Some(&':')).then_some(at + 2)
            } else if starts_word && word_at(i, "super") {
                // `super::` repeated until it reaches the root; one more or one fewer names something else.
                let needed = depth + inline_mods.len();
                let mut at = i;
                let mut count = 0;
                while word_at(at, "super")
                    && chars.get(at + 5) == Some(&':')
                    && chars.get(at + 6) == Some(&':')
                {
                    count += 1;
                    at += 7;
                }
                i = at.max(i + 1) - 1;
                (count == needed).then_some(at)
            } else {
                None
            };
        if let Some(mut at) = path_start {
            while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                at += 1;
            }
            if chars.get(at) == Some(&'{') {
                // A group: the first segment of each item at its own depth.
                let mut level = 0usize;
                let mut item_start = true;
                let mut j = at + 1;
                while j < chars.len() {
                    match chars[j] {
                        '{' => level += 1,
                        '}' if level == 0 => break,
                        '}' => level -= 1,
                        ',' if level == 0 => item_start = true,
                        c if item_start && is_ident(c) => {
                            let ident: String =
                                chars[j..].iter().take_while(|c| is_ident(**c)).collect();
                            j += ident.len() - 1;
                            found.insert(ident);
                            item_start = false;
                        }
                        c if c.is_whitespace() => {}
                        _ => item_start = false,
                    }
                    j += 1;
                }
            } else {
                let ident: String = chars[at..].iter().take_while(|c| is_ident(**c)).collect();
                if !ident.is_empty() && ident != "super" {
                    found.insert(ident);
                }
            }
        }
        i += 1;
    }
    found
}

/// The strongly connected components of more than one module (Tarjan), each sorted.
fn cycles_of(graph: &Graph) -> Vec<Vec<String>> {
    struct State<'g> {
        graph: &'g Graph,
        index: BTreeMap<&'g str, usize>,
        low: BTreeMap<&'g str, usize>,
        stack: Vec<&'g str>,
        on_stack: BTreeSet<&'g str>,
        found: Vec<Vec<String>>,
    }
    fn visit<'g>(state: &mut State<'g>, node: &'g str) {
        let index = state.index.len();
        state.index.insert(node, index);
        state.low.insert(node, index);
        state.stack.push(node);
        state.on_stack.insert(node);
        let graph = state.graph;
        for next in graph[node].keys() {
            let next = next.as_str();
            if !state.index.contains_key(next) {
                visit(state, next);
                let low = state.low[node].min(state.low[next]);
                state.low.insert(node, low);
            } else if state.on_stack.contains(next) {
                let low = state.low[node].min(state.index[next]);
                state.low.insert(node, low);
            }
        }
        if state.low[node] == state.index[node] {
            let mut component = Vec::new();
            while let Some(member) = state.stack.pop() {
                state.on_stack.remove(member);
                component.push(member.to_owned());
                if member == node {
                    break;
                }
            }
            if component.len() > 1 {
                component.sort();
                state.found.push(component);
            }
        }
    }
    let mut state = State {
        graph,
        index: BTreeMap::new(),
        low: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        found: Vec::new(),
    };
    for node in graph.keys() {
        if !state.index.contains_key(node.as_str()) {
            visit(&mut state, node);
        }
    }
    state.found
}

fn describe(graph: &Graph, cycle: &[String]) -> String {
    let members: BTreeSet<&String> = cycle.iter().collect();
    let mut lines = vec![format!("a cycle of {}: {}", cycle.len(), cycle.join(", "))];
    for from in cycle {
        for (to, files) in &graph[from] {
            if members.contains(to) {
                let files: Vec<&str> = files.iter().map(String::as_str).collect();
                lines.push(format!("  {from} -> {to}   ({})", files.join(", ")));
            }
        }
    }
    lines.join("\n")
}
