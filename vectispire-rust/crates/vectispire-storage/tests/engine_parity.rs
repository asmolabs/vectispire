//! **The two engines hold the same schema**, checked without a server: `catalogue/mysql.txt` and
//! `catalogue/postgresql.txt` are the catalogue each engine builds from the baseline and every
//! migration after it (`schema_dump::catalogue`), and `tests/database.rs` holds each file to a real server
//! on all four (`the_catalogue_is_the_one_the_repository_holds`). Here the two are read through one
//! vocabulary and every difference must be in `catalogue/admitted-differences.txt`, with its reason.
//!
//! Before this, each engine's baseline was proven against Flyway's database on that engine, and nothing
//! compared one engine with the other after `V1`: a migration written twice by hand could give MySQL a
//! column, a nullability or a unique key PostgreSQL has not, and every suite stayed green on both — the
//! data then lost on one engine only.
//!
//! **A difference is admitted by name, never by rule**, with two exceptions written below where they
//! apply: the index MySQL creates itself under a foreign key, and MySQL's collation, one line for the
//! whole schema. An admitted difference that no longer exists fails too: the list stays what is true.
//!
//! What is *not* compared, because each engine writes it in its own words: the expression of a generated
//! column and of a check constraint (their presence is), and the names of indexes and foreign keys.

#![expect(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

/// The collation of a MySQL column that must tell `Release` from `release`, as PostgreSQL does.
const MYSQL_EXACT: &str = "utf8mb4_bin";

/// The collation every MySQL table and text column must carry: the one the baseline writes.
const MYSQL_COLLATION: &str = "utf8mb4_0900_ai_ci";

#[derive(Debug, Default)]
struct Column {
    rank: String,
    /// The engine's own words, for the message.
    raw: String,
    kind: String,
    nullable: bool,
    default: Option<String>,
    counter: bool,
    generated: bool,
    /// MySQL's `on update current_timestamp`: the server rewrites the value at every update.
    rewritten: bool,
}

#[derive(Debug, Default)]
struct Catalogue {
    tables: BTreeSet<String>,
    columns: BTreeMap<String, Column>,
    primary: BTreeSet<String>,
    unique: BTreeSet<String>,
    index: BTreeSet<String>,
    foreign: BTreeSet<String>,
    /// `table (columns)` of each foreign key: what MySQL indexes by itself.
    foreign_columns: BTreeSet<String>,
    check: BTreeSet<String>,
    /// What the file says that this test cannot read: each one is a difference.
    unread: Vec<String>,
    collations: BTreeSet<String>,
}

/// One engine's type in the vocabulary both are compared in, or `None` for one this test was never taught
/// — a new type is a decision, not a guess.
fn kind(mysql: bool, raw: &str) -> Option<String> {
    let sized = |prefix: &str| {
        raw.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(')'))
            .map(str::to_owned)
    };
    let known = if mysql {
        match raw {
            "bigint" => "integer, 64 bits",
            "int" => "integer, 32 bits",
            // Java's two spellings of a boolean, both read as one by the storage.
            "bit(1)" | "tinyint(1)" => "boolean",
            "longtext" => "text",
            "text" => "text, 65 535 bytes at most",
            "datetime(6)" => "instant, microseconds",
            "timestamp" => "instant, seconds",
            "double" => "double",
            "longblob" => "bytes",
            _ => "",
        }
    } else {
        match raw {
            "bigint" => "integer, 64 bits",
            "integer" => "integer, 32 bits",
            "boolean" => "boolean",
            "text" => "text",
            "timestamp with time zone" => "instant, microseconds",
            "timestamp without time zone" => "instant, microseconds, without a zone",
            "double precision" => "double",
            "bytea" => "bytes",
            _ => "",
        }
    };
    if !known.is_empty() {
        return Some(known.to_owned());
    }
    let (varying, fixed) = if mysql {
        ("varchar(", "char(")
    } else {
        ("character varying(", "character(")
    };
    sized(varying)
        .map(|n| format!("text, {n} characters at most"))
        .or_else(|| sized(fixed).map(|n| format!("text, {n} characters")))
}

/// A default in the vocabulary both are compared in.
fn default(mysql: bool, boolean: bool, raw: &str) -> String {
    let raw = raw.trim();
    // `(6)` is MySQL asking for the microseconds PostgreSQL's `now()` always has.
    if raw.eq_ignore_ascii_case("current_timestamp")
        || raw.eq_ignore_ascii_case("current_timestamp(6)")
        || raw == "now()"
    {
        return "now".to_owned();
    }
    if boolean {
        return match raw {
            "0" | "b'0'" | "false" => "false".to_owned(),
            "1" | "b'1'" | "true" => "true".to_owned(),
            other => format!("? {other}"),
        };
    }
    if raw.parse::<i64>().is_ok() {
        return raw.to_owned();
    }
    if mysql {
        // MySQL's catalogue gives a text default bare.
        return format!("'{raw}'");
    }
    // PostgreSQL's carries the cast: `'open'::character varying`.
    match raw.rsplit_once("'::") {
        Some((text, _)) => format!("{text}'"),
        None => format!("? {raw}"),
    }
}

/// The value of ` name=` in a column's line, up to the next attribute.
fn attribute<'a>(rest: &'a str, name: &str) -> Option<&'a str> {
    const ORDER: [&str; 4] = [" default=", " extra=", " as=", " collation="];
    let marker = format!(" {name}=");
    let start = rest.find(&marker)? + marker.len();
    let after = ORDER
        .iter()
        .skip_while(|m| **m != marker)
        .skip(1)
        .filter_map(|m| rest[start..].find(m))
        .min()
        .unwrap_or(rest.len() - start);
    Some(&rest[start..start + after])
}

fn read(engine: &str) -> Catalogue {
    let mysql = engine == "mysql";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("catalogue")
        .join(format!("{engine}.txt"));
    let text = std::fs::read_to_string(&path).expect("the catalogue file exists");
    let mut out = Catalogue::default();
    for line in text.lines() {
        let Some((fact, rest)) = line.split_once(' ') else {
            out.unread.push(line.to_owned());
            continue;
        };
        match fact {
            "table" => {
                let (name, collation) = match rest.split_once(" collation=") {
                    Some((name, collation)) => (name, Some(collation)),
                    None => (rest, None),
                };
                out.tables.insert(name.to_owned());
                if let Some(collation) = collation {
                    out.collations.insert(collation.to_owned());
                }
            }
            "column" => {
                // `<table>.<column> <rank> <type> null|not null[ default=…][ extra=…][ as=…][ collation=…]`
                let mut parts = rest.splitn(3, ' ');
                let (Some(name), Some(rank), Some(tail)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    out.unread.push(line.to_owned());
                    continue;
                };
                // The first of the two, not `not null` wherever it stands: a generated column's
                // expression may say `is not null` further on.
                let (raw, nullable, rest) = match (tail.find(" not null"), tail.find(" null")) {
                    (Some(not), Some(null)) if not < null => {
                        (&tail[..not], false, &tail[not + " not null".len()..])
                    }
                    (_, Some(null)) => (&tail[..null], true, &tail[null + " null".len()..]),
                    _ => {
                        out.unread.push(line.to_owned());
                        continue;
                    }
                };
                let Some(kind) = kind(mysql, raw) else {
                    out.unread
                        .push(format!("{name}: a type this test does not know, {raw}"));
                    continue;
                };
                let extra = attribute(rest, "extra").unwrap_or_default();
                let stated = attribute(rest, "default");
                let sequence = stated.is_some_and(|d| d.starts_with("nextval("));
                if let Some(collation) = attribute(rest, "collation") {
                    out.collations.insert(collation.to_owned());
                }
                out.columns.insert(
                    name.to_owned(),
                    Column {
                        rank: rank.to_owned(),
                        raw: raw.to_owned(),
                        default: stated
                            .filter(|_| !sequence)
                            .map(|d| default(mysql, kind == "boolean", d)),
                        kind,
                        nullable,
                        counter: sequence
                            || extra.contains("auto_increment")
                            || extra.starts_with("identity"),
                        generated: attribute(rest, "as").is_some(),
                        rewritten: extra.contains("on update"),
                    },
                );
            }
            "primary" | "unique" | "index" => {
                // `<table> <name> (<columns>)[ where <predicate>]`: the name is not compared.
                let mut parts = rest.splitn(3, ' ');
                let (Some(table), Some(_), Some(columns)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    out.unread.push(line.to_owned());
                    continue;
                };
                // PostgreSQL quotes a column named as a keyword (`"timestamp"`).
                let key = format!("{table} {}", columns.replace('"', ""));
                match fact {
                    "primary" => out.primary.insert(key),
                    "unique" => out.unique.insert(key),
                    _ => out.index.insert(key),
                };
            }
            "foreign" => {
                // `<table> <name> (<columns>) -> <table> (<columns>) delete=… update=…`
                let mut parts = rest.splitn(3, ' ');
                let (Some(table), Some(_), Some(link)) = (parts.next(), parts.next(), parts.next())
                else {
                    out.unread.push(line.to_owned());
                    continue;
                };
                out.foreign.insert(format!("{table} {link}"));
                if let Some((columns, _)) = link.split_once(" -> ") {
                    out.foreign_columns.insert(format!("{table} {columns}"));
                }
            }
            "check" => {
                let mut parts = rest.splitn(3, ' ');
                let (Some(table), Some(name)) = (parts.next(), parts.next()) else {
                    out.unread.push(line.to_owned());
                    continue;
                };
                out.check.insert(format!("{table} {name}"));
            }
            _ => out.unread.push(line.to_owned()),
        }
    }
    out
}

/// What one side holds and the other does not, one line each.
fn one_sided(what: &str, mysql: &BTreeSet<String>, postgres: &BTreeSet<String>) -> Vec<String> {
    mysql
        .difference(postgres)
        .map(|only| format!("{what} {only}: on mysql only"))
        .chain(
            postgres
                .difference(mysql)
                .map(|only| format!("{what} {only}: on postgresql only")),
        )
        .collect()
}

fn differences(mysql: &Catalogue, postgres: &Catalogue) -> BTreeSet<String> {
    let mut out: Vec<String> = Vec::new();
    for side in [mysql, postgres] {
        out.extend(side.unread.iter().map(|line| format!("unread: {line}")));
    }
    out.extend(one_sided("table", &mysql.tables, &postgres.tables));
    let names = |c: &Catalogue| c.columns.keys().cloned().collect::<BTreeSet<_>>();
    out.extend(one_sided("column", &names(mysql), &names(postgres)));
    for (name, m) in &mysql.columns {
        let Some(p) = postgres.columns.get(name) else {
            continue;
        };
        let mut differs = |aspect: &str, m: String, p: String| {
            if m != p {
                out.push(format!(
                    "column {name} {aspect}: mysql {m} | postgresql {p}"
                ));
            }
        };
        differs("position", m.rank.clone(), p.rank.clone());
        // Both engines' own words beside what they mean: `text` is one word and two capacities.
        if m.kind != p.kind {
            differs(
                "type",
                format!("{} ({})", m.raw, m.kind),
                format!("{} ({})", p.raw, p.kind),
            );
        }
        differs("nullable", m.nullable.to_string(), p.nullable.to_string());
        differs(
            "default",
            m.default.clone().unwrap_or_else(|| "none".to_owned()),
            p.default.clone().unwrap_or_else(|| "none".to_owned()),
        );
        differs("counter", m.counter.to_string(), p.counter.to_string());
        differs(
            "generated",
            m.generated.to_string(),
            p.generated.to_string(),
        );
        differs(
            "rewritten at every update",
            m.rewritten.to_string(),
            p.rewritten.to_string(),
        );
    }
    out.extend(one_sided("primary key", &mysql.primary, &postgres.primary));
    out.extend(one_sided("unique key", &mysql.unique, &postgres.unique));
    // **The one rule**: InnoDB cannot hold a foreign key without an index on its columns and creates
    // one, PostgreSQL does not. That index is MySQL's own doing, on every foreign key, and listing forty
    // of them would bury the index a migration forgot.
    let indexes: BTreeSet<String> = mysql
        .index
        .iter()
        .filter(|index| postgres.index.contains(*index) || !mysql.foreign_columns.contains(*index))
        .cloned()
        .collect();
    out.extend(one_sided("index", &indexes, &postgres.index));
    out.extend(one_sided("foreign key", &mysql.foreign, &postgres.foreign));
    out.extend(one_sided("check", &mysql.check, &postgres.check));
    // One line for the whole schema while every table and text column carries the baseline's collation;
    // any other one is a line of its own, and a new difference.
    for collation in &mysql.collations {
        // A column in `utf8mb4_bin` compares its bytes, which is what PostgreSQL does: the engines
        // agree there, and that is why the column was given it (a Git branch, `V16`).
        if collation == MYSQL_EXACT {
            continue;
        }
        out.push(if collation == MYSQL_COLLATION {
            format!("comparison: mysql compares every text without case or accent ({collation}) | postgresql exactly")
        } else {
            format!("comparison: a mysql table or column in {collation}")
        });
    }
    out.into_iter().collect()
}

#[test]
fn the_two_engines_differ_only_where_it_is_written() {
    let mysql = read("mysql");
    let postgres = read("postgresql");
    // Two empty files would agree on everything.
    for (engine, catalogue) in [("mysql", &mysql), ("postgresql", &postgres)] {
        assert!(
            catalogue.tables.len() >= 90 && catalogue.columns.len() >= 1000,
            "{engine}: {} tables and {} columns read",
            catalogue.tables.len(),
            catalogue.columns.len()
        );
    }
    let found = differences(&mysql, &postgres);
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("catalogue/admitted-differences.txt");
    let admitted = std::fs::read_to_string(&path).expect("the list exists");
    let admitted: BTreeSet<String> = admitted
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let new: Vec<_> = found.difference(&admitted).collect();
    let gone: Vec<_> = admitted.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "the engines' schemas and {} disagree.\n\
         Differences nobody admitted — make the engines agree, or add the line with its reason:\n{new:#?}\n\
         Admitted differences that no longer exist — remove them:\n{gone:#?}",
        path.display()
    );
}

#[cfg(test)]
mod reading {
    use super::{attribute, default, kind};

    #[test]
    fn a_type_nobody_taught_the_test_is_not_guessed() {
        assert_eq!(kind(true, "mediumtext"), None);
        assert_eq!(kind(false, "jsonb"), None);
        assert_eq!(
            kind(true, "varchar(255)"),
            kind(false, "character varying(255)")
        );
        assert_ne!(
            kind(true, "varchar(255)"),
            kind(false, "character varying(256)")
        );
        assert_ne!(kind(true, "text"), kind(false, "text"));
    }

    #[test]
    fn a_default_reads_the_same_in_both_engines_words() {
        assert_eq!(default(true, true, "b'0'"), default(false, true, "false"));
        assert_eq!(default(true, true, "1"), default(false, true, "true"));
        assert_eq!(
            default(true, false, "open"),
            default(false, false, "'open'::character varying")
        );
        assert_ne!(
            default(true, false, "open"),
            default(false, false, "'Open'::character varying")
        );
        assert_eq!(
            default(true, false, "CURRENT_TIMESTAMP"),
            default(false, false, "now()")
        );
    }

    #[test]
    fn an_attribute_stops_at_the_next_one() {
        let rest = " default=a b extra=auto_increment collation=x";
        assert_eq!(attribute(rest, "default"), Some("a b"));
        assert_eq!(attribute(rest, "extra"), Some("auto_increment"));
        assert_eq!(attribute(rest, "as"), None);
        assert_eq!(attribute(rest, "collation"), Some("x"));
    }
}
