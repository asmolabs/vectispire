//! The rows of a Java database copied into a Rust one — `vectispire migrate`'s storage half.
//!
//! **Generic over the catalogue, typed per column.** The tables, their columns and their foreign keys are
//! read from each database's own catalogue, so a table Java adds is copied without this file knowing its
//! name; each column is read and written as one of a few [`Kind`]s, which is where the engines' spellings
//! meet: MySQL's `bit(1)` and `tinyint(1)` and PostgreSQL's `boolean` are one [`Kind::Bool`];
//! `datetime(6)`, `timestamp` and `timestamp with time zone` one [`Kind::Time`], read in UTC; `longblob`
//! and `bytea` one [`Kind::Bytes`]; a `char(n)` is trimmed of the blanks PostgreSQL pads it with, as every
//! storage function trims it. A column of a type not listed is refused, never guessed.
//!
//! **What is written is what was read, proven.** Each table's rows are digested as they are written —
//! an order-free sum of each row's SHA-256, since two engines do not order text keys alike — and the
//! target is read back and digested again ([`digest`]); the counts and the digests must agree.
//!
//! **Bounded**: a table is read in pages by its primary key (keyset, never an offset), a page small enough
//! for a table holding documents, written in multi-row inserts of bound parameters under the engines'
//! parameter limits. Identifiers come from the catalogue, never from a caller.
//!
//! **Where conversions go**: [`convert`], per table, between the read and the write. None yet: no
//! deliberate change has made a Rust row differ from a Java one.

use crate::Stored as _;
use crate::script::current_schema;
use crate::text::unchecked;
use crate::{Database, Engine, Result, SqlText, StorageError, on, text};
use sqlx::Row as _;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use vectispire_kernel::instant::Instant;

/// The history tables, which belong to the migrators and are never copied: the source's is Flyway's,
/// the target's Rust's own.
const HISTORIES: [&str; 2] = [crate::java_schema::HISTORY, crate::migrate::HISTORY];

/// Where a catalogue's name goes in one of the engine's spellings ([`around`]).
const SLOT: &str = "\u{1}";

/// An engine's spelling — [`Engine::as_bigint`], [`Engine::flag`] — around a name read from the catalogue.
/// Such a name is not a [`crate::Fragment`], and must not become one: it is text the program did not write.
/// It reaches a statement here only, through [`unchecked`], and comes from the database's own catalogue —
/// never from a caller.
fn around(spelling: &SqlText, name: &str) -> String {
    spelling.as_str().replace(SLOT, name)
}

/// How a column's values are read and written on either engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Int,
    Bool,
    /// `char(n)`: trimmed of its padding.
    Char,
    Text,
    /// `text`, `longtext`: a document — a table holding one is read a few rows at a time.
    LongText,
    /// An instant, in UTC.
    Time,
    /// PostgreSQL's `timestamp` without a zone: read as UTC, as the Java control plane writes it.
    NaiveTime,
    Double,
    Bytes,
}

impl Kind {
    fn of(engine: Engine, data_type: &str, column_type: &str) -> Option<Self> {
        Some(match (engine, data_type) {
            (Engine::MySql, "bigint" | "int" | "mediumint" | "smallint") => Self::Int,
            (Engine::MySql, "tinyint") if column_type == "tinyint(1)" => Self::Bool,
            (Engine::MySql, "tinyint") => Self::Int,
            (Engine::MySql, "bit") if column_type == "bit(1)" => Self::Bool,
            (Engine::MySql, "char") => Self::Char,
            (Engine::MySql, "varchar" | "tinytext") => Self::Text,
            (Engine::MySql, "text" | "mediumtext" | "longtext") => Self::LongText,
            (Engine::MySql, "datetime" | "timestamp") => Self::Time,
            (Engine::MySql, "double" | "float") => Self::Double,
            (
                Engine::MySql,
                "blob" | "mediumblob" | "longblob" | "tinyblob" | "varbinary" | "binary",
            ) => Self::Bytes,
            (Engine::Postgres, "bigint" | "integer" | "smallint") => Self::Int,
            (Engine::Postgres, "boolean") => Self::Bool,
            (Engine::Postgres, "character") => Self::Char,
            (Engine::Postgres, "character varying") => Self::Text,
            (Engine::Postgres, "text") => Self::LongText,
            (Engine::Postgres, "timestamp with time zone") => Self::Time,
            (Engine::Postgres, "timestamp without time zone") => Self::NaiveTime,
            (Engine::Postgres, "double precision" | "real") => Self::Double,
            (Engine::Postgres, "bytea") => Self::Bytes,
            _ => return None,
        })
    }

    /// The expression a column is selected through, so that one Rust type decodes it on either engine.
    fn select(self, engine: Engine, column: &str) -> String {
        let quoted = format!("`{column}`");
        match self {
            Self::Int => around(&engine.as_bigint(SLOT), &quoted),
            Self::Bool => around(&engine.flag(SLOT), &quoted),
            Self::NaiveTime => format!("({quoted} at time zone 'UTC')"),
            _ => quoted,
        }
    }

    /// What a value of this kind is, whatever the engine spells: an instant, with or without a zone in
    /// its column, is an instant.
    #[must_use]
    pub const fn carried(self) -> Self {
        match self {
            Self::NaiveTime => Self::Time,
            other => other,
        }
    }

    const fn is_document(self) -> bool {
        matches!(self, Self::LongText | Self::Bytes)
    }
}

/// One column as the catalogue describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub kind: Kind,
    /// Computed by the database (`generated always as …`): never written.
    pub generated: bool,
    /// Numbered by the database (`auto_increment`, `generated … as identity`, a `bigserial`'s sequence):
    /// written as copied, then the counter moved past the highest value.
    pub identity: bool,
    /// An instant's fractional digits the column keeps: 6 for `datetime(6)` and PostgreSQL's, 0 for
    /// MySQL's `timestamp` — whole seconds, where Java's MySQL schema has them.
    pub fractional_digits: u8,
}

/// One table as the catalogue describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    /// The primary key's columns, in the key's order — the order a table is paged in.
    pub primary_key: Vec<String>,
}

impl Table {
    fn written(&self) -> impl Iterator<Item = &Column> {
        self.columns.iter().filter(|c| !c.generated)
    }
}

/// A foreign key, as the plan orders tables by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKey {
    pub name: String,
    pub table: String,
    pub referenced: String,
}

/// Every table of a schema, history tables aside, and its foreign keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    pub tables: Vec<Table>,
    pub foreign_keys: Vec<ForeignKey>,
}

#[derive(sqlx::FromRow)]
struct ColumnRow {
    table_name: String,
    column_name: String,
    data_type: String,
    column_type: String,
    // Not `generated`: a reserved word on MySQL 8.
    is_generated: i64,
    is_identity: i64,
    fractional_digits: i64,
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    table_name: String,
    column_name: String,
}

#[derive(sqlx::FromRow)]
struct ForeignKeyRow {
    name: String,
    table_name: String,
    referenced: String,
}

/// Reads the catalogue of the schema the connection works in.
pub async fn catalogue(db: &Database) -> Result<Catalogue> {
    let engine = db.engine();
    let schema = current_schema(engine);
    // MySQL 9 answers several `information_schema` columns as VARBINARY: each is cast to text.
    let text = |expression: &str| match engine {
        Engine::MySql => format!("cast({expression} as char)"),
        Engine::Postgres => format!("cast({expression} as text)"),
    };
    let columns_sql = match engine {
        Engine::MySql => format!(
            "select {}, {}, {}, {}, {} as is_generated, {} as is_identity, {} as fractional_digits
               from information_schema.columns c
              where c.table_schema = {schema}
                and exists (select 1 from information_schema.tables t where t.table_schema = c.table_schema
                            and t.table_name = c.table_name and t.table_type = 'BASE TABLE')
              order by c.table_name, c.ordinal_position",
            text("c.table_name") + " as table_name",
            text("c.column_name") + " as column_name",
            text("c.data_type") + " as data_type",
            text("c.column_type") + " as column_type",
            engine.as_bigint("coalesce(c.generation_expression, '') <> ''"),
            engine.as_bigint("c.extra like '%auto_increment%'"),
            engine.as_bigint("coalesce(c.datetime_precision, 6)"),
        ),
        Engine::Postgres => format!(
            "select {}, {}, {}, {}, {} as is_generated, {} as is_identity, {} as fractional_digits
               from information_schema.columns c
              where c.table_schema = {schema}
                and exists (select 1 from information_schema.tables t where t.table_schema = c.table_schema
                            and t.table_name = c.table_name and t.table_type = 'BASE TABLE')
              order by c.table_name, c.ordinal_position",
            text("c.table_name") + " as table_name",
            text("c.column_name") + " as column_name",
            text("c.data_type") + " as data_type",
            text("c.data_type") + " as column_type",
            "(c.is_generated = 'ALWAYS')::int::int8",
            // An identity, or a `bigserial`'s owned sequence (Java's V8 made `t_issue_ticket`'s).
            "(c.is_identity = 'YES' or coalesce(c.column_default, '') like 'nextval(%')::int::int8",
            "cast(coalesce(c.datetime_precision, 6) as bigint)",
        ),
    };
    let keys_sql = format!(
        "select {} as table_name, {} as column_name
           from information_schema.table_constraints tc
           join information_schema.key_column_usage k
             on k.constraint_schema = tc.constraint_schema and k.constraint_name = tc.constraint_name
            and k.table_name = tc.table_name
          where tc.table_schema = {schema} and tc.constraint_type = 'PRIMARY KEY'
          order by k.table_name, k.ordinal_position",
        text("k.table_name"),
        text("k.column_name"),
    );
    let foreign_sql = match engine {
        Engine::MySql => format!(
            "select {} as name, {} as table_name, {} as referenced
               from information_schema.referential_constraints
              where constraint_schema = {schema}
              order by table_name, constraint_name",
            text("constraint_name"),
            text("table_name"),
            text("referenced_table_name"),
        ),
        Engine::Postgres => "select con.conname::text as name, t.relname::text as table_name, r.relname::text as referenced
               from pg_constraint con
               join pg_class t on t.oid = con.conrelid
               join pg_class r on r.oid = con.confrelid
              where con.contype = 'f' and con.connamespace = current_schema()::regnamespace
              order by t.relname, con.conname"
            .to_owned(),
    };
    let (columns, keys, foreign): (Vec<ColumnRow>, Vec<KeyRow>, Vec<ForeignKeyRow>) =
        on!(db, |pool, _engine| {
            (
                sqlx::query_as(sqlx::AssertSqlSafe(columns_sql))
                    .fetch_all(pool)
                    .await?,
                sqlx::query_as(sqlx::AssertSqlSafe(keys_sql))
                    .fetch_all(pool)
                    .await?,
                sqlx::query_as(sqlx::AssertSqlSafe(foreign_sql))
                    .fetch_all(pool)
                    .await?,
            )
        });

    let mut tables: BTreeMap<String, Table> = BTreeMap::new();
    for row in columns
        .into_iter()
        .filter(|r| !HISTORIES.contains(&r.table_name.as_str()))
    {
        let kind = Kind::of(engine, &row.data_type, &row.column_type).ok_or_else(|| {
            StorageError::Migration(format!(
                "{}.{} is of type {}, which the conversion does not know how to copy",
                row.table_name, row.column_name, row.column_type
            ))
        })?;
        tables
            .entry(row.table_name.clone())
            .or_insert_with(|| Table {
                name: row.table_name.clone(),
                columns: Vec::new(),
                primary_key: Vec::new(),
            })
            .columns
            .push(Column {
                name: row.column_name,
                kind,
                generated: crate::flag(row.is_generated),
                identity: crate::flag(row.is_identity),
                fractional_digits: u8::try_from(row.fractional_digits.clamp(0, 9)).unwrap_or(6),
            });
    }
    for key in keys {
        if let Some(table) = tables.get_mut(&key.table_name) {
            table.primary_key.push(key.column_name);
        }
    }
    if let Some(table) = tables.values().find(|t| t.primary_key.is_empty()) {
        return Err(StorageError::Migration(format!(
            "{} has no primary key: the conversion pages every table by its key",
            table.name
        )));
    }
    Ok(Catalogue {
        tables: tables.into_values().collect(),
        foreign_keys: foreign
            .into_iter()
            .filter(|f| !HISTORIES.contains(&f.table_name.as_str()))
            .map(|f| ForeignKey {
                name: f.name,
                table: f.table_name,
                referenced: f.referenced,
            })
            .collect(),
    })
}

/// The source and the target hold the same tables with the same columns, of kinds that carry the same
/// values. The target was built from the same version's migrations; a difference means the source was
/// altered by hand, and its extra column would be lost silently.
pub fn compare(source: &Catalogue, target: &Catalogue) -> Result<()> {
    let names =
        |c: &Catalogue| -> BTreeSet<String> { c.tables.iter().map(|t| t.name.clone()).collect() };
    let (theirs, ours) = (names(source), names(target));
    if theirs != ours {
        return Err(StorageError::Migration(format!(
            "the source's tables differ from those of its version: only in the source {:?}, only in the target {:?}",
            theirs.difference(&ours).collect::<Vec<_>>(),
            ours.difference(&theirs).collect::<Vec<_>>()
        )));
    }
    for (from, to) in source.tables.iter().zip(&target.tables) {
        let describe = |t: &Table| -> Vec<(String, Kind, bool)> {
            t.columns
                .iter()
                .map(|c| (c.name.clone(), c.kind.carried(), c.generated))
                .collect()
        };
        if describe(from) != describe(to) {
            return Err(StorageError::Migration(format!(
                "{}'s columns differ from those of its version: {:?} in the source, {:?} in the target",
                from.name,
                describe(from),
                describe(to)
            )));
        }
    }
    Ok(())
}

/// The order tables are copied in, and the foreign keys that order cannot satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Every table, each after the tables it references by a key that is not deferred.
    pub order: Vec<Table>,
    /// The foreign keys of a cycle — a table referencing itself, or tables referencing each other: dropped
    /// on the target before the copy and added back after it, which checks every copied row against them.
    pub deferred: Vec<ForeignKey>,
}

/// The keys of a cycle — those whose two tables reach each other, a table referencing itself included —
/// are deferred; Kahn's algorithm then orders the tables by the others, ties by name.
#[must_use]
pub fn plan(catalogue: &Catalogue) -> Plan {
    let names: Vec<&str> = catalogue.tables.iter().map(|t| t.name.as_str()).collect();
    let references = |from: &str| -> Vec<&str> {
        catalogue
            .foreign_keys
            .iter()
            .filter(|k| k.table == from)
            .map(|k| k.referenced.as_str())
            .collect()
    };
    // What each table reaches through its keys, itself excluded unless a cycle leads back to it.
    let reach: BTreeMap<&str, BTreeSet<&str>> = names
        .iter()
        .map(|&start| {
            let mut seen = BTreeSet::new();
            let mut next = references(start);
            while let Some(table) = next.pop() {
                if seen.insert(table) {
                    next.extend(references(table));
                }
            }
            (start, seen)
        })
        .collect();
    let in_cycle = |k: &ForeignKey| {
        reach
            .get(k.referenced.as_str())
            .is_some_and(|r| r.contains(k.table.as_str()))
    };
    let deferred: Vec<ForeignKey> = catalogue
        .foreign_keys
        .iter()
        .filter(|k| in_cycle(k))
        .cloned()
        .collect();

    let mut waiting: BTreeMap<&str, BTreeSet<&str>> =
        names.iter().map(|&n| (n, BTreeSet::new())).collect();
    for key in catalogue.foreign_keys.iter().filter(|k| !in_cycle(k)) {
        if let Some(needs) = waiting.get_mut(key.table.as_str()) {
            needs.insert(key.referenced.as_str());
        }
    }
    let mut ordered: Vec<&str> = Vec::new();
    loop {
        let ready: Vec<&str> = waiting
            .iter()
            .filter(|(_, needs)| needs.is_empty())
            .map(|(name, _)| *name)
            .collect();
        if ready.is_empty() {
            break;
        }
        for name in ready {
            waiting.remove(name);
            for needs in waiting.values_mut() {
                needs.remove(name);
            }
            ordered.push(name);
        }
    }
    // Unreachable once the cycles' keys are set aside; kept so that no table is ever left out.
    ordered.extend(waiting.keys().copied());
    let by_name: BTreeMap<&str, &Table> = catalogue
        .tables
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    Plan {
        order: ordered
            .into_iter()
            .filter_map(|name| by_name.get(name).map(|t| (*t).clone()))
            .collect(),
        deferred,
    }
}

/// A deferred foreign key's definition, read before it is dropped, so that it is added back as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub key: ForeignKey,
    definition: String,
}

#[derive(sqlx::FromRow)]
struct DefinitionRow {
    definition: String,
}

#[derive(sqlx::FromRow)]
struct KeyColumnRow {
    column_name: String,
    referenced_column: String,
}

#[derive(sqlx::FromRow)]
struct RulesRow {
    update_rule: String,
    delete_rule: String,
}

/// Drops the deferred foreign keys on the target, returning what restores them.
pub async fn drop_foreign_keys(db: &Database, keys: &[ForeignKey]) -> Result<Vec<Definition>> {
    let mut definitions = Vec::with_capacity(keys.len());
    for key in keys {
        let definition = on!(db, |pool, engine| match engine {
            Engine::Postgres => {
                let row: DefinitionRow = sqlx::query_as(
                    "select pg_get_constraintdef(con.oid) as definition from pg_constraint con
                       join pg_class t on t.oid = con.conrelid
                      where con.conname = $1 and t.relname = $2 and con.connamespace = current_schema()::regnamespace",
                )
                .bind(&key.name)
                .bind(&key.table)
                .fetch_one(pool)
                .await?;
                row.definition
            }
            Engine::MySql => {
                let columns: Vec<KeyColumnRow> = sqlx::query_as(
                    "select cast(column_name as char) as column_name, cast(referenced_column_name as char) as referenced_column
                       from information_schema.key_column_usage
                      where table_schema = database() and constraint_name = ? and table_name = ?
                      order by ordinal_position",
                )
                .bind(&key.name)
                .bind(&key.table)
                .fetch_all(pool)
                .await?;
                let rules: RulesRow = sqlx::query_as(
                    "select cast(update_rule as char) as update_rule, cast(delete_rule as char) as delete_rule
                       from information_schema.referential_constraints
                      where constraint_schema = database() and constraint_name = ? and table_name = ?",
                )
                .bind(&key.name)
                .bind(&key.table)
                .fetch_one(pool)
                .await?;
                let list = |names: Vec<&str>| {
                    names
                        .iter()
                        .map(|n| format!("`{n}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                format!(
                    "foreign key ({}) references `{}` ({}) on update {} on delete {}",
                    list(columns.iter().map(|c| c.column_name.as_str()).collect()),
                    key.referenced,
                    list(
                        columns
                            .iter()
                            .map(|c| c.referenced_column.as_str())
                            .collect()
                    ),
                    rules.update_rule,
                    rules.delete_rule
                )
            }
        });
        let statement = match db.engine() {
            Engine::MySql => format!(
                "alter table `{}` drop foreign key `{}`",
                key.table, key.name
            ),
            Engine::Postgres => format!(
                "alter table \"{}\" drop constraint \"{}\"",
                key.table, key.name
            ),
        };
        on!(db, |pool, _engine| sqlx::raw_sql(sqlx::AssertSqlSafe(
            statement
        ))
        .execute(pool)
        .await
        .map(drop))?;
        definitions.push(Definition {
            key: key.clone(),
            definition,
        });
    }
    Ok(definitions)
}

/// Adds the deferred foreign keys back — and with them, a check of every copied row.
pub async fn restore_foreign_keys(db: &Database, definitions: &[Definition]) -> Result<()> {
    for Definition { key, definition } in definitions {
        let add = format!(
            "alter table `{}` add constraint `{}` {definition}",
            key.table, key.name
        );
        on!(db, |pool, engine| sqlx::raw_sql(unchecked(engine, &add))
            .execute(pool)
            .await
            .map(drop))
        .map_err(|error| {
            StorageError::Migration(format!(
                "{}'s foreign key {} does not hold on the copied rows: {error}",
                key.table, key.name
            ))
        })?;
    }
    Ok(())
}

/// Empties the target's tables, the last referencing first: the rows a migration seeded (the chain's
/// head, the integrations' switches) make way for the source's, which say what the installation chose.
pub async fn clear(db: &Database, plan: &Plan) -> Result<()> {
    for table in plan.order.iter().rev() {
        let delete = format!("delete from `{}`", table.name);
        on!(db, |pool, engine| sqlx::raw_sql(unchecked(engine, &delete))
            .execute(pool)
            .await
            .map(drop))?;
    }
    Ok(())
}

/// One value, typed so that a `NULL` is bound with its column's type.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(Option<i64>),
    Bool(Option<bool>),
    Text(Option<String>),
    Time(Option<OffsetDateTime>),
    Double(Option<f64>),
    Bytes(Option<Vec<u8>>),
}

impl Value {
    /// The canonical bytes a row is digested from: a tag, then the value — never its engine's spelling.
    fn feed(&self, out: &mut Vec<u8>) {
        fn framed(out: &mut Vec<u8>, tag: u8, bytes: Option<&[u8]>) {
            out.push(tag);
            match bytes {
                None => out.push(0),
                Some(bytes) => {
                    out.push(1);
                    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
                    out.extend_from_slice(bytes);
                }
            }
        }
        match self {
            Self::Int(v) => framed(out, 1, v.map(i64::to_be_bytes).as_ref().map(|b| &b[..])),
            Self::Bool(v) => framed(out, 2, v.map(|b| [u8::from(b)]).as_ref().map(|b| &b[..])),
            Self::Text(v) => framed(out, 3, v.as_deref().map(str::as_bytes)),
            Self::Time(v) => framed(
                out,
                4,
                v.map(|t| t.unix_timestamp_nanos().to_be_bytes())
                    .as_ref()
                    .map(|b| &b[..]),
            ),
            Self::Double(v) => framed(
                out,
                5,
                v.map(|d| d.to_bits().to_be_bytes())
                    .as_ref()
                    .map(|b| &b[..]),
            ),
            Self::Bytes(v) => framed(out, 6, v.as_deref()),
        }
    }
}

/// A row: its written columns' values, in the table's order.
pub type Row = Vec<Value>;

/// A conversion: what a deliberate change does to a Java row on its way to the Rust table.
pub type Conversion = fn(&mut Row) -> Result<()>;

/// **Where conversions go**, one entry per table a deliberate change converts: `("t_user", rehash_marker)`.
/// None yet — the Rust schema is the Java one. A conversion changes the row before it is written and
/// digested; its Rust migration, the schema's half of the change, runs after the copy.
const CONVERSIONS: &[(&str, Conversion)] = &[];

/// Converts a Java row of `table` into a Rust one.
pub fn convert(table: &Table, row: &mut Row) -> Result<()> {
    CONVERSIONS
        .iter()
        .filter(|(name, _)| *name == table.name)
        .try_for_each(|(_, conversion)| conversion(row))
}

/// Narrows each instant to the fractional digits its target column keeps — truncated, never rounded
/// forward: PostgreSQL's microseconds into one of MySQL's `timestamp` columns, which hold whole seconds
/// (Java's own MySQL schema stores them so). The value written and the value digested are then the same.
fn fit(table: &Table, row: &mut Row) {
    for (column, value) in table.written().zip(row.iter_mut()) {
        if let Value::Time(Some(at)) = value
            && column.fractional_digits < 9
        {
            let step = 10_u32.pow(9 - u32::from(column.fractional_digits));
            let nanos = at.nanosecond();
            *at = at.replace_nanosecond(nanos - nanos % step).unwrap_or(*at);
        }
    }
}

/// How many rows went across, and the order-free digest of what was written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Copied {
    pub rows: u64,
    pub digest: u128,
}

impl Copied {
    fn add(&mut self, row: &Row) {
        let mut bytes = Vec::new();
        for value in row {
            value.feed(&mut bytes);
        }
        let hash = vectispire_kernel::digest::sha256(&[&bytes]);
        let mut first = [0_u8; 16];
        first.copy_from_slice(&hash[..16]);
        self.rows += 1;
        self.digest = self.digest.wrapping_add(u128::from_be_bytes(first));
    }
}

/// Rows per page: a table holding documents a few at a time, any other well under the parameter limit
/// of both engines (65 535) once multiplied by its columns.
fn page_size(table: &Table) -> usize {
    if table.columns.iter().any(|c| c.kind.is_document()) {
        25
    } else {
        (20_000 / table.columns.len().max(1)).clamp(1, 1_000)
    }
}

/// The most document bytes one insert statement carries. A page of twenty-five rows is one statement for
/// most tables; `t_scan_evidence` keeps up to 48 MiB of output a row, and twenty-five of those would be a
/// packet no MySQL accepts (`max_allowed_packet`, 64 MiB by default). Past this bound the page goes in
/// several statements — a row alone always goes, whatever its size.
const STATEMENT_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;

/// A page cut into the statements that write it, each under [`STATEMENT_DOCUMENT_BYTES`] of documents
/// unless a single row is larger on its own.
fn statements(page: &[Vec<Value>]) -> Vec<&[Vec<Value>]> {
    let size = |row: &Vec<Value>| -> usize {
        row.iter()
            .map(|value| match value {
                Value::Text(Some(text)) => text.len(),
                Value::Bytes(Some(bytes)) => bytes.len(),
                _ => 0,
            })
            .sum()
    };
    let mut statements = Vec::new();
    let (mut start, mut carried) = (0, 0);
    for (index, row) in page.iter().enumerate() {
        let bytes = size(row);
        if index > start && carried + bytes > STATEMENT_DOCUMENT_BYTES {
            statements.push(&page[start..index]);
            (start, carried) = (index, 0);
        }
        carried += bytes;
    }
    if start < page.len() {
        statements.push(&page[start..]);
    }
    statements
}

/// One page of `table`, after `after` (the last key read), in key order.
async fn read_page(
    db: &Database,
    table: &Table,
    after: Option<&[Value]>,
    limit: usize,
) -> Result<Vec<Row>> {
    let engine = db.engine();
    let written: Vec<&Column> = table.written().collect();
    let select = written
        .iter()
        .map(|c| c.kind.select(engine, &c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let key = table
        .primary_key
        .iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let filter = match after {
        None => String::new(),
        Some(_) => {
            let marks = crate::marks(table.primary_key.len());
            format!(" where ({key}) > ({marks})")
        }
    };
    let text = format!(
        "select {select} from `{}`{filter} order by {key} limit {limit}",
        table.name
    );
    on!(db, |pool, engine| {
        let mut query = sqlx::query(unchecked(engine, &text));
        for value in after.unwrap_or_default() {
            query = match value.clone() {
                Value::Int(v) => query.bind(v),
                Value::Bool(v) => query.bind(v),
                Value::Text(v) => query.bind(v),
                Value::Time(v) => query.bind(v),
                Value::Double(v) => query.bind(v),
                Value::Bytes(v) => query.bind(v),
            };
        }
        let rows = query.fetch_all(pool).await?;
        rows.iter()
            .map(|row| {
                written
                    .iter()
                    .enumerate()
                    .map(|(i, column)| {
                        Ok(match column.kind {
                            Kind::Int | Kind::Bool => {
                                let v: Option<i64> = row.try_get(i)?;
                                if column.kind == Kind::Bool {
                                    Value::Bool(v.map(crate::flag))
                                } else {
                                    Value::Int(v)
                                }
                            }
                            Kind::Char => Value::Text(
                                row.try_get::<Option<String>, _>(i)?
                                    .map(|s| s.trim_end_matches(' ').to_owned()),
                            ),
                            Kind::Text | Kind::LongText => Value::Text(row.try_get(i)?),
                            Kind::Time | Kind::NaiveTime => Value::Time(row.try_get(i)?),
                            Kind::Double => Value::Double(row.try_get(i)?),
                            Kind::Bytes => Value::Bytes(row.try_get(i)?),
                        })
                    })
                    .collect::<std::result::Result<Row, sqlx::Error>>()
            })
            .collect::<std::result::Result<Vec<Row>, sqlx::Error>>()
            .stored()
    })
}

/// The primary key's values of a row, in the key's order.
fn key_of(table: &Table, row: &Row) -> Vec<Value> {
    let written: Vec<&str> = table.written().map(|c| c.name.as_str()).collect();
    table
        .primary_key
        .iter()
        .filter_map(|k| written.iter().position(|w| w == k))
        .filter_map(|i| row.get(i).cloned())
        .collect()
}

async fn insert(db: &Database, table: &Table, rows: &[Row]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let engine = db.engine();
    let written: Vec<&Column> = table.written().collect();
    let columns = written
        .iter()
        .map(|c| format!("`{}`", c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let one = format!("({})", crate::marks(written.len()));
    let values = vec![one.as_str(); rows.len()].join(", ");
    // A `generated always as identity` column takes a value only when told to.
    let overriding = if engine == Engine::Postgres && written.iter().any(|c| c.identity) {
        " overriding system value"
    } else {
        ""
    };
    let text = format!(
        "insert into `{}` ({columns}){overriding} values {values}",
        table.name
    );
    on!(db, |pool, engine| {
        let mut query = sqlx::query(unchecked(engine, &text));
        for value in rows.iter().flatten() {
            query = match value.clone() {
                Value::Int(v) => query.bind(v),
                Value::Bool(v) => query.bind(v),
                Value::Text(v) => query.bind(v),
                Value::Time(v) => query.bind(v),
                Value::Double(v) => query.bind(v),
                Value::Bytes(v) => query.bind(v),
            };
        }
        query.execute(pool).await?;
        Ok(())
    })
}

/// One table on each side: the source's says how its columns are read, the target's how they are
/// written — the same columns ([`compare`]), spelled by each engine.
#[derive(Debug, Clone, Copy)]
pub struct Pair<'a> {
    pub source: &'a Table,
    pub target: &'a Table,
}

/// Copies one table, page by page, converting each row; `progress` hears the rows copied so far.
pub async fn copy_table(
    source: &Database,
    target: &Database,
    table: Pair<'_>,
    progress: &mut dyn FnMut(u64),
) -> Result<Copied> {
    let limit = page_size(table.source);
    let mut copied = Copied::default();
    let mut after: Option<Vec<Value>> = None;
    loop {
        let mut page = read_page(source, table.source, after.as_deref(), limit).await?;
        let Some(last) = page.last() else {
            break;
        };
        after = Some(key_of(table.source, last));
        let full = page.len() == limit;
        for row in &mut page {
            convert(table.target, row)?;
            fit(table.target, row);
            copied.add(row);
        }
        for batch in statements(&page) {
            insert(target, table.target, batch).await.map_err(|error| {
                StorageError::Migration(format!(
                    "{} could not be written: {error}",
                    table.target.name
                ))
            })?;
        }
        progress(copied.rows);
        if !full {
            break;
        }
    }
    Ok(copied)
}

/// A table's rows read back and digested as [`copy_table`] digested them as it wrote them.
pub async fn digest(db: &Database, table: &Table) -> Result<Copied> {
    let limit = page_size(table);
    let mut read = Copied::default();
    let mut after: Option<Vec<Value>> = None;
    loop {
        let page = read_page(db, table, after.as_deref(), limit).await?;
        let Some(last) = page.last() else {
            break;
        };
        after = Some(key_of(table, last));
        page.iter().for_each(|row| read.add(row));
        if page.len() < limit {
            break;
        }
    }
    Ok(read)
}

/// The source's rows read **again** and digested as [`copy_table`] digested them as it wrote them — each
/// converted and fitted for the target's table, nothing written.
///
/// What tells a source that changed while it was being copied. The target read back ([`digest`]) proves
/// the write; a count of the source proves that no row came or went; neither sees a row *changed* after
/// its page was read — a triage decided, a password changed, a role withdrawn on a Java control plane
/// left running, or on a second replica nobody stopped — nor a deletion made up for by an insertion. Read
/// a second time once every table is across, the source gives the digest written or it has moved.
pub async fn source_digest(source: &Database, table: Pair<'_>) -> Result<Copied> {
    let limit = page_size(table.source);
    let mut read = Copied::default();
    let mut after: Option<Vec<Value>> = None;
    loop {
        let mut page = read_page(source, table.source, after.as_deref(), limit).await?;
        let Some(last) = page.last() else {
            break;
        };
        after = Some(key_of(table.source, last));
        let full = page.len() == limit;
        for row in &mut page {
            convert(table.target, row)?;
            fit(table.target, row);
            read.add(row);
        }
        if !full {
            break;
        }
    }
    Ok(read)
}

/// How many rows a table holds.
pub async fn count(db: &Database, table: &Table) -> Result<u64> {
    let text = format!(
        "select {} from `{}`",
        db.engine().as_bigint("count(*)"),
        table.name
    );
    let rows: i64 = on!(db, |pool, engine| sqlx::query_scalar(unchecked(
        engine, &text
    ))
    .fetch_one(pool)
    .await)?;
    u64::try_from(rows).map_err(|_| StorageError::Corrupt(format!("{} counts {rows}", table.name)))
}

/// Moves each numbering counter past the highest value copied, so the next row the Rust control plane
/// files takes a new number. PostgreSQL's identity sequence is not moved by an explicit value; MySQL's
/// `auto_increment` is, and is set anyway, which costs nothing and states the intent.
pub async fn reset_identities(db: &Database, catalogue: &Catalogue) -> Result<()> {
    for table in &catalogue.tables {
        for column in table.columns.iter().filter(|c| c.identity) {
            let highest_sql = format!(
                "select {} from `{}`",
                around(
                    &db.engine().as_bigint(SLOT),
                    &format!("coalesce(max(`{}`), 0)", column.name)
                ),
                table.name
            );
            let highest: i64 = on!(db, |pool, engine| sqlx::query_scalar(unchecked(
                engine,
                &highest_sql
            ))
            .fetch_one(pool)
            .await)?;
            match db.engine() {
                Engine::MySql => {
                    let sql = format!(
                        "alter table `{}` auto_increment = {}",
                        table.name,
                        highest + 1
                    );
                    on!(db, |pool, _engine| sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                        .execute(pool)
                        .await
                        .map(drop))?;
                }
                Engine::Postgres => {
                    // `setval(…, n, false)`: the next value is n itself — 1 for an empty table.
                    on!(db, |pool, _engine| sqlx::query(
                        "select setval(pg_get_serial_sequence(quote_ident($1), $2), $3, false)"
                    )
                    .bind(&table.name)
                    .bind(&column.name)
                    .bind(highest + 1)
                    .execute(pool)
                    .await
                    .map(drop))?;
                }
            }
        }
    }
    Ok(())
}

/// Sets a schema milestone (`t_schema_milestone`, Rust's V2) to what the Java database says of it.
pub async fn carry_milestone(db: &Database, name: &str, reached_at: Instant) -> Result<()> {
    let at = OffsetDateTime::from(reached_at);
    let updated = on!(db, |pool, engine| sqlx::query(
        &engine.sql("update t_schema_milestone set reached_at = ? where name = ?")
    )
    .bind(at)
    .bind(name)
    .execute(pool)
    .await
    .map(|done| done.rows_affected()))?;
    if updated == 1 {
        Ok(())
    } else {
        Err(StorageError::Migration(format!(
            "the schema milestone {name} is missing from the target"
        )))
    }
}

/// A contact the conversion could not attach to a template: its project has no checklist left.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UnattachedContact {
    pub project_id: i64,
    pub profile: String,
}

/// Attaches each of Java's checklist contacts to the template its project is filling in **now**.
///
/// Java linked a profile to an account per project, and read the links against the project's checklist of
/// highest revision. Rust's V14 keys them per project *and template*, and — written for a database Rust
/// already runs, where a project may have several templates open — fills the new column with the
/// project's highest template id. On a Java database that is the wrong template whenever a project moved
/// to a template created earlier: the links stay in the table under a template nobody reads them by, the
/// screen shows the profiles unlinked and their reminders stop, with no error anywhere. Here, right after
/// Rust's migrations and only in the conversion, every contact takes the template of its project's latest
/// revision — Java's own rule. Never a migration: on a Rust database a contact's template is what a
/// person chose.
///
/// Returns the contacts left without a template — their project has no checklist, which Java's screens
/// never allowed but a deletion can leave. They are kept as they are and named on the log, never dropped.
pub async fn carry_checklist_contacts(db: &Database) -> Result<Vec<UnattachedContact>> {
    // `uq_checklist_revision` (project, revision) makes the inner query one row.
    let attach = "update t_checklist_contact
                     set template_id = (select c.template_id from t_checklist c
                                         where c.project_id = t_checklist_contact.project_id
                                           and c.revision = (select max(l.revision) from t_checklist l
                                                              where l.project_id = t_checklist_contact.project_id))
                   where exists (select 1 from t_checklist c where c.project_id = t_checklist_contact.project_id)";
    on!(db, |pool, engine| sqlx::query(&engine.sql(attach))
        .execute(pool)
        .await
        .map(drop))?;
    let unattached = text!(
        "select {} as project_id, profile from t_checklist_contact where template_id is null order by project_id, profile",
        db.engine().as_bigint("project_id")
    );
    Ok(on!(db, |pool, engine| sqlx::query_as(
        &engine.sql(&unattached)
    )
    .fetch_all(pool)
    .await)?)
}

/// One gate policy of a Java database, as the conversion names it on its log.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct GatePolicyRow {
    pub id: i64,
    pub target_kind: String,
    pub target_id: i64,
    pub version: i64,
}

/// What Rust's V14 will meet in a Java database's gate policies, read before anything is written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatePolicyReview {
    /// Active policies of a scope that has a later active one. Java's schema had no key against it — its
    /// service superseded then inserted, and two saves at once left two — and Java applied the last read,
    /// the greatest id; V14 keeps that one and switches these off.
    pub superseded: Vec<GatePolicyRow>,
    /// Policies sharing their scope's version number with another (the same race): V14's unique key
    /// `(target_kind, target_id, version)` cannot be added over them.
    pub same_version: Vec<GatePolicyRow>,
}

/// Reads, on the **source**, the gate policies V14 would silently change or stop on.
///
/// V14 runs after the copy. Switching an active policy off there says nothing to anyone — the gate a
/// pipeline meets the day after the switch must be one the log named — and a version held twice fails its
/// unique key with the target already written, on MySQL with the DDL before it already applied. Read
/// first, both become a line on the log and a refusal that writes nothing.
pub async fn review_gate_policies(source: &Database) -> Result<GatePolicyReview> {
    let engine = source.engine();
    let columns = text!(
        "{} as id, p.target_kind, {} as target_id, {} as version",
        engine.as_bigint("p.id"),
        engine.as_bigint("p.target_id"),
        engine.as_bigint("p.version")
    );
    let superseded = text!(
        "select {columns} from t_gate_policy p
          where p.is_active = true
            and exists (select 1 from t_gate_policy l
                         where l.target_kind = p.target_kind and l.target_id = p.target_id
                           and l.is_active = true and l.id > p.id)
          order by p.id",
        columns
    );
    let same_version = text!(
        "select {columns} from t_gate_policy p
          where exists (select 1 from t_gate_policy o
                         where o.target_kind = p.target_kind and o.target_id = p.target_id
                           and o.version = p.version and o.id <> p.id)
          order by p.target_kind, p.target_id, p.version, p.id",
        columns
    );
    Ok(GatePolicyReview {
        superseded: on!(source, |pool, engine| sqlx::query_as(
            &engine.sql(&superseded)
        )
        .fetch_all(pool)
        .await)?,
        same_version: on!(source, |pool, engine| sqlx::query_as(
            &engine.sql(&same_version)
        )
        .fetch_all(pool)
        .await)?,
    })
}

/// A name recorded beside a decision that is its account's only when case is ignored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RecordedName {
    /// `t_issue.triaged_by`, filled here and not by the query.
    #[sqlx(default)]
    pub place: String,
    pub recorded: String,
    pub username: String,
}

/// What a MySQL database holds that PostgreSQL will read differently — nothing the copy changes, and
/// everything an exact comparison changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaseReview {
    /// Accounts whose name holds a capital letter: on MySQL `alice` signed in as `Alice`, on PostgreSQL
    /// only the name as written does.
    pub capitalised_accounts: Vec<String>,
    /// Recorded names that join their account on MySQL and no longer will.
    pub recorded: Vec<RecordedName>,
}

/// The columns that record who did something, by the schema's own naming: `…_by`, and the few named
/// otherwise. A heuristic, and said to be one on the log — a column it misses is not reviewed.
fn records_a_name(table: &Table, column: &Column) -> bool {
    table.name != "t_user"
        && matches!(column.kind, Kind::Text | Kind::Char)
        && (column.name.ends_with("_by")
            || matches!(
                column.name.as_str(),
                "author" | "actor" | "owner" | "user_id"
            ))
}

/// Reads, on a **MySQL** source bound for PostgreSQL, what the change of engine changes without a row
/// moving. Every MySQL text column compares without regard to case (`utf8mb4_0900_ai_ci`); PostgreSQL
/// compares exactly, and sign-in is "as the column compares it" (`users::find_by_username`) — a decision,
/// not an oversight: folding on PostgreSQL would match two accounts for one name. So the conversion
/// cannot keep the old reading; it names who and what it touches, instead of leaving it to the first
/// refused sign-in.
///
/// Returns the default for any other source: PostgreSQL → MySQL only widens what matches.
pub async fn review_case(source: &Database, catalogue: &Catalogue) -> Result<CaseReview> {
    if source.engine() != Engine::MySql {
        return Ok(CaseReview::default());
    }
    let capitalised_accounts: Vec<String> = on!(source, |pool, engine| {
        sqlx::query_scalar(
        &engine.sql(
            "select username from t_user where binary username <> binary lower(username) order by username"
        )
    )
    .fetch_all(pool)
    .await
    })?;
    let mut recorded = Vec::new();
    for table in &catalogue.tables {
        for column in table.columns.iter().filter(|c| records_a_name(table, c)) {
            // The join is the collation's — what MySQL matched; the filter is the bytes — what PostgreSQL will not.
            let text = format!(
                "select distinct cast(t.`{column}` as char) as recorded, u.username
                   from `{table}` t join t_user u on u.username = t.`{column}`
                  where binary u.username <> binary t.`{column}`
                  order by recorded, u.username",
                column = column.name,
                table = table.name
            );
            let found: Vec<RecordedName> = on!(source, |pool, engine| sqlx::query_as(unchecked(
                engine, &text
            ))
            .fetch_all(pool)
            .await)?;
            recorded.extend(found.into_iter().map(|name| RecordedName {
                place: format!("{}.{}", table.name, column.name),
                ..name
            }));
        }
    }
    Ok(CaseReview {
        capitalised_accounts,
        recorded,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_page_of_large_documents_goes_in_several_statements_and_a_huge_row_alone() {
        let row = |bytes: usize| vec![Value::Int(Some(1)), Value::Bytes(Some(vec![0; bytes]))];
        let mib = 1024 * 1024;
        let page = vec![
            row(3 * mib),
            row(3 * mib),
            row(3 * mib),
            row(20 * mib),
            row(1),
            row(1),
        ];
        let lengths: Vec<usize> = super::statements(&page).iter().map(|s| s.len()).collect();
        assert_eq!(lengths, [2, 1, 1, 2]);
        let small: Vec<Vec<Value>> = (0..25).map(|_| row(1000)).collect();
        assert_eq!(super::statements(&small).len(), 1);
        assert!(super::statements(&[]).is_empty());
        let exact = vec![row(4 * mib), row(4 * mib), row(1)];
        let lengths: Vec<usize> = super::statements(&exact).iter().map(|s| s.len()).collect();
        assert_eq!(lengths, [2, 1]);
        // A page that opens on a row past the bound: never an empty statement before it.
        let first = vec![row(20 * mib), row(1)];
        let lengths: Vec<usize> = super::statements(&first).iter().map(|s| s.len()).collect();
        assert_eq!(lengths, [1, 1]);
    }

    use super::*;

    fn table(name: &str) -> Table {
        Table {
            name: name.to_owned(),
            columns: vec![Column {
                name: "id".to_owned(),
                kind: Kind::Int,
                generated: false,
                identity: true,
                fractional_digits: 6,
            }],
            primary_key: vec!["id".to_owned()],
        }
    }

    fn key(name: &str, table: &str, referenced: &str) -> ForeignKey {
        ForeignKey {
            name: name.to_owned(),
            table: table.to_owned(),
            referenced: referenced.to_owned(),
        }
    }

    fn names(plan: &Plan) -> Vec<&str> {
        plan.order.iter().map(|t| t.name.as_str()).collect()
    }

    #[test]
    fn a_table_comes_after_what_it_references() {
        let catalogue = Catalogue {
            tables: ["a_issue", "b_event", "c_repository"].map(table).to_vec(),
            foreign_keys: vec![
                key("fk1", "b_event", "a_issue"),
                key("fk2", "a_issue", "c_repository"),
            ],
        };
        let plan = plan(&catalogue);
        assert_eq!(names(&plan), ["c_repository", "a_issue", "b_event"]);
        assert!(plan.deferred.is_empty());
    }

    #[test]
    fn a_cycle_is_copied_last_with_its_keys_deferred() {
        let catalogue = Catalogue {
            tables: ["a", "b", "c", "d"].map(table).to_vec(),
            foreign_keys: vec![
                key("ab", "a", "b"),
                key("ba", "b", "a"),
                key("cc", "c", "c"),
                key("da", "d", "a"),
            ],
        };
        let plan = plan(&catalogue);
        // The cycle's keys set aside, `d` still comes after the `a` it references — and its own key
        // stays, checked as every row is written.
        assert_eq!(names(&plan), ["a", "b", "c", "d"]);
        assert_eq!(
            plan.deferred
                .iter()
                .map(|k| k.name.as_str())
                .collect::<Vec<_>>(),
            ["ab", "ba", "cc"]
        );
    }

    #[test]
    fn the_digest_ignores_order_and_sees_every_value() {
        let row =
            |id: i64, text: &str| vec![Value::Int(Some(id)), Value::Text(Some(text.to_owned()))];
        let digest = |rows: &[Row]| {
            let mut copied = Copied::default();
            rows.iter().for_each(|r| copied.add(r));
            copied
        };
        assert_eq!(
            digest(&[row(1, "a"), row(2, "b")]),
            digest(&[row(2, "b"), row(1, "a")])
        );
        assert_ne!(digest(&[row(1, "a")]), digest(&[row(1, "b")]));
        assert_ne!(
            digest(&[vec![Value::Text(None)]]),
            digest(&[vec![Value::Text(Some(String::new()))]]),
            "absent is not empty"
        );
    }

    #[test]
    fn an_instant_is_narrowed_to_what_its_column_keeps() {
        let at = time::macros::datetime!(2026-08-01 10:00:00.123_456 UTC);
        let mut seconds = table("t");
        seconds.columns[0].kind = Kind::Time;
        seconds.columns[0].fractional_digits = 0;
        let mut row = vec![Value::Time(Some(at))];
        fit(&seconds, &mut row);
        assert_eq!(
            row,
            vec![Value::Time(Some(
                time::macros::datetime!(2026-08-01 10:00:00 UTC)
            ))]
        );
        seconds.columns[0].fractional_digits = 6;
        let mut row = vec![Value::Time(Some(at))];
        fit(&seconds, &mut row);
        assert_eq!(
            row,
            vec![Value::Time(Some(at))],
            "microseconds kept where the column keeps them"
        );
    }

    #[test]
    fn each_engines_spelling_is_one_kind() {
        assert_eq!(Kind::of(Engine::MySql, "bit", "bit(1)"), Some(Kind::Bool));
        assert_eq!(
            Kind::of(Engine::MySql, "tinyint", "tinyint(1)"),
            Some(Kind::Bool)
        );
        assert_eq!(
            Kind::of(Engine::Postgres, "boolean", "boolean"),
            Some(Kind::Bool)
        );
        assert_eq!(
            Kind::of(Engine::MySql, "datetime", "datetime(6)"),
            Some(Kind::Time)
        );
        assert_eq!(
            Kind::of(Engine::Postgres, "timestamp with time zone", ""),
            Some(Kind::Time)
        );
        assert_eq!(
            Kind::of(Engine::MySql, "json", "json"),
            None,
            "unknown is refused"
        );
        assert_eq!(Kind::of(Engine::MySql, "bit", "bit(8)"), None);
    }
}
