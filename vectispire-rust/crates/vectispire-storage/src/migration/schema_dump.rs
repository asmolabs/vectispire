//! Writes Rust's baseline from a database Java's migrations built — compiled with `db-tests` only, never
//! into a binary. `tests/database.rs` runs it when `VECTISPIRE_WRITE_BASELINE=1` and, every time, proves
//! the baseline it wrote builds the schema the real Flyway builds (`the_baseline_is_the_schema_java_builds`).
//!
//! **What it reads.** MySQL describes a table exactly with `show create table`; its foreign keys are moved
//! out of it to the end, so that tables may come in any order without switching the session's checks off.
//! PostgreSQL has no such statement: each table is written from its catalogue — the columns' types,
//! defaults, identities, generated expressions and named not-null constraints (PostgreSQL 18 names them,
//! and a renamed column keeps its constraint's old name), then its constraints, indexes and foreign keys.
//! The rows the migrations seeded are written as inserts; a timestamp among them is written as the
//! current one, as the migration's `now()` wrote it.

use crate::script::current_schema;
use crate::{Database, Engine, Result, StorageError, on};
use std::fmt::Write as _;

/// The tables the dump ignores: the migrators' own.
const HISTORIES: [&str; 2] = [crate::java_schema::HISTORY, crate::migrate::HISTORY];

/// The baseline script for the database's engine.
pub async fn baseline(db: &Database) -> Result<String> {
    let version = crate::migrate::BASELINE_JAVA_VERSION;
    let mut out = format!(
        "-- Rust's baseline: the schema Java's migrations build at V{version} on {}, generated from a database\n\
         -- they built (vectispire-storage/src/schema_dump.rs, VECTISPIRE_WRITE_BASELINE=1 in tests/database.rs)\n\
         -- and proven equal to the one the real Flyway builds. Never edited by hand: regenerated.\n\n",
        db.engine().vendor()
    );
    match db.engine() {
        Engine::MySql => mysql(db, &mut out).await?,
        Engine::Postgres => postgres(db, &mut out).await?,
    }
    out.push_str(&seeds(db).await?);
    if db.engine() == Engine::Postgres {
        out.push_str(&identities(db).await?);
    }
    Ok(out)
}

fn fmt_error(error: std::fmt::Error) -> StorageError {
    StorageError::Migration(error.to_string())
}

async fn tables(db: &Database) -> Result<Vec<String>> {
    on!(db, |pool, engine| {
        let sql = match engine {
            Engine::MySql => format!(
                "select cast(table_name as char) from information_schema.tables
                  where table_schema = {} and table_type = 'BASE TABLE' order by table_name",
                current_schema(engine)
            ),
            Engine::Postgres => format!(
                "select cast(table_name as text) from information_schema.tables
                  where table_schema = {} and table_type = 'BASE TABLE' order by table_name",
                current_schema(engine)
            ),
        };
        let names: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await?;
        Ok(names
            .into_iter()
            .filter(|n| !HISTORIES.contains(&n.as_str()))
            .collect())
    })
}

async fn mysql(db: &Database, out: &mut String) -> Result<()> {
    let crate::Pool::MySql(pool) = db.pool() else {
        return Ok(());
    };
    let mut foreign = Vec::new();
    for table in tables(db).await? {
        let (_, create): (String, String) =
            sqlx::query_as(sqlx::AssertSqlSafe(format!("show create table `{table}`")))
                .fetch_one(pool)
                .await?;
        let mut lines: Vec<&str> = create.lines().collect();
        let close = lines.pop().unwrap_or_default();
        let head = if lines.is_empty() {
            ""
        } else {
            lines.remove(0)
        };
        let mut body = Vec::new();
        for line in lines {
            let line = line.trim().trim_end_matches(',');
            if line.starts_with("CONSTRAINT ") && line.contains(" FOREIGN KEY ") {
                foreign.push(format!("alter table `{table}` add {line};"));
            } else {
                body.push(format!("  {line}"));
            }
        }
        // The counter belongs to the database that ran the migrations, not to the schema.
        let close: String = close
            .split(' ')
            .filter(|part| !part.starts_with("AUTO_INCREMENT="))
            .collect::<Vec<_>>()
            .join(" ");
        writeln!(out, "{head}\n{}\n{close};\n", body.join(",\n")).map_err(fmt_error)?;
    }
    for line in foreign {
        writeln!(out, "{line}").map_err(fmt_error)?;
    }
    out.push('\n');
    Ok(())
}

#[derive(sqlx::FromRow)]
struct PgColumn {
    table_name: String,
    column_name: String,
    data_type: String,
    not_null: bool,
    identity: String,
    generated: String,
    default_value: Option<String>,
    not_null_name: Option<String>,
}

#[derive(sqlx::FromRow)]
struct PgConstraint {
    table_name: String,
    name: String,
    kind: String,
    definition: String,
}

#[derive(sqlx::FromRow)]
struct PgSequence {
    name: String,
    table_name: String,
    column_name: String,
    data_type: String,
}

#[derive(sqlx::FromRow)]
struct PgIndex {
    definition: String,
}

async fn postgres(db: &Database, out: &mut String) -> Result<()> {
    let crate::Pool::Postgres(pool) = db.pool() else {
        return Ok(());
    };
    let schema: String = sqlx::query_scalar("select current_schema()::text")
        .fetch_one(pool)
        .await?;
    let tables = tables(db).await?;
    let columns: Vec<PgColumn> = sqlx::query_as(
        "select c.relname::text as table_name, a.attname::text as column_name,
                format_type(a.atttypid, a.atttypmod) as data_type, a.attnotnull as not_null,
                a.attidentity::text as identity, a.attgenerated::text as generated,
                pg_get_expr(d.adbin, d.adrelid) as default_value,
                (select con.conname::text from pg_constraint con
                  where con.conrelid = c.oid and con.contype::text = 'n' and con.conkey = array[a.attnum]) as not_null_name
           from pg_attribute a
           join pg_class c on c.oid = a.attrelid
           left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
          where c.relnamespace = current_schema()::regnamespace and c.relkind = 'r'
            and a.attnum > 0 and not a.attisdropped
          order by c.relname, a.attnum",
    )
    .fetch_all(pool)
    .await?;
    let constraints: Vec<PgConstraint> = sqlx::query_as(
        "select t.relname::text as table_name, con.conname::text as name, con.contype::text as kind,
                pg_get_constraintdef(con.oid) as definition
           from pg_constraint con join pg_class t on t.oid = con.conrelid
          where con.connamespace = current_schema()::regnamespace and con.contype in ('p', 'u', 'c', 'f')
          order by t.relname, position(con.contype::text in 'pucf'), con.conname",
    )
    .fetch_all(pool)
    .await?;
    // A `bigserial`'s sequence (Java's V8): created before its table, owned by its column after.
    let sequences: Vec<PgSequence> = sqlx::query_as(
        "select s.relname::text as name, t.relname::text as table_name, a.attname::text as column_name,
                format_type(q.seqtypid, null) as data_type
           from pg_class s
           join pg_sequence q on q.seqrelid = s.oid
           join pg_depend d on d.objid = s.oid and d.classid = 'pg_class'::regclass
            and d.refclassid = 'pg_class'::regclass and d.deptype = 'a'
           join pg_class t on t.oid = d.refobjid
           join pg_attribute a on a.attrelid = t.oid and a.attnum = d.refobjsubid
          where s.relkind = 'S' and s.relnamespace = current_schema()::regnamespace
          order by s.relname",
    )
    .fetch_all(pool)
    .await?;
    let indexes: Vec<PgIndex> = sqlx::query_as(
        "select i.indexdef as definition from pg_indexes i
          where i.schemaname = current_schema()
            and not exists (select 1 from pg_constraint con
                             where con.connamespace = current_schema()::regnamespace
                               and con.conname = i.indexname and con.contype in ('p', 'u', 'x'))
          order by i.tablename, i.indexname",
    )
    .fetch_all(pool)
    .await?;

    for table in &tables {
        for sequence in sequences.iter().filter(|s| &s.table_name == table) {
            writeln!(
                out,
                "create sequence \"{}\" as {};",
                sequence.name, sequence.data_type
            )
            .map_err(fmt_error)?;
        }
        let mut lines = Vec::new();
        for column in columns.iter().filter(|c| &c.table_name == table) {
            let mut line = format!("    \"{}\" {}", column.column_name, column.data_type);
            match (column.identity.as_str(), column.generated.as_str()) {
                ("a", _) => line.push_str(" generated always as identity"),
                ("d", _) => line.push_str(" generated by default as identity"),
                (_, "s") => {
                    let expression = column.default_value.as_deref().unwrap_or_default();
                    let _ = write!(line, " generated always as ({expression}) stored");
                }
                _ => {
                    if let Some(default) = &column.default_value {
                        let _ = write!(line, " default {default}");
                    }
                }
            }
            if column.not_null {
                match &column.not_null_name {
                    Some(name) => {
                        let _ = write!(line, " constraint \"{name}\" not null");
                    }
                    None => line.push_str(" not null"),
                }
            }
            lines.push(line);
        }
        writeln!(out, "create table \"{table}\" (\n{}\n);", lines.join(",\n"))
            .map_err(fmt_error)?;
        for sequence in sequences.iter().filter(|s| &s.table_name == table) {
            writeln!(
                out,
                "alter sequence \"{}\" owned by \"{table}\".\"{}\";",
                sequence.name, sequence.column_name
            )
            .map_err(fmt_error)?;
        }
        for constraint in constraints
            .iter()
            .filter(|c| &c.table_name == table && c.kind != "f")
        {
            writeln!(
                out,
                "alter table \"{table}\" add constraint \"{}\" {};",
                constraint.name, constraint.definition
            )
            .map_err(fmt_error)?;
        }
        out.push('\n');
    }
    let qualified = format!(" ON {schema}.");
    for index in &indexes {
        if tables
            .iter()
            .any(|t| index.definition.contains(&format!("{qualified}{t} ")))
        {
            writeln!(out, "{};", index.definition.replacen(&qualified, " ON ", 1))
                .map_err(fmt_error)?;
        }
    }
    out.push('\n');
    for constraint in constraints.iter().filter(|c| c.kind == "f") {
        writeln!(
            out,
            "alter table \"{}\" add constraint \"{}\" {};",
            constraint.table_name, constraint.name, constraint.definition
        )
        .map_err(fmt_error)?;
    }
    out.push('\n');
    Ok(())
}

#[derive(sqlx::FromRow)]
struct LiteralColumn {
    column_name: String,
    data_type: String,
}

/// The rows every table holds, as inserts — a timestamp written as the current one. Also what
/// `tests/database.rs` compares between the baseline and Flyway's database.
pub async fn seeds(db: &Database) -> Result<String> {
    let mut out = String::new();
    let engine = db.engine();
    for table in tables(db).await? {
        let columns: Vec<LiteralColumn> = on!(db, |pool, engine| {
            let sql = match engine {
                Engine::MySql => "select cast(column_name as char) as column_name, cast(column_type as char) as data_type
                       from information_schema.columns
                      where table_schema = database() and table_name = ? and coalesce(generation_expression, '') = ''
                      order by ordinal_position",
                Engine::Postgres => "select column_name::text as column_name, data_type::text as data_type
                       from information_schema.columns
                      where table_schema = current_schema() and table_name = $1 and is_generated = 'NEVER'
                      order by ordinal_position",
            };
            sqlx::query_as(sql).bind(&table).fetch_all(pool).await?
        });
        let literal = |c: &LiteralColumn| -> String {
            let q = match engine {
                Engine::MySql => format!("`{}`", c.column_name),
                Engine::Postgres => format!("\"{}\"", c.column_name),
            };
            match (engine, c.data_type.as_str()) {
                (Engine::MySql, "bit(1)") => {
                    format!("if({q} is null, 'NULL', if({q} <> 0, 'b''1''', 'b''0'''))")
                }
                (Engine::MySql, t) if t.starts_with("datetime") || t.starts_with("timestamp") => {
                    format!("if({q} is null, 'NULL', 'current_timestamp(6)')")
                }
                (Engine::MySql, t) if t.contains("blob") || t.contains("binary") => {
                    format!("if({q} is null, 'NULL', concat('0x', hex({q})))")
                }
                (Engine::MySql, _) => format!("quote({q})"),
                (Engine::Postgres, "boolean") => {
                    format!(
                        "case when {q} is null then 'NULL' when {q} then 'true' else 'false' end"
                    )
                }
                (Engine::Postgres, t) if t.starts_with("timestamp") => {
                    format!("case when {q} is null then 'NULL' else 'current_timestamp' end")
                }
                (Engine::Postgres, _) => format!("quote_nullable({q}::text)"),
            }
        };
        let names: Vec<String> = columns
            .iter()
            .map(|c| match engine {
                Engine::MySql => format!("`{}`", c.column_name),
                Engine::Postgres => format!("\"{}\"", c.column_name),
            })
            .collect();
        let parts: Vec<String> = columns.iter().map(literal).collect();
        let (row, order, quoted_table) = match engine {
            Engine::MySql => (
                format!("cast(concat_ws(', ', {}) as char)", parts.join(", ")),
                "1",
                format!("`{table}`"),
            ),
            Engine::Postgres => (
                format!("concat_ws(', ', {})", parts.join(", ")),
                "1",
                format!("\"{table}\""),
            ),
        };
        let sql = format!("select {row} from {quoted_table} order by {order}");
        let rows: Vec<String> = on!(db, |pool, _engine| sqlx::query_scalar(sqlx::AssertSqlSafe(
            sql
        ))
        .fetch_all(pool)
        .await?);
        if rows.is_empty() {
            continue;
        }
        let identity = engine == Engine::Postgres && has_identity(db, &table).await?;
        writeln!(
            out,
            "insert into {quoted_table} ({}){} values\n    ({});",
            names.join(", "),
            if identity {
                " overriding system value"
            } else {
                ""
            },
            rows.join("),\n    (")
        )
        .map_err(fmt_error)?;
    }
    Ok(out)
}

async fn has_identity(db: &Database, table: &str) -> Result<bool> {
    let count: i64 = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(
        "select count(*) from information_schema.columns where table_schema = current_schema() and table_name = ? and is_identity = 'YES'"
    ))
    .bind(table)
    .fetch_one(pool)
    .await?
    });
    Ok(count > 0)
}

#[derive(sqlx::FromRow)]
struct Sequence {
    table_name: String,
    column_name: String,
    last_value: Option<i64>,
}

/// PostgreSQL: each identity sequence a seeded row moved, set where the migrations left it.
async fn identities(db: &Database) -> Result<String> {
    let crate::Pool::Postgres(pool) = db.pool() else {
        return Ok(String::new());
    };
    let sequences: Vec<Sequence> = sqlx::query_as(
        "select c.table_name::text as table_name, c.column_name::text as column_name, s.last_value
           from information_schema.columns c
           join pg_sequences s on s.schemaname = current_schema()
            and s.sequencename = substring(pg_get_serial_sequence(quote_ident(c.table_name), c.column_name) from '[^.]+$')
          where c.table_schema = current_schema() and c.is_identity = 'YES' and s.last_value is not null
          order by c.table_name",
    )
    .fetch_all(pool)
    .await?;
    let mut out = String::new();
    for sequence in sequences {
        if let Some(last) = sequence.last_value {
            writeln!(
                out,
                "select setval(pg_get_serial_sequence('\"{}\"', '{}'), {last});",
                sequence.table_name, sequence.column_name
            )
            .map_err(fmt_error)?;
        }
    }
    Ok(out)
}
