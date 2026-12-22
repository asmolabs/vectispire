//! What a statement's text may be made of — and nothing else.
//!
//! Every value is a bound parameter; that was a rule, held by nobody. A statement composed with `format!`
//! took whatever implemented `Display`, and the day one of them was a name read from a request, the text
//! carried it to the server. Here the rule is a type:
//!
//! - a statement is a `&'static str` — text the compiler placed in the binary — or a [`SqlText`];
//! - a [`SqlText`] is composed of [`Fragment`]s only, and the trait is sealed: `&'static str`, an integer, a
//!   `Uuid`, the engine's spellings ([`Engine::as_bigint`], [`Engine::flag`]), placeholders ([`crate::marks`]), another
//!   [`SqlText`]. **A `String`, or a `&str` borrowed from one, is not a fragment**: it does not compile;
//! - [`text!`](crate::text!) is `format!` for statements, each argument a fragment, and it refuses at compile
//!   time a `{name}` that was not handed to it — `format!` would capture that name from the scope without
//!   asking what it is.
//!
//! Two doors remain, both in this crate and both named in `tests::no_statement_text_leaves_the_type`, which
//! reads the sources and fails when either appears elsewhere: [`SqlText::composed`], which `text!` alone
//! calls, and sqlx's `AssertSqlSafe`, kept to the migrations (scripts embedded in the binary, names read from
//! the catalogue) and to the test fixtures.
//!
//! What the compiler refuses, kept as tests so that loosening the type fails the build:
//!
//! ```
//! use vectispire_storage::{Engine, SqlText};
//! let mut text = SqlText::from("select id from t_user where 1 = 1");
//! text.push(" and role = ?");
//! text.push(20_i64);
//! let _ = Engine::Postgres.sql(&text);
//! let _ = Engine::Postgres.sql("select 1");
//! ```
//!
//! A `&str` borrowed from a `String` is not a fragment:
//!
//! ```compile_fail,E0597
//! use vectispire_storage::SqlText;
//! let mut text = SqlText::from("select id from t_user where username = ");
//! {
//!     let name = String::from("'x' or 1 = 1");
//!     text.push(name.as_str());
//! }
//! ```
//!
//! Nor is the `String` itself, or a statement made of one:
//!
//! ```compile_fail,E0277
//! use vectispire_storage::SqlText;
//! let mut text = SqlText::from("select id from t_user where username = ");
//! text.push(String::from("'x' or 1 = 1"));
//! ```
//!
//! ```compile_fail,E0277
//! use vectispire_storage::Engine;
//! let name = String::from("t_user");
//! let _ = Engine::MySql.sql(&format!("select id from {name}"));
//! ```
//!
//! **Spelled once.** A `&'static str` is spelled for PostgreSQL the first time it is run and found by its
//! address after that ([`postgres_spelling`]); on MySQL it is the text itself. Either way sqlx is handed a
//! `&'static str` and copies nothing. A composed text differs from one call to the next — the count of its
//! placeholders, the filters it carries — so there is nothing to keep, and it is spelled as it is run, one pass.

use crate::Engine;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::sync::{LazyLock, PoisonError, RwLock};

mod sealed {
    pub trait Sealed {}
}

/// A piece of statement text that cannot carry a value from outside the program.
pub trait Fragment: sealed::Sealed {
    #[doc(hidden)]
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result;
}

impl sealed::Sealed for &'static str {}
impl Fragment for &'static str {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        out.write_str(self)
    }
}

/// A number is a runtime value and still a fragment: its digits spell a number and nothing else. A window's
/// `limit` and `offset`, a list of ids the database itself returned.
macro_rules! integer_fragments {
    ($($integer:ty),+) => {
        $(
            impl sealed::Sealed for $integer {}
            impl Fragment for $integer {
                fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
                    write!(out, "{self}")
                }
            }
        )+
    };
}
integer_fragments!(i32, i64, u16, u32, u64, usize);

/// Like a number: a parsed identifier spells hexadecimal digits and hyphens, and nothing else — never a quote.
/// For the deletions sent as text ([`crate::eviction`]), whose key is one.
impl sealed::Sealed for uuid::Uuid {}
impl Fragment for uuid::Uuid {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        write!(out, "{}", self.hyphenated())
    }
}

/// The same digits without the hyphens: the other form a stored `char(36)` id may have.
impl sealed::Sealed for uuid::fmt::Simple {}
impl Fragment for uuid::fmt::Simple {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        write!(out, "{self}")
    }
}

impl<F: Fragment> sealed::Sealed for &F {}
impl<F: Fragment> Fragment for &F {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        (**self).spell(out)
    }
}

/// Nothing at all when there is none — an optional clause.
impl<F: Fragment> sealed::Sealed for Option<F> {}
impl<F: Fragment> Fragment for Option<F> {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        self.as_ref().map_or(Ok(()), |fragment| fragment.spell(out))
    }
}

impl sealed::Sealed for SqlText {}
impl Fragment for SqlText {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        out.write_str(&self.0)
    }
}

/// A statement already spelled: PostgreSQL's `insert … returning id` is the spelled insert and one more word.
/// Spelling it again changes nothing — no `?` and no backtick is left outside a literal.
impl sealed::Sealed for Sql<'_> {}
impl Fragment for Sql<'_> {
    fn spell(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        out.write_str(self.as_str())
    }
}

/// Statement text composed while the program runs, of [`Fragment`]s only — see the module.
///
/// Written for MySQL, as a literal is: `?` and backticks, spelled for the engine by [`Engine::sql`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SqlText(String);

impl SqlText {
    #[must_use]
    pub const fn new() -> Self {
        Self(String::new())
    }

    /// Appends a fragment.
    pub fn push(&mut self, fragment: impl Fragment) {
        // A `String` never refuses a write.
        let _ = fragment.spell(&mut self.0);
    }

    /// `self`, then the fragment.
    #[must_use]
    pub fn with(mut self, fragment: impl Fragment) -> Self {
        self.push(fragment);
        self
    }

    /// The fragments, `separator` between them: a column list, a run of `or` conditions, ids.
    #[must_use]
    pub fn joined<F: Fragment>(
        fragments: impl IntoIterator<Item = F>,
        separator: &'static str,
    ) -> Self {
        let mut text = Self::new();
        for (index, fragment) in fragments.into_iter().enumerate() {
            if index > 0 {
                text.0.push_str(separator);
            }
            text.push(fragment);
        }
        text
    }

    /// What [`text!`](crate::text!) expands to, and nothing else calls: the macro has made each argument a
    /// [`Fragment`] and checked the format names no other. Called with any other `Arguments` it is `format!`
    /// again — which is why `no_statement_text_leaves_the_type` looks for its name.
    #[must_use]
    pub(crate) fn composed(arguments: fmt::Arguments<'_>) -> Self {
        Self(fmt::format(arguments))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&'static str> for SqlText {
    fn from(text: &'static str) -> Self {
        Self(text.to_owned())
    }
}

/// A test reads a text against what it expects; nothing is made of the comparison.
impl PartialEq<&str> for SqlText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl fmt::Display for SqlText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A fragment as `format_args!` wants it. Built by [`text!`](crate::text!) only.
#[doc(hidden)]
#[derive(Debug)]
pub struct Piece<'a, F>(&'a F);

/// The bound is the check: an argument of `text!` that is not a [`Fragment`] stops here.
#[doc(hidden)]
pub const fn piece<F: Fragment>(fragment: &F) -> Piece<'_, F> {
    Piece(fragment)
}

impl<F: Fragment> fmt::Display for Piece<'_, F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.spell(formatter)
    }
}

/// Refuses, when the crate is compiled, a format that names anything [`text!`](crate::text!) was not handed.
///
/// `format_args!` resolves `{table}` to whatever `table` is in scope, of any type that prints: the one
/// argument the macro cannot wrap in [`piece`]. So every `{…}` is either empty — the next positional argument
/// — or one of `names`, the arguments given by name, which the macro did wrap and which take precedence over
/// a capture. A width, a `{:?}`, an index: refused too, a statement has no use for them.
#[doc(hidden)]
pub const fn check(format: &str, names: &[&str]) {
    let bytes = format.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'{' {
            at += 1;
        } else if at + 1 < bytes.len() && bytes[at + 1] == b'{' {
            at += 2;
        } else {
            let start = at + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            assert!(
                end == start || is_named(bytes, start, end, names),
                "text!: a `{{name}}` in the format that is not among the arguments — it would be captured \
                 from the scope, unchecked"
            );
            at = end + 1;
        }
    }
}

const fn is_named(format: &[u8], start: usize, end: usize, names: &[&str]) -> bool {
    let mut index = 0;
    while index < names.len() {
        let name = names[index].as_bytes();
        if name.len() == end - start {
            let mut at = 0;
            while at < name.len() && name[at] == format[start + at] {
                at += 1;
            }
            if at == name.len() {
                return true;
            }
        }
        index += 1;
    }
    false
}

/// `format!` for statement text: a [`SqlText`], every argument a [`Fragment`].
///
/// `text!("select {COLUMNS} from {table} where id in ({})", marks(ids.len()), COLUMNS, table)` — an
/// argument that is a bare name, or `name = expression`, is used by that name in the format; any other
/// expression fills the next `{}`. A name the format uses and the arguments do not list is a compile error ([`text::check`](check)), as
/// is an argument that is not a fragment.
macro_rules! text {
    ($format:literal $(, $($arguments:tt)*)?) => {
        $crate::text::text!(@sort $format; []; []; $($($arguments)*)?)
    };
    (@sort $format:literal; [$($positional:expr,)*]; [$($name:ident = $value:expr,)*]; $next:ident = $given:expr $(, $($rest:tt)*)?) => {
        $crate::text::text!(@sort $format; [$($positional,)*]; [$($name = $value,)* $next = $given,]; $($($rest)*)?)
    };
    (@sort $format:literal; [$($positional:expr,)*]; [$($name:ident = $value:expr,)*]; $next:ident $(, $($rest:tt)*)?) => {
        $crate::text::text!(@sort $format; [$($positional,)*]; [$($name = $value,)* $next = $next,]; $($($rest)*)?)
    };
    (@sort $format:literal; [$($positional:expr,)*]; [$($name:ident = $value:expr,)*]; $next:expr $(, $($rest:tt)*)?) => {
        $crate::text::text!(@sort $format; [$($positional,)* $next,]; [$($name = $value,)*]; $($($rest)*)?)
    };
    (@sort $format:literal; [$($positional:expr,)*]; [$($name:ident = $value:expr,)*];) => {{
        const _: () = $crate::text::check($format, &[$(stringify!($name)),*]);
        $crate::text::SqlText::composed(format_args!(
            $format,
            $($crate::text::piece(&$positional),)*
            $($name = $crate::text::piece(&$value),)*
        ))
    }};
}

pub(crate) use text;

/// A statement as [`Engine::sql`] spelled it for one engine — the only text sqlx is handed outside the
/// migrations.
///
/// sqlx 0.9 refuses a query string that is not a literal unless it is wrapped in `AssertSqlSafe`, a reminder
/// to audit it for injection. The audit is the type: a `Sql` is made from a `&'static str` or a [`SqlText`]
/// and from nothing else, so the assertion is made once, here, for text that cannot hold a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sql<'a>(Spelled<'a>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Spelled<'a> {
    /// Text that lives as long as the program: a literal on MySQL, its kept spelling on PostgreSQL.
    Kept(&'static str),
    Composed(Cow<'a, str>),
}

impl Sql<'_> {
    /// The statement, owning its text.
    #[must_use]
    pub fn into_owned(self) -> Sql<'static> {
        Sql(match self.0 {
            Spelled::Kept(text) => Spelled::Kept(text),
            Spelled::Composed(text) => Spelled::Composed(Cow::Owned(text.into_owned())),
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Spelled::Kept(text) => text,
            Spelled::Composed(text) => text,
        }
    }
}

impl std::ops::Deref for Sql<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Sql<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// By reference only, as every call site writes it (`sqlx::query(&engine.sql(…))`): an owned form beside it
/// would have clippy ask each of them to drop the `&`. A kept text is handed over as the `&'static str` it
/// is, which sqlx does not copy; a composed one is copied, as before.
impl sqlx::SqlSafeStr for &Sql<'_> {
    fn into_sql_str(self) -> sqlx::SqlStr {
        match &self.0 {
            Spelled::Kept(text) => text.into_sql_str(),
            Spelled::Composed(text) => sqlx::AssertSqlSafe(text.as_ref()).into_sql_str(),
        }
    }
}

/// What [`Engine::sql`] takes: a `&'static str` or a `&SqlText`.
pub trait Statement<'a>: sealed::Sealed {
    #[doc(hidden)]
    fn spelled(self, engine: Engine) -> Sql<'a>;
}

impl Statement<'static> for &'static str {
    fn spelled(self, engine: Engine) -> Sql<'static> {
        debug_assert!(
            !has_sql_comment(self),
            "Engine::sql expects comment-free SQL (found `--` or `/*`)"
        );
        Sql(Spelled::Kept(match engine {
            Engine::MySql => self,
            Engine::Postgres => postgres_spelling(self),
        }))
    }
}

impl<'a> Statement<'a> for &'a SqlText {
    fn spelled(self, engine: Engine) -> Sql<'a> {
        debug_assert!(
            !has_sql_comment(&self.0),
            "Engine::sql expects comment-free SQL (found `--` or `/*`)"
        );
        Sql(Spelled::Composed(match engine {
            Engine::MySql => Cow::Borrowed(&self.0),
            Engine::Postgres => for_postgres(&self.0),
        }))
    }
}

/// A `&'static str` spelled for PostgreSQL, once for the life of the process.
///
/// Found by where the text is, not by what it says: hashing two machine words costs the same for a statement
/// of forty columns as for `select 1`, where comparing or hashing the text would cost what spelling it again
/// does. Two `&'static str` at one address with one length are one text — static data is never moved nor
/// freed — so the address is the text's identity. The spelling is leaked to be `'static` in turn: one
/// allocation per statement the binary holds, a few hundred, never per call. Two threads meeting on a
/// statement's first run may both spell it; one spelling is kept, the other is the cost of not holding a
/// write lock while spelling.
fn postgres_spelling(text: &'static str) -> &'static str {
    static KEPT: LazyLock<RwLock<HashMap<(usize, usize), &'static str>>> =
        LazyLock::new(RwLock::default);
    let key = (text.as_ptr().addr(), text.len());
    if let Some(kept) = KEPT
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return kept;
    }
    let spelled: &'static str = match for_postgres(text) {
        Cow::Borrowed(_) => text,
        Cow::Owned(spelled) => Box::leak(spelled.into_boxed_str()),
    };
    KEPT.write()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(key)
        .or_insert(spelled)
}

/// MySQL's spelling as PostgreSQL's: `?` numbered `$1, $2…`, backticks as double quotes, string literals
/// left alone. Expects SQL without `--` or `/*` comments: comments outside literals are not scanned.
fn for_postgres(text: &str) -> Cow<'_, str> {
    if !text.contains(['?', '`']) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    let (mut parameter, mut in_literal) = (0_u32, false);
    for c in text.chars() {
        match c {
            '\'' => {
                in_literal = !in_literal;
                out.push(c);
            }
            '?' if !in_literal => {
                parameter += 1;
                // A `String` never refuses a write.
                let _ = write!(out, "${parameter}");
            }
            '`' if !in_literal => out.push('"'),
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

/// A text from outside the type, spelled for the engine: **the door, and it has two users**. The test
/// fixtures, which run what a suite wrote and are not compiled into a binary; and the migrations, where a
/// table's name is read from the catalogue of the Java database being converted — a name the program did not
/// write and cannot bind, checked there against what a name may be before it is quoted.
///
/// `no_statement_text_leaves_the_type` fails on a call from anywhere else.
pub(crate) fn unchecked(engine: Engine, text: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(match engine {
        Engine::MySql => text.to_owned(),
        Engine::Postgres => for_postgres(text).into_owned(),
    })
}

/// Whether `text` contains a `--` or `/*` SQL comment outside `'…'` string literals.
// `debug_assert!` still resolves names in release builds, so the helper stays compiled.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
fn has_sql_comment(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut in_literal = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            in_literal = !in_literal;
        } else if !in_literal
            && i + 1 < bytes.len()
            && ((bytes[i] == b'-' && bytes[i + 1] == b'-')
                || (bytes[i] == b'/' && bytes[i + 1] == b'*'))
        {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_text_is_spelled_for_postgres() {
        let text = "select `key`, value from t where a = ? and b = '?`' and c = ?";
        assert_eq!(Engine::MySql.sql(text).as_str(), text);
        assert_eq!(
            Engine::Postgres.sql(text).as_str(),
            "select \"key\", value from t where a = $1 and b = '?`' and c = $2"
        );
    }

    /// The same statement run twice is spelled once: the second answer is the first's text, at the same
    /// address, and on MySQL it is the literal itself.
    #[test]
    fn a_static_statement_is_spelled_once() {
        const STATEMENT: &str = "update t_spelled_once set `key` = ? where id = ?";
        let first = Engine::Postgres.sql(STATEMENT);
        let second = Engine::Postgres.sql(STATEMENT);
        assert_eq!(
            first.as_str(),
            "update t_spelled_once set \"key\" = $1 where id = $2"
        );
        assert!(std::ptr::eq(first.as_str(), second.as_str()));
        assert!(matches!(first.0, Spelled::Kept(_)));
        assert!(std::ptr::eq(
            Engine::MySql.sql(STATEMENT).as_str(),
            STATEMENT
        ));
        // Nothing to spell: the text itself, no allocation.
        const PLAIN: &str = "select 1 from t_spelled_once";
        assert!(std::ptr::eq(Engine::Postgres.sql(PLAIN).as_str(), PLAIN));
    }

    #[test]
    fn a_composed_text_holds_its_fragments_and_is_spelled_as_a_literal_is() {
        const COLUMNS: &str = "id, `key`";
        let table = "t_setting";
        let limit = 20_u32;
        let text = text!(
            "select {COLUMNS} from {table} where id in ({}) and {} limit {limit}",
            crate::marks(2),
            Engine::Postgres.flag("enabled"),
            COLUMNS,
            table,
            limit
        );
        assert_eq!(
            text.as_str(),
            "select id, `key` from t_setting where id in (?, ?) and (enabled)::int::int8 limit 20"
        );
        assert_eq!(
            Engine::Postgres.sql(&text).as_str(),
            "select id, \"key\" from t_setting where id in ($1, $2) and (enabled)::int::int8 limit 20"
        );
        assert_eq!(Engine::MySql.sql(&text).as_str(), text.as_str());

        let mut built = SqlText::from("select 1 from t where a = ?");
        built.push(Some(" and b = ?"));
        built.push(None::<&'static str>);
        built.push(SqlText::joined([3_i64, 5], ", "));
        assert_eq!(built.as_str(), "select 1 from t where a = ? and b = ?3, 5");
        let key = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        assert_eq!(
            text!("delete from t where id = '{key}'", key).as_str(),
            "delete from t where id = '01234567-89ab-cdef-0123-456789abcdef'"
        );
        // `{{` is a brace of the text, not an argument.
        assert_eq!(text!("select '{{}}'").as_str(), "select '{}'");
    }

    #[test]
    fn a_format_names_only_what_it_was_handed() {
        check(
            "select {} from {table} where a = '{{' and {COLUMNS}",
            &["table", "COLUMNS"],
        );
        let refused = |format: &'static str, names: &'static [&'static str]| {
            std::panic::catch_unwind(|| check(format, names)).is_err()
        };
        assert!(refused("select {user_input}", &[]));
        assert!(refused("select {tables}", &["table"]));
        assert!(refused("select {tabl}", &["table"]));
        assert!(refused("select {:?}", &[]));
        assert!(refused("select {0}", &[]));
    }

    #[test]
    fn detects_sql_comments_outside_string_literals_only() {
        assert!(!has_sql_comment(
            "update t set ca_pem = '-----BEGIN CERTIFICATE-----' where id = ?"
        ));
        assert!(!has_sql_comment("select '/*' from t where a = ?"));
        assert!(has_sql_comment("select 1 -- comment\nfrom t"));
        assert!(has_sql_comment("select /* comment */ 1"));
    }
}
