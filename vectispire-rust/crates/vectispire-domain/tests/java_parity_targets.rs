//! The targets' administration against values the JVM computed — never against a re-reading of the formula.
//!
//! - The cron grammar: `parity/Cron.java`, Spring Framework 7.0.10's `CronExpression` behind vectispire-core's
//!   `CronExpressions.isValid` and `validatedCron`. Migrated `scan_cron` values must stay readable, and an
//!   expression accepted here must be one the scheduler reads.
//! - The duplicate guard: `parity/Targets.java`, vectispire-common's `RepositoryIdentity.of` and `guard`. The
//!   migration carries Java's guards, and the guard of a new filing is compared with them.

use vectispire_domain::target_admin::{RepositoryIdentity, validated_cron};

#[derive(Debug, PartialEq, Eq)]
enum Form {
    Kept(&'static str),
    Cleared,
    Refused,
}
use Form::{Cleared, Kept, Refused};

/// From `java -cp spring-context-7.0.10.jar:spring-core-7.0.10.jar parity/Cron.java`.
const CRON: &[(&str, Form)] = &[
    ("0 2 * * *", Kept("0 2 * * *")),
    ("0 */6 * * *", Kept("0 */6 * * *")),
    ("0 0 3 * * *", Kept("0 0 3 * * *")),
    ("*/5 * * * *", Kept("*/5 * * * *")),
    ("  0 2 * * *  ", Kept("0 2 * * *")),
    ("0  2 * * *", Kept("0  2 * * *")),
    ("0\u{9}2 * * *", Refused),
    ("0 2\u{9}*\u{9}*\u{9}*", Refused),
    ("0\u{9}2\u{9}*\u{9}*\u{9}*", Refused),
    ("0 2 * * *\u{a}", Kept("0 2 * * *")),
    ("\u{a}0 2 * * *", Kept("0 2 * * *")),
    ("0 2 * * * *", Kept("0 2 * * * *")),
    ("0 0 2 * * * *", Refused),
    ("0 2 * *", Refused),
    ("0", Refused),
    ("*", Refused),
    ("* * * * *", Kept("* * * * *")),
    ("* * * * * *", Kept("* * * * * *")),
    ("", Cleared),
    (" ", Cleared),
    ("\u{9}", Cleared),
    ("\u{2003}", Refused),
    ("\u{a0}", Refused),
    ("0 2 * * *\u{a0}", Refused),
    ("\u{a0}0 2 * * *", Refused),
    ("0\u{a0}2 * * *", Refused),
    ("0 2 * * *\u{1c}", Kept("0 2 * * *")),
    ("0 2 * * *\u{b}", Kept("0 2 * * *")),
    ("0\u{b}2 * * *", Refused),
    ("\u{c}0 2 * * *", Kept("0 2 * * *")),
    ("@daily", Kept("@daily")),
    ("@DAILY", Kept("@DAILY")),
    (" @daily ", Kept("@daily")),
    ("@hourly", Kept("@hourly")),
    ("@weekly", Kept("@weekly")),
    ("@monthly", Kept("@monthly")),
    ("@yearly", Kept("@yearly")),
    ("@annually", Kept("@annually")),
    ("@midnight", Kept("@midnight")),
    ("@reboot", Refused),
    ("@every", Refused),
    ("@daily *", Refused),
    ("@ daily", Refused),
    ("0-59 * * * *", Kept("0-59 * * * *")),
    ("0-60 * * * *", Refused),
    ("5-3 * * * *", Refused),
    ("3-3 * * * *", Kept("3-3 * * * *")),
    ("*/0 * * * *", Refused),
    ("*/1 * * * *", Kept("*/1 * * * *")),
    ("*/60 * * * *", Kept("*/60 * * * *")),
    ("*/-1 * * * *", Refused),
    ("*/+5 * * * *", Kept("*/+5 * * * *")),
    ("+5 * * * *", Kept("+5 * * * *")),
    ("-5 * * * *", Refused),
    ("5- * * * *", Refused),
    ("-5-10 * * * *", Refused),
    ("1--5 * * * *", Refused),
    ("1,2,3 * * * *", Kept("1,2,3 * * * *")),
    ("1,,2 * * * *", Refused),
    ("1, * * * *", Refused),
    (",1 * * * *", Refused),
    ("1-5/2 * * * *", Kept("1-5/2 * * * *")),
    ("5/10 * * * *", Kept("5/10 * * * *")),
    ("*/5/2 * * * *", Refused),
    ("*-5 * * * *", Refused),
    ("1-5-7 * * * *", Refused),
    ("0 0-23 * * *", Kept("0 0-23 * * *")),
    ("0 24 * * *", Refused),
    ("0 0 0 * *", Refused),
    ("0 0 1-31 * *", Kept("0 0 1-31 * *")),
    ("0 0 32 * *", Refused),
    ("0 0 * 0 *", Refused),
    ("0 0 * 1-12 *", Kept("0 0 * 1-12 *")),
    ("0 0 * 13 *", Refused),
    ("00 02 * * *", Kept("00 02 * * *")),
    ("007 * * * *", Kept("007 * * * *")),
    ("2147483648 * * * *", Refused),
    ("*/2147483647 * * * *", Kept("*/2147483647 * * * *")),
    ("*/2147483648 * * * *", Refused),
    ("0 0 ? * *", Kept("0 0 ? * *")),
    ("0 0 * * ?", Kept("0 0 * * ?")),
    ("0 0 ? * ?", Kept("0 0 ? * ?")),
    ("? 0 * * *", Refused),
    ("0 0 * ? *", Refused),
    ("0 0 ?,1 * *", Refused),
    ("0 0 * JAN *", Kept("0 0 * JAN *")),
    ("0 0 * jan *", Kept("0 0 * jan *")),
    ("0 0 * Jan-Mar *", Kept("0 0 * Jan-Mar *")),
    ("0 0 * JANUARY *", Refused),
    ("0 0 * JAN,FEB *", Kept("0 0 * JAN,FEB *")),
    ("0 0 * * MON", Kept("0 0 * * MON")),
    ("0 0 * * mon-fri", Kept("0 0 * * mon-fri")),
    ("0 0 * * SUN", Kept("0 0 * * SUN")),
    ("0 0 * * sun", Kept("0 0 * * sun")),
    ("0 0 * * MONDAY", Refused),
    ("0 0 * * MON-SUN", Kept("0 0 * * MON-SUN")),
    ("0 0 * * SUN-MON", Kept("0 0 * * SUN-MON")),
    ("0 0 * * 0", Kept("0 0 * * 0")),
    ("0 0 * * 7", Kept("0 0 * * 7")),
    ("0 0 * * 8", Refused),
    ("0 0 * * 0-6", Kept("0 0 * * 0-6")),
    ("0 0 * * 7-1", Kept("0 0 * * 7-1")),
    ("0 0 * * 1-0", Refused),
    ("0 0 * * 0-0", Kept("0 0 * * 0-0")),
    ("0 0 * * 7-7", Kept("0 0 * * 7-7")),
    ("0 0 * * 6-7", Kept("0 0 * * 6-7")),
    ("0 0 * * */2", Kept("0 0 * * */2")),
    ("0 0 * * 7/2", Kept("0 0 * * 7/2")),
    ("0 0 * * 0/2", Kept("0 0 * * 0/2")),
    ("0 0 * * \u{17f}un", Kept("0 0 * * \u{17f}un")),
    ("0 0 * \u{17f}ep *", Kept("0 0 * \u{17f}ep *")),
    ("0 0 * \u{131}an *", Refused),
    ("0 0 * * \u{fb00}", Refused),
    ("0 0 * * mon,tue", Kept("0 0 * * mon,tue")),
    ("0 0 * DEC-JAN *", Refused),
    ("0 0 L * *", Kept("0 0 L * *")),
    ("0 0 LW * *", Kept("0 0 LW * *")),
    ("0 0 L-3 * *", Kept("0 0 L-3 * *")),
    ("0 0 L-0 * *", Refused),
    ("0 0 L3 * *", Refused),
    ("0 0 L+3 * *", Refused),
    ("0 0 L-3W * *", Refused),
    ("0 0 LL * *", Refused),
    ("0 0 1L * *", Refused),
    ("0 0 15W * *", Kept("0 0 15W * *")),
    ("0 0 W * *", Refused),
    ("0 0 15WW * *", Refused),
    ("0 0 0W * *", Refused),
    ("0 0 32W * *", Refused),
    ("0 0 +5W * *", Kept("0 0 +5W * *")),
    ("0 0 1,L * *", Kept("0 0 1,L * *")),
    ("0 0 L,15W * *", Kept("0 0 L,15W * *")),
    ("0 0 l * *", Refused),
    ("0 0 15w * *", Refused),
    ("0 0 L-31 * *", Kept("0 0 L-31 * *")),
    ("0 0 L-32 * *", Kept("0 0 L-32 * *")),
    ("0 0 * * 5L", Kept("0 0 * * 5L")),
    ("0 0 * * 5l", Kept("0 0 * * 5l")),
    ("0 0 * * L", Refused),
    ("0 0 * * FRIL", Kept("0 0 * * FRIL")),
    ("0 0 * * 5LL", Refused),
    ("0 0 * * 8L", Refused),
    ("0 0 * * 0L", Kept("0 0 * * 0L")),
    ("0 0 * * 7L", Kept("0 0 * * 7L")),
    ("0 0 * * +5L", Kept("0 0 * * +5L")),
    ("0 0 * * -1L", Refused),
    ("0 0 * * 1#2", Kept("0 0 * * 1#2")),
    ("0 0 * * 1#0", Refused),
    ("0 0 * * 1#-1", Refused),
    ("0 0 * * 1#99", Kept("0 0 * * 1#99")),
    ("0 0 * * #2", Refused),
    ("0 0 * * 1#", Refused),
    ("0 0 * * 1#2#3", Refused),
    ("0 0 * * MON#1", Kept("0 0 * * MON#1")),
    ("0 0 * * 1#2L", Refused),
    ("0 0 * * 1,5L", Kept("0 0 * * 1,5L")),
    ("0 0 * * 5L,1#2", Kept("0 0 * * 5L,1#2")),
    ("0 0 * * 8#1", Refused),
    ("0 0 * * 1#2147483648", Refused),
    ("0 0 L * 5L", Kept("0 0 L * 5L")),
    ("\u{660} 2 * * *", Kept("\u{660} 2 * * *")),
    ("0 \u{662} * * *", Kept("0 \u{662} * * *")),
    ("\u{ff10} 2 * * *", Kept("\u{ff10} 2 * * *")),
    ("0 2 * * \u{661}", Kept("0 2 * * \u{661}")),
    ("nightly", Refused),
    ("every day", Refused),
    ("0 2 * * * ;", Refused),
    ("0 2 * * * # comment", Refused),
];

/// Read by `Integer.parseInt`, which takes any Unicode decimal digit; refused here (ASCII only), which can only
/// refuse what nobody types into a crontab. Declared in ARCHITECTURE.md's differences.
const STRICTER_THAN_THE_JVM: &[&str] = &[
    "\u{660} 2 * * *",
    "0 \u{662} * * *",
    "\u{ff10} 2 * * *",
    "0 2 * * \u{661}",
];

#[test]
fn cron_expressions_are_read_as_spring_reads_them() {
    for (expression, jvm) in CRON {
        let ours = match validated_cron(expression) {
            Ok(Some(_)) if STRICTER_THAN_THE_JVM.contains(expression) => {
                panic!("{expression:?} is accepted")
            }
            Ok(Some(stored)) => Kept(Box::leak(stored.into_boxed_str())),
            Ok(None) => Cleared,
            Err(_) => Refused,
        };
        if STRICTER_THAN_THE_JVM.contains(expression) {
            assert_eq!(ours, Refused, "{expression:?}");
        } else {
            assert_eq!(&ours, jvm, "{expression:?}");
        }
    }
}

/// From `java parity/Targets.java`: (identity, branch, sub-path, the branch and sub-path compared, the guard).
/// (identity, branch, sub-path, the branch and sub-path compared, the guard).
type Guard = (
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
    &'static str,
    &'static str,
);

const GUARDS: &[Guard] = &[
    (
        "github.com/org/project",
        Some("main"),
        None,
        "main",
        "",
        "3b6f8108a3bf573daf51ee949744d3727eb6b1708f844aa153cefc154e5f122c",
    ),
    (
        "github.com/org/project",
        None,
        None,
        "main",
        "",
        "3b6f8108a3bf573daf51ee949744d3727eb6b1708f844aa153cefc154e5f122c",
    ),
    (
        "github.com/org/project",
        Some("  "),
        Some(""),
        "main",
        "",
        "3b6f8108a3bf573daf51ee949744d3727eb6b1708f844aa153cefc154e5f122c",
    ),
    (
        "github.com/org/project",
        Some(" develop "),
        Some(" services/api/ "),
        "develop",
        "services/api",
        "bc3c92fef6bc1197d12e452c4a5890bccea4d9a54133997d08e14fe1c7c1adf5",
    ),
    (
        "github.com/org/project",
        Some("Main"),
        Some("services/api"),
        "Main",
        "services/api",
        "67d579edfe419c5b9b61f0aae5f9dd4f76ae0a8627ff7beec379ce1b736ce200",
    ),
    (
        "github.com/org/project",
        Some("main"),
        Some("services/api//"),
        "main",
        "services/api",
        "dc34609b4ae5666a6105beaf19660d102870092f3cbcf40317f045a46cb050db",
    ),
    (
        "gitlab.example.org/team/api",
        Some("release/2.x"),
        Some("a"),
        "release/2.x",
        "a",
        "8723d426155e0ded99c49eb5b1a9a5d5e89beb316b5f90e99cee75b40479acb4",
    ),
    (
        "host/\u{e9}/\u{4e2d}\u{6587}",
        Some("bra\u{f1}ch"),
        Some("sub/\u{f8}"),
        "bra\u{f1}ch",
        "sub/\u{f8}",
        "f7241cf5ab10c0412bdb1973538682a41322cccd970fda4970531543e9310f7e",
    ),
    (
        "github.com/org/project",
        Some("\u{a0}main"),
        None,
        "\u{a0}main",
        "",
        "3acd261e05ab53e6e2b348b6d228d55b220c63b8df9480cd076737dc4eef8b08",
    ),
    (
        "github.com/org/project",
        Some("main\u{1c}"),
        Some("x\u{1f}"),
        "main",
        "x",
        "c5750e043fc6c860250096c15f103a7bbbbc51a3c6d1530411c718479cfb09a4",
    ),
    (
        "github.com/org/project",
        Some("main"),
        Some("/"),
        "main",
        "",
        "3b6f8108a3bf573daf51ee949744d3727eb6b1708f844aa153cefc154e5f122c",
    ),
];

#[test]
fn duplicate_guards_match_the_jvm() {
    for (identity, branch, sub_path, compared_branch, compared_sub_path, guard) in GUARDS {
        // Any URL whose identity is the one Java was given: `https://{identity}`.
        let target = RepositoryIdentity::of(&format!("https://{identity}"), *branch, *sub_path)
            .expect("an identity");
        assert_eq!(&target.repository, identity);
        assert_eq!(&target.branch, compared_branch, "{branch:?}");
        assert_eq!(&target.sub_path, compared_sub_path, "{sub_path:?}");
        assert_eq!(&target.guard(), guard, "{identity} {branch:?} {sub_path:?}");
    }
}
