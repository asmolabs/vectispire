//! The archive read as `git archive` writes it, built here byte by byte.

use super::*;

pub(super) const COMMIT: &str = "f1d2b562b4140000000000000000000000000000";

/// One tar header block, ustar, its checksum computed.
fn header(name: &str, size: usize, kind: u8) -> Vec<u8> {
    let mut block = vec![0_u8; BLOCK];
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[100..108].copy_from_slice(b"0000644\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[156] = kind;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    block[148..156].copy_from_slice(b"        ");
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

fn entry(tar: &mut Vec<u8>, name: &str, kind: u8, content: &[u8]) {
    tar.extend(header(name, content.len(), kind));
    tar.extend_from_slice(content);
    tar.resize(tar.len().div_ceil(BLOCK) * BLOCK, 0);
}

fn pax(records: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (key, value) in records {
        let body = format!(" {key}={value}\n");
        // The length counts its own digits.
        let mut length = body.len() + 1;
        while format!("{length}{body}").len() != length {
            length += 1;
        }
        out.push_str(&format!("{length}{body}"));
    }
    out.into_bytes()
}

/// A `.tar.gz` as `git archive --prefix=opengrep-rules-main/` writes it: the commit in a global pax header,
/// then `files` — `(path, kind, content)`.
pub(super) fn archive(commit: Option<&str>, files: &[(&str, u8, &str)]) -> Vec<u8> {
    let mut tar = Vec::new();
    if let Some(commit) = commit {
        entry(
            &mut tar,
            "pax_global_header",
            b'g',
            &pax(&[("comment", commit)]),
        );
    }
    entry(&mut tar, "opengrep-rules-main/", b'5', b"");
    for (path, kind, content) in files {
        let full = format!("opengrep-rules-main/{path}");
        if full.len() > 100 {
            entry(&mut tar, "PaxHeader", b'x', &pax(&[("path", &full)]));
            entry(&mut tar, &full[..100], *kind, content.as_bytes());
        } else {
            entry(&mut tar, &full, *kind, content.as_bytes());
        }
    }
    tar.extend(vec![0_u8; 2 * BLOCK]);
    gzip::compress(&tar)
}

#[test]
fn reads_the_commit_and_keeps_rule_files_and_the_licence_only() {
    let long = format!("python/{}/deep.yaml", "d".repeat(120));
    let read = read(&archive(
        Some(COMMIT),
        &[
            ("LICENSE", b'0', "the terms"),
            ("python/a.yaml", b'0', "rules:\n- id: a\n"),
            ("python/a.py", b'0', "print()"),
            ("README.md", b'0', "# readme"),
            (&long, b'0', "rules:\n- id: deep\n"),
            ("go/empty.yml", b'0', ""),
        ],
    ))
    .expect("readable");
    assert_eq!(read.commit, COMMIT);
    assert_eq!(
        read.entries
            .iter()
            .map(|e| (e.path.as_str(), e.content.as_str()))
            .collect::<Vec<_>>(),
        [
            ("LICENSE", "the terms"),
            ("go/empty.yml", ""),
            ("python/a.yaml", "rules:\n- id: a\n"),
            (long.as_str(), "rules:\n- id: deep\n"),
        ]
    );
}

#[test]
fn a_link_is_left_out_whatever_it_names() {
    let read = read(&archive(
        Some(COMMIT),
        &[
            ("LICENSE", b'2', ""),
            ("python/linked.yaml", b'2', ""),
            ("python/hard.yaml", b'1', ""),
        ],
    ))
    .expect("readable");
    assert!(read.entries.is_empty(), "{:?}", read.entries);
}

#[test]
fn an_archive_naming_no_commit_is_refused() {
    let refused = read(&archive(None, &[("LICENSE", b'0', "t")])).expect_err("no commit");
    assert!(refused.0.contains("names no commit"), "{refused}");
    let short = read(&archive(Some("f1d2b56"), &[])).expect_err("a short commit");
    assert!(short.0.contains("names no commit"), "{short}");
}

#[test]
fn what_is_not_a_tar_gz_is_refused_in_words() {
    assert!(
        read(b"<html>rate limited</html>")
            .expect_err("not gzip")
            .0
            .contains("not readable")
    );
    let corrupt = gzip::compress(&{
        let mut tar = header("opengrep-rules-main/LICENSE", 1, b'0');
        tar[0] ^= 1;
        tar
    });
    assert!(
        read(&corrupt)
            .expect_err("bad checksum")
            .0
            .contains("checksum")
    );
    let cut = gzip::compress(&header("opengrep-rules-main/LICENSE", 600, b'0'));
    assert!(
        read(&cut)
            .expect_err("cut short")
            .0
            .contains("middle of an entry")
    );
}

#[test]
fn what_is_kept_is_bounded_on_the_bytes_declared() {
    let mut tar = Vec::new();
    entry(
        &mut tar,
        "pax_global_header",
        b'g',
        &pax(&[("comment", COMMIT)]),
    );
    // The header alone declares past the ceiling: refused before a byte of it is read.
    tar.extend(header(
        "opengrep-rules-main/python/huge.yaml",
        usize::try_from(MAX_KEPT_BYTES).expect("fits") + 1,
        b'0',
    ));
    let refused = read(&gzip::compress(&tar)).expect_err("past the ceiling");
    assert!(refused.0.contains("exceeds 128 MB"), "{refused}");
}
