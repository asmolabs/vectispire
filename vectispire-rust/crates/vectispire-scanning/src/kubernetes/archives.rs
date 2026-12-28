//! A mount crossing into a scan pod and back, as a tar archive — Java's `MountArchives` (decision 0045 §4).
//!
//! **Into the pod**: the mount's tree as it is — files, directories, links as links, never followed —
//! every time set to the epoch, the permission bits kept.
//!
//! **Back from it**: only what the scanner wrote, read like anything else a stranger wrote — regular files
//! only, no name outside the mount, nothing through or over a link, no sparse file, the whole bounded.

use std::io::{self, Read, Write};
use std::path::{Component, Path};

const BLOCK: usize = 512;
/// Past what the ustar size field holds in octal, a mount is refused rather than written in an extension
/// the receiving busybox may not read.
const MAX_ENTRY: u64 = 0o77_777_777_777;

/// The name a mount's content has under its subdirectory: empty for a directory, the file's name for a
/// file.
#[must_use]
pub fn name_of(source: &Path) -> String {
    if std::fs::symlink_metadata(source).is_ok_and(|m| m.is_dir()) {
        String::new()
    } else {
        source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Writes `source` — a file, or a directory's whole tree — to `out` as a tar archive.
///
/// # Errors
/// An entry that cannot be read, is neither a file, a directory nor a link, or is too large.
pub fn write(source: &Path, out: &mut impl Write) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.is_dir() {
        walk(source, source, out)?;
    } else {
        add(source, &name_of(source), out)?;
    }
    out.write_all(&[0; 2 * BLOCK])
}

fn walk(root: &Path, directory: &Path, out: &mut impl Write) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        let name = path
            .strip_prefix(root)
            .map(|relative| relative.to_string_lossy().replace('\\', "/"))
            .map_err(io::Error::other)?;
        add(&path, &name, out)?;
        if std::fs::symlink_metadata(&path)?.is_dir() {
            walk(root, &path, out)?;
        }
    }
    Ok(())
}

fn add(path: &Path, name: &str, out: &mut impl Write) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    let permissions = permission_bits(&metadata);
    let (kind, mode, size, link, name) = if metadata.file_type().is_symlink() {
        let target = std::fs::read_link(path)?.to_string_lossy().into_owned();
        (b'2', 0o120_777, 0, target, name.to_owned())
    } else if metadata.is_dir() {
        (
            b'5',
            0o040_000 | permissions,
            0,
            String::new(),
            format!("{name}/"),
        )
    } else if metadata.is_file() {
        (
            b'0',
            0o100_000 | permissions,
            metadata.len(),
            String::new(),
            name.to_owned(),
        )
    } else {
        return Err(io::Error::other(format!(
            "{name} is neither a file, a directory nor a link."
        )));
    };
    if size > MAX_ENTRY {
        return Err(io::Error::other(format!(
            "{name} is larger than a mount entry may be."
        )));
    }
    if name.len() > 100 {
        long_link(b'L', &name, out)?;
    }
    if link.len() > 100 {
        long_link(b'K', &link, out)?;
    }
    out.write_all(&header(&name, mode, size, kind, &link))?;
    if kind == b'0' {
        let copied = io::copy(&mut std::fs::File::open(path)?.take(size), out)?;
        if copied != size {
            return Err(io::Error::other(format!(
                "{name} changed while it was sent."
            )));
        }
        pad(size, out)?;
    }
    Ok(())
}

/// GNU's long name or long link: an entry `././@LongLink` whose content is the name.
fn long_link(kind: u8, value: &str, out: &mut impl Write) -> io::Result<()> {
    let mut content = value.as_bytes().to_vec();
    content.push(0);
    let size = content.len() as u64;
    out.write_all(&header("././@LongLink", 0o644, size, kind, ""))?;
    out.write_all(&content)?;
    pad(size, out)
}

fn pad(size: u64, out: &mut impl Write) -> io::Result<()> {
    let remainder = usize::try_from(size % BLOCK as u64).unwrap_or(0);
    if remainder != 0 {
        out.write_all(&vec![0; BLOCK - remainder])?;
    }
    Ok(())
}

fn header(name: &str, mode: u32, size: u64, kind: u8, link: &str) -> [u8; BLOCK] {
    let mut block = [0_u8; BLOCK];
    let field = |block: &mut [u8; BLOCK], at: usize, width: usize, value: &[u8]| {
        let length = value.len().min(width);
        block[at..at + length].copy_from_slice(&value[..length]);
    };
    field(&mut block, 0, 100, name.as_bytes());
    field(&mut block, 100, 8, format!("{mode:07o}\0").as_bytes());
    field(&mut block, 108, 8, b"0000000\0");
    field(&mut block, 116, 8, b"0000000\0");
    field(&mut block, 124, 12, format!("{size:011o}\0").as_bytes());
    // Every time is the epoch: the scanner reads content, never when it was written.
    field(&mut block, 136, 12, b"00000000000\0");
    block[156] = kind;
    field(&mut block, 157, 100, link.as_bytes());
    field(&mut block, 257, 8, b"ustar\x0000");
    block[148..156].copy_from_slice(b"        ");
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    field(&mut block, 148, 8, format!("{sum:06o}\0 ").as_bytes());
    block
}

#[cfg(unix)]
fn permission_bits(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn permission_bits(_: &std::fs::Metadata) -> u32 {
    0o644
}

/// Extracts what the scanner wrote into `destination` — regular files only, within `ceiling` bytes in
/// all, never outside the mount, never through or over a link — and says which, relative to it.
///
/// # Errors
/// The first thing refused, by name, or an archive that cannot be read.
pub fn extract_written(
    archive: &mut impl Read,
    destination: &Path,
    ceiling: u64,
) -> io::Result<Vec<String>> {
    let root = destination.canonicalize()?;
    let mut written = Vec::new();
    let mut total: u64 = 0;
    let mut long_name: Option<String> = None;
    let mut header = [0_u8; BLOCK];
    loop {
        if !read_block(archive, &mut header)? || header.iter().all(|&b| b == 0) {
            break;
        }
        let kind = header[156];
        let size = octal(&header[124..136])?;
        if kind == b'L' {
            let content = read_content(archive, size, 64 * 1024)?;
            long_name = Some(c_string(&content));
            continue;
        }
        if matches!(kind, b'x' | b'g') {
            read_content(archive, size, 64 * 1024)?;
            continue;
        }
        let name = long_name.take().unwrap_or_else(|| ustar_name(&header));
        if kind == b'5' {
            continue;
        }
        if name.ends_with('/') {
            return Err(io::Error::other(format!(
                "It wrote {name} as a non-directory entry ending with '/', which is not brought back."
            )));
        }
        if kind == b'S' {
            return Err(io::Error::other(format!(
                "It wrote {name} as a sparse file, which is not brought back."
            )));
        }
        total = total.saturating_add(size);
        if total > ceiling {
            return Err(io::Error::other(format!(
                "It wrote more than {ceiling} bytes into its workspace."
            )));
        }
        if kind != b'0' && kind != 0 {
            return Err(io::Error::other(format!(
                "It wrote {name}, which is not a regular file; nothing is brought back but files."
            )));
        }
        let relative = Path::new(&name);
        let outside = name.starts_with('/')
            || relative.components().any(|part| {
                matches!(
                    part,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
            || relative
                .components()
                .all(|part| matches!(part, Component::CurDir));
        if outside {
            return Err(io::Error::other(format!(
                "It wrote {name}, a name outside its mount."
            )));
        }
        let target = root.join(relative);
        let mut at = root.clone();
        for part in relative.parent().into_iter().flat_map(Path::components) {
            if matches!(part, Component::CurDir) {
                continue;
            }
            at.push(part);
            if std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(io::Error::other(format!(
                    "It wrote {name} through the link {}.",
                    at.strip_prefix(&root).unwrap_or(&at).display()
                )));
            }
        }
        if std::fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(io::Error::other(format!("It wrote {name} over a link.")));
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::create(&target)?;
        let copied = io::copy(&mut archive.by_ref().take(size), &mut file)?;
        if copied != size {
            return Err(io::Error::other("The archive ends inside an entry."));
        }
        skip_padding(archive, size)?;
        written.push(
            target
                .strip_prefix(&root)
                .unwrap_or(&target)
                .to_string_lossy()
                .into_owned(),
        );
    }
    Ok(written)
}

fn read_block(archive: &mut impl Read, block: &mut [u8; BLOCK]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < BLOCK {
        let read = archive.read(&mut block[filled..])?;
        if read == 0 {
            return if filled == 0 {
                Ok(false)
            } else {
                Err(io::Error::other("The archive ends inside a header."))
            };
        }
        filled += read;
    }
    Ok(true)
}

fn read_content(archive: &mut impl Read, size: u64, ceiling: u64) -> io::Result<Vec<u8>> {
    if size > ceiling {
        return Err(io::Error::other(
            "An extended header is larger than it may be.",
        ));
    }
    let mut content = vec![0; usize::try_from(size).unwrap_or(0)];
    archive.read_exact(&mut content)?;
    skip_padding(archive, size)?;
    Ok(content)
}

fn skip_padding(archive: &mut impl Read, size: u64) -> io::Result<()> {
    let remainder = size % BLOCK as u64;
    if remainder != 0 {
        io::copy(
            &mut archive.by_ref().take(BLOCK as u64 - remainder),
            &mut io::sink(),
        )?;
    }
    Ok(())
}

fn octal(field: &[u8]) -> io::Result<u64> {
    let text = c_string(field);
    let text = text.trim_matches([' ', '\0']);
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8)
        .map_err(|_| io::Error::other("An entry declares no readable size."))
}

fn ustar_name(header: &[u8]) -> String {
    let name = c_string(&header[..100]);
    if c_string(&header[257..263]).starts_with("ustar") {
        let prefix = c_string(&header[345..500]);
        if !prefix.is_empty() {
            return format!("{prefix}/{name}");
        }
    }
    name
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{private_directory, remove_tree};

    #[test]
    fn a_mount_goes_in_and_only_what_was_written_comes_back() {
        let source = private_directory(&std::env::temp_dir(), "vectispire-mount-").expect("dir");
        std::fs::create_dir_all(source.join("a/b")).expect("tree");
        std::fs::write(source.join("a/b/file.txt"), "content").expect("file");
        let long = "n".repeat(120);
        std::fs::write(source.join(&long), "long").expect("long");
        let mut tar = Vec::new();
        write(&source, &mut tar).expect("written");
        let back = private_directory(&std::env::temp_dir(), "vectispire-back-").expect("dir");
        let mut written = extract_written(&mut tar.as_slice(), &back, 1024).expect("extracted");
        written.sort();
        assert_eq!(written, vec!["a/b/file.txt".to_owned(), long.clone()]);
        assert_eq!(
            std::fs::read_to_string(back.join("a/b/file.txt")).expect("read"),
            "content"
        );
        let too_much = extract_written(&mut tar.as_slice(), &back, 4).expect_err("ceiling");
        assert!(
            too_much.to_string().contains("more than 4 bytes"),
            "{too_much}"
        );
        remove_tree(&source);
        remove_tree(&back);
    }

    #[test]
    fn a_name_out_of_the_mount_or_a_link_is_refused() {
        let back = private_directory(&std::env::temp_dir(), "vectispire-back-").expect("dir");
        let entry = |name: &str, kind: u8, content: &[u8]| {
            let mut tar = header(name, 0o100_644, content.len() as u64, kind, "").to_vec();
            tar.extend_from_slice(content);
            tar.resize(tar.len().div_ceil(BLOCK) * BLOCK, 0);
            tar.extend([0; 2 * BLOCK]);
            tar
        };
        let escape = extract_written(&mut entry("../x", b'0', b"x").as_slice(), &back, 1024)
            .expect_err("outside");
        assert!(escape.to_string().contains("outside its mount"), "{escape}");
        let link =
            extract_written(&mut entry("l", b'2', b"").as_slice(), &back, 1024).expect_err("link");
        assert!(link.to_string().contains("not a regular file"), "{link}");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/tmp", back.join("via")).expect("link");
            let through = extract_written(&mut entry("via/x", b'0', b"x").as_slice(), &back, 1024)
                .expect_err("through");
            assert!(
                through.to_string().contains("through the link"),
                "{through}"
            );
        }
        remove_tree(&back);
    }
}
