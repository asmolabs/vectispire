//! The passwords known from data breaches (ASVS 5.0 V6.2.12), **checked offline** against a file the
//! operator provides: `VECTISPIRE_BREACHED_PASSWORDS_FILE`, Have I Been Pwned's SHA-1 list as its
//! downloader writes it — one `HASH:COUNT` line per password, ordered by hash. **Beyond Java**, which
//! checked nothing.
//!
//! **Why a file and no service.** HIBP's range API would send five characters of every chosen password's
//! SHA-1 out of a network that often has no way out, and make setting a password depend on a third party
//! being up. The whole list (about a billion hashes) cannot ship in an image either. So the operator
//! downloads the list where they can, mounts it, and nothing leaves the machine; without the variable
//! there is no check, and the start says so.
//!
//! **Searched on disk, not loaded.** The file is tens of gigabytes: a lookup is a binary search over byte
//! offsets — about forty positional reads of a hundred bytes —, run on a blocking thread. The file is
//! checked at the start (a regular file, its lines readable, its order by hash on a sample: HIBP also
//! published a list ordered by prevalence, on which a binary search finds nothing and says so silently),
//! and a start on a file that fails is refused. A lookup that cannot read the file **fails closed**: the
//! password is not set, the caller is answered 500.
//!
//! The password is hashed **as typed** — no folding — since that is how the list was hashed.

use sha1::{Digest, Sha1};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// A line is 40 hexadecimal digits, `:`, a count and `\r\n`: far under this. A longer line is no line
/// of the list.
const MAX_LINE: usize = 128;

/// Lines read across the file at the start to check its order.
const ORDER_SAMPLES: u64 = 64;

/// Why the file is refused at the start, or a lookup failed.
#[derive(Debug, thiserror::Error)]
pub enum BreachListError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{path}: not a regular file, or empty")]
    NotAFile { path: PathBuf },
    #[error(
        "{path}: a line at byte {at} is not `SHA1:COUNT` (40 hexadecimal digits) — give Have I Been Pwned's SHA-1 list, not its NTLM one"
    )]
    Malformed { path: PathBuf, at: u64 },
    #[error(
        "{path}: the lines are not ordered by hash (at byte {at}) — download the list ordered by hash; a list ordered by prevalence cannot be searched"
    )]
    Unordered { path: PathBuf, at: u64 },
}

/// The opened list. Shared by every request; each lookup reads at its own offsets.
#[derive(Debug)]
pub struct BreachedPasswords {
    file: File,
    len: u64,
    path: PathBuf,
}

impl BreachedPasswords {
    /// Opens the list and checks it: a regular file, not empty, its lines readable and in order on a
    /// sample across the file.
    ///
    /// # Errors
    /// [`BreachListError`], naming the file and what is wrong with it.
    pub fn open(path: &Path) -> Result<Self, BreachListError> {
        let io = |source| BreachListError::Io {
            path: path.to_owned(),
            source,
        };
        let file = File::open(path).map_err(io)?;
        let metadata = file.metadata().map_err(io)?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(BreachListError::NotAFile {
                path: path.to_owned(),
            });
        }
        let list = Self {
            file,
            len: metadata.len(),
            path: path.to_owned(),
        };
        let mut previous: Option<[u8; 20]> = None;
        for sample in 0..=ORDER_SAMPLES {
            let offset = list.len.saturating_sub(1) * sample / ORDER_SAMPLES;
            let start = list.line_start_from(offset, 0)?;
            if start >= list.len {
                continue;
            }
            let (hash, _) = list.line_at(start)?;
            if previous.is_some_and(|before| before > hash) {
                return Err(BreachListError::Unordered {
                    path: path.to_owned(),
                    at: start,
                });
            }
            previous = Some(hash);
        }
        Ok(list)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `password`, hashed as typed, is on the list. Blocking: call it from a blocking thread.
    ///
    /// # Errors
    /// The file could not be read, or a line read is not the list's — the caller fails closed.
    pub(crate) fn contains(&self, password: &str) -> Result<bool, BreachListError> {
        let target: [u8; 20] = Sha1::digest(password.as_bytes()).into();
        // Invariant: every line that may hold `target` starts in [lo, hi), and `lo` is a line's start.
        let (mut lo, mut hi) = (0, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = self.line_start_from(mid, lo)?;
            if start >= hi {
                hi = mid;
                continue;
            }
            let (hash, next) = self.line_at(start)?;
            match target.cmp(&hash) {
                std::cmp::Ordering::Equal => return Ok(true),
                std::cmp::Ordering::Less => hi = mid,
                std::cmp::Ordering::Greater => lo = next,
            }
        }
        Ok(false)
    }

    /// The first line start at or after `offset`, `lo` being a line's start at or before it; the file's
    /// length when no line starts there.
    fn line_start_from(&self, offset: u64, lo: u64) -> Result<u64, BreachListError> {
        if offset <= lo || offset == 0 {
            return Ok(offset.max(lo));
        }
        let bytes = self.read(offset - 1)?;
        match bytes.iter().position(|b| *b == b'\n') {
            Some(newline) => Ok(offset + newline as u64),
            None if offset - 1 + bytes.len() as u64 >= self.len => Ok(self.len),
            None => Err(self.malformed(offset)),
        }
    }

    /// The hash of the line starting at `start`, and where the next line starts.
    fn line_at(&self, start: u64) -> Result<([u8; 20], u64), BreachListError> {
        let bytes = self.read(start)?;
        let end = bytes.iter().position(|b| *b == b'\n');
        let line = &bytes[..end.unwrap_or(bytes.len())];
        if end.is_none() && start + bytes.len() as u64 != self.len {
            return Err(self.malformed(start));
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let (hex_part, count) = match line.iter().position(|b| *b == b':') {
            Some(colon) => (&line[..colon], &line[colon + 1..]),
            None => (line, &b""[..]),
        };
        let mut hash = [0_u8; 20];
        if hex_part.len() != 40
            || hex::decode_to_slice(hex_part, &mut hash).is_err()
            || !count.iter().all(u8::is_ascii_digit)
        {
            return Err(self.malformed(start));
        }
        let next = end.map_or(self.len, |newline| start + newline as u64 + 1);
        Ok((hash, next))
    }

    fn read(&self, offset: u64) -> Result<Vec<u8>, BreachListError> {
        let mut buffer = vec![0_u8; MAX_LINE];
        let mut filled = 0;
        while filled < MAX_LINE {
            match self
                .file
                .read_at(&mut buffer[filled..], offset + filled as u64)
            {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(source) => {
                    return Err(BreachListError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        }
        buffer.truncate(filled);
        Ok(buffer)
    }

    fn malformed(&self, at: u64) -> BreachListError {
        BreachListError::Malformed {
            path: self.path.clone(),
            at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sha1_hex(password: &str) -> String {
        hex::encode_upper(Sha1::digest(password.as_bytes()))
    }

    /// A list file of `passwords` and fillers, ordered by hash as HIBP's is.
    fn list(name: &str, passwords: &[&str], fillers: usize, crlf: bool) -> PathBuf {
        let mut hashes: Vec<String> = passwords.iter().map(|p| sha1_hex(p)).collect();
        hashes.extend((0..fillers).map(|i| sha1_hex(&format!("filler-{i}"))));
        hashes.sort();
        let ending = if crlf { "\r\n" } else { "\n" };
        let body: String = hashes
            .iter()
            .enumerate()
            .map(|(i, h)| format!("{h}:{}{ending}", i + 1))
            .collect();
        write(name, body.as_bytes())
    }

    fn write(name: &str, bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vectispire-breached-{}-{name}.txt",
            std::process::id()
        ));
        let mut file = File::create(&path).expect("create");
        file.write_all(bytes).expect("write");
        path
    }

    #[test]
    fn a_listed_password_is_found_wherever_it_sorts_and_another_is_not() {
        let listed = ["P@ssw0rd-from-a-breach", "correct horse", "Zz", "", "été"];
        for (name, crlf) in [("lf", false), ("crlf", true)] {
            let path = list(name, &listed, 5_000, crlf);
            let breached = BreachedPasswords::open(&path).expect("opens");
            for password in listed {
                assert!(breached.contains(password).expect("reads"), "{password:?}");
            }
            for i in [0, 1, 2_500, 4_999] {
                assert!(breached.contains(&format!("filler-{i}")).expect("reads"));
            }
            for password in [
                "not on the list",
                "P@ssw0rd-from-a-breacH",
                "ete",
                "filler-5000",
            ] {
                assert!(!breached.contains(password).expect("reads"), "{password:?}");
            }
        }
    }

    #[test]
    fn a_list_of_one_line_with_no_final_newline_is_searched() {
        let path = write("one", sha1_hex("only").as_bytes());
        let breached = BreachedPasswords::open(&path).expect("opens");
        assert!(breached.contains("only").expect("reads"));
        assert!(!breached.contains("other").expect("reads"));
    }

    #[test]
    fn a_list_ordered_by_prevalence_is_refused_at_the_start() {
        let mut hashes: Vec<String> = (0..2_000).map(|i| sha1_hex(&format!("p{i}"))).collect();
        hashes.sort();
        hashes.reverse();
        let body: String = hashes.iter().map(|h| format!("{h}:1\n")).collect();
        let path = write("unordered", body.as_bytes());
        assert!(matches!(
            BreachedPasswords::open(&path),
            Err(BreachListError::Unordered { .. })
        ));
    }

    #[test]
    fn a_file_that_is_not_the_sha1_list_is_refused_at_the_start() {
        // NTLM's list has 32 digits a hash.
        let ntlm = write("ntlm", b"00000000000000000000000000000000:3\n");
        assert!(matches!(
            BreachedPasswords::open(&ntlm),
            Err(BreachListError::Malformed { .. })
        ));
        let empty = write("empty", b"");
        assert!(matches!(
            BreachedPasswords::open(&empty),
            Err(BreachListError::NotAFile { .. })
        ));
        assert!(matches!(
            BreachedPasswords::open(&std::env::temp_dir()),
            Err(BreachListError::NotAFile { .. } | BreachListError::Io { .. })
        ));
        assert!(matches!(
            BreachedPasswords::open(Path::new("/nonexistent/vectispire/pwned.txt")),
            Err(BreachListError::Io { .. })
        ));
    }

    #[test]
    fn a_line_that_breaks_the_format_fails_the_lookup_closed() {
        let mut body: String = (0..500)
            .map(|i| sha1_hex(&format!("q{i}")))
            .collect::<Vec<_>>()
            .join(":1\n");
        body.push_str(":1\n");
        let mut lines: Vec<&str> = body.lines().collect();
        lines.sort_unstable();
        let mut text = lines.join("\n");
        // Corrupt one line in the middle, between the start's samples.
        let at = text.len() / 2 + 7;
        let corrupted = text.split_off(at);
        text.push_str("garbage-without-a-hash-");
        text.push_str(&corrupted);
        let path = write("corrupt", text.as_bytes());
        // Either the start's sample or a lookup crossing it says so; neither answers "not listed".
        match BreachedPasswords::open(&path) {
            Err(BreachListError::Malformed { .. }) => {}
            Err(other) => panic!("{other}"),
            Ok(breached) => {
                let crossing = (0..500)
                    .map(|i| breached.contains(&format!("q{i}")))
                    .any(|answer| answer.is_err());
                assert!(crossing, "a lookup through the bad line fails closed");
            }
        }
    }
}
