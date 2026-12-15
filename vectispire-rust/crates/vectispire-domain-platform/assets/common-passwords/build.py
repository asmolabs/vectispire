"""Writes `common-passwords.zlib` from SecLists' `xato-net-10-million-passwords-1000000.txt`.

    python3 -I build.py <path to xato-net-10-million-passwords-1000000.txt>

Keeps, in the upstream's order (most common first), every line of at least 12 UTF-16 units — the
length rule refuses anything shorter before the list is read (ASVS 6.2.4: "the top 3000 passwords which
match the application's password policy") — drops exact repeats, joins them with `\n` and deflates the
result in zlib's format. The normalisation (NFKC, lower case) is the Rust side's, done once at load, so
there is one definition of it. The SHA-256 of the input and of the uncompressed output are printed for
NOTICE.md; the crate's test checks the second against the embedded file.
"""

import hashlib
import pathlib
import sys
import zlib

MIN_LENGTH = 12  # NewPassword::MIN_LENGTH, in UTF-16 units


def main(source: str) -> None:
    raw = pathlib.Path(source).read_bytes()
    seen = set()
    kept = []
    for line in raw.decode("utf-8").split("\n"):
        line = line.rstrip("\r")
        if len(line.encode("utf-16-le")) // 2 >= MIN_LENGTH and line not in seen:
            seen.add(line)
            kept.append(line)
    text = "\n".join(kept).encode("utf-8")
    out = pathlib.Path(__file__).with_name("common-passwords.zlib")
    out.write_bytes(zlib.compress(text, 9))
    print(f"source  sha256 {hashlib.sha256(raw).hexdigest()}")
    print(f"list    sha256 {hashlib.sha256(text).hexdigest()}  ({len(kept)} entries, {len(text)} bytes)")
    print(f"zlib    sha256 {hashlib.sha256(out.read_bytes()).hexdigest()}  ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main(sys.argv[1])
