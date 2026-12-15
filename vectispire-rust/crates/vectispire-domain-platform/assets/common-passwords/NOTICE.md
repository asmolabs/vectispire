# The common passwords a new password may not be

`common-passwords.zlib` is the list `vectispire_domain::password_policy` embeds and refuses (ASVS 5.0
V6.2.4). It is read offline, once, from the binary: no network call, nothing leaves the installation.

## Provenance

| | |
|---|---|
| Upstream file | `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt` |
| Repository | [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists), commit `d768eca266c5332ba677e03db1a7f4b41e4e1eb4` (fetched 2026-12-08) |
| Upstream SHA-256 | `424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51` (1,000,000 lines) |
| Origin of the data | Mark Burnett's ten million passwords (2015), the million most common, most common first. He released the data set **to the public domain**: "So I built a data set of ten million usernames and passwords that I am releasing to the public domain" ([his article, archived](https://web.archive.org/web/20150211131735/https://xato.net/passwords/ten-million-passwords/)) |
| Licence as redistributed | SecLists is under the **MIT licence** (`LICENSE-SecLists`, beside this file, the repository's `LICENSE` at that commit, SHA-256 `3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c`); the directory carries no licence of its own for this file. MIT and public domain are both compatible with this workspace's Apache-2.0 |

## What was kept

`build.py`, beside this file, writes it: every upstream line of **at least 12 UTF-16 units** (the length
rule, `NewPassword::MIN_LENGTH`, refuses anything shorter first — ASVS asks for the common passwords "which
match the application's password policy"), in the upstream's order, exact repeats dropped, joined by `\n`,
deflated in zlib's format.

| | |
|---|---|
| Entries | 46,296 |
| Uncompressed list, SHA-256 | `3fae15212a60448cf29f2eee0fca572f5c7e3c38a5d77022f3a2b9a5fb24d0e6` (676,867 bytes) — checked by `password_policy::tests::the_embedded_list_is_the_one_its_notice_describes` |
| `common-passwords.zlib`, SHA-256 | `a31ef8a70c39af4bcbb2a5af0de0f454485c9487cde95279baba8501a25caf6b` (349,348 bytes; the compressor's version may change these bytes, never the list's) |

To refresh it: fetch the upstream file at a newer commit, run `python3 -I build.py <file>`, and replace
the commit and the three hashes above and in the test.
