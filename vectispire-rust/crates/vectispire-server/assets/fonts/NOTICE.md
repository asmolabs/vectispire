# The faces the PDFs are drawn in

`LiberationSans-Regular.ttf` and `LiberationSans-Bold.ttf` are embedded in the server binary by
`src/pdf/font.rs` (`include_bytes!`) and subset into every PDF it writes. They are read offline: nothing is
fetched at run time.

## Provenance

| | |
|---|---|
| Release | Liberation Fonts **2.1.5**, [liberationfonts/liberation-fonts, tag `2.1.5`](https://github.com/liberationfonts/liberation-fonts/releases/tag/2.1.5) |
| Upstream archive | [`liberation-fonts-ttf-2.1.5.tar.gz`](https://github.com/liberationfonts/liberation-fonts/files/7261482/liberation-fonts-ttf-2.1.5.tar.gz), SHA-256 `7191c669bf38899f73a2094ed00f7b800553364f90e2637010a69c0e268f25d0` (checked 2026-12-08) |
| Licence | SIL Open Font License 1.1 (`LICENSE-LiberationSans`, the archive's `LICENSE`), which allows embedding; the faces' `fsType` is 0 |

## The files, as taken from the archive unchanged

| File | SHA-256 |
|---|---|
| `LiberationSans-Regular.ttf` | `76d04c18ea243f426b7de1f3ad208e927008f961dc5945e5aad352d0dfde8ee8` |
| `LiberationSans-Bold.ttf` | `788abee4c806d660e8aee46689dd8540cd4bb98da03dcc9d171ce3efd99a9173` |
| `LICENSE-LiberationSans` | `93fed46019c38bbe566b479d22148e2e8a1e85ada614accb0211c37b2c61c19b` |

`pdf::font::tests::the_embedded_faces_are_the_ones_their_notice_describes` checks that the bytes the binary
embeds hash to the values above. To refresh them: fetch a newer release's archive, check its digest, copy the
two faces and the licence unchanged, and replace the release, the archive's hash and the three hashes here.
