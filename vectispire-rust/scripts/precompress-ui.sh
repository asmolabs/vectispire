#!/bin/sh
# Writes a `.br` and a `.gz` beside every text file of the interface's build (the module, its loader, the page, the
# stylesheet), so the control plane serves what a browser accepts without compressing anything per request
# (`vectispire_server::routes`, `ServeDir::precompressed_br`/`precompressed_gzip`).
#
#   scripts/precompress-ui.sh <build public dir>
#
# Run after `dx build` wherever the bundle is built — the image (Dockerfile) and the `browser` job — never by the
# control plane, which only reads what is there: a build without these files is still served, raw.
#
# **Deterministic**: `gzip -n` writes no name and no time, brotli writes neither, so two builds of the same bytes
# compress to the same bytes. **The best levels** (brotli 11, gzip 9): paid once at build time, read by every
# visitor. A compressed file that would not be smaller than its original is not kept — the server would only
# serve more bytes under a header.
set -eu
dir="${1:?usage: precompress-ui.sh <build public dir>}"
[ -f "$dir/index.html" ] || { echo "precompress-ui.sh: $dir has no index.html" >&2; exit 1; }
command -v brotli > /dev/null || { echo "precompress-ui.sh: brotli is not installed" >&2; exit 1; }
command -v gzip > /dev/null || { echo "precompress-ui.sh: gzip is not installed" >&2; exit 1; }

find "$dir" -type f \( -name '*.wasm' -o -name '*.js' -o -name '*.mjs' -o -name '*.css' -o -name '*.html' \
  -o -name '*.svg' -o -name '*.json' -o -name '*.txt' \) | while IFS= read -r file; do
  size=$(wc -c < "$file")
  brotli --force --best --output="$file.br" "$file"
  gzip -n -9 -c "$file" > "$file.gz"
  for packed in "$file.br" "$file.gz"; do
    [ "$(wc -c < "$packed")" -lt "$size" ] || rm -f "$packed"
  done
done
