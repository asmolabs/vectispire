# Contracts

- `java-openapi.json` — frozen copy of the Java 1.0 API contract (vectispire-angular/openapi.json at the switch): the reference the external-route list is checked against. Never regenerated.
- `external-routes.txt` — the routes other programs call, as they started from Java's.
- `openapi.json` — **the Rust API's contract**, generated from the handlers (`crates/vectispire-server/src/http/openapi.rs`) and held equal to them by `crates/vectispire-server/tests/openapi.rs`. Never edited by hand; regenerated with `VECTISPIRE_REGENERATE_CONTRACT=1 cargo test -p vectispire-server --test openapi`, and the diff reviewed.
- `accepted-breaks.txt` — the breaking changes `scripts/api-compat.sh` accepts against the last `v2.*` release, each with its reason; empty at every release.
