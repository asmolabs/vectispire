# Contracts

- `java-openapi.json` — frozen copy of the Java 1.0 API contract (vectispire-angular/openapi.json at the switch): the reference the external-route list is checked against. Never regenerated.
- `external-routes.txt` — the routes other programs call, as they started from Java's.
- `openapi.json` — **the Rust API's contract**, generated from the handlers (`crates/vectispire-server/src/http/openapi.rs`) and held equal to them by `crates/vectispire-server/tests/openapi.rs`. Never edited by hand; regenerated with `VECTISPIRE_REGENERATE_CONTRACT=1 cargo test -p vectispire-server --test openapi`, and the diff reviewed.
- `accepted-breaks.txt` — the breaking changes `scripts/api-compat.sh` accepts against the last `v2.*` release, each with its reason; empty at every release.

## What the contract types, and what it says it does not

- **Path parameters** are typed as the handler reads them (`crates/vectispire-server/src/http/segment.rs`): a row's
  id an `integer` (`int64`), a revision, a template version or a schema's major an `integer` (`int32`), an agent,
  an API key, a forge connection or a credential a `string` in `uuid` format. A malformed value is still answered
  by the handler — a 400 problem naming what it is, or a 404 — not by axum. The ones left as text (a slug, a CVE,
  a file's name, a plugin's id, a digest, a target's kind) are listed by `tests/openapi.rs`.
- **Forty-two answers are marked `x-vectispire-untyped`**, and stay so on purpose: files (CSV, PDF, ZIP, a public
  key), documents in a standard's own format (CSAF, CycloneDX, OpenVEX, SARIF, an OpenAPI export) whose schema is
  the standard's and not ours to restate, and the two OpenID Connect redirects. Their media type is what the
  route's name says; their content is the standard's or the file's. The list is held by `tests/openapi.rs`: one
  more is added in a review, never by accident.
