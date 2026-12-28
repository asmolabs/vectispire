---
name: owasp-asvs
description: The OWASP checklist a change to the Rust rewrite (vectispire-rust/) passes before it is committed — ASVS 5.0 level 2 and the Top 10 2025, each control mapped to the Rust mechanism that carries it and the test that proves it. Use when writing or reviewing a route, a query, a credential, a secret, an outbound call, a screen or a dependency in vectispire-rust/, and before committing there.
---

# OWASP, as mechanisms

The rewrite is held to **OWASP ASVS 5.0 level 2** and the **Top 10 (2025)**. A control counts when a
mechanism carries it and a test fails without it — never when a comment promises it. Go through the
lines your change touches; for each, name the mechanism and the test in your report, or say it does
not apply. The table in `vectispire-rust/ARCHITECTURE.md` is the reference; this is the procedure.

## Access control — A01, ASVS V8

- [ ] Every new route takes a `Caller<R>` with the narrowest `R` that serves its screen, or is in
      `routes::ANONYMOUS` with its reason. The router-versus-list test passes.
- [ ] A route naming a target resolves the `Visibility` and refuses with **404**, never 403 — a refusal
      indistinguishable from an absence. Test: a caller without the grant gets 404 on an existing id.
- [ ] A list is narrowed by the visibility in the query, before `ListWindow` cuts it. Test: a restricted
      caller's page holds only visible rows and `total` counts only those.
- [ ] A role's capability is read from `Role`'s methods (server and interface alike), never from a role
      name compared as a string.
- [ ] An action Java refused to its own author under four-eyes is refused here too — and to an account the
      approver created, reset or changed the role of: one person with two accounts is one pair of eyes.
- [ ] A gesture that lowers an account's trust (role, deactivation, second factor reset) revokes its sessions
      **and** its API keys in the same transaction. Test: the key answers 401 after the gesture.
- [ ] What a USER can read is asked of every new screen and setting: no internal host, exact version,
      recipient or account name an attacker would use.

## Injection and input — A05, ASVS V1/V2/V5

- [ ] SQL only in `vectispire-storage`, values bound; no string assembled from input reaches a query,
      a shell, a container's arguments, a header or a log format.
- [ ] Every body under the limit layer; a route that needs more says so with its own limit.
- [ ] Every text field length-checked before the database (the column's size, Java's message).
- [ ] Enumerations parsed strictly (`from_wire`); an unknown value is a 400 naming the field, cut at
      64 characters.
- [ ] Untrusted documents (SARIF, SBOM, XLSX, scanner output) parsed with a size and depth bound; a new
      parser gets a fuzz target.

## Authentication and sessions — A07, ASVS V6/V7

- [ ] Passwords: Argon2id at `MEMORY_KIB`/`ITERATIONS`, verified on a blocking thread under the
      derivation semaphore, rehashed on sign-in when `needs_rehash`.
- [ ] Unknown account and wrong password: the same answer, the same status, the same time (a dummy hash
      is verified).
- [ ] Throttled by address and by account, answered 429 with `Retry-After` and `retryAfterSeconds`.
      Per process until the windows move to `t_rate_window` — say so for a multi-instance deployment.
- [ ] A protection Java applies and this build does not yet (MFA, the audit mirror) **fails closed**:
      the request is refused with a sentence saying why, never served as if the protection had passed.
- [ ] Session tokens from `issue_session_token` (256 bits), stored as `session_hash_of`, never logged;
      idle and absolute expiry from `SessionPolicy`; sign-out deletes the row; a password change, a reset
      and a role change close the other sessions.
- [ ] A credential in the interface lives in memory only, never `localStorage`.

## Cryptography and secrets — A04, ASVS V11

- [ ] A secret at rest goes through `seal`/`open` with a `Context` constructor naming its row; a new place
      is a new constructor, never a string at the call site.
- [ ] Keys, tokens and decrypted values have a redacting `Debug` and no `Display`; nothing secret in a
      log line, an error, a problem's `detail` or an audit description.
- [ ] Comparisons of secrets with `secret_equals` (constant time).
- [ ] Randomness from `OsRng` only.
- [ ] Every TLS client verifies the server's identity — the database and Vault included — and a plain
      `http://` to a secret store is refused at start, not warned about.
- [ ] A signed document is known to `vectispire-verify`, which checks every byte of it (both indexes of a
      zip, nothing trailing), with a tampering test per alteration; what it signs is read from evidence,
      never a constant.

## Configuration and errors — A02, ASVS V13/V14

- [ ] The security headers layer covers the new responses (Java's CSP plus `'wasm-unsafe-eval'` and
      nothing else, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, COOP/COEP/CORP,
      `Cache-Control: no-store` on every prefix that answers data — `/api/`, `/scim/`, `/actuator/`). Test:
      the header is present on a 200 and on a 4xx, for each prefix.
- [ ] The shipped deployments (compose, Helm) bind to loopback unless told otherwise, run this line's images,
      and leave no control the register calls done switched off by default. **No HSTS**,
      deliberately, as in Java: an internal plain-HTTP origin must stay reachable; the TLS proxy sets it.
- [ ] A failure answers a problem with its `code`; a 500 carries a `correlationId` and nothing internal.
- [ ] A value that is surely a mistake in configuration stops the start, naming the setting.

## Server-side requests — A10 (2021), ASVS V12

- [ ] Every outbound request goes through the outbound guard: scheme allowed, every resolved address
      checked (metadata, loopback, link-local, the database's hosts, the Docker daemon, the cluster API),
      the connection pinned to the address that was checked, no redirect followed, a deadline and a size
      ceiling on the answer. No other HTTP client in the control plane.

## Integrity, logging and the supply chain — A08, A09, A03, ASVS V15/V16

- [ ] An effect Java audited is audited here, same operation, through the locked chain append.
- [ ] Security events (`LOGIN_FAILURE`, `ACCESS_DENIED`…) carry the address and user agent, truncated to
      their columns.
- [ ] A new dependency: why, its licence, its maintenance, and `cargo audit`/`cargo deny` clean. Exact
      versions in `Cargo.lock`, committed.
- [ ] `unsafe_code = "forbid"` stays; no `unwrap`/`expect` outside tests (the workspace lints deny them).

## The register

`vectispire-rust/security/asvs/` holds the ASVS register — every level 1 and 2 requirement with its
status and proof — generated into `docs/architecture/security/{en,fr}/ASVS_RUST.*.md`. A change that
adds, closes or weakens a control updates `assessment.py` **in the same commit**, names the test that
proves it, and regenerates:

```bash
python3 vectispire-rust/security/asvs/register.py && python3 vectispire-rust/security/asvs/register.py --check
```

`--check` fails on an unassessed requirement, a proof naming a missing file or test, or a stale register.
Never mark a requirement `done` on a reading alone when a test could prove it; `review` is for what no
test can show.

**`done` means done in the configuration the project ships** — the compose file, the Helm chart, the
defaults of `Config` — not in the best configuration the code allows. The RC 1 review found seven entries
wider than the code: "every server certificate is validated" while the database connection was not
(V12.3.2), the antivirus marked done and disabled by the chart's default (V5.4.3), `no-store` true under
`/api/` only (V14.2.2), two database accounts the chart never created (V13.2.2), the roles owing a second
factor listed without DEVELOPER (V6.3.3). A proof names the test, not only its file. When a default leaves
a control off, the entry is `partial` and says which deployment holds it.

## Report

List each line that applied with its mechanism and its test, each line that did not apply in one word,
and every line left open — an open line is said, never dropped.
