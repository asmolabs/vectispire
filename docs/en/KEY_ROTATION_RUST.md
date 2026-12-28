# Rotating the encryption key and the Vault token — Vectispire 2

*Version française : [`docs/fr/KEY_ROTATION_RUST.fr.md`](../fr/KEY_ROTATION_RUST.fr.md).*

This page is Vectispire 2's (Rust) procedure. The Java control plane's is
[`KEY_ROTATION.md`](KEY_ROTATION.md); the two differ in one step that matters: **Vectispire 2 re-seals
every value itself** (`vectispire reseal-secrets`), where Java asked an operator to re-save each store by
hand. The document signing key has its own rotation, described in [`KEY_ROTATION.md`](KEY_ROTATION.md#rotating-the-document-signing-key);
its sealed rows are among the values this page moves.

## Rotating `ENCRYPTION_KEY`

`ENCRYPTION_KEY` seals every secret store Vectispire keeps (14 stores in the encryption census): the SSH deploy
keys and HTTPS clone tokens, the forge connections' tokens, the second factors (TOTP secrets and backup codes),
the tracker, notification and SIEM secrets, the OpenAI key, the document signing key and the record of its
published keys, plus the two V13 stores for checklist AI suggestions — ASVS source excerpts
(`t_scan_asvs_excerpts.sealed`) and checklist suggestion model exchanges
(`t_checklist_suggestion_exchange.sealed`). Each is sealed for its own row: a value copied into another row does
not open there.

Only `ENCRYPTION_KEY` seals. `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` — comma-separated — only opens, for as
long as a value still depends on it.

### 1. Put the new key in, the old one beside it

```bash
openssl rand -base64 32      # the new key
```

Restart **every instance** with:

| Variable (or `<NAME>_FILE`, or `/run/secrets/<NAME>`) | Value |
|---|---|
| `ENCRYPTION_KEY` | the new key |
| `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` | the old key (after any older one still listed) |

From then on every value saved is sealed under the new key, and every value under the old one still opens. Change
all instances before going on: an instance still started with the old key alone cannot open what the others now
seal under the new one. The start names, store by store, what still depends on a previous key.

### 2. Count what is left

```bash
vectispire reseal-secrets --check
```

It writes nothing. Run it with the instance's own environment — the database settings and both keys —
for example `docker exec <container> vectispire reseal-secrets --check`, or as a one-off job of the same image
in Kubernetes. The same counts are served at `GET /actuator/encryption` to an administrator's session.

### 3. Re-seal

```bash
vectispire reseal-secrets
```

Each value a previous key opens is sealed again under `ENCRYPTION_KEY` and written **only while its column
still holds what was read**: the command runs beside serving instances, and a secret someone saves meanwhile
is never overwritten with the older one. A value already under the new key, empty or stored before encryption is
left as it is. The pass is audited once (`SETTING_UPDATED`, resource `encryption`, under the operating system's
user and host), mirrored to `VECTISPIRE_AUDIT_MIRROR` when it is set.

```text
2026-12-12T09:14:03Z reseal-secrets: TOTP secrets: 41 re-sealed, 0 saved again meanwhile and left as saved, 0 no configured key opens
2026-12-12T09:14:03Z reseal-secrets: SSH deploy keys: 12 re-sealed, 0 saved again meanwhile and left as saved, 0 no configured key opens
2026-12-12T09:14:03Z reseal-secrets: no value depends on a previous key any more: VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS can be removed
```

| Exit | Meaning | What to do |
|---|---|---|
| `0` | no value depends on a previous key, and every value opens | step 4 |
| `1` | values remain under a previous key — saved meanwhile, or the pass stopped (database, Vault) — or a failure, said on the last line | run it again; keep the old key |
| `2` | refused, nothing written: an argument, the settings, or no `ENCRYPTION_KEY` to seal under | fix what the line names |
| `3` | no value depends on a previous key, but some no configured key opens | see below, then step 4 |

**Interrupted?** Run it again. Every value is written on its own, so what was done stays done and the next
run takes up what is left. Running it twice is harmless: the second finds nothing to move and audits nothing.

**A value no key opens is never deleted.** It is named with its store — the key that sealed it is missing from
both variables, or the value was damaged. Removing the old key cannot lose it (no configured key opens it
already). Look for the key that sealed it — an older key forgotten from an earlier rotation — and add it to
`VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, then run again; or, once it is known to be lost, enter the secret again
on its screen.

### 4. Remove the old key

When `--check` exits `0` (or `3`, understood), remove the old key from `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`
and restart the instances. Nothing names a store at start any more, and `/actuator/encryption` answers
`"rotationFinished": true`.

**Keep the old key with the backups taken before the rotation**, for as long as they are kept: a database
restored from one holds values only the old key opens. Restored, it needs the old key in
`VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` and a `vectispire reseal-secrets` again. Kept in your secret store, never inside
the backup: [`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md) says what to keep apart, and what a restore
without it does.

### What it does not touch

- **Secrets that are hashed, not sealed**: passwords, session tokens, API keys, agent tokens. A key rotation
  changes nothing for them.
- **The agents' sealing keys**: each agent's own key pair, which seals the credentials sent to it; it is not
  sealed under `ENCRYPTION_KEY`.
- **The document signing key itself**: re-sealing moves its sealed row under the new key and keeps the same
  signing key. Changing the key that signs is its own rotation ([`KEY_ROTATION.md`](KEY_ROTATION.md#rotating-the-document-signing-key)).

### HTTPS tokens sealed before their host was bound

An HTTPS token is sealed for its row **and the host it is presented to**. A token of a database converted
from Vectispire 1 is sealed for its row alone: it is counted with the values no key opens, and a routine pass
leaves it as it is and names what to run. After checking each token's host on the tokens screen:

```bash
vectispire reseal-secrets --bind-git-token-hosts
```

It does everything a plain pass does, and seals each such token again for its row and its host. Once: it is
part of [the switch](SWITCH_TO_RUST.md), not of a rotation. It is a flag, not something a pass does by itself,
because it seals a token for whatever host its row names that day.

### Under Vault's custody

With `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, Vault Transit seals every new value and the local keys only open the
values sealed before Vault held custody. Those count as *under a previous key*, and the same command moves them
into Vault: `vectispire reseal-secrets` with the instance's Vault settings, until it exits `0`. `vectispire reseal-secrets`
supports DNS-hostname Vault Transit URLs via `SystemResolver` and `outbound_settings`, while keeping reserved
database (`VECTISPIRE_DB_URL`), Docker host, and Kubernetes service endpoints refused. Keep
`ENCRYPTION_KEY` set as long as backups from before the move are kept.

Rotating **the Transit key itself** is Vault's: `vault write -f transit/keys/<key>/rotate`. New values are sealed
under its newest version and older versions still decrypt, so nothing has to be re-sealed. Vectispire does not
rewrap values to the newest version: do not raise the key's `min_decryption_version` above the oldest version
still stored (a `vault:v<N>:` value names its version).

## The Vault token

The token Vectispire presents to Vault (`VECTISPIRE_ENCRYPTION_VAULT_TOKEN`, or the file
`VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` names, or `/run/secrets/VECTISPIRE_ENCRYPTION_VAULT_TOKEN`) is read at
start, and then **looked at every minute** by the `vault-token` job:

1. **Its file is read again** — when the token came from one. A token there that differs from the one in use is
   adopted once Vault accepts it (`auth/token/lookup-self` answers); one Vault does not accept is refused and the
   one in use kept. A token given in the variable cannot change without a restart.
2. **It is renewed at half its life** (`auth/token/renew-self`), or at three minutes from its end, whichever
   comes first — so a renewal that fails leaves as long again to retry, and to be said. A token with no expiry
   (TTL 0) is left alone.

The token needs the `default` policy, which grants `lookup-self` and `renew-self`, beside its Transit rights:

```hcl
path "transit/encrypt/vectispire" { capabilities = ["update"] }
path "transit/decrypt/vectispire" { capabilities = ["update"] }
path "transit/keys/vectispire"    { capabilities = ["read"] }
```

### Two ways to keep it alive

- **A periodic token, renewed by Vectispire**:
  `vault token create -policy=vectispire -period=24h -orphan`. It never expires as long as it is renewed within
  its period, which Vectispire does at half of it. Prefer `_FILE` all the same, so it can be replaced without a
  restart.
- **Vault Agent, writing to the file**: Vault Agent authenticates (AppRole, Kubernetes…), renews and re-issues the
  token, and writes it into its sink — point `VECTISPIRE_ENCRYPTION_VAULT_TOKEN_FILE` at the sink. Vectispire takes
  each new token within a minute.

### Replacing the token by hand

1. Create the new token with the same policies.
2. Write it into the file **in one step** (write beside it, then `mv`): a half-written file is a token Vault
   refuses, kept out but said as an error.
3. Within a minute the log says
   `Vault token: the new token in its file is accepted by Vault and in use from now`.
4. Then revoke the old one: `vault token revoke <old token>`.

### When it goes wrong

Each trouble is said at once, then again every quarter of an hour while it lasts. The token itself is never in
a log line.

| What happened | Said | Health (`/actuator/health`, `vectispire probe`) |
|---|---|---|
| Renewed | `Vault token renewed: valid for …` (info) | up |
| Renewed no further than it had — its maximum TTL | error, with the time left: give a new token before then | up |
| Due and not renewable | error, with the time left | up |
| Renewal refused or Vault unreachable during it | error, with the time left and Vault's reason | up |
| May not look itself up (no `default` policy) | warning: its expiry is neither watched nor renewed | up |
| The file unreadable or blank, or holding a token Vault refuses | warning / error; the token in use is kept | up |
| Vault unreachable | warning; looked at again in a minute | up — Vault's outage is met by each seal and open as it comes |
| **Vault refuses the token** — its lookup and the Transit key's reading both answer 403: expired or revoked | error | **down**, until a valid token is in the file |

A token Vault refuses means nothing can be sealed or opened — no second factor checked, no deploy key handed
to a scan — so the probe answers `DOWN` and the orchestrator stops routing to the instance, or restarts it. A
restart reads the token afresh; one that still finds a dead token stops at start with a sentence naming Vault.
Nothing fails silently.

## How this was tested

- `vectispire-server` unit tests (no database, no Vault): the re-seal of one value and its idempotence, the
  verdict and exit codes (`reseal::tests`); the token's renewal, maximum TTL, file adoption and refusal, the
  probe's flag and the log's repetition against a fake Vault on loopback (`kms::tests`); the renewal rule
  (`vectispire_crypto::transit::tests`). Mutation-checked.
- Against a real MySQL or PostgreSQL, the binary run as an operator runs it (`tests/key_rotation.rs`):
  `VECTISPIRE_TEST_DB_URL=… cargo test -p vectispire-server --features db-tests --test key_rotation`.
