# Backup and restore — Vectispire 2

*Version française : [`docs/fr/BACKUP_AND_RESTORE_RUST.fr.md`](../fr/BACKUP_AND_RESTORE_RUST.fr.md).*

This page is Vectispire 2's (Rust) procedure. The Java control plane's is
[`BACKUP_AND_RESTORE.md`](BACKUP_AND_RESTORE.md). A backup procedure nobody has run is a belief: this one is run
by [`vectispire-rust/scripts/restore-drill.sh`](../../vectispire-rust/scripts/restore-drill.sh) on MySQL and on
PostgreSQL, in the Rust workflow's `restore` job — the figures of §4 and the cases of §5 are what that script observes and checks.

## 1. What to back up, and what to keep apart

| | Where it lives | Lost with it |
|---|---|---|
| **The database** | the MySQL or PostgreSQL server (`vectispire_mysql_data` in the composition) | targets, findings, triage, accounts, API and agent keys (hashed), the audit table, **every secret — sealed** |
| **`ENCRYPTION_KEY`** | your secret store; the composition's `encryption_key` secret, `ENCRYPTION_KEY_FILE` | the ability to open any secret the database holds |
| **The previous keys** — `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` | the same place | the secrets still sealed under them: a rotation not finished, or a backup taken before one |
| **The audit mirror** — `VECTISPIRE_AUDIT_MIRROR` | `vectispire_audit` in the composition | the independent copy of the audit log, which tells what a restore lost (§5) |
| **Under Vault's custody: the Transit key** | Vault | every secret sealed since Vault took custody (`vault:v<N>:…`) |
| The document signing key, when configured — `VECTISPIRE_SIGNING_KEY` | your secret store | verifying documents signed with it; when not configured, the key is generated, **sealed in the database** and needs `ENCRYPTION_KEY` like any secret |

The secrets the database keeps are sealed under `ENCRYPTION_KEY` across 14 stores in the encryption census, each
for its own row: the SSH deploy keys and HTTPS clone tokens, the forge connections' tokens, the second factors
(TOTP secrets and backup codes), the tracker, notification and SIEM secrets, the OpenAI key, the document signing
key and its published keys, plus the two V13 stores for checklist AI suggestions — ASVS source excerpts
(`t_scan_asvs_excerpts.sealed`) and checklist suggestion model exchanges (`t_checklist_suggestion_exchange.sealed`)
([`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md)). Passwords, sessions, API keys and agent tokens are hashed, not
sealed: they need no key.

**Every administrative account holds a sealed secret**: Vectispire 2 makes administrators enrol a second factor, and
its secret is sealed like the others. Lose the key and no administrator can sign in (§5).

**Never in the same place:**

- **the dump and the keys.** A backup holding both is the plain text of every secret, with one more step. The keys
  belong in your secret store, with its custody trail; the dump in your backup store. Whoever steals one of them gets
  nothing they can use.
- **the dump and the audit mirror, restored together.** The mirror's value is that it is not the table: restored with
  the database from the same instant, the two agree because they were restored together, and the entries the restore
  lost leave no trace (§5).

**Keep every key as long as a backup needs it.** A backup is opened by the keys of the day it was taken: after a
rotation, keep the old key beside the backups taken before it, for as long as they are kept
([`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md#4-remove-the-old-key)). Write down which keys a backup needs when you
take it.

## 2. Backing up

### The database: a consistent dump, from the running server

A dump, not a copy of the data directory: copying files under a running server catches half-written pages. Both
commands below read one transaction's snapshot, so the dump is consistent while Vectispire keeps writing — nothing to
stop.

Run them under the **schema's owner** account (`vectispire_owner` in
[`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#database-accounts-and-their-privileges)), or an account of its own allowed to
read the schema. The password is read inside the container and handed to the client in a file only its owner reads:
on a command line, `ps` shows it to every user of the host.

**MySQL** (`vectispire-db` and `/run/secrets/mysql_password` are the composition's):

```bash
docker exec vectispire-db sh -c '
  umask 077; cnf=$(mktemp); trap "rm -f $cnf" EXIT
  printf "[client]\nuser=vectispire\npassword=\"%s\"\n" "$(cat /run/secrets/mysql_password)" > "$cnf"
  mysqldump --defaults-extra-file="$cnf" --single-transaction --no-tablespaces --routines --triggers --hex-blob vectispire' \
  > vectispire-$(date +%F).sql
```

`--single-transaction` is the consistency (InnoDB, every Vectispire table); `--no-tablespaces` spares the account the
server-wide `PROCESS` privilege; `--hex-blob` keeps binary columns byte for byte.

**PostgreSQL**:

```bash
docker exec vectispire-db pg_dump -U vectispire_owner -d vectispire --format=custom > vectispire-$(date +%F).dump
```

`pg_dump` always reads one snapshot. The custom format is compressed and is what `pg_restore` reads.

**Check the dump is not empty** (`test -s`), and keep it where the control plane cannot write.

### The keys: once, and at each change — separately

`ENCRYPTION_KEY`, `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` and `VECTISPIRE_SIGNING_KEY` change only at a rotation: they
are backed up when they are made, in your secret store, not with each dump. What each backup needs is the keys in use
on its day — the current one and those still listed as previous.

### The audit mirror: separately

An append-only NDJSON file; a copy is enough:

```bash
docker run --rm -v vectispire_audit:/audit:ro -v "$PWD:/out" debian:trixie-slim \
  cp /audit/audit-mirror.ndjson /out/audit-mirror-$(date +%F).ndjson
```

It is kept for the day the mirror's volume itself is lost — not to be restored beside the database (§3).

### What lives in Vault

With `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, Vault Transit seals every new secret, and its key never leaves Vault:
**the database's backup is only as good as Vault's.** Back Vault up as Vault documents it (its storage — for
integrated storage, `vault operator raft snapshot save`), and keep its unseal keys or recovery keys apart from it. To
hold a copy of the Transit key itself outside Vault, the key must have been created exportable with
`allow_plaintext_backup` (`vault read transit/backup/<key>`); otherwise Vault's own backup is the only one. Never
raise the key's `min_decryption_version` above the oldest version a backup still holds.

`ENCRYPTION_KEY` remains needed under Vault's custody for the values sealed before Vault took it — keep it with the
backups for as long as `vectispire reseal-secrets --check` counts any.

## 3. Restoring

1. **Stop the control plane** — every instance — and the agents.
2. **An empty database**, with the accounts and grants of
   [`SWITCH_TO_RUST.md`](SWITCH_TO_RUST.md#database-accounts-and-their-privileges). Never over an existing schema: a
   dump loaded over another state merges the two into one that never existed. In the composition:

   ```bash
   docker compose stop control-plane agent
   docker compose rm -sf db && docker volume rm vectispire_mysql_data
   docker compose up -d db          # recreates the volume, empty; wait until it answers
   ```

3. **Load the dump**, as the schema's owner, in one transaction:

   ```bash
   # MySQL
   docker exec -i vectispire-db sh -c '
     umask 077; cnf=$(mktemp); trap "rm -f $cnf" EXIT
     printf "[client]\nuser=vectispire\npassword=\"%s\"\n" "$(cat /run/secrets/mysql_password)" > "$cnf"
     mysql --defaults-extra-file="$cnf" vectispire' < vectispire-2026-12-12.sql

   # PostgreSQL
   docker exec -i vectispire-db pg_restore -U vectispire_owner -d vectispire --no-owner --exit-on-error --single-transaction \
     < vectispire-2026-12-12.dump
   ```

4. **Start with the keys of the backup's day**: `ENCRYPTION_KEY` and, if any value was still under an older key,
   `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`; under Vault, the same Vault and Transit key. Same image version as the
   backup, or newer: a newer one applies its migrations at start.
5. **Leave the live audit mirror in place.** Do not restore the mirror's copy over it.
6. **Check** (§4), before reopening to users.

A key that was current at the backup and has been rotated since goes back as *previous*: `ENCRYPTION_KEY` the one in use
today, the backup's in `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, then `vectispire reseal-secrets` moves the restored values
under today's key ([`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md)).

## 4. Checking a restore

| Check | Expected | Otherwise |
|---|---|---|
| The start's log | no line `… value(s) cannot be decrypted by any configured key` | a key is missing: §5 |
| `docker compose exec control-plane vectispire reseal-secrets --check; echo $?` — needs no session | `0`, or `1` while values remain under a previous key (`vectispire reseal-secrets` then moves them under the current one) | `3`: some value no configured key opens — §5 |
| An administrator signs in **with their code** | a session | `503` "The verification code could not be checked…": the key that sealed their second factor is missing — §5 |
| `GET /actuator/encryption` (that administrator's session) | `unreadable: 0` in every store | — |
| `GET /api/v1/audit-log/verify` | `broken: null`; `missingFromTable` the audited actions of after the dump; `intact: false` for that reason only | `broken` names an entry: the dump or the restore altered a row |
| A scan of a repository with a deploy key | it clones | — |

**Reading `missingFromTable`.** After restoring a database while keeping the live mirror, the honest answer is **not**
`intact: true`. The drill's, three audited actions having been made after the dump:

```json
{"intact":false,"broken":null,"total":29,"verified":29,"unverifiable":0,"erased":0,"mirrored":true,"missingFromMirror":0,"missingFromTable":3, …}
```

The chain holds, and the mirror has three entries the restored table does not: the audited actions between the dump
and the restore — **the restore's own receipt**, and exactly that: what the restored instance writes goes to both.
Roughly what the elapsed time explains; far more, and the dump is older than you thought. The same restore with the
mirror restored beside it says `intact: true` over entries that exist nowhere any more: that is why the mirror stays out
of the restore. A non-zero `missingFromMirror` in the hours after a restore means the mirror was restored too.

## 5. A restore without the right key

Each case below is executed by the drill, on MySQL and PostgreSQL; the sentences are the control plane's own.

**With the wrong key** — the current key lost. The control plane **starts and serves**, which is what makes this
dangerous:

- its log names every store it cannot read, at error level, one line each —
  `SSH deploy keys: 1 value(s) cannot be decrypted by any configured key — the key that sealed them is missing from ENCRYPTION_KEY and VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or the value was damaged. Nothing deletes them; enter the secret again once it is known to be lost.`
  — and the same for `HTTPS clone tokens`, `TOTP secrets`, `TOTP backup codes`, and every other store holding a value;
- `vectispire reseal-secrets --check` exits `3`;
- **no administrator can sign in.** Every administrative account must hold a second factor, and its secret is sealed:
  the password is accepted, the code is answered `503` — `The verification code could not be checked: the key custody
  (Vault, or the encryption key) did not open the second factor. Nothing was counted against the account.` So
  `/actuator/encryption` and the screens are out of reach: the log and `reseal-secrets --check` are what an operator
  has;
- nothing sealed can be used: no clone with a deploy key, no ticket, no notification signature.

**Without the previous key** — a rotation had not finished when the backup was taken, and only `ENCRYPTION_KEY` was
kept. What was still under the old key cannot be opened; the rest can. In the drill: the SSH key, and the second factor
of the administrator who had not signed in since the rotation, are named in the log and `reseal-secrets --check` exits
`3`; the administrator who had signed in since — **a second factor is re-sealed under the current key at each
successful check** — signs in, and sees the key `"encryptionState": "unreadable"` on its row and in the census.

**Nothing is erased.** No start, census or failed use writes over a value it cannot open: in the drill, after the
wrong key and the missing previous key, the sealed columns are byte for byte what the backup held. **Start again with
the right keys and everything opens.** So, when a key turns out to be missing:

1. Do not re-enter secrets, and do not reset second factors yet. Find the key — the current and previous keys of the
   backup's day, in your secret store's history.
2. Add it (`ENCRYPTION_KEY`, or `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` for an older one) and restart: the log names
   nothing any more, `reseal-secrets --check` exits `0` or `1`, and `vectispire reseal-secrets` moves the older values
   under the current key ([`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md)).
3. Only once it is known lost: give an administrator their way back with
   `vectispire reset-second-factor <name> --confirm <name> --force` (audited; the account enrols a new factor at its
   next sign-in), then enter each secret again on its screen (deploy keys, tokens, integrations), reset the other
   accounts' second factors from the users screen, and configure a new document signing key. That last step is not
   part of the drill.

**Without any key**, the start is refused with a sentence naming `ENCRYPTION_KEY` and the command that makes one —
`ENCRYPTION_KEY: is not set: generate one with openssl rand -base64 32 …` — logged as `the configuration stops the
start`, the process exiting `1`: Vectispire 2 does not serve with nothing to seal under.

## 6. The drill

```bash
docker build -f vectispire-rust/Dockerfile -t vectispire:2-drill .
vectispire-rust/scripts/restore-drill.sh vectispire:2-drill mysql
vectispire-rust/scripts/restore-drill.sh vectispire:2-drill postgres
```

It writes data through the API under two keys (an SSH key sealed before a rotation, a token after it, two
administrators with a second factor), takes the dump, makes audited actions after it, restores into an empty database
and checks the sealed columns came back byte for byte; then starts the image on it with the wrong key, without the
previous key, and with both — reading everything back field by field, verifying the chain and the mirror's count,
signing in with TOTP codes — and finally with no key at all. Its containers are named
`vectispire-rust-restore-drill-*` (`DRILL_PREFIX` changes it) and removed at the end; it touches nothing else. It runs
in [`rust.yml`](../../.github/workflows/rust.yml) (`restore`) on every push, on both engines: a restore verified once
is verified on the code of that day.
