# Switching from the Java control plane to Vectispire 2 (Rust)

Vectispire 2 is the Rust control plane. It does not open the Java control plane's database in place: it
**converts** it, once, into a new database of its own, with `vectispire migrate`. The switch is offline
and one way. Going back is restoring the backup you take in step 2 — nothing else.

The conversion only **reads** the Java database. It writes nothing there, so until you restore or drop it,
the Java database stays exactly as Java left it.

## 1. Before you start

- **The Java version.** A Vectispire 2 build converts a Java database at any version up to the newest
  its tree carries (Java's Flyway version **V106** for this build — Java 1.0 final). An older Java database
  is converted through Java's own migrations, played on the copied rows exactly as the Java control plane
  would have played them. A *newer* one is refused: convert it with a Vectispire 2 build that knows that
  version. Bringing the Java installation to its last release first is the simplest path.
- **The keys.** Have the Java control plane's `ENCRYPTION_KEY` (and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`,
  if a rotation was under way), or the Vault Transit configuration (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`).
  `vectispire migrate` supports DNS-hostname Vault Transit custody via `SystemResolver` and `outbound_settings_for`,
  while refusing `--from`, `--to`, and `VECTISPIRE_DB_URL` endpoints (as well as Docker host and Kubernetes
  service endpoints). The conversion copies every sealed value as it is; Vectispire 2 opens them
  with the same key, and the conversion counts, on both sides, how many open under it.
- **The time zone Java wrote its dates in.** MySQL's `datetime` holds no zone; Vectispire 2 reads every
  date as UTC, which is what the Java control plane wrote unless its container or JVM was given a local
  zone (`TZ`, `-Duser.timezone`). Check before the switch: `docker inspect` or the pod's environment for
  `TZ`, and compare a recent audit entry's time with the clock. The conversion checks it too — an audit
  entry's hash covers its true instant — and **refuses** a database whose dates were written in local
  time, naming the offset (`not written in UTC … UTC+02:00`): converted as they are, every deadline and
  every first sighting would move by that much. This build does not convert such a database.
- **An empty database for Vectispire 2**, MySQL (8.4 LTS or 9.x) or PostgreSQL (17 or later). It may be on
  the other engine than the Java one: MySQL → PostgreSQL and back are both converted. Create it with the two
  accounts [Database accounts and their privileges](#database-accounts-and-their-privileges) describes: the
  schema's owner converts into it, the application's account runs Vectispire 2 on it.

## 2. Stop Java, then back up

1. **Stop the Java agent(s), then the Java control plane.** Nothing may write to the Java database while it
   is copied: the conversion compares every table's count with the source's at the end and fails if a row
   appeared meanwhile.
2. **Back up** the database, the audit mirror and — separately — the key, as
   [`BACKUP_AND_RESTORE.md`](BACKUP_AND_RESTORE.md) describes. This backup is your way back.

Once Vectispire 2 runs, its own backups — its database, `ENCRYPTION_KEY` and the previous keys kept apart, the
audit mirror, what lives in Vault — and their restore are [`BACKUP_AND_RESTORE_RUST.md`](BACKUP_AND_RESTORE_RUST.md),
exercised on every push by `vectispire-rust/scripts/restore-drill.sh`.

## 3. Convert

```bash
export ENCRYPTION_KEY=…                       # the Java control plane's
export VECTISPIRE_MIGRATE_FROM_USER=vectispire_reader VECTISPIRE_MIGRATE_FROM_PASSWORD_FILE=/run/secrets/java_db
export VECTISPIRE_MIGRATE_TO_USER=vectispire_owner   VECTISPIRE_MIGRATE_TO_PASSWORD_FILE=/run/secrets/rust_db
vectispire migrate --from jdbc:mysql://db:3306/vectispire --to jdbc:postgresql://pg:5432/vectispire2
```

- `--from` and `--to` take Java's `jdbc:mysql://…` / `jdbc:postgresql://…` form or a `mysql://host/db` /
  `postgres://host/db` URL — **without a user or a password**, which are read from
  `VECTISPIRE_MIGRATE_FROM_USER` / `_PASSWORD` (or `_PASSWORD_FILE`) and `VECTISPIRE_MIGRATE_TO_…` only. A URL
  carrying credentials is refused: a command line is visible in every process list. The log never shows a
  password.
- TLS is each URL's own option — `sslMode=VERIFY_IDENTITY` or `useSSL`/`requireSSL` on MySQL, `sslmode=verify-full`
  and `sslrootcert=/path/ca.pem` on PostgreSQL, or sqlx's `ssl-mode` / `ssl-ca`. With none, a database that is
  neither on this machine nor reached by a one-label (container) name **requires TLS**; add `sslMode=DISABLED`
  (MySQL) or `sslmode=disable` (PostgreSQL) to connect without it on purpose. Any other option in the URL is
  refused, by name: nothing in it is ignored silently.
- The source user only needs to read: `SELECT` on MySQL; `SELECT` and `REFERENCES` on PostgreSQL, which
  shows a table's keys only to an account holding more than `SELECT` on it
  ([the statements](#database-accounts-and-their-privileges)). The target user is the schema's owner.

The log goes to standard output, a line per step, each table with its row count:

```
2026-12-08T14:07:10Z migrate: source: a Java database on mysql, at V106 (this build converts up to V106)
2026-12-08T14:07:10Z migrate: target: history opened, the import marked unfinished
2026-12-08T14:07:10Z migrate: target: Rust's baseline (Java V106) created
2026-12-08T14:07:10Z migrate: plan: 84 tables in foreign-key order, 0 foreign keys deferred
2026-12-08T14:07:10Z migrate:   t_issue: 18234 rows in 2210 ms
…
2026-12-08T14:07:10Z migrate: verified: 84 tables, 412907 rows, every table read back to its digest and the source read again to the same — nothing changed meanwhile
2026-12-08T14:07:10Z migrate: target: Rust migrations [2] applied
2026-12-08T14:07:10Z migrate: audit chain: verified (0 entries from before the chain)
2026-12-08T14:07:11Z migrate: sealed values: 41 open under the configured keys, 0 do not
2026-12-08T14:07:11Z migrate: done in 74s: 84 tables, 412907 rows, Java V106 → Rust schema [2]. Start Vectispire 2 on the target.
```

**What it checks before declaring the target converted:**

- every table, read back, gives the digest of the rows as they were written — nothing lost, nothing
  altered on the way;
- the source, read a second time once every table is across, gives that same digest — no row was added,
  removed **or changed** while the copy ran. If it fails (`the source's rows changed while they were being
  copied`), a Java control plane is still writing: stop every replica, drop the target and run again.
  Reading the source twice roughly doubles the time the copy takes;
- the audit chain verifies on the target with the same verdict as on the source;
- the sealed values (SSH keys, Git tokens, second factors, tracker and webhook secrets, the signing key)
  open under the configured keys as they do on the source;
- the schema's history is the one a Vectispire 2 start accepts.

**A source whose audit chain is broken is refused** before anything is written, the first broken entry
named. Find out why — `GET /api/v1/audit/verify` on the Java control plane says the same — because after
the switch a break made on the way could not be told from this one. If it is the installation's known
history (a row rewritten or deleted years ago), run the command again with `--accept-broken-audit-chain`:
the log is carried as it is, and Vectispire 2 reports the same break. The option does not lift the refusal
of dates written in local time.

**A source holding sealed values no configured key opens is refused** before anything is written, the
stores named with their counts — `ENCRYPTION_KEY` is not set where the command runs, or is not the Java
control plane's. Without the right key the conversion would count every value unreadable on both sides
and prove nothing. Give the Java control plane's key (and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`); if a
key was lost long ago and those values are already dead, `--accept-unreadable-sealed-values` carries them
as they are.

**Gate policies.** Vectispire 2 allows one active policy per scope and one policy per version number; the
Java schema enforced neither, and two saves at the same moment could leave two. Where a scope has several
active policies, the conversion keeps the latest — the one Java applied — switches the others off, and
names each on its log (`gate policies: active alongside a later one…`); none is deleted. Where two
policies of a scope share a version number, the conversion is refused before anything is written, both
named: a verdict names its policy by that number, so give the superseded one a free number on the Java
database and run again.

**Exit status**: `0` converted; `2` refused, nothing written (a source that is not a Java database, a
newer Java version, a failed Flyway migration, a target that is not empty, an audit chain that does not
verify, sealed values no key opens, two gate policies sharing a version, a usage error); `1` failed after
it began writing. In the last case the target is **marked unfinished**: Vectispire 2 refuses to start on
it. Drop it, create it empty again, fix the cause the log names, and run the command again.

**Between engines**, two differences of the engines themselves can stop a conversion: PostgreSQL compares
names exactly and MySQL by its collation, so two accounts `Alice` and `alice` on PostgreSQL cannot both
exist on MySQL (the conversion fails on that unique key, naming the table); and a few of the Java MySQL
schema's columns keep whole seconds, so PostgreSQL's fractions of a second are dropped there.

**From MySQL to PostgreSQL, the rows are the same and their comparison is not.** MySQL compared every
name without regard to case; PostgreSQL compares exactly. After the switch a person signs in only under
their account's name as it is written — `alice` no longer opens `Alice` — and a name recorded beside a
decision in another case than its account's no longer counts as that account's (the independence of an
approver, "my decisions"). The conversion changes neither: it names, on its log, the accounts whose name
holds a capital letter and each recorded name that matched its account on MySQL and will not on PostgreSQL
(`engines: …`). Tell those people before the switch, or rename the accounts in lower case on the Java
installation first. Staying on MySQL changes nothing.

## 4. Start Vectispire 2

Point Vectispire 2 at the converted database (`VECTISPIRE_DB_URL`, `VECTISPIRE_DB_USER`,
`VECTISPIRE_DB_PASSWORD`) as the **application's account**, not the schema's owner
([below](#database-accounts-and-their-privileges)), with the **same** `ENCRYPTION_KEY`. Keep `VECTISPIRE_AUDIT_MIRROR` pointing at the
same mirror file: the chain's entries and hashes were copied unchanged. Everyone signs in with the same
password; API keys keep working; sessions open at the switch remain valid until they expire — except
those of any role but User: Vectispire 2 requires such a session to have proved a second factor
(ASVS V6.3.3), which a Java session never recorded, so each of these accounts signs in once more — with its
code, or, without a factor yet, straight to its enrolment.

Started on the Java database by mistake, Vectispire 2 refuses it and names the command above.

Once it runs, [`RUNBOOK_RUST.md`](RUNBOOK_RUST.md) is the operating runbook: start and stop, the health probe, what a `503` and load
shedding mean, and a sheet for each known failure (Vault, ClamAV, the database, MySQL error 1615, a full disk, an agent that claims nothing).

**The images.** Vectispire 2 has an image of its own for the control plane, with the interface inside it, and one
for the agent, built from the repository's root:

```bash
docker build -f vectispire-rust/Dockerfile -t vectispire:2 .
docker build -f vectispire-rust/Dockerfile.agent -t vectispire-agent:2 .
```

Both run as 1000:1000, as Java's images do, and carry `git` and `ssh`: Vectispire 2 clones with them, where Java
used JGit. The control plane's health check is the binary itself (`vectispire probe`).

Published, they keep the names `vectispire` and `vectispire-agent`, tagged with their version (`2.0.0`) and their
line (`2.0`, `2`), each moved only to the highest release of its line. **`latest` stays on Vectispire 1**: an
installation following it does not switch without deciding to. Once converted, replace `latest` with `2`, or better
with the release's digest.

**With the shipped composition**, `docker-compose.yml` runs the Rust 2 images (`ghcr.io/asmolabs/vectispire:2.0.0-rc.1`,
`ghcr.io/asmolabs/vectispire-agent:2.0.0-rc.1`) with the secrets as files, the socket proxies, the work directories
and the agent's TLS link. The same `.env` serves:

```bash
docker compose up -d
```

**With the Helm chart**, install the `2.0.0` chart (`deploy/helm/vectispire/`), which deploys Vectispire 2's images
alone, by the digests the release notes name. Its PEM files replace the 1.0 chart's PKCS12 `database.trustStore` and
`agents.trustStore`, which it no longer knows: `database.caCert` and `agents.caBundle`. It needs the two database
accounts below: `database.user` the application's, `database.owner` the schema's, under which an init container runs
`vectispire upgrade-schema` before each start. Upgrading a 1.0 chart release: `helm upgrade
--reset-then-reuse-values`, since `--reuse-values` carries the Java keys its schema refuses. The probes are the same
paths.

**Verifying a release.** Each `v2.*` release publishes both images on `ghcr.io`, signed by their digest, with a
CycloneDX SBOM and build provenance attested; the Linux binaries and the SBOMs are attached to the release with a
Sigstore bundle each. Everything is signed by one identity, the release workflow at that tag — check it before
running anything:

```bash
cosign verify ghcr.io/<owner>/vectispire@sha256:<digest> \
  --certificate-identity https://github.com/<owner>/<repo>/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-blob --bundle vectispire-agent-2.0.0-linux-x86_64.cosign.bundle \
  --certificate-identity https://github.com/<owner>/<repo>/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com vectispire-agent-2.0.0-linux-x86_64
gh attestation verify oci://ghcr.io/<owner>/vectispire@sha256:<digest> --repo <owner>/<repo> \
  --signer-workflow <owner>/<repo>/.github/workflows/release-rust.yml --source-ref refs/tags/v2.0.0
```

The identity names `release-rust.yml`, not Java's `release.yml`: a 1.x signature verified against it fails, and
the reverse.

**Repositories cloned over `git://`.** Vectispire 2 refuses `git://` except to this machine (`localhost`,
`127.0.0.0/8`, `[::1]`): the transport is neither authenticated nor encrypted, so anyone on the path could
hand the scan another tree (ASVS V12.3.1). The conversion copies these repositories unchanged and names
each one in its log (`repositories cloned over git://…`); their scans fail until you change the URL to the
forge's `https://` or `ssh://` address.

**Checklist contacts.** Java linked a checklist profile to an account per project; Vectispire 2 links it
per project *and template*, since a project may now fill several checklists side by side. The conversion
puts each link on the template of the project's latest revision — where Java read it — so the profiles
stay linked and their reminders keep going. A link whose project has no checklist at all is kept but
shown nowhere, and the log names it (`checklist contacts kept but shown nowhere…`): link the profile again
once the project opens a checklist.

**Settings Vectispire 2 reads differently.** Each stops the start with a sentence naming the setting, so
none is found later in production:

- **The database URL's options.** Only the TLS ones are applied — Connector/J's `sslMode`, `useSSL`,
  `requireSSL`, `verifyServerCertificate`, `allowPublicKeyRetrieval`; pgjdbc's `sslmode`, `ssl`,
  `sslrootcert` — and any other is refused. A Java keystore (`trustCertificateKeyStoreUrl`, the Helm chart's
  `truststore.p12`) is not read: give the server's CA as a PEM file in `VECTISPIRE_DB_SSL_ROOT_CERT`. TLS can
  also be set beside the URL with `VECTISPIRE_DB_SSL_MODE` (`disabled`, `preferred`, `required`, `verify-ca`,
  `verify-identity`); the two must agree. **With nothing said, a database that is not on loopback or a
  one-label (container) name requires TLS**: set `VECTISPIRE_DB_SSL_MODE=disabled` if yours does not offer it.
- **Single sign-on needs `VECTISPIRE_PUBLIC_URL`** (`https://…`; plain `http://` only on `localhost`). The
  redirect URI is built on it — `<public URL>/login/oauth2/code/oidc`, which the realm must list — and its
  cookies are `Secure`. Java followed the request's `Host` over plain HTTP.
- **A first sign-on links an account by a verified email address only** — the account whose username is
  that address. Linking by `preferred_username`, Java's rule, needs
  `VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES=true`: set it only when the realm's administrators alone set
  usernames (no self-registration, no user editing their own). Accounts already bound to their subject are
  not affected.
- **`ENCRYPTION_KEY` is required to serve.** Unset, empty, or named by an `ENCRYPTION_KEY_FILE` that cannot be
  read, the start stops (generate one with `openssl rand -base64 32`); Java started and refused every secret.
  The one start without it is under Vault Transit (`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`), which seals in its
  place. **Only `ENCRYPTION_KEY` seals**: `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` open what they sealed, never more,
  so they alone do not start it either. `vectispire migrate`, `upgrade-schema`, `reset-second-factor` and `probe`
  are not held to this.
- **`VECTISPIRE_DB_URL` is required.** Java fell back on `jdbc:mysql://localhost:3306/vectispire`; Vectispire 2
  stops the start, and so do `upgrade-schema` and `reset-second-factor`.
- **The pool is `VECTISPIRE_DB_POOL_SIZE`** — sixteen connections unless it says otherwise, from 1 to 1,000;
  Hikari's `maximum-pool-size` is not read. Each instance also opens two at its start for the migrations: keep
  instances × (pool + 2) under the server's `max_connections`.
- **Bind the HTTPS tokens to their host, once**: after the conversion, check each token's host on the tokens
  screen, then run `vectispire reseal-secrets --bind-git-token-hosts`. Vectispire 2 seals a token for its row
  and its host; Java sealed it for its row alone, and such a token is not used until it is bound — the start
  says how many are waiting, and a scan that needs one fails saying the token cannot be decrypted
  ([decision 0022](../architecture/en/decisions/0022-https-clone-tokens-are-bound-to-a-host.md), amended).
- **A rotation ends with `vectispire reseal-secrets`**, which seals every value again under the new key; the
  procedure, and how the Vault token is renewed, are in [`KEY_ROTATION_RUST.md`](KEY_ROTATION_RUST.md).
- **No JVM trust store.** `-Djavax.net.ssl.trustStore` (in `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS`), a CA
  imported into the JVM's `cacerts`, and the Helm chart's `trustStore` values are not read. See below.

**Monitoring.** `/actuator/prometheus` keeps its path and its token — `VECTISPIRE_METRICS_SCRAPE_TOKEN`, or the file
`VECTISPIRE_METRICS_SCRAPE_TOKEN_FILE` names (it wins over the variable; an unreadable or empty one stops the start),
or the Helm chart's `secrets.metricsScrapeToken` — and still refuses a token shorter than 32 characters. Three things
change:

- **The token is the only way in.** An administrator's session no longer opens the page, and without a token nobody
  reads it: a session is a person's credential at the interface, not a monitoring system's.
- **The token is read at start**, not at each scrape: restart after rotating it.
- **The series.** Kept under Java's names, measured the same way: `vectispire_scans_queued` and
  `vectispire_scans_running` (without the `kind` label: sum Java's over it to compare), `vectispire_agents_enabled`,
  `vectispire_agents_online`. They are counted at the scrape, within 2 seconds; when the database does not answer in
  time they are **absent**, and `vectispire_database_counts_up` reads 0 — never a zero that would read as an empty
  queue. New: `vectispire_agents_known`, `vectispire_http_requests_total` and `vectispire_http_request_duration_seconds`
  (by route template, method and status — never the raw path), `vectispire_http_requests_in_flight` and
  `vectispire_http_max_in_flight`, `vectispire_db_pool_open_connections`, `_idle_connections` and
  `_max_connections`, `vectispire_build_info`. Gone: the JVM's, Hikari's and Spring's meters (`jvm_*`,
  `hikaricp_*`, `http_server_requests_seconds`), the scans' outcome counters, the ages
  (`vectispire_scans_queued_oldest_age_seconds`, `vectispire_agents_last_seen_age_seconds`), the outbox and
  `vectispire_metrics_snapshot_age_seconds`. Rewrite the alerts that read them.

The Helm chart can now render the `ServiceMonitor` for you: `metrics.serviceMonitor.enabled`.

### Certificate authorities

The Java control plane trusted its JVM's `cacerts`, or whatever keystore `-Djavax.net.ssl.trustStore`
named in its place, for every connection at once. Vectispire 2 verifies every TLS peer against the public
roots it carries (webpki) — never the image's or the host's store — and a destination behind a private CA
is given that CA as PEM, trusted **in place of** the public roots for that destination alone. Its name is
still verified; a bundle holding a leaf certificate, a CA that has lapsed or a file that cannot be read
stops the start, naming the variable.

| Destination | Java | Vectispire 2 |
|---|---|---|
| The database | Connector/J's `trustCertificateKeyStoreUrl` (a PKCS12 file), pgjdbc's `sslrootcert` | `VECTISPIRE_DB_SSL_ROOT_CERT`, a PEM file (or the URL's `sslrootcert` / `ssl-ca`); a keystore option in the URL stops the start |
| The mail relay | the JVM's trust store | `VECTISPIRE_MAIL_CA` — the PEM itself —, `VECTISPIRE_MAIL_CA_FILE` or `/run/secrets/VECTISPIRE_MAIL_CA` |
| The OIDC provider | the JVM's trust store | `VECTISPIRE_OIDC_CA`, the same three ways |
| A tracker, a forge, a SIEM collector | the CA pasted in the interface, or the JVM's trust store | the CA pasted in the interface — carried by the conversion, nothing to do |
| The agent's link to the control plane | the agent JVM's trust store (Helm's `agents.trustStore`) | `VECTISPIRE_TLS_CA_BUNDLE` on the agent, a PEM file (step 5) |

**Before the switch, list what the Java installation trusted through its JVM alone**: a CA imported into
`cacerts` or a `-Djavax.net.ssl.trustStore` reached the mail relay, the OIDC provider and any tracker,
forge or collector with no CA pasted for it. Each of those needs its CA set as above, or its first call
from Vectispire 2 fails on the certificate.

## 5. Replace the Java agent with the Rust agent

The Java agent is not served by Vectispire 2. Start the Rust agent (`vectispire-agent`) with the Java
agent's settings: it reads the same variables (`VECTISPIRE_URL` or `VECTISPIRE_AGENT_URL`,
`VECTISPIRE_AGENT_TOKEN`, `VECTISPIRE_AGENT_SIGNING_KEY`, `VECTISPIRE_AGENT_WAIT`…). The agent's
registration, its API key and its pinned signing key were carried by the conversion, so the same token and
the same key are accepted.

**A control plane behind a private CA**: the Java agent took a PKCS12 trust store through
`-Djavax.net.ssl.trustStore`; the Rust agent reads `VECTISPIRE_TLS_CA_BUNDLE`, the path of a PEM file of CA
certificates, trusted for its link to the control plane alone in place of the public roots. A leaf
certificate, a lapsed CA or a plain-HTTP `VECTISPIRE_AGENT_URL` beside it stops the start. The clones it runs
are `git`'s, which reads `SSL_CERT_FILE` and `SSL_CERT_DIR` for a forge behind a private CA.

**Upgrading Vectispire 2 later: the control plane first, then the agents.** A 2.Y control plane serves the
agents of 2.Y and of 2.(Y-1), so agents may follow at their own pace within one minor. An agent outside that
range is refused at its hello, and at its next claim if it was left running across the upgrade, with a 409
saying which side to update: "Update the agent." for an agent too old, "Upgrade the control plane first, then its
agents." for an agent newer than its control plane. The refused agent stops rather than polling.

## 6. Going back

Stop Vectispire 2 and its agent, restore the backup of step 2 (the Java database, its mirror), start the
Java control plane and its agent again. Anything done in Vectispire 2 since the switch is not carried back.

## Personal data after the switch

The conversion carries the Java database's personal data as it is — accounts, audit log, attributions.
From the first start, Vectispire 2 applies the retentions and the erasure described in
[`PERSONAL_DATA.md`](PERSONAL_DATA.md): deleting an account now erases the person from the audit log and the
attributions, in one transaction, and keeps the audit chain verifiable; decided account requests leave after
the evidence window. Accounts deleted under Java before the switch left their names behind: they are not
erased retroactively. Update your record of processing with that document.

## Database accounts and their privileges

Vectispire 2 uses two accounts on its database, and the conversion a third on Java's. None needs a
privilege on the server as a whole — no `SUPER`, `PROCESS`, `FILE` or `CREATE USER` on MySQL, no superuser,
`CREATEDB` or `CREATEROLE` on PostgreSQL — and none creates a database: Vectispire creates databases only in
its test suites.

| Account | Used for | Allowed to |
|---|---|---|
| the schema's owner (`vectispire_owner` below) | `vectispire migrate --to`, and `vectispire upgrade-schema` at each upgrade | read and write rows, and change the schema |
| the application's (`vectispire_app`) | every other start, and Vectispire 2 while it runs | read and write rows — nothing on the schema |
| the conversion's reader (`vectispire_reader`) | `vectispire migrate --from` | read the Java database |

**Why the application's account needs no more.** Running, Vectispire 2 sends `select` (some `for update`),
`insert`, `update` and `delete`, takes named locks that need no privilege (`get_lock` on MySQL,
`pg_advisory_lock` on PostgreSQL) and, on PostgreSQL, `lock table t_user` when it creates the first account,
which `update` on the table allows. Every `create` and `alter` is a migration's. At each start it reads its
schema's history and applies the migrations the database lacks: on a database already up to date that is a
read, so the application's account starts it.

```sql
-- MySQL: the schema's grants cover the tables later migrations create.
create database vectispire2 character set utf8mb4 collate utf8mb4_0900_ai_ci;
create user 'vectispire_owner'@'%' identified by '…';
grant select, insert, update, delete, create, alter, index, references, drop
  on vectispire2.* to 'vectispire_owner'@'%';
create user 'vectispire_app'@'%' identified by '…';
grant select, insert, update, delete on vectispire2.* to 'vectispire_app'@'%';

-- PostgreSQL (17 or later): the owner owns the database, so its `public` schema.
create role vectispire_owner login password '…';
create role vectispire_app login password '…';
create database vectispire2 owner vectispire_owner;
\c vectispire2
revoke all on database vectispire2 from public;
revoke create on schema public from public;
grant connect on database vectispire2 to vectispire_app;
grant usage on schema public to vectispire_app;
-- what the owner creates from now on, the application may use:
alter default privileges for role vectispire_owner in schema public
  grant select, insert, update, delete on tables to vectispire_app;
alter default privileges for role vectispire_owner in schema public
  grant usage on sequences to vectispire_app;
-- and, on a database whose tables already exist (converted before these lines ran):
grant select, insert, update, delete on all tables in schema public to vectispire_app;
grant usage on all sequences in schema public to vectispire_app;
```

- **The owner's list is the migrations' own.** Today's need `create`, `alter`, `index` (a `create index`) and
  `references` (a foreign key) on MySQL — refused without either one, the start names the privilege. `drop`
  is not used by any migration yet; it is in the list so that a release that drops a table does not stop
  there. On PostgreSQL the owner of the database owns its schema and needs nothing else.
- **The application's sequences** (PostgreSQL): `usage` lets an insert draw the next identifier
  (`t_issue_ticket`'s, a sequence of its own); without it, linking an issue to a ticket is refused.
- **The conversion's reader**: `select` on the Java database on MySQL. On PostgreSQL, `select` **and**
  `references` on its tables: PostgreSQL shows a table's keys in `information_schema` only to an account
  holding a privilege other than `select` on it, and the conversion reads every table's primary key there.
  `references` lets the account declare a foreign key towards those tables from a table of its own, which it
  cannot create where `create` was revoked from it; it changes no row.

  ```sql
  -- MySQL
  create user 'vectispire_reader'@'%' identified by '…';
  grant select on vectispire.* to 'vectispire_reader'@'%';
  -- PostgreSQL, connected to the Java database
  create role vectispire_reader login password '…';
  grant connect on database vectispire to vectispire_reader;
  grant usage on schema public to vectispire_reader;
  grant select, references on all tables in schema public to vectispire_reader;
  ```

  A Java database older than V106 is brought up to it by Java's own migrations after the copy, on the
  target: on MySQL, from a database older than V65, the owner then also needs `create routine` and
  `alter routine` (V65 drops duplicated foreign keys with a procedure it removes after). This path was not
  exercised with these grants; bringing Java to 1.0 final first avoids it.

**Upgrading.** Stop every instance, then run the new version's

```bash
VECTISPIRE_DB_URL=jdbc:mysql://db:3306/vectispire2 \
VECTISPIRE_DB_USER=vectispire_owner VECTISPIRE_DB_PASSWORD_FILE=/run/secrets/owner_db \
vectispire upgrade-schema
```

with the owner's credentials, and start the instances with the application's account. `upgrade-schema`
applies the migrations the database lacks — the same step, under the same lock, as a start — prints the
version reached (`schema up to date at version 5: applied [5]`, or `nothing to apply`) and exits: **the
owner's account never serves a request.** It reads `VECTISPIRE_DB_URL`, `VECTISPIRE_DB_USER`,
`VECTISPIRE_DB_PASSWORD` (or `_FILE`, or `/run/secrets/VECTISPIRE_DB_PASSWORD`) and the database's TLS
settings, nothing else: no `ENCRYPTION_KEY` is handed to the job that holds the schema's rights. Exit
status: `0` the schema current; `1` the connection or a migration failed (a Java database is refused here,
naming `vectispire migrate`); `2` refused before connecting — an argument, or a database setting. The name
is not `migrate-…` on purpose: `migrate` converts a Java database into a new one, once; `upgrade-schema` brings
Vectispire 2's own database to its version, at every upgrade. The Helm chart runs it as an init container under
`database.owner`, once the previous pod has stopped ([the chart's README](../../deploy/helm/vectispire/README.md#the-database)).

Started by mistake with the application's account on a database a version behind, a new version stops at
the first statement its account may not run, writing nothing: `upgrade-schema` under the owner then applies
the migration.

These grants were exercised on MySQL 9.4 and PostgreSQL 17.6: a fresh installation migrated by the owner,
the application's account starting on it — the first account created, sign-in, a password change, a
solution, an integration key issued and used, the audit chain verified, the maintenance tick's threat-feed
writes — and refused at start on an empty database; `vectispire migrate` from each engine with the reader into
a target owned by the owner, and the application's account starting on the result.

## For developers: supporting a newer Java version

The conversion knows exactly the versions whose Flyway files the tree carries
(a frozen copy in `vectispire-rust/crates/vectispire-storage/java-flyway/`, embedded at build time — the
legacy Java source tree has been removed from this branch) and the baseline generated from the newest of them. To support a Java
migration added later: copy its file byte for byte into that directory, add its Flyway checksum to
`java-flyway/CHECKSUMS`, regenerate the baseline
(`VECTISPIRE_WRITE_BASELINE=1` on `the_baseline_is_the_schema_java_builds` — MySQL on 9.4, PostgreSQL on
19), raise `BASELINE_JAVA_VERSION`, and run the migration suites on every engine. See
`vectispire-rust/ARCHITECTURE.md`, "The switch".
