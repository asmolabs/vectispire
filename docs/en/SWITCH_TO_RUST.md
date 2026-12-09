# Switching from the Java control plane to Vectispire 2 (Rust)

Vectispire 2 is the Rust control plane. It does not open the Java control plane's database in place: it
**converts** it, once, into a new database of its own, with `vectispire migrate`. The switch is offline
and one way. Going back is restoring the backup you take in step 2 — nothing else.

The conversion only **reads** the Java database. It writes nothing there, so until you restore or drop it,
the Java database stays exactly as Java left it.

## 1. Before you start

- **The Java version.** A Vectispire 2 build converts a Java database at any version up to the newest
  its tree carries (Java's Flyway version **V102** for this build — Java 1.0 final). An older Java database
  is converted through Java's own migrations, played on the copied rows exactly as the Java control plane
  would have played them. A *newer* one is refused: convert it with a Vectispire 2 build that knows that
  version. Bringing the Java installation to its last release first is the simplest path.
- **The keys.** Have the Java control plane's `ENCRYPTION_KEY` (and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`,
  if a rotation was under way). The conversion copies every sealed value as it is; Vectispire 2 opens them
  with the same key, and the conversion counts, on both sides, how many open under it.
- **An empty database for Vectispire 2**, MySQL (8.4 LTS or 9.x) or PostgreSQL (17 or later), with a user
  allowed to create tables. It may be on the other engine than the Java one: MySQL → PostgreSQL and back
  are both converted.

```sql
-- MySQL
create database vectispire2 character set utf8mb4 collate utf8mb4_0900_ai_ci;
create user 'vectispire2'@'%' identified by '…';
grant all on vectispire2.* to 'vectispire2'@'%';
-- PostgreSQL
create user vectispire2 password '…';
create database vectispire2 owner vectispire2;
```

## 2. Stop Java, then back up

1. **Stop the Java agent(s), then the Java control plane.** Nothing may write to the Java database while it
   is copied: the conversion compares every table's count with the source's at the end and fails if a row
   appeared meanwhile.
2. **Back up** the database, the audit mirror and — separately — the key, as
   [`BACKUP_AND_RESTORE.md`](BACKUP_AND_RESTORE.md) describes. This backup is your way back.

## 3. Convert

```bash
export ENCRYPTION_KEY=…                       # the Java control plane's
export VECTISPIRE_MIGRATE_FROM_USER=vectispire VECTISPIRE_MIGRATE_FROM_PASSWORD_FILE=/run/secrets/java_db
export VECTISPIRE_MIGRATE_TO_USER=vectispire2  VECTISPIRE_MIGRATE_TO_PASSWORD_FILE=/run/secrets/rust_db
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
- The source user only needs to read; a read-only account is a good idea.

The log goes to standard output, a line per step, each table with its row count:

```
2026-12-08T14:07:10Z migrate: source: a Java database on mysql, at V102 (this build converts up to V102)
2026-12-08T14:07:10Z migrate: target: history opened, the import marked unfinished
2026-12-08T14:07:10Z migrate: target: Rust's baseline (Java V102) created
2026-12-08T14:07:10Z migrate: plan: 82 tables in foreign-key order, 0 foreign keys deferred
2026-12-08T14:07:10Z migrate:   t_issue: 18234 rows in 2210 ms
…
2026-12-08T14:07:10Z migrate: verified: 82 tables, 412907 rows, every count equal to the source's and every table read back to its digest
2026-12-08T14:07:10Z migrate: target: Rust migrations [2] applied
2026-12-08T14:07:10Z migrate: audit chain: verified (0 entries from before the chain)
2026-12-08T14:07:11Z migrate: sealed values: 41 open under the configured keys, 0 do not
2026-12-08T14:07:11Z migrate: done in 74s: 82 tables, 412907 rows, Java V102 → Rust schema [2]. Start Vectispire 2 on the target.
```

**What it checks before declaring the target converted:**

- every table holds the source's number of rows, and every table, read back, gives the digest of the rows
  as they were written — nothing lost, nothing altered on the way;
- the audit chain verifies on the target with the same verdict as on the source;
- the sealed values (SSH keys, Git tokens, second factors, tracker and webhook secrets, the signing key)
  open under the configured keys as they do on the source;
- the schema's history is the one a Vectispire 2 start accepts.

**Exit status**: `0` converted; `2` refused, nothing written (a source that is not a Java database, a
newer Java version, a failed Flyway migration, a target that is not empty, a usage error); `1` failed after
it began writing. In the last case the target is **marked unfinished**: Vectispire 2 refuses to start on
it. Drop it, create it empty again, fix the cause the log names, and run the command again.

**Between engines**, two differences of the engines themselves can stop a conversion: PostgreSQL compares
names exactly and MySQL by its collation, so two accounts `Alice` and `alice` on PostgreSQL cannot both
exist on MySQL (the conversion fails on that unique key, naming the table); and a few of the Java MySQL
schema's columns keep whole seconds, so PostgreSQL's fractions of a second are dropped there.

## 4. Start Vectispire 2

Point Vectispire 2 at the converted database (`VECTISPIRE_DB_URL`, `VECTISPIRE_DB_USER`,
`VECTISPIRE_DB_PASSWORD`) with the **same** `ENCRYPTION_KEY`. Keep `VECTISPIRE_AUDIT_MIRROR` pointing at the
same mirror file: the chain's entries and hashes were copied unchanged. Everyone signs in with the same
password; API keys keep working; sessions open at the switch remain valid until they expire.

Started on the Java database by mistake, Vectispire 2 refuses it and names the command above.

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
- **Only `ENCRYPTION_KEY` seals.** With it unset and `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS` set, the previous
  keys open what they sealed, but no secret can be saved until `ENCRYPTION_KEY` is set.
- **No JVM trust store.** `-Djavax.net.ssl.trustStore` (in `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS`), a CA
  imported into the JVM's `cacerts`, and the Helm chart's `trustStore` values are not read. See below.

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

## 6. Going back

Stop Vectispire 2 and its agent, restore the backup of step 2 (the Java database, its mirror), start the
Java control plane and its agent again. Anything done in Vectispire 2 since the switch is not carried back.

## For developers: supporting a newer Java version

The conversion knows exactly the versions whose Flyway files the tree carries
(a frozen copy in `vectispire-rust/crates/vectispire-storage/java-flyway/`, embedded at build time, never
read from `vectispire-java/`) and the baseline generated from the newest of them. To support a Java
migration added later: copy its file byte for byte into that directory, add its Flyway checksum to
`java-flyway/CHECKSUMS`, regenerate the baseline
(`VECTISPIRE_WRITE_BASELINE=1` on `the_baseline_is_the_schema_java_builds` — MySQL on 9.4, PostgreSQL on
19), raise `BASELINE_JAVA_VERSION`, and run the migration suites on every engine. See
`vectispire-rust/ARCHITECTURE.md`, "The switch".
