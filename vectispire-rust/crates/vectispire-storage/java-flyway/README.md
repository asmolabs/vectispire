# Java's Flyway migrations, frozen

`common/`, `mysql/` and `postgresql/` are the Java control plane's Flyway migrations
(`vectispire-java/vectispire-core/src/main/resources/db/migration/`), copied **byte for byte**: V1–V102 on
2026-12-09 from `ba92f78f1`, then V103–V106 on 2026-12-11 from `develop` at `d0d24f642` (the forges' branches,
the scans' evidence, the standing triage rules — Java's 1.0 release candidates kept adding migrations after
the first copy). `develop`'s Java is the last Java version (decided on 2026-12-11): V106 is Java 1.0 final's
schema, nothing is added here any more, and this copy is the one authority for what a Java database at version
N holds — `vectispire-java/` can go. `build.rs` embeds it; `vectispire migrate` reads a Java
database against it and rebuilds an older version from it; `scripts/test-databases.sh` migrates each
server's `flyway_oracle` from it with the real Flyway 12.4.0.

**Never edit a file here.** Flyway recorded each file's checksum in every Java installation's
`flyway_schema_history`; an edited file refuses that history, and the conversion refuses the database.
`CHECKSUMS` lists every file with the checksum Flyway computes for it (`java_schema::checksum`, proven
equal to Flyway's by `tests/database.rs` against the real Flyway on every server, and four of them
pinned from a real Flyway run in `java_schema`'s unit tests); `the_frozen_copy_is_unchanged` fails the
build's tests when a file is edited, added or removed.

The same rule as Java's: a version lives in `common/` or in both engine directories, never in both
places (`java_schema::migrations` refuses it).
