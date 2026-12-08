#!/bin/sh
# Runs the database suites on one server: starts it (or reuses the one this script started before),
# migrates its `flyway_oracle` with the real Flyway the Java control plane ships, then runs the tests.
#
#   scripts/test-databases.sh mysql|mysql84|postgres17|postgres19 [extra cargo test arguments]
#   scripts/test-databases.sh cross [extra cargo test arguments]
#
# `cross` prepares MySQL 9.4 and PostgreSQL 17 both and runs `tests/java_migration_cross.rs` — a Java
# database converted from one engine to the other and back — with the second server's URL in
# VECTISPIRE_TEST_SECOND_DB_URL (the `cross-engine-tests` feature).
#
# The same in CI (.github/workflows/rust.yml) and on a machine, so a red run reproduces locally. The
# containers are this script's own (`vectispire-rust-test-*`): it never touches another database.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
migrations="$(cd "$here/../vectispire-java/vectispire-core/src/main/resources/db/migration" && pwd)"
mode="${1:?usage: test-databases.sh mysql|mysql84|postgres17|postgres19|cross}"
shift

# Starts the server `$1` names (or reuses the one this script started before), migrates its
# `flyway_oracle` with the real Flyway, and leaves its test URL in `$url`.
prepare() {
engine="$1"
# One server's settings never reach the next one `cross` prepares.
server_args=""; tune=""
# Pinned by digest, as every image the pipelines run.
flyway="flyway/flyway:12.4.0@sha256:5be18367a9b3979a9f37234c371b80da457a448fb9577bd94d4bf24d923fafac"
password="rust-test"
case "$engine" in
  mysql|mysql84)
    # 9.4 and the 8.4 LTS, the two the Java campaign runs (Engine.java, decision 0043 §3): an
    # installation on the LTS is the common case, and the two differ on what a suite can see — the
    # default collation's padding, the optimizer, which statements are still deprecated.
    if [ "$engine" = mysql ]; then
      image="mysql:9.4.0@sha256:135bc87cce147c3d28cecb9ad270b814cb52805af7ddeea83bfcaf157d05a6b2"
      name=vectispire-rust-test-mysql; port=3317
    else
      image="mysql:8.4.13@sha256:a0225d1ea6631c8bc2385dc4c2faba17bbf1834ecf369e1659a9a382bd8d5dd7"
      name=vectispire-rust-test-mysql84; port=3318
    fi
    inner=3306; vendor=mysql
    run_env="-e MYSQL_ROOT_PASSWORD=$password -e MYSQL_DATABASE=vectispire_test"
    # A test server needs no durability: every suite creates its databases and replays some hundred
    # migrations, DDL that MySQL otherwise flushes to disk statement by statement — the campaign took
    # over an hour. Semantics are untouched; the table-definition cache is left at its default, since
    # its evictions are what showed the purge's error 1615 (storage::target_admin).
    server_args="--skip-log-bin --innodb-flush-log-at-trx-commit=2 --innodb-doublewrite=DETECT_ONLY"
    # Applied to a server started before these arguments existed, without restarting it under a run.
    tune="mysql -uroot -p$password -e \"set persist innodb_flush_log_at_trx_commit=2; set persist sync_binlog=0; set global innodb_doublewrite='DETECT_ONLY'\""
    ready="mysqladmin ping -h 127.0.0.1 -uroot -p$password --silent"
    url="mysql://root:$password@127.0.0.1:$port/vectispire_test"
    jdbc="jdbc:mysql://127.0.0.1:$inner/flyway_oracle?allowPublicKeyRetrieval=true&useSSL=false"
    user=root
    create="mysql -uroot -p$password -e 'create database if not exists flyway_oracle'"
    ;;
  postgres17|postgres19)
    if [ "$engine" = postgres17 ]; then
      image="postgres:17.6-alpine@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94"
      name=vectispire-rust-test-postgres; port=5437
    else
      image="postgres:19.0-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"
      name=vectispire-rust-test-postgres19; port=5438
    fi
    inner=5432; vendor=postgresql
    run_env="-e POSTGRES_PASSWORD=$password -e POSTGRES_DB=vectispire_test"
    ready="pg_isready -U postgres -q"
    url="postgres://postgres:$password@127.0.0.1:$port/vectispire_test"
    jdbc="jdbc:postgresql://127.0.0.1:$inner/flyway_oracle"
    user=postgres
    create="psql -U postgres -qtc \"select 1 from pg_database where datname = 'flyway_oracle'\" | grep -q 1 || psql -U postgres -qc 'create database flyway_oracle'"
    ;;
  *) echo "test-databases.sh: unknown engine $engine" >&2; exit 2 ;;
esac

if ! docker ps --format '{{.Names}}' | grep -qx "$name"; then
  docker rm -f "$name" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  docker run -d --name "$name" -p "127.0.0.1:$port:$inner" $run_env "$image" ${server_args:-} >/dev/null
fi
tries=0
until docker exec "$name" sh -c "$ready" >/dev/null 2>&1; do
  tries=$((tries + 1)); [ "$tries" -lt 120 ] || { echo "$name never became ready" >&2; exit 1; }
  sleep 1
done
sleep 2
docker exec "$name" sh -c "$create"
[ -z "${tune:-}" ] || docker exec "$name" sh -c "$tune" >/dev/null 2>&1

# MigrationDialect's placeholders, one argument each.
if [ "$vendor" = mysql ]; then
  placeholders="-placeholders.ts=datetime(6)|-placeholders.id=bigint auto_increment primary key|-placeholders.bool=bit(1)|-placeholders.true=b'1'|-placeholders.false=b'0'|-placeholders.text=longtext|-placeholders.double=double|-placeholders.bytes=longblob"
else
  placeholders="-placeholders.ts=timestamp with time zone|-placeholders.id=bigint generated always as identity primary key|-placeholders.bool=boolean|-placeholders.true=true|-placeholders.false=false|-placeholders.text=text|-placeholders.double=double precision|-placeholders.bytes=bytea"
fi
old_ifs="$IFS"; IFS='|'
# shellcheck disable=SC2086
docker run --rm --network "container:$name" -v "$migrations:/m:ro" "$flyway" \
  "-url=$jdbc" "-user=$user" "-password=$password" \
  "-locations=filesystem:/m/common,filesystem:/m/$vendor" $placeholders migrate >/dev/null
IFS="$old_ifs"

}

if [ "$mode" = cross ]; then
  prepare mysql; first="$url"
  prepare postgres17; second="$url"
  cd "$here"
  CARGO_INCREMENTAL=0 VECTISPIRE_TEST_DB_URL="$first" VECTISPIRE_TEST_SECOND_DB_URL="$second" \
    cargo test --locked -p vectispire-server --features vectispire-server/cross-engine-tests \
    --test java_migration_cross "$@"
  exit
fi
prepare "$mode"
cd "$here"
# No incremental cache here, as in CI: these builds are rebuilt per engine and per feature set, and
# their incremental directories were what filled the disk (17 GB) for no speed anyone waited on.
CARGO_INCREMENTAL=0 VECTISPIRE_TEST_DB_URL="$url" cargo test --locked -p vectispire-storage -p vectispire-server \
  --features vectispire-server/db-tests "$@"
