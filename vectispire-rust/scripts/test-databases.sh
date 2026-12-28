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
#
# **Each run's databases carry the run's name** (`storage::fixtures::database_name`): two campaigns on one
# server — two sessions, a session and CI — used to drop and recreate each other's databases under their
# feet, with fixed names. The run is VECTISPIRE_TEST_RUN, fourteen hex digits: its start in Unix seconds,
# then six of its own. At its end the script drops the run's databases (kept with VECTISPIRE_TEST_KEEP=1,
# to look at a failure); at its start it drops those of runs started more than STALE_HOURS ago — a run
# killed before its own cleanup. Both are strictly `vectispire_rust_…_z<run>`: the migrated templates
# (named by their content and shared, unsuffixed), `flyway_oracle` and every other database are left alone.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
migrations="$here/crates/vectispire-storage/java-flyway"
mode="${1:?usage: test-databases.sh mysql|mysql84|postgres17|postgres19|cross}"
shift

# Long enough for the slowest campaign this machine runs (about two hours on MySQL) to finish with room.
STALE_HOURS=6
if [ -z "${VECTISPIRE_TEST_RUN:-}" ]; then
  VECTISPIRE_TEST_RUN="$(printf '%08x' "$(date +%s)")$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
fi
case "$VECTISPIRE_TEST_RUN" in
  *[!0-9a-f]*) echo "test-databases.sh: VECTISPIRE_TEST_RUN must be fourteen lower-case hex digits" >&2; exit 2 ;;
esac
[ "${#VECTISPIRE_TEST_RUN}" -eq 14 ] || { echo "test-databases.sh: VECTISPIRE_TEST_RUN must be fourteen lower-case hex digits" >&2; exit 2; }
export VECTISPIRE_TEST_RUN
echo "test-databases.sh: run $VECTISPIRE_TEST_RUN"

# The run's test databases on the server `$1` (a container of this script's), one per line: every
# `vectispire_rust_…_z<14 hex>`, the run's own or another's.
suffixed() {
  case "$2" in
    mysql) docker exec -e MYSQL_PWD=rust-test "$1" mysql -uroot -N -B \
             -e "select schema_name from information_schema.schemata where schema_name like 'vectispire%'" ;;
    *) docker exec "$1" psql -U postgres -At -c "select datname from pg_database where datname like 'vectispire%'" ;;
  esac | grep -E '^vectispire_rust_[a-z0-9_]*_z[0-9a-f]{14}$' || true
}

# Drops the databases named on stdin, one statement each (PostgreSQL refuses `drop database` in a
# transaction, which several statements in one `-c` would be).
drop_named() {
  case "$2" in
    mysql) sed 's/.*/drop database if exists `&`;/' | docker exec -i -e MYSQL_PWD=rust-test "$1" mysql -uroot ;;
    *) sed 's/.*/drop database if exists "&" with (force);/' | docker exec -i "$1" psql -U postgres -q >/dev/null ;;
  esac
}

# The databases of runs that started more than STALE_HOURS ago — never this run's, never an unsuffixed one.
sweep_stale() {
  oldest=$(( $(date +%s) - STALE_HOURS * 3600 ))
  stale="$(suffixed "$1" "$2" | while read -r database; do
    run="${database##*_z}"
    started=$((0x$(printf '%s' "$run" | cut -c1-8)))
    if [ "$run" != "$VECTISPIRE_TEST_RUN" ] && [ "$started" -lt "$oldest" ]; then echo "$database"; fi
  done)"
  if [ -n "$stale" ]; then
    echo "test-databases.sh: dropping $(printf '%s\n' "$stale" | wc -l | tr -d ' ') databases of runs older than ${STALE_HOURS}h on $1"
    printf '%s\n' "$stale" | drop_named "$1" "$2"
  fi
}

# Every server this run prepared, `container:vendor`, and the run's own databases dropped there at exit
# — a failure's included, unless VECTISPIRE_TEST_KEEP is set.
prepared=""
finish() {
  status=$?
  if [ -z "${VECTISPIRE_TEST_KEEP:-}" ]; then
    for server in $prepared; do
      suffixed "${server%%:*}" "${server##*:}" | grep -E "_z${VECTISPIRE_TEST_RUN}\$" | drop_named "${server%%:*}" "${server##*:}" || true
    done
  fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Starts the server `$1` names (or reuses the one this script started before), migrates its
# `flyway_oracle` with the real Flyway, and leaves its test URL in `$url`.
prepare() {
engine="$1"
# One server's settings never reach the next one `cross` prepares.
server_args=""; tune=""
# Pinned by digest, as every image the pipelines run.
flyway="flyway/flyway:12.4.0@sha256:5be18367a9b3979a9f37234c371b80da457a448fb9577bd94d4bf24d923fafac"
password="rust-test"
# Several campaigns share one server (see `postgres17` below): room for all of them.
max_connections=500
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
    # The connection ceiling is raised for the reason PostgreSQL's is, below.
    server_args="--skip-log-bin --innodb-flush-log-at-trx-commit=2 --innodb-doublewrite=DETECT_ONLY --max-connections=$max_connections"
    # Applied to a server started before these arguments existed, without restarting it under a run.
    tune="mysql -uroot -p$password -e \"set persist innodb_flush_log_at_trx_commit=2; set persist sync_binlog=0; set global innodb_doublewrite='DETECT_ONLY'; set persist max_connections=$max_connections\""
    ceiling="mysql -uroot -p$password -N -B -e 'select @@max_connections' 2>/dev/null"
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
    # **The server's connection ceiling, not a pool, is what a loaded campaign runs out of.** PostgreSQL's
    # default is 100, and one test binary runs its cases in parallel, each with a pool of four, an admin
    # connection and the template's; several campaigns on one server — sessions side by side, as on a
    # developer's machine — passed it. PostgreSQL then refuses the connection (`too many clients`, 53300),
    # which sqlx retries in silence until the pool's acquire timeout and reports as `PoolTimedOut`: the
    # concurrent audit writers' test, the hungriest, failed "out of pool connections" with its chain intact.
    server_args="-c max_connections=$max_connections"
    # A server started before the argument keeps its ceiling until it restarts, which a script sharing it
    # with other runs must not do: the setting is persisted for that restart, and the shortfall said.
    tune="psql -U postgres -qc 'alter system set max_connections = $max_connections'"
    ceiling="psql -U postgres -Atc 'show max_connections'"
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
allowed="$(docker exec "$name" sh -c "$ceiling" | tr -d '[:space:]')"
if [ "${allowed:-0}" -lt "$max_connections" ]; then
  echo "test-databases.sh: $name allows $allowed connections, not $max_connections, until it restarts; a loaded campaign may be refused connections ('too many clients')" >&2
fi
prepared="$prepared $name:$vendor"
sweep_stale "$name" "$vendor"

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
