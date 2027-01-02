#!/usr/bin/env bash
set -Eeuo pipefail

PG_USER="postgres"
PG_DATABASE="fraudlens_pitr"
PG_PASSWORD="fraudlens-pitr-ci-only-password"
RUN_SUFFIX="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
RESOURCE_PREFIX="fraudlens-pitr-${RUN_SUFFIX//[^a-zA-Z0-9-]/-}"
NETWORK="${RESOURCE_PREFIX}-network"
SOURCE_CONTAINER="${RESOURCE_PREFIX}-source"
RESTORE_CONTAINER="${RESOURCE_PREFIX}-restore"
ARCHIVE_VOLUME="${RESOURCE_PREFIX}-wal-archive"
BASEBACKUP_VOLUME="${RESOURCE_PREFIX}-basebackup"
TEMP_DIR="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
RESTORE_ENTRYPOINT="${TEMP_DIR}/${RESOURCE_PREFIX}-restore-entrypoint.sh"
DIAGNOSTICS_LOG="${TEMP_DIR}/${RESOURCE_PREFIX}-diagnostics.log"

fail() {
    printf 'PostgreSQL PITR check failed: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    local exit_code=$?
    if [[ "$exit_code" -ne 0 ]]; then
        {
            printf '%s\n' '--- Source PostgreSQL logs ---'
            docker logs "$SOURCE_CONTAINER" 2>&1 || true
            printf '%s\n' '--- PITR restore PostgreSQL logs ---'
            docker logs "$RESTORE_CONTAINER" 2>&1 || true
        } >"$DIAGNOSTICS_LOG" 2>&1 || true
        printf 'PITR diagnostics written to %s\n' "$DIAGNOSTICS_LOG" >&2
    fi
    docker rm -f "$RESTORE_CONTAINER" "$SOURCE_CONTAINER" >/dev/null 2>&1 || true
    docker volume rm "$ARCHIVE_VOLUME" "$BASEBACKUP_VOLUME" >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    rm -f "$RESTORE_ENTRYPOINT"
    exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$TEMP_DIR"
docker network create "$NETWORK" >/dev/null
docker volume create "$ARCHIVE_VOLUME" >/dev/null
docker volume create "$BASEBACKUP_VOLUME" >/dev/null

# Named volumes are initialized by Docker as root. Grant the PostgreSQL image
# user access before the archive worker or pg_basebackup writes into them.
docker run --rm --user root \
    --volume "$ARCHIVE_VOLUME:/wal-archive" \
    --volume "$BASEBACKUP_VOLUME:/basebackup" \
    --entrypoint bash postgres:16 \
    -ec 'chown -R postgres:postgres /wal-archive /basebackup'

docker run -d --name "$SOURCE_CONTAINER" --network "$NETWORK" \
    -e POSTGRES_USER="$PG_USER" \
    -e POSTGRES_PASSWORD="$PG_PASSWORD" \
    -e POSTGRES_DB="$PG_DATABASE" \
    --volume "$ARCHIVE_VOLUME:/wal-archive" \
    --volume "$BASEBACKUP_VOLUME:/basebackup" \
    postgres:16 \
    -c wal_level=replica \
    -c max_wal_senders=5 \
    -c archive_mode=on \
    -c archive_timeout=2s \
    -c "archive_command=cp %p /wal-archive/%f" >/dev/null

source_ready=0
for attempt in $(seq 1 90); do
    if docker exec "$SOURCE_CONTAINER" pg_isready -h 127.0.0.1 -U "$PG_USER" -d "$PG_DATABASE" >/dev/null 2>&1; then
        source_ready=1
        break
    fi
    sleep 1
done
[[ "$source_ready" -eq 1 ]] || fail "source PostgreSQL did not become ready"

docker exec -i -u postgres "$SOURCE_CONTAINER" \
    psql -X -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DATABASE" <<'SQL'
CREATE TABLE pitr_probe (
    marker text PRIMARY KEY,
    inserted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO pitr_probe(marker) VALUES ('before-target');
SELECT pg_switch_wal();
SQL

# Create a physical cluster backup. -X stream includes the WAL required to
# make the base backup consistent; subsequent WAL is supplied by archive_mode.
docker exec -u postgres -e PGPASSWORD="$PG_PASSWORD" "$SOURCE_CONTAINER" \
    pg_basebackup \
    --host=127.0.0.1 \
    --port=5432 \
    --username="$PG_USER" \
    --pgdata=/basebackup \
    --format=plain \
    --wal-method=stream \
    --progress

docker exec "$SOURCE_CONTAINER" test -s /basebackup/backup_label \
    || fail "pg_basebackup did not produce a valid backup_label"

TARGET_TIME="$(
    docker exec -u postgres "$SOURCE_CONTAINER" \
        psql -X -A -t -q -U "$PG_USER" -d "$PG_DATABASE" \
        -c "SELECT to_char((clock_timestamp() + interval '12 seconds') AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') || '+00';" \
        | tr -d '\r'
)"
[[ -n "$TARGET_TIME" ]] || fail "could not obtain the PostgreSQL UTC recovery target"

# Make the post-target transaction occur strictly after the selected recovery time.
sleep 14
docker exec -i -u postgres "$SOURCE_CONTAINER" \
    psql -X -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DATABASE" <<'SQL'
INSERT INTO pitr_probe(marker) VALUES ('after-target');
SQL

POST_TARGET_WAL="$(
    docker exec -u postgres "$SOURCE_CONTAINER" \
        psql -X -A -t -q -U "$PG_USER" -d "$PG_DATABASE" \
        -c "SELECT pg_walfile_name(pg_current_wal_lsn());" \
        | tr -d '\r'
)"
[[ "$POST_TARGET_WAL" =~ ^[[:xdigit:]]{24}$ ]] \
    || fail "could not identify the WAL segment containing the post-target transaction"

# Rotate the segment and wait until archive_command has persisted it.
docker exec -u postgres "$SOURCE_CONTAINER" \
    psql -X -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DATABASE" \
    -c "SELECT pg_switch_wal();" >/dev/null

archived=0
for attempt in $(seq 1 45); do
    if docker exec "$SOURCE_CONTAINER" test -s "/wal-archive/$POST_TARGET_WAL" >/dev/null 2>&1; then
        archived=1
        break
    fi
    sleep 1
done
[[ "$archived" -eq 1 ]] || fail "WAL segment $POST_TARGET_WAL was not archived"

docker stop --time 30 "$SOURCE_CONTAINER" >/dev/null

cat >"$RESTORE_ENTRYPOINT" <<'RESTORE'
#!/usr/bin/env bash
set -Eeuo pipefail
: "${PITR_TARGET_TIME:?PITR_TARGET_TIME must be set}"
PGDATA="${PGDATA:-/var/lib/postgresql/data}"
if [[ ! -s "$PGDATA/backup_label" ]]; then
    printf '%s\n' 'Physical base backup is missing backup_label.' >&2
    exit 1
fi
{
    printf "restore_command = 'cp /wal-archive/%%f %%p'\n"
    printf "recovery_target_time = '%s'\n" "$PITR_TARGET_TIME"
    printf "recovery_target_inclusive = 'false'\n"
    printf "recovery_target_action = 'promote'\n"
    printf "recovery_target_timeline = 'latest'\n"
} >>"$PGDATA/postgresql.auto.conf"
touch "$PGDATA/recovery.signal"
chown -R postgres:postgres "$PGDATA"
exec /usr/local/bin/docker-entrypoint.sh postgres
RESTORE
chmod 700 "$RESTORE_ENTRYPOINT"

RESTORE_STARTED_AT="$(date +%s)"
docker run -d --name "$RESTORE_CONTAINER" --network "$NETWORK" --user root \
    -e POSTGRES_USER="$PG_USER" \
    -e POSTGRES_PASSWORD="$PG_PASSWORD" \
    -e POSTGRES_DB="$PG_DATABASE" \
    -e PITR_TARGET_TIME="$TARGET_TIME" \
    --volume "$ARCHIVE_VOLUME:/wal-archive:ro" \
    --volume "$BASEBACKUP_VOLUME:/var/lib/postgresql/data" \
    --volume "$RESTORE_ENTRYPOINT:/usr/local/bin/fraudlens-pitr-restore:ro" \
    --entrypoint bash postgres:16 \
    /usr/local/bin/fraudlens-pitr-restore >/dev/null

recovered=0
for attempt in $(seq 1 120); do
    running="$(docker inspect --format '{{.State.Running}}' "$RESTORE_CONTAINER" 2>/dev/null || printf 'false')"
    if [[ "$running" != "true" ]]; then
        docker logs "$RESTORE_CONTAINER" >&2 || true
        fail "PITR restore container exited before recovery completed"
    fi
    recovery_state="$(
        docker exec -u postgres "$RESTORE_CONTAINER" \
            psql -X -A -t -q -U "$PG_USER" -d "$PG_DATABASE" \
            -c "SELECT pg_is_in_recovery();" 2>/dev/null | tr -d '\r' || true
    )"
    if [[ "$recovery_state" == "f" ]]; then
        recovered=1
        break
    fi
    sleep 1
done
[[ "$recovered" -eq 1 ]] || fail "PITR did not reach its target and promote within 120 seconds"

BEFORE_ROWS="$(
    docker exec -u postgres "$RESTORE_CONTAINER" \
        psql -X -A -t -q -U "$PG_USER" -d "$PG_DATABASE" \
        -c "SELECT count(*) FROM pitr_probe WHERE marker = 'before-target';" \
        | tr -d '\r'
)"
AFTER_ROWS="$(
    docker exec -u postgres "$RESTORE_CONTAINER" \
        psql -X -A -t -q -U "$PG_USER" -d "$PG_DATABASE" \
        -c "SELECT count(*) FROM pitr_probe WHERE marker = 'after-target';" \
        | tr -d '\r'
)"
IS_IN_RECOVERY="$(
    docker exec -u postgres "$RESTORE_CONTAINER" \
        psql -X -A -t -q -U "$PG_USER" -d "$PG_DATABASE" \
        -c "SELECT pg_is_in_recovery();" \
        | tr -d '\r'
)"

[[ "$BEFORE_ROWS" == "1" ]] || fail "pre-target transaction was not recovered"
[[ "$AFTER_ROWS" == "0" ]] || fail "post-target transaction was incorrectly recovered"
[[ "$IS_IN_RECOVERY" == "f" ]] || fail "recovery did not promote the restored cluster"

RESTORE_ELAPSED_SECONDS="$(( $(date +%s) - RESTORE_STARTED_AT ))"
printf 'PITR target UTC: %s\n' "$TARGET_TIME"
printf 'Archived WAL segment containing post-target transaction: %s\n' "$POST_TARGET_WAL"
printf 'Recovered pre-target marker rows: %s\n' "$BEFORE_ROWS"
printf 'Recovered post-target marker rows: %s\n' "$AFTER_ROWS"
printf 'Promoted out of recovery: %s\n' "$IS_IN_RECOVERY"
printf 'CI-local PITR restore duration seconds: %s\n' "$RESTORE_ELAPSED_SECONDS"
