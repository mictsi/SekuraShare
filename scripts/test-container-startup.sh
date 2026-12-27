#!/usr/bin/env bash
set -euo pipefail

image="${1:-sekurashare:ci}"
container_id=
data_volume=
keys_volume=
cleanup() {
    if [[ -n "$container_id" ]]; then docker stop "$container_id" >/dev/null || true; fi
    if [[ -n "$data_volume" ]]; then docker volume rm "$data_volume" >/dev/null; fi
    if [[ -n "$keys_volume" ]]; then docker volume rm "$keys_volume" >/dev/null; fi
}
trap cleanup EXIT

TEST_SECRET="$(openssl rand -base64 32)"
export TEST_SECRET
AdminAuth__PasswordHash="$(docker run --rm --network none -e TEST_SECRET "$image" hash-admin-password --password-env-var TEST_SECRET)"
unset TEST_SECRET
Encryption__Passphrase="$(openssl rand -base64 32)"
export AdminAuth__PasswordHash Encryption__Passphrase
data_volume="$(docker volume create)"
keys_volume="$(docker volume create)"

# The replacement container must start from the existing database without applying migrations.
for migrate in true false; do
    container_id="$(docker run --rm -d -p 127.0.0.1::8080 -e AdminAuth__PasswordHash -e Encryption__Passphrase \
        -e "SqliteStorage__ApplyMigrationsOnStartup=$migrate" -v "$data_volume:/app/data" -v "$keys_volume:/app/keys" "$image")"
    host="$(docker port "$container_id" 8080/tcp)"
    for attempt in {1..30}; do
        if curl --silent --fail --max-time 5 "http://$host/health" | grep -qx Healthy; then break; fi
        if [[ "$attempt" == 30 ]] || ! docker inspect "$container_id" >/dev/null 2>&1; then
            echo "The application did not become ready." >&2
            exit 1
        fi
        sleep 1
    done
    curl --silent --fail "http://$host/account/login" >/dev/null
    docker exec "$container_id" sh -ec 'test "$(id -u)" != 0 && test -s /app/data/sekurashare.db && test -s /app/keys/key-*.xml'
    docker stop "$container_id" >/dev/null
    container_id=
done
