#!/usr/bin/env bash
set -euo pipefail

# Test only ephemeral databases with random credentials and loopback ports.
postgres_id=
sql_id=
cleanup() {
    if [[ -n "$postgres_id" ]]; then docker stop "$postgres_id" >/dev/null; fi
    if [[ -n "$sql_id" ]]; then docker stop "$sql_id" >/dev/null; fi
}
trap cleanup EXIT

POSTGRES_PASSWORD="$(openssl rand -hex 32)"
MSSQL_SA_PASSWORD="$(openssl rand -hex 24)Aa1!"
export POSTGRES_PASSWORD MSSQL_SA_PASSWORD
postgres_id="$(docker run --rm -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD postgres:17-alpine)"
sql_id="$(docker run --rm -d -p 127.0.0.1::1433 -e MSSQL_SA_PASSWORD -e ACCEPT_EULA=Y -e MSSQL_PID=Developer mcr.microsoft.com/mssql/server:2022-latest)"

for attempt in {1..90}; do
    if docker exec "$postgres_id" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 &&
       docker exec "$sql_id" sh -c 'SQLCMDPASSWORD="$MSSQL_SA_PASSWORD" /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -Q "SELECT 1"' >/dev/null 2>&1; then
        break
    fi
    if [[ "$attempt" == 90 ]]; then
        echo "Test database startup timed out." >&2
        exit 1
    fi
    sleep 2
done

SEKURASHARE_PG_PORT="$(docker port "$postgres_id" 5432/tcp | cut -d: -f2)"
SEKURASHARE_SQL_PORT="$(docker port "$sql_id" 1433/tcp | cut -d: -f2)"
export SEKURASHARE_PG_PORT SEKURASHARE_SQL_PORT SEKURASHARE_PROVIDER_TESTS=1
dotnet test SekuraShare.Tests/SekuraShare.Tests.csproj --configuration Release --no-build \
    --filter 'FullyQualifiedName~StorageRegistrationTests.Migrate_Populated'
