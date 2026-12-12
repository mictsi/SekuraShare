using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.Postgresql;

[DbContext(typeof(PostgresqlSekuraShareDbContext))]
[Migration(MigrationId)]
public sealed class SecurityStatePostgresql : SecurityStateMigration
{
    public const string MigrationId = "20261212000600_SecurityStatePostgresql";
}
