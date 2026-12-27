using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.Postgresql;

[DbContext(typeof(PostgresqlSekuraShareDbContext))]
[Migration(MigrationId)]
public sealed class ReviewStatePostgresql : ReviewStateMigration
{
    public const string MigrationId = "20261227000300_ReviewStatePostgresql";
}
