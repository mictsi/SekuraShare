using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.SqlServer;

[DbContext(typeof(SqlServerSekuraShareDbContext))]
[Migration(MigrationId)]
public sealed class ReviewStateSqlServer : ReviewStateMigration
{
    public const string MigrationId = "20261227000200_ReviewStateSqlServer";
}
