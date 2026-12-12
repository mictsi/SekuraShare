using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.SqlServer;

[DbContext(typeof(SqlServerSekuraShareDbContext))]
[Migration(MigrationId)]
public sealed class SecurityStateSqlServer : SecurityStateMigration
{
    public const string MigrationId = "20261212000500_SecurityStateSqlServer";
}
