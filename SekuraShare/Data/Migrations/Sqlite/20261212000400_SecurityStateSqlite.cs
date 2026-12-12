using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.Sqlite;

[DbContext(typeof(SqliteSekuraShareDbContext))]
[Migration(MigrationId)]
public sealed class SecurityStateSqlite : SecurityStateMigration
{
    public const string MigrationId = "20261212000400_SecurityStateSqlite";
}
