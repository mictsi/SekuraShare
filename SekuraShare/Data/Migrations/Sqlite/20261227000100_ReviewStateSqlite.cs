using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.Sqlite;

[DbContext(typeof(SqliteSekuraShareDbContext))]
[Migration(MigrationId)]
public sealed class ReviewStateSqlite : ReviewStateMigration
{
    public const string MigrationId = "20261227000100_ReviewStateSqlite";
}
