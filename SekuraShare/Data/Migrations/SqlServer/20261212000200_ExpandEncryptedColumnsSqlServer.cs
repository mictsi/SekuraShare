using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.SqlServer;

[DbContext(typeof(SqlServerSekuraShareDbContext))]
[Migration(MigrationId)]
public partial class ExpandEncryptedColumnsSqlServer : Migration
{
    public const string MigrationId = "20261212000200_ExpandEncryptedColumnsSqlServer";

    protected override void Up(MigrationBuilder migrationBuilder)
    {
        foreach (var (table, column) in Columns)
        {
            migrationBuilder.AlterColumn<string>(
                name: column,
                table: table,
                type: "nvarchar(max)",
                nullable: false,
                oldClrType: typeof(string),
                oldType: "nvarchar(512)",
                oldMaxLength: 512);
        }
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        foreach (var (table, column) in Columns)
        {
            migrationBuilder.AlterColumn<string>(
                name: column,
                table: table,
                type: "nvarchar(512)",
                maxLength: 512,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "nvarchar(max)");
        }
    }

    private static readonly (string Table, string Column)[] Columns =
    [
        ("LocalUsers", "TotpSecretEncrypted"),
        ("LocalUsers", "PendingTotpSecretEncrypted"),
        ("SystemConfigurations", "SmtpPassword")
    ];
}
