using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations.Postgresql;

[DbContext(typeof(PostgresqlSekuraShareDbContext))]
[Migration(MigrationId)]
public partial class ExpandEncryptedColumnsPostgresql : Migration
{
    public const string MigrationId = "20261212000300_ExpandEncryptedColumnsPostgresql";

    protected override void Up(MigrationBuilder migrationBuilder)
    {
        foreach (var (table, column) in Columns)
        {
            migrationBuilder.AlterColumn<string>(
                name: column,
                table: table,
                type: "text",
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(512)",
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
                type: "character varying(512)",
                maxLength: 512,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "text");
        }
    }

    private static readonly (string Table, string Column)[] Columns =
    [
        ("LocalUsers", "TotpSecretEncrypted"),
        ("LocalUsers", "PendingTotpSecretEncrypted"),
        ("SystemConfigurations", "SmtpPassword")
    ];
}
