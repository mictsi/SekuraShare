using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations;

public abstract class SecurityStateMigration : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<Guid>("SecurityStamp", "LocalUsers", nullable: false, defaultValue: Guid.Empty);
        migrationBuilder.AddColumn<Guid>("ResponseVersion", "InformationRequests", nullable: false, defaultValue: Guid.Empty);
        migrationBuilder.CreateTable(
            name: "LoginAttempts",
            columns: table => new
            {
                AccountKey = table.Column<string>(maxLength: 64, nullable: false),
                Revision = table.Column<Guid>(nullable: false),
                Attempts = table.Column<int>(nullable: false),
                LastAttemptUtc = table.Column<DateTime>(nullable: false),
                PausedUntilUtc = table.Column<DateTime>(nullable: true)
            },
            constraints: table => table.PrimaryKey("PK_LoginAttempts", x => x.AccountKey));
        migrationBuilder.CreateIndex("IX_LoginAttempts_LastAttemptUtc", "LoginAttempts", "LastAttemptUtc");
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable("LoginAttempts");
        migrationBuilder.DropColumn("ResponseVersion", "InformationRequests");
        migrationBuilder.DropColumn("SecurityStamp", "LocalUsers");
    }
}
