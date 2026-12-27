using Microsoft.EntityFrameworkCore.Migrations;

namespace SekuraShare.Data.Migrations;

/// <summary>Legacy display names cannot establish current ownership.</summary>
public abstract class ReviewStateMigration : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        foreach (var table in new[] { "SecureShares", "InformationRequests" })
        {
            migrationBuilder.AddColumn<string>("RecipientKey", table, maxLength: 128, nullable: true);
            migrationBuilder.AddColumn<string>("OwnerKey", table, maxLength: 128, nullable: true);
            migrationBuilder.CreateIndex($"IX_{table}_OwnerKey_CreatedAtUtc", table, new[] { "OwnerKey", "CreatedAtUtc" });
        }

        migrationBuilder.AddColumn<bool>("IsNotificationEmailVerified", "LocalUsers", nullable: false, defaultValue: false);
        migrationBuilder.AddColumn<Guid>("ConsumptionId", "SecureShares", nullable: true);
        migrationBuilder.AddColumn<Guid>("ReviewedResponseVersion", "InformationRequests", nullable: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        foreach (var table in new[] { "SecureShares", "InformationRequests" })
        {
            migrationBuilder.DropIndex($"IX_{table}_OwnerKey_CreatedAtUtc", table);
            migrationBuilder.DropColumn("RecipientKey", table);
            migrationBuilder.DropColumn("OwnerKey", table);
        }

        migrationBuilder.DropColumn("IsNotificationEmailVerified", "LocalUsers");
        migrationBuilder.DropColumn("ConsumptionId", "SecureShares");
        migrationBuilder.DropColumn("ReviewedResponseVersion", "InformationRequests");
    }
}
