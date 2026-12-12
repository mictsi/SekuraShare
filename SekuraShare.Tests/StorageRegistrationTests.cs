using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SekuraShare.Data;

namespace SekuraShare.Tests;

public class StorageRegistrationTests
{
    [Fact]
    public async Task SecurityStateMigration_ExistingSqliteShare_PreservesPayloadAndAccessState()
    {
        var options = new DbContextOptionsBuilder<SqliteSekuraShareDbContext>().UseSqlite("Data Source=:memory:").Options;
        await using var db = new SqliteSekuraShareDbContext(options);
        await db.Database.OpenConnectionAsync();
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync("20260717000100_RenameSecureSharesSqlite");
        db.SecureShares.Add(new Models.SecureShare
        {
            Id = Guid.NewGuid(), EncryptedPassword = "existing ciphertext", AccessCodeHash = "existing hash"
        });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        await migrator.MigrateAsync();
        var existing = await db.SecureShares.SingleAsync();
        Assert.Equal("existing ciphertext", existing.EncryptedPassword);
        Assert.Equal("existing hash", existing.AccessCodeHash);
        Assert.Null(existing.LastAccessedAtUtc);
        Assert.Empty(await db.LoginAttempts.ToListAsync());
    }

    [Theory]
    [InlineData("azure")]
    [InlineData("keyvault")]
    [InlineData(" AzureKeyVault ")]
    [InlineData("unknown")]
    public void AddConfiguredStorageBackend_UnsupportedBackend_RejectsConfiguration(string backend)
    {
        var configuration = new ConfigurationManager { ["Storage:Backend"] = backend };
        var services = new ServiceCollection();

        var exception = Assert.Throws<InvalidOperationException>(() => services.AddConfiguredStorageBackend(configuration));

        Assert.Contains("sqlite, sqlserver, and postgresql", exception.Message);
    }

    [Theory]
    [InlineData(null, typeof(SqliteSekuraShareDbContext), "Sqlite")]
    [InlineData("sqlite", typeof(SqliteSekuraShareDbContext), "Sqlite")]
    [InlineData("sqlserver", typeof(SqlServerSekuraShareDbContext), "SqlServer")]
    [InlineData("postgresql", typeof(PostgresqlSekuraShareDbContext), "Postgresql")]
    public async Task AddConfiguredStorageBackend_SupportedBackend_DiscoversProviderMigrations(
        string? backend, Type contextType, string suffix)
    {
        var configuration = new ConfigurationManager
        {
            ["SqliteStorage:ConnectionString"] = "Data Source=:memory:",
            ["SqlServerStorage:ConnectionString"] = "Server=localhost",
            ["PostgresqlStorage:ConnectionString"] = "Host=localhost"
        };
        if (backend is not null)
        {
            configuration["Storage:Backend"] = backend;
        }

        var services = new ServiceCollection();
        services.AddConfiguredStorageBackend(configuration);
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<ISekuraShareDbContextFactory>();
        await using var context = await factory.CreateDbContextAsync();

        Assert.IsType(contextType, context);
        var migrations = context.Database.GetMigrations().ToArray();
        Assert.Contains(migrations, id => id.EndsWith("_RenameSecureShares" + suffix, StringComparison.Ordinal));
        Assert.EndsWith("_SecurityState" + suffix, migrations.Last());
        Assert.All(migrations, id => Assert.EndsWith(suffix, id));

        if (!context.Database.IsSqlite())
        {
            var previous = migrations.Single(id => id.EndsWith("_RenameSecureShares" + suffix, StringComparison.Ordinal));
            var sql = context.GetService<IMigrator>().GenerateScript(previous);
            Assert.Contains("SecurityStamp", sql);
            Assert.Contains("LoginAttempts", sql);
            Assert.Contains("ResponseVersion", sql);
            Assert.Contains("TotpSecretEncrypted", sql);
            Assert.Contains("PendingTotpSecretEncrypted", sql);
            Assert.Contains("SmtpPassword", sql);
            Assert.Contains(context.Database.IsSqlServer() ? "nvarchar(max)" : "text", sql);
        }
    }
}
