using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Npgsql;
using SekuraShare.Data;
using SekuraShare.Services;
using SekuraShare.ViewModels;

namespace SekuraShare.Tests;

public class StorageRegistrationTests
{
    [Fact]
    public async Task SecurityStateMigration_ExistingSqliteShare_PreservesPayloadAndAccessState()
    {
        var options = new DbContextOptionsBuilder<SqliteSekuraShareDbContext>().UseSqlite("Data Source=:memory:").Options;
        await using var db = new SqliteSekuraShareDbContext(options);
        await db.Database.OpenConnectionAsync();
        await VerifyPopulatedUpgradeAsync(db);
    }

    [ProviderUpgradeFact]
    public async Task Migrate_PopulatedSqlServer_PreservesExistingData()
    {
        var connection = new SqlConnectionStringBuilder
        {
            DataSource = $"127.0.0.1,{int.Parse(Environment.GetEnvironmentVariable("SEKURASHARE_SQL_PORT")!)}",
            InitialCatalog = "upgrade_" + Guid.NewGuid().ToString("N"),
            UserID = "sa",
            Password = Environment.GetEnvironmentVariable("MSSQL_SA_PASSWORD"),
            TrustServerCertificate = true
        };
        await VerifyProviderUpgradeAsync("SqlServer", connection.ConnectionString);
    }

    [ProviderUpgradeFact]
    public async Task Migrate_PopulatedPostgresql_PreservesExistingData()
    {
        var connection = new NpgsqlConnectionStringBuilder
        {
            Host = "127.0.0.1",
            Port = int.Parse(Environment.GetEnvironmentVariable("SEKURASHARE_PG_PORT")!),
            Database = "upgrade_" + Guid.NewGuid().ToString("N"),
            Username = "postgres",
            Password = Environment.GetEnvironmentVariable("POSTGRES_PASSWORD")
        };
        await VerifyProviderUpgradeAsync("Postgresql", connection.ConnectionString);
    }

    private static async Task VerifyProviderUpgradeAsync(string backend, string connectionString)
    {
        await using var provider = CreateProvider(backend, connectionString);
        await using var db = await provider.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        await VerifyPopulatedUpgradeAsync(db);
        await provider.ApplyConfiguredStorageMigrationsAsync();
        var check = ActivatorUtilities.CreateInstance<DatabaseConnectivityHealthCheck>(provider);
        Assert.Equal(HealthStatus.Healthy, (await check.CheckHealthAsync(new())).Status);
        await VerifyUpgradedQueriesAsync(provider, db);
    }

    // Exercise provider-specific translations against migrated data, including nullable review state.
    private static async Task VerifyUpgradedQueriesAsync(IServiceProvider provider, SekuraShareDbContext db)
    {
        var dashboards = ActivatorUtilities.CreateInstance<DashboardQueries>(provider);
        var metrics = provider.GetRequiredService<IUsageMetricsService>();
        var shares = provider.GetRequiredService<IShareStore>();
        var requests = provider.GetRequiredService<IInformationRequestStore>();
        const string owner = "test-owner";
        var now = DateTime.UtcNow;
        var share = await db.SecureShares.SingleAsync();
        var request = await db.InformationRequests.SingleAsync();
        share.OwnerKey = request.OwnerKey = owner;
        await db.SaveChangesAsync();

        var active = await dashboards.SharesAsync(owner, false, now, "LEGACY", AdminShareStatusOption.Active, 1, default);
        Assert.Equal(share.Id, Assert.Single(active.Shares).Id);
        Assert.Equal(1, active.ActiveCount);
        Assert.True(await shares.TryConsumeAsync(share, now));
        Assert.False(await shares.TryConsumeAsync(share, now));
        await metrics.RecordAsync(DbUsageMetricsService.ShareAccessedKey, "test", owner);
        await metrics.RecordAsync(DbUsageMetricsService.ShareAccessedKey, "test", owner, increment: 2);
        Assert.Equal(3, (await metrics.GetDashboardSnapshotAsync()).TotalShareAccesses);
        Assert.Empty(await db.UsageMetricEvents.ToListAsync());

        var extended = request.ExpiresAtUtc.AddHours(1);
        Assert.True(await requests.TryExtendAsync(request.Id, request.ExpiresAtUtc, extended));
        Assert.False(await requests.TryExtendAsync(request.Id, request.ExpiresAtUtc, extended));
        Assert.True(await requests.TrySubmitAsync(request, request.ResponseVersion, now));
        var pending = await dashboards.RequestsAsync(owner, false, now, "LEGACY", AdminInformationRequestStatusOption.Pending, 1, default);
        Assert.Equal(1, pending.PendingCount);
        Assert.True(Assert.Single(pending.Requests).NeedsReview);
        var updated = await requests.GetInformationRequestByIdAsync(request.Id);
        Assert.NotNull(updated);
        Assert.Equal(extended, updated.ExpiresAtUtc);
        Assert.True(await requests.TryReviewAsync(request.Id, updated.ResponseVersion, now));
        var reviewed = await dashboards.RequestsAsync(owner, false, now, "", AdminInformationRequestStatusOption.Pending, 1, default);
        Assert.Empty(reviewed.Requests);
        Assert.Equal(0, reviewed.PendingCount);
    }

    private static ServiceProvider CreateProvider(string backend, string connectionString)
    {
        var configuration = new ConfigurationManager
        {
            ["Storage:Backend"] = backend,
            [$"{backend}Storage:ConnectionString"] = connectionString,
            [$"{backend}Storage:ApplyMigrationsOnStartup"] = "false"
        };
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDatabaseExceptionMapper, DatabaseExceptionMapper>();
        services.AddSingleton<IDatabaseOperationRunner, DatabaseOperationRunner>();
        services.AddConfiguredStorageBackend(configuration);
        return services.BuildServiceProvider();
    }

    private sealed class ProviderUpgradeFactAttribute : FactAttribute
    {
        public ProviderUpgradeFactAttribute()
        {
            if (Environment.GetEnvironmentVariable("SEKURASHARE_PROVIDER_TESTS") != "1")
            {
                Skip = "Run scripts/test-provider-upgrades.sh against disposable loopback containers.";
            }
        }
    }

    // Populate the old schema independently of the current model, which has additional columns.
    private static async Task VerifyPopulatedUpgradeAsync(SekuraShareDbContext db)
    {
        var migrator = db.GetService<IMigrator>();
        var previous = db.Database.GetMigrations().Single(id => id.Contains("_RenameSecureShares", StringComparison.Ordinal));
        await migrator.MigrateAsync(previous);
        var now = DateTime.UtcNow;
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "SecureShares"
                ("Id", "RecipientEmail", "SharedUsername", "EncryptedPassword", "Instructions", "AccessCodeHash",
                 "AccessToken", "CreatedAtUtc", "ExpiresAtUtc", "CreatedBy", "RequireOidcLogin")
            VALUES ({Guid.NewGuid()}, '', '', 'existing ciphertext', '', 'existing hash', 'old', {now}, {now.AddHours(1)}, 'legacy', {false})
            """);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "InformationRequests"
                ("Id", "PartnerEmail", "RequestInstructions", "EncryptedPartnerResponse", "ResponseEncryptionMode",
                 "AccessCodeHash", "AccessToken", "CreatedAtUtc", "ExpiresAtUtc", "CreatedBy", "RequireOidcLogin", "FailedAccessAttempts")
            VALUES ({Guid.NewGuid()}, '', '', 'existing response', 'server-managed', 'request hash', 'request', {now}, {now.AddHours(1)}, 'legacy', {false}, 0)
            """);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO "LocalUsers"
                ("Id", "Username", "DisplayName", "Email", "PasswordHash", "Roles", "IsDisabled", "IsSeededAdmin",
                 "CreatedAtUtc", "UpdatedAtUtc", "TotalSuccessfulLogins", "TotalSharesCreated", "TotpSecretEncrypted")
            VALUES ({Guid.NewGuid()}, 'legacy', '', '', '', '', {false}, {false}, {now}, {now}, 0, 0, 'old totp')
            """);
        db.SystemConfigurations.Add(new Models.SystemConfiguration { SmtpPassword = "old mail", UpdatedAtUtc = now });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        await migrator.MigrateAsync();
        await migrator.MigrateAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        var existing = await db.SecureShares.SingleAsync();
        Assert.Equal("existing ciphertext", existing.EncryptedPassword);
        Assert.Equal("existing hash", existing.AccessCodeHash);
        Assert.Null(existing.LastAccessedAtUtc);
        Assert.Null(existing.OwnerKey);
        var request = await db.InformationRequests.SingleAsync();
        Assert.Equal("existing response", request.EncryptedPartnerResponse);
        Assert.Equal("request hash", request.AccessCodeHash);
        Assert.Equal(Guid.Empty, request.ResponseVersion);
        Assert.Empty(await db.LoginAttempts.ToListAsync());
        var user = await db.LocalUsers.SingleAsync();
        var settings = await db.SystemConfigurations.SingleAsync();
        Assert.Equal("old totp", user.TotpSecretEncrypted);
        Assert.Equal("old mail", settings.SmtpPassword);
        user.TotpSecretEncrypted = user.PendingTotpSecretEncrypted = settings.SmtpPassword = new string('x', 2400);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        Assert.Equal(2400, (await db.LocalUsers.SingleAsync()).TotpSecretEncrypted.Length);
        Assert.Equal(2400, (await db.LocalUsers.SingleAsync()).PendingTotpSecretEncrypted.Length);
        Assert.Equal(2400, (await db.SystemConfigurations.SingleAsync()).SmtpPassword.Length);
    }

    [Fact]
    public async Task CheckHealthAsync_StaleOrDamagedSchema_RejectsTrafficAndStartup()
    {
        var directory = Directory.CreateTempSubdirectory("sekura-readiness-");
        try
        {
            await using var provider = CreateProvider("Sqlite", TestSqliteDatabase.CreateConnectionString(Path.Combine(directory.FullName, "test.db")));
            var check = ActivatorUtilities.CreateInstance<DatabaseConnectivityHealthCheck>(provider);
            await using var db = await provider.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
            var migrator = db.GetService<IMigrator>();
            await migrator.MigrateAsync("20260717000100_RenameSecureSharesSqlite");
            Assert.Equal(HealthStatus.Unhealthy, (await check.CheckHealthAsync(new())).Status);
            await Assert.ThrowsAsync<DatabaseOperationException>(() => provider.ApplyConfiguredStorageMigrationsAsync());

            await migrator.MigrateAsync();
            await provider.ApplyConfiguredStorageMigrationsAsync();
            Assert.Equal(HealthStatus.Healthy, (await check.CheckHealthAsync(new())).Status);
            await db.Database.ExecuteSqlRawAsync("ALTER TABLE SecureShares DROP COLUMN EncryptedPassword");
            Assert.Equal(HealthStatus.Unhealthy, (await check.CheckHealthAsync(new())).Status);
            await Assert.ThrowsAsync<DatabaseOperationException>(() => provider.ApplyConfiguredStorageMigrationsAsync());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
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
        Assert.Contains(migrations, id => id.EndsWith("_SecurityState" + suffix, StringComparison.Ordinal));
        Assert.EndsWith("_ReviewState" + suffix, migrations.Last());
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
