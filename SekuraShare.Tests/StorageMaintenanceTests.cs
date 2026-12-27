using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;
using SekuraShare.Services;

namespace SekuraShare.Tests;

public sealed class StorageMaintenanceTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("sekura-maintenance-");
    private readonly ConfigurationManager _configuration = new()
    {
        ["Encryption:Passphrase"] = Guid.NewGuid().ToString(),
        ["Encryption:NewPassphrase"] = Guid.NewGuid().ToString()
    };

    [Fact]
    public async Task InvalidateRestoredLinks_BackupBeforeConsumptionAndRevocation_RejectsBothLinksAndRestoredRequests()
    {
        var path = Path.Combine(_directory.FullName, "live.sqlite");
        var backup = Path.Combine(_directory.FullName, "restored.sqlite");
        await using var live = await OpenDatabaseAsync(path);
        var now = DateTime.UtcNow;
        var consumed = CreateShare(now);
        var revoked = CreateShare(now);
        var request = new InformationRequest { Id = Guid.NewGuid(), ExpiresAtUtc = now.AddHours(1), AccessToken = "request" };
        await using (var db = await live.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync())
        {
            db.AddRange(consumed, revoked, request);
            await db.SaveChangesAsync();
            await db.Database.OpenConnectionAsync();
            var source = (SqliteConnection)db.Database.GetDbConnection();
            await using var destination = new SqliteConnection(TestSqliteDatabase.CreateConnectionString(backup));
            source.BackupDatabase(destination);
        }

        var shares = live.GetRequiredService<IShareStore>();
        Assert.True(await shares.TryConsumeAsync(consumed, now));
        await shares.DeleteShareAsync(revoked.Id);
        await using var restored = await OpenDatabaseAsync(backup);
        var restoredShares = restored.GetRequiredService<IShareStore>();
        var requests = restored.GetRequiredService<IInformationRequestStore>();
        Assert.NotNull(await restoredShares.GetShareByTokenAsync(consumed.AccessToken));
        Assert.NotNull(await restoredShares.GetShareByTokenAsync(revoked.AccessToken));
        Assert.Equal(1, await RunMaintenanceAsync(restored, "invalidate-restored-links"));
        Assert.NotNull(await requests.GetInformationRequestByTokenAsync(request.AccessToken));
        Assert.Equal(0, await RunMaintenanceAsync(restored, "invalidate-restored-links", "confirm-delete-all-links"));
        Assert.Null(await restoredShares.GetShareByTokenAsync(consumed.AccessToken));
        Assert.Null(await restoredShares.GetShareByTokenAsync(revoked.AccessToken));
        Assert.False(await restoredShares.TryConsumeAsync(consumed, now));
        Assert.False(await restoredShares.TryConsumeAsync(revoked, now));
        Assert.Null(await requests.GetInformationRequestByTokenAsync(request.AccessToken));
        await using var verified = await restored.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        Assert.Equal("maintenance.invalidate-restored-links", (await verified.AuditLogs.SingleAsync()).Operation);
    }

    [Fact]
    public async Task RotatePassphrase_OutstandingCodesOrFailedAuthentication_PreventsPartialUpdates()
    {
        var path = Path.Combine(_directory.FullName, "rotation.sqlite");
        await using var services = await OpenDatabaseAsync(path);
        var original = services.GetRequiredService<IPasswordCryptoService>();
        var codeService = services.GetRequiredService<IAccessCodeService>();
        var code = codeService.GenerateCode();
        var now = DateTime.UtcNow;
        var share = CreateShare(now);
        share.AccessCodeHash = codeService.HashCode(code);
        var user = new LocalUser
        {
            Id = Guid.NewGuid(),
            TotpSecretEncrypted = original.Encrypt("confirmed", SecretPurpose.Totp),
            PendingTotpSecretEncrypted = original.Encrypt("pending", SecretPurpose.Totp),
            PendingTotpCreatedAtUtc = now
        };
        var settings = new SystemConfiguration { SmtpPassword = original.Encrypt("smtp", SecretPurpose.Smtp) };
        await using var db = await services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        db.AddRange(user, share, settings);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        Assert.Equal(1, await RunMaintenanceAsync(services, "rotate-passphrase", "confirm-offline"));
        Assert.True(codeService.Verify(code, (await db.SecureShares.SingleAsync()).AccessCodeHash));
        Assert.True(await services.GetRequiredService<IShareStore>().TryConsumeAsync(share, now));
        var stored = await db.SystemConfigurations.SingleAsync();
        stored.SmtpPassword = "invalid envelope";
        await db.SaveChangesAsync();
        Assert.Equal(1, await RunMaintenanceAsync(services, "rotate-passphrase", "confirm-offline"));
        Assert.Equal(user.TotpSecretEncrypted, (await db.LocalUsers.SingleAsync()).TotpSecretEncrypted);
        Assert.Empty(await db.AuditLogs.ToListAsync());

        stored.SmtpPassword = settings.SmtpPassword;
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        Assert.Equal(0, await RunMaintenanceAsync(services, "rotate-passphrase", "confirm-offline"));
        _configuration["Encryption:Passphrase"] = _configuration["Encryption:NewPassphrase"];
        _configuration["Encryption:NewPassphrase"] = null;
        await using var reopened = await OpenDatabaseAsync(path);
        var replacement = reopened.GetRequiredService<IPasswordCryptoService>();
        var rotated = await db.LocalUsers.SingleAsync();
        Assert.Equal("confirmed", replacement.Decrypt(rotated.TotpSecretEncrypted, SecretPurpose.Totp));
        Assert.Equal("pending", replacement.Decrypt(rotated.PendingTotpSecretEncrypted, SecretPurpose.Totp));
        Assert.Equal("smtp", replacement.Decrypt((await db.SystemConfigurations.SingleAsync()).SmtpPassword, SecretPurpose.Smtp));
        Assert.Equal("new", replacement.Decrypt(replacement.Encrypt("new")));
        Assert.Equal("maintenance.rotate-passphrase", (await db.AuditLogs.SingleAsync()).Operation);
    }

    [Fact]
    public async Task KeyRing_RejectsPublicDirectoryBeforeCreatingFiles()
    {
        var webRoot = Directory.CreateDirectory(Path.Combine(_directory.FullName, "public")).FullName;
        var keyPath = Path.Combine(webRoot, "keys");
        await using var host = new PersistentHost(Path.Combine(_directory.FullName, "public.sqlite"),
            keyPath, _configuration["Encryption:Passphrase"]!);
        await using var configured = host.WithWebHostBuilder(builder => builder.UseWebRoot(webRoot));

        var error = Assert.Throws<InvalidOperationException>(() => configured.CreateClient());
        Assert.Contains("outside the web root", error.Message);
        Assert.False(Directory.Exists(keyPath));
    }

    [Fact]
    public async Task Login_RestartWithSharedKeyRingAndDatabase_PreservesSession()
    {
        var databasePath = Path.Combine(_directory.FullName, "sessions.sqlite");
        var keyPath = Path.Combine(_directory.FullName, "keys");
        var options = new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        };
        string cookie;
        await using (var first = new PersistentHost(databasePath, keyPath, _configuration["Encryption:Passphrase"]!))
        {
            using var client = first.CreateClient(options);
            var page = await client.GetStringAsync("/account/login");
            var token = Regex.Match(page, """name="__RequestVerificationToken"\s+type="hidden"\s+value="([^"]+)""");
            Assert.True(token.Success);
            var login = await client.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = WebUtility.HtmlDecode(token.Groups[1].Value),
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = TestAdminAuth.Password
            }));
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            cookie = string.Join("; ", login.Headers.GetValues("Set-Cookie").Select(value => value.Split(';')[0]));
            Assert.NotEmpty(Directory.EnumerateFiles(keyPath, "key-*.xml"));
        }

        await using var second = new PersistentHost(databasePath, keyPath, _configuration["Encryption:Passphrase"]!);
        using var restarted = second.CreateClient(options);
        restarted.DefaultRequestHeaders.Add("Cookie", cookie);
        Assert.Equal(HttpStatusCode.OK, (await restarted.GetAsync("/admin/create")).StatusCode);
    }

    private sealed class PersistentHost(string databasePath, string keyPath, string passphrase) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.ConfigureLogging(logging => logging.ClearProviders());
            builder.UseSetting("DataProtection:KeyRingPath", keyPath);
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:Backend"] = "sqlite",
                ["SqliteStorage:ApplyMigrationsOnStartup"] = "true",
                ["AdminAuth:Username"] = TestAdminAuth.Username,
                ["AdminAuth:PasswordHash"] = TestAdminAuth.PasswordHash,
                ["Encryption:Passphrase"] = passphrase
            }));
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<ISekuraShareDbContextFactory>();
                services.AddSingleton<ISekuraShareDbContextFactory>(new TestSqliteSekuraShareDbContextFactory(TestSqliteDatabase.CreateOptions(databasePath)));
            });
        }
    }

    private static SecureShare CreateShare(DateTime now) => new()
    {
        Id = Guid.NewGuid(),
        AccessToken = Guid.NewGuid().ToString("N"),
        AccessCodeHash = Guid.NewGuid().ToString("N"),
        EncryptedPassword = "stored",
        CreatedAtUtc = now,
        ExpiresAtUtc = now.AddHours(1)
    };

    private async Task<ServiceProvider> OpenDatabaseAsync(string path)
    {
        _configuration["SqliteStorage:ConnectionString"] = TestSqliteDatabase.CreateConnectionString(path);
        var services = new ServiceCollection();
        services.AddLogging();
        services.Configure<EncryptionOptions>(_configuration.GetSection(EncryptionOptions.SectionName));
        services.AddSingleton<IPasswordCryptoService, PasswordCryptoService>();
        services.AddSingleton<IAccessCodeService, AccessCodeService>();
        services.AddSingleton<IDatabaseExceptionMapper, DatabaseExceptionMapper>();
        services.AddSingleton<IDatabaseOperationRunner, DatabaseOperationRunner>();
        services.AddConfiguredStorageBackend(_configuration);
        var provider = services.BuildServiceProvider();
        await provider.ApplyConfiguredStorageMigrationsAsync();
        return provider;
    }

    private async Task<int> RunMaintenanceAsync(IServiceProvider services, params string[] arguments)
    {
        var previous = Environment.ExitCode;
        try
        {
            Environment.ExitCode = 0;
            Assert.True(await StorageMaintenance.TryRunAsync(["maintenance", .. arguments], services, _configuration));
            return Environment.ExitCode;
        }
        finally
        {
            Environment.ExitCode = previous;
        }
    }

    public void Dispose() => _directory.Delete(recursive: true);
}
