using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Npgsql.EntityFrameworkCore.PostgreSQL.Infrastructure;
using SekuraShare.Options;
using SekuraShare.Services;

namespace SekuraShare.Data;

public static class DatabaseRegistrationExtensions
{
    public static IServiceCollection AddConfiguredStorageBackend(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<StorageOptions>(configuration.GetSection(StorageOptions.SectionName));
        services.Configure<SqliteStorageOptions>(configuration.GetSection(SqliteStorageOptions.SectionName));
        services.Configure<SqlServerStorageOptions>(configuration.GetSection(SqlServerStorageOptions.SectionName));
        services.Configure<PostgresqlStorageOptions>(configuration.GetSection(PostgresqlStorageOptions.SectionName));
        services.Configure<MailOptions>(configuration.GetSection(MailOptions.SectionName));

        var storageOptions = configuration.GetSection(StorageOptions.SectionName).Get<StorageOptions>() ?? new StorageOptions();
        var backend = StorageOptions.NormalizeBackend(storageOptions.Backend);

        switch (backend)
        {
            case StorageOptions.SqliteBackend:
                {
                    var sqliteOptions = configuration.GetSection(SqliteStorageOptions.SectionName).Get<SqliteStorageOptions>() ?? new SqliteStorageOptions();
                    var connectionString = ResolveConnectionString(sqliteOptions.ConnectionString, SqliteStorageOptions.SectionName, backend);
                    EnsureSqliteDatabasePath(connectionString);
                    services.AddSingleton(CreateSqliteDbContextOptions(connectionString));
                    services.AddSingleton<ISekuraShareDbContextFactory, SekuraShareDbContextFactory<SqliteSekuraShareDbContext>>();
                    break;
                }

            case StorageOptions.SqlServerBackend:
                {
                    var sqlServerOptions = configuration.GetSection(SqlServerStorageOptions.SectionName).Get<SqlServerStorageOptions>() ?? new SqlServerStorageOptions();
                    var connectionString = ResolveConnectionString(sqlServerOptions.ConnectionString, SqlServerStorageOptions.SectionName, backend);
                    services.AddSingleton(CreateSqlServerDbContextOptions(connectionString));
                    services.AddSingleton<ISekuraShareDbContextFactory, SekuraShareDbContextFactory<SqlServerSekuraShareDbContext>>();
                    break;
                }

            case StorageOptions.PostgresqlBackend:
                {
                    var postgresqlOptions = configuration.GetSection(PostgresqlStorageOptions.SectionName).Get<PostgresqlStorageOptions>() ?? new PostgresqlStorageOptions();
                    var connectionString = ResolveConnectionString(postgresqlOptions.ConnectionString, PostgresqlStorageOptions.SectionName, backend);
                    services.AddSingleton(CreatePostgresqlDbContextOptions(connectionString));
                    services.AddSingleton<ISekuraShareDbContextFactory, SekuraShareDbContextFactory<PostgresqlSekuraShareDbContext>>();
                    break;
                }
        }

        RegisterPlatformServices(services);
        services.AddSingleton<IShareStore, DbShareStore>();
        services.AddSingleton<IInformationRequestStore, DbInformationRequestStore>();
        services.AddSingleton<DbAuditStore>();
        services.AddSingleton(new Func<IServiceProvider, IAuditLogReader>(CreateDbAuditLogReader));
        services.AddSingleton(new Func<IServiceProvider, IAuditLogSink>(CreateDbAuditLogSink));

        return services;
    }

    private static void RegisterPlatformServices(IServiceCollection services)
    {
        services.AddSingleton<DbSystemConfigurationService>();
        services.AddSingleton(new Func<IServiceProvider, ISystemConfigurationService>(CreateDbSystemConfigurationService));
        services.AddSingleton(new Func<IServiceProvider, ITimeZoneSettingsProvider>(CreateDbTimeZoneSettingsProvider));
        services.AddSingleton<ILocalUserService, DbLocalUserService>();
        services.AddSingleton<IUsageMetricsService, DbUsageMetricsService>();
        services.AddSingleton<INotificationEmailService, SmtpNotificationEmailService>();
        services.AddSingleton<IPlatformInitializationService, PlatformInitializationService>();
    }

    private static ISystemConfigurationService CreateDbSystemConfigurationService(IServiceProvider provider) =>
        provider.GetRequiredService<DbSystemConfigurationService>();

    private static ITimeZoneSettingsProvider CreateDbTimeZoneSettingsProvider(IServiceProvider provider) =>
        provider.GetRequiredService<DbSystemConfigurationService>();

    private static IAuditLogReader CreateDbAuditLogReader(IServiceProvider provider) =>
        provider.GetRequiredService<DbAuditStore>();

    private static IAuditLogSink CreateDbAuditLogSink(IServiceProvider provider) =>
        provider.GetRequiredService<DbAuditStore>();

    private static DbContextOptions<SqliteSekuraShareDbContext> CreateSqliteDbContextOptions(string connectionString)
    {
        var builder = new DbContextOptionsBuilder<SqliteSekuraShareDbContext>();
        builder.UseSqlite(connectionString, new Action<SqliteDbContextOptionsBuilder>(ConfigureSqliteMigrationsAssembly));
        return builder.Options;
    }

    private static DbContextOptions<SqlServerSekuraShareDbContext> CreateSqlServerDbContextOptions(string connectionString)
    {
        var builder = new DbContextOptionsBuilder<SqlServerSekuraShareDbContext>();
        builder.UseSqlServer(connectionString, new Action<SqlServerDbContextOptionsBuilder>(ConfigureSqlServerMigrationsAssembly));
        return builder.Options;
    }

    private static DbContextOptions<PostgresqlSekuraShareDbContext> CreatePostgresqlDbContextOptions(string connectionString)
    {
        var builder = new DbContextOptionsBuilder<PostgresqlSekuraShareDbContext>();
        builder.UseNpgsql(connectionString, new Action<NpgsqlDbContextOptionsBuilder>(ConfigurePostgresqlMigrationsAssembly));
        return builder.Options;
    }

    private static void ConfigureSqliteMigrationsAssembly(SqliteDbContextOptionsBuilder sqlite) =>
        sqlite.MigrationsAssembly(typeof(SqliteSekuraShareDbContext).Assembly.FullName);

    private static void ConfigureSqlServerMigrationsAssembly(SqlServerDbContextOptionsBuilder sqlServer) =>
        sqlServer.MigrationsAssembly(typeof(SqlServerSekuraShareDbContext).Assembly.FullName);

    private static void ConfigurePostgresqlMigrationsAssembly(NpgsqlDbContextOptionsBuilder npgsql) =>
        npgsql.MigrationsAssembly(typeof(PostgresqlSekuraShareDbContext).Assembly.FullName);

    public static async Task ApplyConfiguredStorageMigrationsAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        using var scope = services.CreateScope();
        var storageOptions = scope.ServiceProvider.GetRequiredService<IOptions<StorageOptions>>().Value;
        var backend = StorageOptions.NormalizeBackend(storageOptions.Backend);
        var databaseOperationRunner = scope.ServiceProvider.GetRequiredService<IDatabaseOperationRunner>();

        var applyMigrationsOnStartup = backend switch
        {
            StorageOptions.SqliteBackend => scope.ServiceProvider.GetRequiredService<IOptions<SqliteStorageOptions>>().Value.ApplyMigrationsOnStartup,
            StorageOptions.SqlServerBackend => scope.ServiceProvider.GetRequiredService<IOptions<SqlServerStorageOptions>>().Value.ApplyMigrationsOnStartup,
            StorageOptions.PostgresqlBackend => scope.ServiceProvider.GetRequiredService<IOptions<PostgresqlStorageOptions>>().Value.ApplyMigrationsOnStartup,
            _ => false
        };

        var dbContextFactory = scope.ServiceProvider.GetRequiredService<ISekuraShareDbContextFactory>();
        var startupOperation = new StartupDatabaseOperation(dbContextFactory);

        if (applyMigrationsOnStartup)
        {
            await databaseOperationRunner.ExecuteAsync(
                "apply startup migrations",
                DatabaseOperationPurpose.Startup,
                new Func<CancellationToken, Task>(startupOperation.ApplyMigrationsAsync),
                cancellationToken);
        }

        var ready = await databaseOperationRunner.ExecuteAsync(
            "startup schema probe",
            DatabaseOperationPurpose.HealthCheck,
            startupOperation.IsReadyAsync,
            cancellationToken);

        if (!ready)
        {
            throw new DatabaseOperationException(
                "startup schema probe",
                "The database is unavailable or its schema does not match this release.",
                "The database readiness probe failed. Check connectivity and applied migrations.",
                false);
        }
    }

    // Validate the physical schema too. A restore can retain history while losing a table or column.
    internal static async Task<bool> IsSchemaReadyAsync(this SekuraShareDbContext db, CancellationToken cancellationToken)
    {
        if (!await db.Database.CanConnectAsync(cancellationToken))
        {
            return false;
        }

        var applied = await db.Database.GetAppliedMigrationsAsync(cancellationToken);
        if (!db.Database.GetMigrations().SequenceEqual(applied, StringComparer.Ordinal))
        {
            return false;
        }

        // The identifiers come exclusively from the EF model. No application data is read.
        var sql = db.GetService<ISqlGenerationHelper>();
        var probes = db.Model.GetRelationalModel().Tables.Select(table =>
        {
            var columns = string.Join(", ", table.Columns.Select(column => "t." + sql.DelimitIdentifier(column.Name)));
            return $"SELECT 1 FROM (SELECT {columns} FROM {sql.DelimitIdentifier(table.Name, table.Schema)} AS t) AS probe WHERE 1 = 0";
        });
        await db.Database.ExecuteSqlRawAsync(string.Join(" UNION ALL ", probes), cancellationToken);
        return true;
    }

    private sealed class StartupDatabaseOperation
    {
        private readonly ISekuraShareDbContextFactory _dbContextFactory;

        public StartupDatabaseOperation(ISekuraShareDbContextFactory dbContextFactory)
        {
            _dbContextFactory = dbContextFactory;
        }

        public async Task ApplyMigrationsAsync(CancellationToken cancellationToken)
        {
            await using var dbContext = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
            await dbContext.Database.MigrateAsync(cancellationToken);
            if (dbContext.Database.IsSqlite())
            {
                // EF enables WAL for newly created files. Upgraded files can still use rollback journals.
                await dbContext.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL", cancellationToken);
            }
        }

        public async Task<bool> IsReadyAsync(CancellationToken cancellationToken)
        {
            await using var dbContext = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
            return await dbContext.IsSchemaReadyAsync(cancellationToken);
        }
    }

    private static string ResolveConnectionString(string? connectionString, string sectionName, string backend)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException($"{sectionName}:ConnectionString must be configured when Storage:Backend={backend}.");
        }

        return connectionString.Trim();
    }

    private static void EnsureSqliteDatabasePath(string connectionString)
    {
        var sqlite = new SqliteConnectionStringBuilder(connectionString);
        if (string.IsNullOrWhiteSpace(sqlite.DataSource) || string.Equals(sqlite.DataSource, ":memory:", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var dataSource = sqlite.DataSource;
        if (Uri.TryCreate(dataSource, UriKind.Absolute, out var fileUri) && fileUri.IsFile)
        {
            dataSource = fileUri.LocalPath;
        }
        else if (!Path.IsPathRooted(dataSource))
        {
            dataSource = Path.GetFullPath(dataSource, Directory.GetCurrentDirectory());
        }

        var directory = Path.GetDirectoryName(dataSource);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }
}
