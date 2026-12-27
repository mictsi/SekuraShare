using Microsoft.EntityFrameworkCore;
using SekuraShare.Data;
using SekuraShare.Models;

namespace SekuraShare.Services;

public sealed class DbUsageMetricsService : IUsageMetricsService
{
    public const string ShareCreatedKey = "share.created";
    public const string ShareAccessedKey = "share.accessed";
    public const string ShareRevokedKey = "share.revoked";
    public const string InformationRequestCreatedKey = "information-request.created";
    public const string InformationRequestResponseRevisedKey = "information-request.response.revised";
    public const string InformationRequestResponseSubmittedKey = "information-request.response.submitted";
    public const string InformationRequestRevokedKey = "information-request.revoked";
    public const string ExpiredInformationRequestsDeletedKey = "information-request.expired.deleted";
    public const string AdminLoginKey = "admin.login.success";
    public const string UserLoginKey = "user.login.success";
    public const string ExpiredDeletedKey = "share.expired.deleted";
    public const string ExpiredUnusedDeletedKey = "share.expired.unused.deleted";

    private readonly ISekuraShareDbContextFactory _dbContextFactory;
    private readonly IDatabaseOperationRunner _databaseOperationRunner;
    private readonly ILogger<DbUsageMetricsService> _logger;

    public DbUsageMetricsService(
        ISekuraShareDbContextFactory dbContextFactory,
        IDatabaseOperationRunner databaseOperationRunner,
        ILogger<DbUsageMetricsService> logger)
    {
        _dbContextFactory = dbContextFactory;
        _databaseOperationRunner = databaseOperationRunner;
        _logger = logger;
    }

    public async Task RecordAsync(string metricKey, string actorType, string actorIdentifier, long increment = 1, string? relatedId = null, string? details = null, CancellationToken cancellationToken = default)
    {
        var normalizedKey = Trim(metricKey, 128);
        if (string.IsNullOrWhiteSpace(normalizedKey) || increment == 0)
        {
            return;
        }

        try
        {
            await _databaseOperationRunner.ExecuteAsync(
                "record usage metric",
                DatabaseOperationPurpose.Write,
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var now = DateTime.UtcNow;
                    var counters = dbContext.UsageMetricCounters.Where(x => x.Key == normalizedKey);
                    async Task<int> IncrementAsync() => await counters.ExecuteUpdateAsync(update => update
                        .SetProperty(x => x.Count, x => x.Count + increment)
                        .SetProperty(x => x.UpdatedAtUtc, now), innerCancellationToken);

                    if (await IncrementAsync() == 0)
                    {
                        dbContext.UsageMetricCounters.Add(new UsageMetricCounter
                        {
                            Key = normalizedKey,
                            Count = increment,
                            UpdatedAtUtc = now
                        });
                        try
                        {
                            await dbContext.SaveChangesAsync(innerCancellationToken);
                        }
                        catch (DbUpdateException exception) when (exception.InnerException is
                            Microsoft.Data.Sqlite.SqliteException { SqliteExtendedErrorCode: 1555 or 2067 }
                            or Microsoft.Data.SqlClient.SqlException { Number: 2601 or 2627 }
                            or Npgsql.PostgresException { SqlState: "23505" })
                        {
                            // A concurrent first event inserted this key.
                            if (await IncrementAsync() != 1)
                            {
                                throw;
                            }
                        }
                    }
                },
                cancellationToken);
        }
        catch (DatabaseOperationException)
        {
            _logger.LogWarning("Best-effort usage metric write failed for {MetricKey}.", normalizedKey);
        }
    }

    public async Task<DashboardMetricsSnapshot> GetDashboardSnapshotAsync(CancellationToken cancellationToken = default)
    {
        return await _databaseOperationRunner.ExecuteAsync(
            "load dashboard metrics",
            DatabaseOperationPurpose.Read,
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var counters = await dbContext.UsageMetricCounters
                    .AsNoTracking()
                    .Where(x => x.Key == ShareCreatedKey
                        || x.Key == ShareAccessedKey
                        || x.Key == AdminLoginKey
                        || x.Key == UserLoginKey
                        || x.Key == ExpiredDeletedKey
                        || x.Key == ExpiredUnusedDeletedKey)
                    .ToListAsync(innerCancellationToken);

                var lookup = counters.ToDictionary(x => x.Key, x => x.Count, StringComparer.OrdinalIgnoreCase);
                return new DashboardMetricsSnapshot
                {
                    TotalSharesCreated = lookup.GetValueOrDefault(ShareCreatedKey),
                    TotalShareAccesses = lookup.GetValueOrDefault(ShareAccessedKey),
                    AdminLogins = lookup.GetValueOrDefault(AdminLoginKey),
                    UserLogins = lookup.GetValueOrDefault(UserLoginKey),
                    ExpiredSharesDeleted = lookup.GetValueOrDefault(ExpiredDeletedKey),
                    ExpiredUnusedSharesDeleted = lookup.GetValueOrDefault(ExpiredUnusedDeletedKey)
                };
            },
            cancellationToken);
    }

    private static string Trim(string? value, int maxLength)
    {
        var normalized = (value ?? string.Empty).Trim();
        return normalized.Length <= maxLength ? normalized : normalized[..maxLength];
    }
}
