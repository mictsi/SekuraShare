using Microsoft.Extensions.Options;
using SekuraShare.Options;

namespace SekuraShare.Services;

public class ExpiredShareCleanupService : BackgroundService
{
    private readonly ILoginThrottleService _loginThrottle;
    private readonly IShareStore _shareStore;
    private readonly IInformationRequestStore _informationRequestStore;
    private readonly IAuditLogger _auditLogger;
    private readonly IApplicationTime _applicationTime;
    private readonly IUsageMetricsService _usageMetricsService;
    private readonly ILogger<ExpiredShareCleanupService> _logger;
    private readonly ShareOptions _shareOptions;
    private readonly HistoryCleanup _history;

    public ExpiredShareCleanupService(
        ILoginThrottleService loginThrottle,
        IShareStore shareStore,
        IInformationRequestStore informationRequestStore,
        IAuditLogger auditLogger,
        IApplicationTime applicationTime,
        IUsageMetricsService usageMetricsService,
        HistoryCleanup history,
        IOptions<ShareOptions> options,
        ILogger<ExpiredShareCleanupService> logger)
    {
        _loginThrottle = loginThrottle;
        _shareStore = shareStore;
        _informationRequestStore = informationRequestStore;
        _auditLogger = auditLogger;
        _applicationTime = applicationTime;
        _usageMetricsService = usageMetricsService;
        _logger = logger;
        _history = history;
        _shareOptions = options.Value;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = Math.Max(15, _shareOptions.CleanupIntervalSeconds);

        while (!stoppingToken.IsCancellationRequested)
        {
            var nowUtc = _applicationTime.UtcNow;
            await RunCleanupAsync("shares", () => DeleteExpiredSharesAsync(nowUtc, stoppingToken));
            await RunCleanupAsync("requests", () => DeleteExpiredInformationRequestsAsync(nowUtc, stoppingToken));
            await RunCleanupAsync("login attempts", () => _loginThrottle.PruneAsync(stoppingToken));
            await RunCleanupAsync("history", () => _history.PruneAsync(nowUtc, stoppingToken));

            await Task.Delay(TimeSpan.FromSeconds(interval), stoppingToken);
        }
    }

    private async Task RunCleanupAsync(string name, Func<Task> cleanup)
    {
        try
        {
            await cleanup();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            _logger.LogError("Cleanup of {Category} failed ({ErrorType}).", name, exception.GetType().Name);
        }
    }

    private async Task DeleteExpiredSharesAsync(DateTime nowUtc, CancellationToken stoppingToken)
    {
        var (deletedCount, expiredUnusedCount) = await _shareStore.DeleteExpiredBatchAsync(nowUtc, stoppingToken);

        if (deletedCount <= 0)
        {
            return;
        }

        await _auditLogger.LogAsync(
            "system",
            "cleanup-service",
            "cleanup.expired-shares",
            true,
            targetType: "SecureShare",
            details: $"Deleted {deletedCount} expired shares. Unused expired shares={expiredUnusedCount}.",
            cancellationToken: stoppingToken);
        await _usageMetricsService.RecordAsync(DbUsageMetricsService.ExpiredDeletedKey, "system", "cleanup-service", deletedCount, details: "Expired shares deleted during cleanup.", cancellationToken: stoppingToken);

        if (expiredUnusedCount > 0)
        {
            await _usageMetricsService.RecordAsync(DbUsageMetricsService.ExpiredUnusedDeletedKey, "system", "cleanup-service", expiredUnusedCount, details: "Expired unused shares deleted during cleanup.", cancellationToken: stoppingToken);
        }
    }

    private async Task DeleteExpiredInformationRequestsAsync(DateTime nowUtc, CancellationToken stoppingToken)
    {
        var deletedCount = await _informationRequestStore.DeleteExpiredInformationRequestsAsync(nowUtc, stoppingToken);
        if (deletedCount <= 0)
        {
            return;
        }

        await _auditLogger.LogAsync(
            "system",
            "cleanup-service",
            "cleanup.expired-information-requests",
            true,
            targetType: "InformationRequest",
            details: $"Deleted {deletedCount} expired information requests.",
            cancellationToken: stoppingToken);
        await _usageMetricsService.RecordAsync(DbUsageMetricsService.ExpiredInformationRequestsDeletedKey, "system", "cleanup-service", deletedCount, details: "Expired information requests deleted during cleanup.", cancellationToken: stoppingToken);
    }
}
