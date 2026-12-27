using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using SekuraShare.Data;
using SekuraShare.Options;

namespace SekuraShare.Services;

public sealed class DatabaseConnectivityHealthCheck : IHealthCheck
{
    private readonly IServiceScopeFactory _serviceScopeFactory;
    private readonly IOptions<StorageOptions> _storageOptions;

    public DatabaseConnectivityHealthCheck(IServiceScopeFactory serviceScopeFactory, IOptions<StorageOptions> storageOptions)
    {
        _serviceScopeFactory = serviceScopeFactory;
        _storageOptions = storageOptions;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var backend = StorageOptions.NormalizeBackend(_storageOptions.Value.Backend);
        using var scope = _serviceScopeFactory.CreateScope();
        var dbContextFactory = scope.ServiceProvider.GetRequiredService<ISekuraShareDbContextFactory>();
        var databaseOperationRunner = scope.ServiceProvider.GetRequiredService<IDatabaseOperationRunner>();

        try
        {
            var ready = await databaseOperationRunner.ExecuteAsync(
                "health check schema probe",
                DatabaseOperationPurpose.HealthCheck,
                async innerCancellationToken =>
                {
                    await using var dbContext = await dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    return await dbContext.IsSchemaReadyAsync(innerCancellationToken);
                },
                cancellationToken);

            return ready
                ? HealthCheckResult.Healthy($"Database backend '{backend}' is ready.")
                : HealthCheckResult.Unhealthy("The database is unavailable or its schema does not match this release.");
        }
        catch (DatabaseOperationException exception)
        {
            return HealthCheckResult.Unhealthy(exception.UserMessage);
        }
    }
}
