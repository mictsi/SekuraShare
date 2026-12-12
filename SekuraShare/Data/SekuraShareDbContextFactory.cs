using Microsoft.EntityFrameworkCore;

namespace SekuraShare.Data;

public interface ISekuraShareDbContextFactory
{
    Task<SekuraShareDbContext> CreateDbContextAsync(CancellationToken cancellationToken = default);
}

internal sealed class SekuraShareDbContextFactory<TContext> : ISekuraShareDbContextFactory
    where TContext : SekuraShareDbContext
{
    private readonly DbContextOptions<TContext> _options;

    public SekuraShareDbContextFactory(DbContextOptions<TContext> options)
    {
        _options = options;
    }

    public Task<SekuraShareDbContext> CreateDbContextAsync(CancellationToken cancellationToken = default)
    {
        var dbContext = Activator.CreateInstance(typeof(TContext), _options)
            ?? throw new InvalidOperationException($"Could not create DbContext '{typeof(TContext).Name}'.");

        return Task.FromResult((SekuraShareDbContext)dbContext);
    }
}
