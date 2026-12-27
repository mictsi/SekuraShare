using Microsoft.EntityFrameworkCore;
using SekuraShare.Data;
using SekuraShare.Models;

namespace SekuraShare.Services;

public class DbShareStore : IShareStore
{
    private readonly ISekuraShareDbContextFactory _dbContextFactory;
    private readonly IDatabaseOperationRunner _databaseOperationRunner;

    public DbShareStore(ISekuraShareDbContextFactory dbContextFactory, IDatabaseOperationRunner databaseOperationRunner)
    {
        _dbContextFactory = dbContextFactory;
        _databaseOperationRunner = databaseOperationRunner;
    }

    public async Task<IReadOnlyCollection<SecureShare>> GetAllSharesAsync(CancellationToken cancellationToken = default)
    {
        return await ExecuteReadAsync(
            "load secure shares",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.SecureShares
                    .AsNoTracking()
                    .ToListAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<SecureShare?> GetShareByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        return await ExecuteReadAsync(
            "load secure share by id",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.SecureShares
                    .AsNoTracking()
                    .SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<SecureShare?> GetShareByTokenAsync(string token, CancellationToken cancellationToken = default)
    {
        var normalizedToken = NormalizeToken(token);
        return await ExecuteReadAsync(
            "load secure share by token",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.SecureShares
                    .AsNoTracking()
                    .SingleOrDefaultAsync(x => x.AccessToken == normalizedToken, innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task CreateShareAsync(SecureShare share, CancellationToken cancellationToken = default)
    {
        var normalizedShare = CloneShare(share);
        await ExecuteWriteAsync(
            "create secure share",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                dbContext.SecureShares.Add(normalizedShare);
                await dbContext.SaveChangesAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<bool> TryConsumeAsync(SecureShare share, DateTime now, CancellationToken cancellationToken = default)
    {
        var consumptionId = Guid.NewGuid();
        bool consumed;
        try
        {
            consumed = await ExecuteWriteAsync("consume secure share", async ct =>
            {
                await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
                return await db.SecureShares
                    .Where(x => x.Id == share.Id && x.AccessCodeHash == share.AccessCodeHash
                        && x.LastAccessedAtUtc == null && x.ExpiresAtUtc > now
                        && (x.AccessPausedUntilUtc == null || x.AccessPausedUntilUtc <= now))
                    .ExecuteUpdateAsync(update => update
                        .SetProperty(x => x.ConsumptionId, consumptionId)
                        .SetProperty(x => x.LastAccessedAtUtc, now)
                        .SetProperty(x => x.EncryptedPassword, string.Empty)
                        .SetProperty(x => x.AccessCodeHash, string.Empty)
                        .SetProperty(x => x.RecipientKey, (string?)null)
                        .SetProperty(x => x.RecipientEmail, string.Empty)
                        .SetProperty(x => x.SharedUsername, string.Empty)
                        .SetProperty(x => x.Instructions, string.Empty)
                        .SetProperty(x => x.FailedAccessAttempts, 0)
                        .SetProperty(x => x.AccessPausedUntilUtc, (DateTime?)null), ct) == 1;
            }, cancellationToken);
        }
        catch (DatabaseOperationException exception) when (exception.IsTransient)
        {
            // Only this attempt's marker can establish that a lost commit acknowledgment was ours.
            consumed = await ExecuteReadAsync("verify share release", async ct =>
            {
                await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
                return await db.SecureShares.AnyAsync(x => x.Id == share.Id && x.ConsumptionId == consumptionId, ct);
            }, cancellationToken);
            if (!consumed)
            {
                throw;
            }
        }

        if (consumed)
        {
            share.ConsumptionId = consumptionId;
        }

        return consumed;
    }

    public Task<bool> DeleteConsumedAsync(Guid id, Guid consumptionId, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("remove released share", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            return await db.SecureShares
                .Where(x => x.Id == id && x.LastAccessedAtUtc != null && x.ConsumptionId == consumptionId)
                .ExecuteDeleteAsync(ct) == 1;
        }, cancellationToken);
    }

    public Task<DateTime?> RecordFailureAsync(Guid id, int limit, DateTime now, DateTime pauseUntil, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("record share access failure", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            var row = db.SecureShares.Where(x => x.Id == id && x.ExpiresAtUtc > now && x.LastAccessedAtUtc == null);
            await row.Where(x => x.AccessPausedUntilUtc == null || x.AccessPausedUntilUtc <= now)
                .ExecuteUpdateAsync(update => update
                    .SetProperty(x => x.FailedAccessAttempts, x => x.AccessPausedUntilUtc == null ? x.FailedAccessAttempts + 1 : 1)
                    .SetProperty(x => x.AccessPausedUntilUtc, x =>
                        (x.AccessPausedUntilUtc == null ? x.FailedAccessAttempts + 1 : 1) >= limit ? pauseUntil : (DateTime?)null), ct);
            return await row.Select(x => x.AccessPausedUntilUtc).SingleOrDefaultAsync(ct);
        }, cancellationToken);
    }

    public Task<bool> TryRevokeAsync(SecureShare expected, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("revoke Share", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            var released = expected.LastAccessedAtUtc.HasValue;
            return await db.SecureShares
                .Where(x => x.Id == expected.Id && x.LastAccessedAtUtc.HasValue == released)
                .ExecuteDeleteAsync(ct) == 1;
        }, cancellationToken);
    }

    public async Task DeleteShareAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await ExecuteWriteAsync(
            "delete secure share",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                await dbContext.SecureShares
                    .Where(x => x.Id == id)
                    .ExecuteDeleteAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public Task<(int Total, int Unused)> DeleteExpiredBatchAsync(DateTime utcNow, CancellationToken cancellationToken)
    {
        return ExecuteWriteAsync("delete expired shares batch", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            var expired = db.SecureShares.Where(x => x.ExpiresAtUtc <= utcNow);
            var unused = await expired.Where(x => x.LastAccessedAtUtc == null)
                .OrderBy(x => x.ExpiresAtUtc).ThenBy(x => x.Id).Take(500).ExecuteDeleteAsync(ct);
            var released = await expired.Where(x => x.LastAccessedAtUtc != null)
                .OrderBy(x => x.ExpiresAtUtc).ThenBy(x => x.Id).Take(500).ExecuteDeleteAsync(ct);
            return (unused + released, unused);
        }, cancellationToken);
    }

    public async Task<int> DeleteExpiredSharesAsync(DateTime utcNow, CancellationToken cancellationToken = default)
    {
        var normalizedUtcNow = EnsureUtc(utcNow);
        return await ExecuteWriteAsync(
            "delete expired secure shares",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.SecureShares
                    .Where(x => x.ExpiresAtUtc <= normalizedUtcNow)
                    .ExecuteDeleteAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    private Task<T> ExecuteReadAsync<T>(string operationName, Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Read, operation, cancellationToken);
    }

    private Task ExecuteWriteAsync(string operationName, Func<CancellationToken, Task> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Write, operation, cancellationToken);
    }

    private Task<T> ExecuteWriteAsync<T>(string operationName, Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Write, operation, cancellationToken);
    }

    private static SecureShare CloneShare(SecureShare share)
    {
        return new SecureShare
        {
            Id = share.Id,
            RecipientEmail = (share.RecipientEmail ?? string.Empty).Trim().ToLowerInvariant(),
            SharedUsername = share.SharedUsername ?? string.Empty,
            EncryptedPassword = share.EncryptedPassword ?? string.Empty,
            SecretEncryptionMode = SecretEncryptionModes.Normalize(share.SecretEncryptionMode),
            Instructions = share.Instructions ?? string.Empty,
            AccessCodeHash = share.AccessCodeHash ?? string.Empty,
            AccessToken = NormalizeToken(share.AccessToken),
            CreatedAtUtc = EnsureUtc(share.CreatedAtUtc),
            ExpiresAtUtc = EnsureUtc(share.ExpiresAtUtc),
            LastAccessedAtUtc = EnsureUtc(share.LastAccessedAtUtc),
            RecipientKey = share.RecipientKey,
            OwnerKey = share.OwnerKey,
            CreatedBy = share.CreatedBy ?? string.Empty,
            RequireOidcLogin = share.RequireOidcLogin,
            FailedAccessAttempts = Math.Max(0, share.FailedAccessAttempts),
            AccessPausedUntilUtc = EnsureUtc(share.AccessPausedUntilUtc)
        };
    }

    private static string NormalizeToken(string? token)
    {
        return (token ?? string.Empty).Trim().ToLowerInvariant();
    }

    private static DateTime EnsureUtc(DateTime value)
    {
        if (value == default)
        {
            return value;
        }

        return value.Kind switch
        {
            DateTimeKind.Utc => value,
            DateTimeKind.Local => value.ToUniversalTime(),
            _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
        };
    }

    private static DateTime? EnsureUtc(DateTime? value)
    {
        return value is null ? null : EnsureUtc(value.Value);
    }
}
