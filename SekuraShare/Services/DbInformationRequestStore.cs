using Microsoft.EntityFrameworkCore;
using SekuraShare.Data;
using SekuraShare.Models;

namespace SekuraShare.Services;

public class DbInformationRequestStore : IInformationRequestStore
{
    private readonly ISekuraShareDbContextFactory _dbContextFactory;
    private readonly IDatabaseOperationRunner _databaseOperationRunner;

    public DbInformationRequestStore(ISekuraShareDbContextFactory dbContextFactory, IDatabaseOperationRunner databaseOperationRunner)
    {
        _dbContextFactory = dbContextFactory;
        _databaseOperationRunner = databaseOperationRunner;
    }

    public async Task<IReadOnlyCollection<InformationRequest>> GetAllInformationRequestsAsync(CancellationToken cancellationToken = default)
    {
        return await ExecuteReadAsync(
            "load information requests",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.InformationRequests
                    .AsNoTracking()
                    .ToListAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<InformationRequest?> GetInformationRequestByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        return await ExecuteReadAsync(
            "load information request by id",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.InformationRequests
                    .AsNoTracking()
                    .SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<InformationRequest?> GetInformationRequestByTokenAsync(string token, CancellationToken cancellationToken = default)
    {
        var normalizedToken = NormalizeToken(token);
        return await ExecuteReadAsync(
            "load information request by token",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.InformationRequests
                    .AsNoTracking()
                    .SingleOrDefaultAsync(x => x.AccessToken == normalizedToken, innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task CreateInformationRequestAsync(InformationRequest request, CancellationToken cancellationToken = default)
    {
        var normalizedRequest = CloneRequest(request);
        await ExecuteWriteAsync(
            "create information request",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                dbContext.InformationRequests.Add(normalizedRequest);
                await dbContext.SaveChangesAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public Task<bool> TryAuthorizeAsync(InformationRequest request, DateTime now, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("authorize information request", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            return await db.InformationRequests
                .Where(x => x.Id == request.Id && x.AccessCodeHash == request.AccessCodeHash
                    && x.ResponseVersion == request.ResponseVersion && x.ExpiresAtUtc > now
                    && (x.AccessPausedUntilUtc == null || x.AccessPausedUntilUtc <= now))
                .ExecuteUpdateAsync(update => update
                    .SetProperty(x => x.FailedAccessAttempts, 0)
                    .SetProperty(x => x.AccessPausedUntilUtc, (DateTime?)null), ct) == 1;
        }, cancellationToken);
    }

    public Task<bool> TrySubmitAsync(InformationRequest request, Guid expectedVersion, DateTime now, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("submit information request", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            var version = Guid.NewGuid();
            return await db.InformationRequests
                .Where(x => x.Id == request.Id && x.ResponseVersion == expectedVersion && x.ExpiresAtUtc > now
                    && (x.AccessPausedUntilUtc == null || x.AccessPausedUntilUtc <= now))
                .ExecuteUpdateAsync(update => update
                    .SetProperty(x => x.ResponseVersion, version)
                    .SetProperty(x => x.ReviewedResponseVersion, (Guid?)null)
                    .SetProperty(x => x.LastSubmittedAtUtc, now)
                    .SetProperty(x => x.EncryptedPartnerResponse, request.EncryptedPartnerResponse)
                    .SetProperty(x => x.ResponseEncryptionMode, request.ResponseEncryptionMode), ct) == 1;
        }, cancellationToken);
    }

    public Task<bool> TryReviewAsync(Guid id, Guid expectedVersion, DateTime now, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("review current response", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            return await db.InformationRequests
                .Where(x => x.Id == id && x.ResponseVersion == expectedVersion && x.LastSubmittedAtUtc != null
                    && x.ReviewedResponseVersion != expectedVersion && x.ExpiresAtUtc > now)
                .ExecuteUpdateAsync(update => update.SetProperty(x => x.ReviewedResponseVersion, expectedVersion), ct) == 1;
        }, cancellationToken);
    }

    public Task<bool> TryExtendAsync(Guid id, DateTime expectedExpiry, DateTime expiry, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("extend information request", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            return await db.InformationRequests.Where(x => x.Id == id && x.ExpiresAtUtc == expectedExpiry && x.ExpiresAtUtc > DateTime.UtcNow)
                .ExecuteUpdateAsync(update => update.SetProperty(x => x.ExpiresAtUtc, expiry), ct) == 1;
        }, cancellationToken);
    }

    public Task<DateTime?> RecordFailureAsync(Guid id, int limit, DateTime now, DateTime pauseUntil, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("record information request access failure", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            var row = db.InformationRequests.Where(x => x.Id == id && x.ExpiresAtUtc > now);
            await row.Where(x => x.AccessPausedUntilUtc == null || x.AccessPausedUntilUtc <= now)
                .ExecuteUpdateAsync(update => update
                    .SetProperty(x => x.FailedAccessAttempts, x => x.AccessPausedUntilUtc == null ? x.FailedAccessAttempts + 1 : 1)
                    .SetProperty(x => x.AccessPausedUntilUtc, x =>
                        (x.AccessPausedUntilUtc == null ? x.FailedAccessAttempts + 1 : 1) >= limit ? pauseUntil : (DateTime?)null), ct);
            return await row.Select(x => x.AccessPausedUntilUtc).SingleOrDefaultAsync(ct);
        }, cancellationToken);
    }

    public Task<bool> TryRevokeAsync(InformationRequest expected, CancellationToken cancellationToken = default)
    {
        return ExecuteWriteAsync("revoke InformationRequest", async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            return await db.InformationRequests
                .Where(x => x.Id == expected.Id && x.ResponseVersion == expected.ResponseVersion)
                .ExecuteDeleteAsync(ct) == 1;
        }, cancellationToken);
    }

    public async Task DeleteInformationRequestAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await ExecuteWriteAsync(
            "delete information request",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                await dbContext.InformationRequests
                    .Where(x => x.Id == id)
                    .ExecuteDeleteAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<int> DeleteExpiredInformationRequestsAsync(DateTime utcNow, CancellationToken cancellationToken = default)
    {
        var normalizedUtcNow = EnsureUtc(utcNow);
        return await ExecuteWriteAsync(
            "delete expired information requests",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await dbContext.InformationRequests
                    .Where(x => x.ExpiresAtUtc <= normalizedUtcNow)
                    .OrderBy(x => x.ExpiresAtUtc).ThenBy(x => x.Id).Take(500)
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

    private static InformationRequest CloneRequest(InformationRequest request)
    {
        return new InformationRequest
        {
            Id = request.Id,
            ResponseVersion = request.ResponseVersion,
            PartnerEmail = (request.PartnerEmail ?? string.Empty).Trim().ToLowerInvariant(),
            RequestInstructions = request.RequestInstructions ?? string.Empty,
            EncryptedPartnerResponse = request.EncryptedPartnerResponse ?? string.Empty,
            ResponseEncryptionMode = SecretEncryptionModes.Normalize(request.ResponseEncryptionMode),
            AccessCodeHash = request.AccessCodeHash ?? string.Empty,
            AccessToken = NormalizeToken(request.AccessToken),
            CreatedAtUtc = EnsureUtc(request.CreatedAtUtc),
            ExpiresAtUtc = EnsureUtc(request.ExpiresAtUtc),
            LastSubmittedAtUtc = EnsureUtc(request.LastSubmittedAtUtc),
            RecipientKey = request.RecipientKey,
            OwnerKey = request.OwnerKey,
            CreatedBy = request.CreatedBy ?? string.Empty,
            RequireOidcLogin = request.RequireOidcLogin,
            FailedAccessAttempts = Math.Max(0, request.FailedAccessAttempts),
            AccessPausedUntilUtc = EnsureUtc(request.AccessPausedUntilUtc)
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
