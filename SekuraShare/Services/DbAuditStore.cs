using Microsoft.EntityFrameworkCore;
using SekuraShare.Data;
using SekuraShare.Models;

namespace SekuraShare.Services;

public class DbAuditStore : IAuditLogReader, IAuditLogSink
{
    private readonly ISekuraShareDbContextFactory _dbContextFactory;
    private readonly IDatabaseOperationRunner _databaseOperationRunner;

    public DbAuditStore(ISekuraShareDbContextFactory dbContextFactory, IDatabaseOperationRunner databaseOperationRunner)
    {
        _dbContextFactory = dbContextFactory;
        _databaseOperationRunner = databaseOperationRunner;
    }

    public async Task AddAuditAsync(AuditLog auditLog, CancellationToken cancellationToken = default)
    {
        var entity = CloneAudit(auditLog);

        await ExecuteWriteAsync(
            "write audit log entry",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                dbContext.AuditLogs.Add(entity);
                await dbContext.SaveChangesAsync(innerCancellationToken);
            },
            cancellationToken);

        auditLog.Id = entity.Id;
        auditLog.TimestampUtc = entity.TimestampUtc;
    }

    public async Task<IReadOnlyCollection<AuditLog>> GetLatestAsync(int take, CancellationToken cancellationToken = default)
    {
        if (take <= 0)
        {
            return Array.Empty<AuditLog>();
        }

        return await _databaseOperationRunner.ExecuteAsync(
            "load latest audit log entries",
            DatabaseOperationPurpose.Read,
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);

                return await Range(dbContext, null)
                    .OrderByDescending(x => x.TimestampUtc).ThenByDescending(x => x.Id)
                    .Take(take)
                    .ToListAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public Task<AuditPage> SearchAsync(AuditFilter filter, int page, int pageSize, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync("search audit events", DatabaseOperationPurpose.Read, async ct =>
        {
            await using var db = await _dbContextFactory.CreateDbContextAsync(ct);
            var range = Range(db, filter.FromUtc);
            var operations = await range.Select(x => x.Operation).Distinct().OrderBy(x => x).ToListAsync(ct);
            var query = Filter(range, filter);
            var count = await query.CountAsync(ct);
            var current = Math.Clamp(page, 1, Math.Max(1, (int)Math.Ceiling(count / (double)pageSize)));
            var rows = await query.Skip((current - 1) * pageSize).Take(pageSize).ToListAsync(ct);
            return new AuditPage(rows, operations, current, count);
        }, cancellationToken);
    }

    public async IAsyncEnumerable<AuditLog> ExportAsync(AuditFilter filter,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using var db = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
        var rows = Filter(Range(db, filter.FromUtc), filter);
        await foreach (var row in rows.AsAsyncEnumerable().WithCancellation(cancellationToken))
        {
            yield return row;
        }
    }

    private static IQueryable<AuditLog> Range(SekuraShareDbContext db, DateTime? from)
    {
        // Historic OIDC diagnostics may contain tokens. Exclude them even before pruning.
        var query = db.AuditLogs.AsNoTracking().Select(x => new AuditLog
        {
            Id = x.Id,
            TimestampUtc = x.TimestampUtc,
            ActorType = x.ActorType,
            ActorIdentifier = x.ActorIdentifier,
            Operation = x.Operation,
            Success = x.Success,
            TargetType = x.TargetType,
            TargetId = x.TargetId,
            CorrelationId = x.CorrelationId,
            IpAddress = x.IpAddress,
            UserAgent = x.UserAgent,
            Details = x.Operation.StartsWith("oidc.") && x.Details != "sign-in-completed"
                && x.Details != "authentication-failed" && x.Details != "remote-failure" && x.Details != "challenge-issued"
                ? null : x.Details
        });
        return from.HasValue ? query.Where(x => x.TimestampUtc >= from.Value) : query;
    }

    private static IOrderedQueryable<AuditLog> Filter(IQueryable<AuditLog> query, AuditFilter filter)
    {
        if (filter.Actor is { } actor)
        {
            var value = actor.ToUpperInvariant();
            query = query.Where(x => x.ActorType.ToUpper().Contains(value) || x.ActorIdentifier.ToUpper().Contains(value));
        }

        if (filter.Operation is { } operation)
        {
            query = query.Where(x => x.Operation == operation);
        }

        if (filter.Success is { } success)
        {
            query = query.Where(x => x.Success == success);
        }

        if (filter.Search is { } search)
        {
            var value = search.ToUpperInvariant();
            query = query.Where(x => x.ActorType.ToUpper().Contains(value)
                || x.ActorIdentifier.ToUpper().Contains(value) || x.Operation.ToUpper().Contains(value)
                || (x.TargetType ?? "").ToUpper().Contains(value) || (x.TargetId ?? "").ToUpper().Contains(value)
                || (x.IpAddress ?? "").ToUpper().Contains(value) || (x.CorrelationId ?? "").ToUpper().Contains(value)
                || (x.Details ?? "").ToUpper().Contains(value));
        }

        return query.OrderByDescending(x => x.TimestampUtc).ThenByDescending(x => x.Id);
    }

    private Task ExecuteWriteAsync(string operationName, Func<CancellationToken, Task> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Write, operation, cancellationToken);
    }

    private static AuditLog CloneAudit(AuditLog auditLog)
    {
        return new AuditLog
        {
            TimestampUtc = EnsureUtc(auditLog.TimestampUtc == default ? DateTime.UtcNow : auditLog.TimestampUtc),
            ActorType = auditLog.ActorType ?? string.Empty,
            ActorIdentifier = auditLog.ActorIdentifier ?? string.Empty,
            Operation = auditLog.Operation ?? string.Empty,
            Success = auditLog.Success,
            TargetType = auditLog.TargetType,
            TargetId = auditLog.TargetId,
            IpAddress = auditLog.IpAddress,
            UserAgent = auditLog.UserAgent,
            CorrelationId = auditLog.CorrelationId,
            Details = auditLog.Details
        };
    }

    private static DateTime EnsureUtc(DateTime value)
    {
        return value.Kind switch
        {
            DateTimeKind.Utc => value,
            DateTimeKind.Local => value.ToUniversalTime(),
            _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
        };
    }
}