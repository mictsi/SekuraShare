using SekuraShare.Models;

namespace SekuraShare.Services;

public sealed record AuditFilter(DateTime? FromUtc, string? Search, string? Actor, string? Operation, bool? Success);
public sealed record AuditPage(IReadOnlyList<AuditLog> Rows, IReadOnlyList<string> Operations, int Page, int Total);

public interface IAuditLogReader
{
    Task<AuditPage> SearchAsync(AuditFilter filter, int page, int pageSize, CancellationToken cancellationToken);
    IAsyncEnumerable<AuditLog> ExportAsync(AuditFilter filter, CancellationToken cancellationToken);
    Task<IReadOnlyCollection<AuditLog>> GetLatestAsync(int take, CancellationToken cancellationToken = default);
}
