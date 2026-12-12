using SekuraShare.Models;

namespace SekuraShare.Services;

public interface IAuditLogReader
{
    Task<IReadOnlyCollection<AuditLog>> GetLatestAsync(int take, CancellationToken cancellationToken = default);
}
