using SekuraShare.Models;

namespace SekuraShare.Services;

public interface IAuditLogSink
{
    Task AddAuditAsync(AuditLog auditLog, CancellationToken cancellationToken = default);
}
