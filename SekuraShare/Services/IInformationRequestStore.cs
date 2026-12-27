using SekuraShare.Models;

namespace SekuraShare.Services;

public interface IInformationRequestStore
{
    Task<IReadOnlyCollection<InformationRequest>> GetAllInformationRequestsAsync(CancellationToken cancellationToken = default);
    Task<InformationRequest?> GetInformationRequestByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<InformationRequest?> GetInformationRequestByTokenAsync(string token, CancellationToken cancellationToken = default);
    Task CreateInformationRequestAsync(InformationRequest request, CancellationToken cancellationToken = default);
    Task<bool> TryAuthorizeAsync(InformationRequest request, DateTime now, CancellationToken cancellationToken = default);
    Task<bool> TrySubmitAsync(InformationRequest request, Guid expectedVersion, DateTime now, CancellationToken cancellationToken = default);
    Task<bool> TryReviewAsync(Guid id, Guid expectedVersion, DateTime now, CancellationToken cancellationToken = default);
    Task<bool> TryExtendAsync(Guid id, DateTime expectedExpiry, DateTime expiry, CancellationToken cancellationToken = default);
    Task<DateTime?> RecordFailureAsync(Guid id, int limit, DateTime now, DateTime pauseUntil, CancellationToken cancellationToken = default);
    Task<bool> TryRevokeAsync(InformationRequest expected, CancellationToken cancellationToken = default);
    Task DeleteInformationRequestAsync(Guid id, CancellationToken cancellationToken = default);
    Task<int> DeleteExpiredInformationRequestsAsync(DateTime utcNow, CancellationToken cancellationToken = default);
}
