using SekuraShare.Models;

namespace SekuraShare.Services;

public interface IShareStore
{
    Task<IReadOnlyCollection<SecureShare>> GetAllSharesAsync(CancellationToken cancellationToken = default);
    Task<SecureShare?> GetShareByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<SecureShare?> GetShareByTokenAsync(string token, CancellationToken cancellationToken = default);
    Task CreateShareAsync(SecureShare share, CancellationToken cancellationToken = default);
    Task<bool> TryConsumeAsync(SecureShare share, DateTime now, CancellationToken cancellationToken = default);
    Task<DateTime?> RecordFailureAsync(Guid id, int limit, DateTime now, DateTime pauseUntil, CancellationToken cancellationToken = default);
    Task DeleteShareAsync(Guid id, CancellationToken cancellationToken = default);
    Task<int> DeleteExpiredSharesAsync(DateTime utcNow, CancellationToken cancellationToken = default);
}
