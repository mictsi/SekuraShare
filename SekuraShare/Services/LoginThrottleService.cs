using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;

namespace SekuraShare.Services;

public interface ILoginThrottleService
{
    Task<DateTime?> GetPauseExpiryUtcAsync(string username);
    Task<LoginReservation> ReserveAsync(string username);
    Task CompleteAsync(LoginReservation reservation, bool secondFactorRequired = false);
    Task PruneAsync(CancellationToken cancellationToken);
}

public sealed record LoginReservation(string AccountKey, Guid Revision, DateTime? PausedUntilUtc)
{
    public bool Allowed => Revision != Guid.Empty;
}

public sealed class LoginThrottleService(
    ISekuraShareDbContextFactory factory,
    IApplicationTime time,
    IOptions<LoginThrottleOptions> options) : ILoginThrottleService
{
    private readonly LoginThrottleOptions _options = options.Value;

    public async Task<DateTime?> GetPauseExpiryUtcAsync(string username)
    {
        await using var db = await factory.CreateDbContextAsync();
        var key = AccountKey(username);
        var now = time.UtcNow;
        return await db.LoginAttempts.Where(x => x.AccountKey == key && x.PausedUntilUtc > now)
            .Select(x => x.PausedUntilUtc).SingleOrDefaultAsync();
    }

    // Charge before checking credentials so simultaneous requests on other replicas
    // cannot all pass the limit. A failed or interrupted attempt keeps its charge.
    public async Task<LoginReservation> ReserveAsync(string username)
    {
        var key = AccountKey(username);
        for (var retry = 0; retry < 12; retry++)
        {
            await using var db = await factory.CreateDbContextAsync();
            var entry = await db.LoginAttempts.FindAsync(key);
            var now = time.UtcNow;
            if (entry?.PausedUntilUtc > now)
            {
                return new(key, Guid.Empty, entry.PausedUntilUtc);
            }

            var inserting = entry is null;
            if (entry is null)
            {
                entry = new LoginAttempt { AccountKey = key };
                db.LoginAttempts.Add(entry);
            }
            else if (entry.PausedUntilUtc.HasValue || entry.LastAttemptUtc <= now.AddMinutes(-_options.FailureWindowMinutes))
            {
                entry.Attempts = 0;
            }

            entry.Revision = Guid.NewGuid();
            entry.LastAttemptUtc = now;
            entry.PausedUntilUtc = ++entry.Attempts >= _options.FailedAttemptLimit
                ? now.AddMinutes(_options.PauseMinutes)
                : null;
            try
            {
                await db.SaveChangesAsync();
                return new(key, entry.Revision, entry.PausedUntilUtc);
            }
            catch (DbUpdateConcurrencyException)
            {
                // Retry from the winning revision.
            }
            catch (DbUpdateException exception) when (exception.InnerException is Microsoft.Data.Sqlite.SqliteException { SqliteErrorCode: 5 or 6 })
            {
                // A competing SQLite writer refused this reservation. Re-read the current revision.
                await Task.Delay(TimeSpan.FromMilliseconds(10 * (retry + 1)));
            }
            catch (DbUpdateException) when (inserting)
            {
                if (!await db.LoginAttempts.AnyAsync(x => x.AccountKey == key))
                {
                    throw;
                }
            }
        }

        return new(key, Guid.Empty, time.UtcNow.AddMinutes(1));
    }

    public async Task CompleteAsync(LoginReservation reservation, bool secondFactorRequired = false)
    {
        await using var db = await factory.CreateDbContextAsync();
        var attempt = db.LoginAttempts.Where(x => x.AccountKey == reservation.AccountKey && x.Revision == reservation.Revision);
        if (secondFactorRequired)
        {
            // Refund only this password check. Earlier MFA failures must survive a fresh login.
            var revision = Guid.NewGuid();
            await attempt.ExecuteUpdateAsync(update => update
                .SetProperty(x => x.Attempts, x => x.Attempts - 1)
                .SetProperty(x => x.PausedUntilUtc, (DateTime?)null)
                .SetProperty(x => x.Revision, revision));
            return;
        }

        await attempt.ExecuteDeleteAsync();
    }

    public async Task PruneAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var now = time.UtcNow;
        var cutoff = now.AddMinutes(-_options.FailureWindowMinutes);
        await db.LoginAttempts
            .Where(x => x.LastAttemptUtc <= cutoff && (x.PausedUntilUtc == null || x.PausedUntilUtc <= now))
            .ExecuteDeleteAsync(cancellationToken);
    }

    private static string AccountKey(string username) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(username.Trim().ToLowerInvariant())));
}
