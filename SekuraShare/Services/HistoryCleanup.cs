using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SekuraShare.Data;
using SekuraShare.Options;

namespace SekuraShare.Services;

/// <summary>Prune in bounded batches. Lifetime dashboard counters are independent of detailed history.</summary>
public sealed class HistoryCleanup(ISekuraShareDbContextFactory factory, IOptions<PrivacyOptions> options)
{
    public async Task PruneAsync(DateTime now, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var cutoff = now.AddDays(-options.Value.AuditRetentionDays);
        await db.AuditLogs.Where(x => x.TimestampUtc < cutoff)
            .OrderBy(x => x.TimestampUtc).ThenBy(x => x.Id).Take(1000).ExecuteDeleteAsync(ct);
        await db.UsageMetricEvents.OrderBy(x => x.Id).Take(1000).ExecuteDeleteAsync(ct);
        await db.SecureShares.Where(x => x.LastAccessedAtUtc != null &&
                (x.RecipientEmail != "" || x.SharedUsername != "" || x.Instructions != "" || x.RecipientKey != null
                    || x.EncryptedPassword != "" || x.AccessCodeHash != ""))
            .OrderBy(x => x.Id).Take(500).ExecuteUpdateAsync(update => update
                .SetProperty(x => x.RecipientKey, (string?)null)
                .SetProperty(x => x.RecipientEmail, string.Empty)
                .SetProperty(x => x.SharedUsername, string.Empty)
                .SetProperty(x => x.Instructions, string.Empty)
                .SetProperty(x => x.EncryptedPassword, string.Empty)
                .SetProperty(x => x.AccessCodeHash, string.Empty), ct);
    }
}
