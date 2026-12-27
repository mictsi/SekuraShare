using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;

namespace SekuraShare.Services;

/// <summary>One unexpired legacy link requiring administrator review. Excludes link tokens and content.</summary>
public sealed class LegacyAccessItem
{
    public required Guid Id { get; init; }
    public required string TargetType { get; init; }
    public required string CreatedBy { get; init; }
    public required DateTime CreatedAtUtc { get; init; }
    public required string RecipientEmail { get; init; }
    public required bool NeedsOwner { get; init; }
    public required bool NeedsRecipient { get; init; }
}

/// <summary>Administrator review page with independently confirmed owner and recipient assignments.</summary>
public sealed record LegacyAccessPage(IReadOnlyList<LegacyAccessItem> Items,
    IReadOnlyDictionary<Guid, string> Owners, IReadOnlyDictionary<string, Guid> Recipients, int Page, bool HasNext);

/// <summary>Resolves missing identity bindings only. A successful grant and its audit event commit together.</summary>
public sealed class LegacyAccessService(ISekuraShareDbContextFactory factory, IDatabaseOperationRunner runner,
    IApplicationTime time, IOptions<OidcAuthOptions> oidc)
{
    private const int PageSize = 20;

    /// <summary>Load only the unresolved grant metadata for the requested page.</summary>
    public Task<LegacyAccessPage> GetPageAsync(int page, CancellationToken cancellationToken) =>
        runner.ExecuteAsync("list legacy access", DatabaseOperationPurpose.Read, async ct =>
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            page = Math.Clamp(page, 1, int.MaxValue / PageSize);
            var items = await Pending(db, time.UtcNow).OrderBy(row => row.CreatedAtUtc)
                .ThenBy(row => row.TargetType).ThenBy(row => row.Id)
                .Skip((page - 1) * PageSize).Take(PageSize + 1).ToListAsync(ct);
            var owners = await EligibleOwners(db).OrderBy(user => user.Username)
                .Select(user => new { user.Id, user.Username }).ToDictionaryAsync(user => user.Id, user => user.Username, ct);
            var recipients = oidc.Value.Enabled
                ? oidc.Value.Recipients.ToDictionary(entry => entry.Email, entry => entry.ObjectId, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, Guid>();
            return new LegacyAccessPage(items.Take(PageSize).ToList(), owners, recipients, page, items.Count > PageSize);
        }, cancellationToken);

    /// <summary>Use the ID confirmed by the administrator and recheck eligibility against current data.</summary>
    public Task<bool> AssignAsync(string targetType, Guid id, bool recipient, Guid accountId, string adminKey,
        CancellationToken cancellationToken) =>
        runner.ExecuteAsync("assign legacy access", DatabaseOperationPurpose.Write, async ct =>
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var now = time.UtcNow;
            var row = await Pending(db, now).SingleOrDefaultAsync(item => item.Id == id && item.TargetType == targetType, ct);
            if (row is null)
            {
                return false;
            }

            var shares = db.SecureShares.Where(share => share.Id == id && share.LastAccessedAtUtc == null && share.ExpiresAtUtc > now);
            var requests = db.InformationRequests.Where(request => request.Id == id && request.ExpiresAtUtc > now);
            var isShare = row.TargetType == nameof(SecureShare);
            string key;
            int affected;
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            if (recipient)
            {
                if (!row.NeedsRecipient || SignInIdentity.GetRecipientKey(row.RecipientEmail, oidc.Value) is not { } recipientKey
                    || !oidc.Value.Recipients.Any(entry => entry.ObjectId == accountId
                        && string.Equals(entry.Email, row.RecipientEmail, StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }

                key = recipientKey;
                affected = isShare
                    ? await shares.Where(x => x.RequireOidcLogin && x.RecipientKey == null && x.RecipientEmail == row.RecipientEmail)
                        .ExecuteUpdateAsync(update => update.SetProperty(x => x.RecipientKey, key), ct)
                    : await requests.Where(x => x.RequireOidcLogin && x.RecipientKey == null && x.PartnerEmail == row.RecipientEmail)
                        .ExecuteUpdateAsync(update => update.SetProperty(x => x.RecipientKey, key), ct);
            }
            else
            {
                if (!row.NeedsOwner || !await EligibleOwners(db).AnyAsync(user => user.Id == accountId, ct))
                {
                    return false;
                }

                key = SignInIdentity.LocalOwnerKey(accountId);
                affected = isShare
                    ? await shares.Where(x => x.OwnerKey == null).ExecuteUpdateAsync(update => update.SetProperty(x => x.OwnerKey, key), ct)
                    : await requests.Where(x => x.OwnerKey == null).ExecuteUpdateAsync(update => update.SetProperty(x => x.OwnerKey, key), ct);
            }

            if (affected != 1)
            {
                return false;
            }

            db.AuditLogs.Add(new AuditLog
            {
                TimestampUtc = now,
                ActorType = "admin",
                ActorIdentifier = adminKey,
                Operation = recipient ? "legacy.assign-recipient" : "legacy.assign-owner",
                TargetType = targetType,
                TargetId = id.ToString(),
                Details = key,
                Success = true
            });
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            return true;
        }, cancellationToken);

    /// <summary>Limit ownership to active local accounts that can manage links.</summary>
    private IQueryable<LocalUser> EligibleOwners(SekuraShareDbContext db)
    {
        var admin = $";{(string.IsNullOrWhiteSpace(oidc.Value.AdminRoleName) ? "Admin" : oidc.Value.AdminRoleName.Trim())};";
        var standard = $";{(string.IsNullOrWhiteSpace(oidc.Value.UserRoleName) ? "User" : oidc.Value.UserRoleName.Trim())};";
        return db.LocalUsers.Where(user => !user.IsDisabled
            && ((";" + user.Roles + ";").Contains(admin) || (";" + user.Roles + ";").Contains(standard)));
    }

    /// <summary>Preserve the historical creator label as evidence for manual review only.</summary>
    private static IQueryable<LegacyAccessItem> Pending(SekuraShareDbContext db, DateTime now) =>
        db.SecureShares.Where(x => x.LastAccessedAtUtc == null && x.ExpiresAtUtc > now
                && (x.OwnerKey == null || (x.RequireOidcLogin && x.RecipientKey == null)))
            .Select(x => new LegacyAccessItem
            {
                Id = x.Id,
                TargetType = nameof(SecureShare),
                CreatedBy = x.CreatedBy,
                CreatedAtUtc = x.CreatedAtUtc,
                RecipientEmail = x.RecipientEmail,
                NeedsOwner = x.OwnerKey == null,
                NeedsRecipient = x.RequireOidcLogin && x.RecipientKey == null
            })
            .Concat(db.InformationRequests.Where(x => x.ExpiresAtUtc > now
                    && (x.OwnerKey == null || (x.RequireOidcLogin && x.RecipientKey == null)))
                .Select(x => new LegacyAccessItem
                {
                    Id = x.Id,
                    TargetType = nameof(InformationRequest),
                    CreatedBy = x.CreatedBy,
                    CreatedAtUtc = x.CreatedAtUtc,
                    RecipientEmail = x.PartnerEmail,
                    NeedsOwner = x.OwnerKey == null,
                    NeedsRecipient = x.RequireOidcLogin && x.RecipientKey == null
                }));
}
