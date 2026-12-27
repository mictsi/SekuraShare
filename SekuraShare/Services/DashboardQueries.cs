using Microsoft.EntityFrameworkCore;
using SekuraShare.Data;
using SekuraShare.ViewModels;

namespace SekuraShare.Services;

/// <summary>Owner-scoped summary queries deliberately exclude secrets, tokens and instructions.</summary>
public sealed class DashboardQueries(ISekuraShareDbContextFactory factory, IDatabaseOperationRunner runner)
{
    private const int PageSize = 50;

    public Task<AdminDashboardViewModel> SharesAsync(string owner, bool admin, DateTime now, string search,
        string status, int page, CancellationToken cancellationToken)
    {
        return runner.ExecuteAsync("list shares", DatabaseOperationPurpose.Read, async ct =>
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var visible = db.SecureShares.AsNoTracking().Where(x => admin || x.OwnerKey == owner);
            var soon = now.AddHours(24);
            var summary = await visible.GroupBy(_ => 1).Select(group => new
            {
                Total = group.Count(),
                Active = group.Count(x => x.ExpiresAtUtc > now && x.LastAccessedAtUtc == null),
                Soon = group.Count(x => x.ExpiresAtUtc > now && x.ExpiresAtUtc <= soon && x.LastAccessedAtUtc == null),
                Released = group.Count(x => x.LastAccessedAtUtc != null)
            }).SingleOrDefaultAsync(ct);

            var query = status switch
            {
                AdminShareStatusOption.Active => visible.Where(x => x.ExpiresAtUtc > now && x.LastAccessedAtUtc == null),
                AdminShareStatusOption.ExpiringSoon => visible.Where(x => x.ExpiresAtUtc > now && x.ExpiresAtUtc <= soon && x.LastAccessedAtUtc == null),
                AdminShareStatusOption.Accessed => visible.Where(x => x.LastAccessedAtUtc != null),
                AdminShareStatusOption.Expired => visible.Where(x => x.ExpiresAtUtc <= now),
                _ => visible
            };
            if (search.Length > 0)
            {
                var value = search.ToUpperInvariant();
                query = query.Where(x => x.RecipientEmail.ToUpper().Contains(value)
                    || x.SharedUsername.ToUpper().Contains(value) || x.CreatedBy.ToUpper().Contains(value));
            }

            var pages = await PageCountAsync(query, ct);
            page = Math.Clamp(page, 1, pages);
            return new AdminDashboardViewModel
            {
                Page = page,
                Pages = pages,
                Search = search,
                SelectedStatus = status,
                ActiveCount = summary?.Active ?? 0,
                ExpiringSoonCount = summary?.Soon ?? 0,
                AccessedCount = summary?.Released ?? 0,
                TotalVisibleShares = summary?.Total ?? 0,
                RevokedCount = await RevokedAsync(db, "share.revoke", owner, admin, ct),
                Shares = await query.OrderByDescending(x => x.CreatedAtUtc).ThenBy(x => x.Id)
                    .Skip((page - 1) * PageSize).Take(PageSize)
                    .Select(x => new AdminShareListItemViewModel
                    {
                        Id = x.Id,
                        RecipientEmail = x.RecipientEmail,
                        SharedUsername = x.SharedUsername,
                        CreatedBy = x.CreatedBy,
                        CreatedAtUtc = x.CreatedAtUtc,
                        ExpiresAtUtc = x.ExpiresAtUtc,
                        LastAccessedAtUtc = x.LastAccessedAtUtc,
                        IsExpired = x.ExpiresAtUtc <= now,
                        IsExpiringSoon = x.LastAccessedAtUtc == null && x.ExpiresAtUtc > now && x.ExpiresAtUtc <= soon,
                        RequireOidcLogin = x.RequireOidcLogin
                    }).ToListAsync(ct)
            };
        }, cancellationToken);
    }

    public Task<AdminInformationRequestDashboardViewModel> RequestsAsync(string owner, bool admin, DateTime now,
        string search, string status, int page, CancellationToken cancellationToken)
    {
        return runner.ExecuteAsync("list requests", DatabaseOperationPurpose.Read, async ct =>
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var visible = db.InformationRequests.AsNoTracking().Where(x => admin || x.OwnerKey == owner);
            var soon = now.AddHours(24);
            var summary = await visible.GroupBy(_ => 1).Select(group => new
            {
                Total = group.Count(),
                Active = group.Count(x => x.ExpiresAtUtc > now),
                Soon = group.Count(x => x.ExpiresAtUtc > now && x.ExpiresAtUtc <= soon),
                Submitted = group.Count(x => x.LastSubmittedAtUtc != null),
                Pending = group.Count(x => x.ExpiresAtUtc > now && x.LastSubmittedAtUtc != null && x.ReviewedResponseVersion != x.ResponseVersion)
            }).SingleOrDefaultAsync(ct);

            var query = status switch
            {
                AdminInformationRequestStatusOption.Active => visible.Where(x => x.ExpiresAtUtc > now),
                AdminInformationRequestStatusOption.ExpiringSoon => visible.Where(x => x.ExpiresAtUtc > now && x.ExpiresAtUtc <= soon),
                AdminInformationRequestStatusOption.Submitted => visible.Where(x => x.LastSubmittedAtUtc != null),
                AdminInformationRequestStatusOption.Pending => visible.Where(x => x.ExpiresAtUtc > now && x.LastSubmittedAtUtc != null && x.ReviewedResponseVersion != x.ResponseVersion),
                AdminInformationRequestStatusOption.Expired => visible.Where(x => x.ExpiresAtUtc <= now),
                _ => visible
            };
            if (search.Length > 0)
            {
                var value = search.ToUpperInvariant();
                query = query.Where(x => x.PartnerEmail.ToUpper().Contains(value) || x.CreatedBy.ToUpper().Contains(value));
            }

            var pages = await PageCountAsync(query, ct);
            page = Math.Clamp(page, 1, pages);
            return new AdminInformationRequestDashboardViewModel
            {
                Page = page,
                Pages = pages,
                Search = search,
                SelectedStatus = status,
                ActiveCount = summary?.Active ?? 0,
                ExpiringSoonCount = summary?.Soon ?? 0,
                SubmittedCount = summary?.Submitted ?? 0,
                PendingCount = summary?.Pending ?? 0,
                TotalVisibleRequests = summary?.Total ?? 0,
                RevokedCount = await RevokedAsync(db, "information-request.revoke", owner, admin, ct),
                Requests = await query.OrderByDescending(x => x.CreatedAtUtc).ThenBy(x => x.Id)
                    .Skip((page - 1) * PageSize).Take(PageSize)
                    .Select(x => new AdminInformationRequestListItemViewModel
                    {
                        Id = x.Id,
                        PartnerEmail = x.PartnerEmail,
                        CreatedBy = x.CreatedBy,
                        CreatedAtUtc = x.CreatedAtUtc,
                        ExpiresAtUtc = x.ExpiresAtUtc,
                        LastSubmittedAtUtc = x.LastSubmittedAtUtc,
                        NeedsReview = x.ExpiresAtUtc > now && x.LastSubmittedAtUtc != null && x.ReviewedResponseVersion != x.ResponseVersion,
                        IsExpired = x.ExpiresAtUtc <= now,
                        IsExpiringSoon = x.ExpiresAtUtc > now && x.ExpiresAtUtc <= soon,
                        RequireOidcLogin = x.RequireOidcLogin
                    }).ToListAsync(ct)
            };
        }, cancellationToken);
    }

    private static async Task<int> PageCountAsync<T>(IQueryable<T> query, CancellationToken ct) =>
        Math.Max(1, (int)Math.Ceiling(await query.CountAsync(ct) / (double)PageSize));

    private static Task<int> RevokedAsync(SekuraShareDbContext db, string operation, string owner, bool admin, CancellationToken ct) =>
        db.AuditLogs.CountAsync(x => x.Operation == operation && x.Success && (admin || x.ActorIdentifier == owner), ct);
}
