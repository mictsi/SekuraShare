using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Services;
using SekuraShare.ViewModels;

namespace SekuraShare.Tests;

public partial class WebIntegrationTests
{
    [Fact]
    public async Task ShareAccess_ChecksReadinessAndRequiresAReceiptForDeletion()
    {
        using var sender = CreateClient();
        using var reader = CreateClient();
        using var other = CreateClient();
        await LoginAsAdminAsync(sender);
        var email = $"{Guid.NewGuid():N}@example.invalid";
        var created = await CreateShareAsync(sender, email, "", Guid.NewGuid().ToString());
        var store = _factory.Services.GetRequiredService<IShareStore>();
        var token = ExtractShareTokenFromPath(created.SharePath);
        var share = await store.GetShareByTokenAsync(token);
        Assert.NotNull(share);
        var unready = await AccessShareAsync(reader, created.SharePath, email, created.AccessCode, ready: false);
        Assert.Contains("Browser checks", await unready.Content.ReadAsStringAsync());
        Assert.Null((await store.GetShareByTokenAsync(token))!.LastAccessedAtUtc);

        async Task<HttpStatusCode> DeleteAsync(HttpClient client, Guid id)
        {
            var form = await client.GetStringAsync(created.SharePath);
            var result = await client.PostAsync("/share/deleteafterretrieve", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = ExtractAntiForgeryToken(form),
                ["ShareId"] = id.ToString()
            }));
            return result.StatusCode;
        }

        Assert.Equal(HttpStatusCode.NotFound, await DeleteAsync(reader, share.Id));
        var release = await AccessShareAsync(reader, created.SharePath, email, created.AccessCode);
        release.EnsureSuccessStatusCode();
        var consumed = await store.GetShareByTokenAsync(token);
        Assert.NotNull(consumed!.ConsumptionId);
        Assert.False(await store.TryRevokeAsync(share));
        Assert.True(release.Headers.CacheControl?.NoStore);
        Assert.Equal("no-referrer", Assert.Single(release.Headers.GetValues("Referrer-Policy")));
        var receipt = Assert.Single(release.Headers.GetValues("Set-Cookie"), value => value.StartsWith("SekuraShare.Receipt.", StringComparison.Ordinal));
        Assert.Contains("httponly", receipt, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", receipt, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("max-age=600", receipt, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(consumed.RecipientEmail);
        Assert.Empty(consumed.SharedUsername);
        Assert.Empty(consumed.Instructions);
        Assert.Equal(HttpStatusCode.NotFound, await DeleteAsync(other, share.Id));
        Assert.Equal(HttpStatusCode.NotFound, await DeleteAsync(reader, Guid.NewGuid()));
        Assert.Equal(HttpStatusCode.OK, await DeleteAsync(reader, share.Id));
        Assert.Equal(HttpStatusCode.NotFound, await DeleteAsync(reader, share.Id));
        Assert.Null(await store.GetShareByTokenAsync(token));

        await using var db = await _factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        Assert.False(await db.AuditLogs.AnyAsync(x => x.ActorIdentifier == email || (x.Details ?? "").Contains(email)));
        Assert.False(await db.UsageMetricEvents.AnyAsync(x => x.ActorIdentifier == email || (x.Details ?? "").Contains(email)));
    }

    [Fact]
    public async Task TryConsumeAsync_LostCommitAcknowledgment_OnlyOriginalAttemptSucceeds()
    {
        var contexts = _factory.Services.GetRequiredService<ISekuraShareDbContextFactory>();
        var store = new DbShareStore(contexts, new LostCommitRunner());
        var now = DateTime.UtcNow;
        var share = new SecureShare
        {
            Id = Guid.NewGuid(),
            AccessToken = Guid.NewGuid().ToString("N"),
            ExpiresAtUtc = now.AddHours(1),
            CreatedAtUtc = now
        };
        await _factory.Services.GetRequiredService<IShareStore>().CreateShareAsync(share);
        Assert.True(await store.TryConsumeAsync(share, now));
        Assert.NotNull(share.ConsumptionId);
        Assert.False(await store.TryConsumeAsync(share, now));
        var stored = await store.GetShareByIdAsync(share.Id);
        Assert.True(await store.TryRevokeAsync(stored!));
        Assert.False(await store.TryRevokeAsync(stored!));
    }

    [Fact]
    public async Task RequestReview_RevisionsReopenAndExpiryStopsAccessBeforeCleanup()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);
        var email = $"{Guid.NewGuid():N}@example.invalid";
        var created = await CreateInformationRequestAsync(client, email, "Test");
        async Task SubmitAsync()
        {
            var access = await AccessInformationRequestAsync(client, created.RequestPath, email, created.AccessCode);
            var submitted = await UpdateInformationRequestAsync(client, await access.Content.ReadAsStringAsync(), email,
                created.AccessCode, Guid.NewGuid().ToString());
            submitted.EnsureSuccessStatusCode();
        }

        await SubmitAsync();
        await using var db = await _factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var request = await db.InformationRequests.AsNoTracking().SingleAsync(x => x.PartnerEmail == email);
        var details = $"/informationrequests/details/{request.Id}";
        var form = ExtractAntiForgeryToken(await client.GetStringAsync(details));
        async Task<HttpResponseMessage> PostAsync(string action, string field, string value) =>
            await client.PostAsync("/informationrequests/" + action, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = form,
                ["id"] = request.Id.ToString(),
                [field] = value
            }));

        const string queue = "/informationrequests?status=pending";
        Assert.Contains(email, await client.GetStringAsync(queue));
        var review = await PostAsync("review", "responseVersion", request.ResponseVersion.ToString());
        review.EnsureSuccessStatusCode();
        Assert.DoesNotContain(email, await client.GetStringAsync(queue));
        await SubmitAsync();
        Assert.False(await _factory.Services.GetRequiredService<IInformationRequestStore>().TryRevokeAsync(request));
        await PostAsync("review", "responseVersion", request.ResponseVersion.ToString());
        Assert.Contains(email, await client.GetStringAsync(queue));
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync("extend", "extendHours", "0")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync("extend", "extendHours", "169")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync("extend", "other", "")).StatusCode);
        var expired = DateTime.UtcNow.AddSeconds(-1);
        await db.InformationRequests.Where(x => x.Id == request.Id).ExecuteUpdateAsync(set => set.SetProperty(x => x.ExpiresAtUtc, expired));
        Assert.Equal(HttpStatusCode.Gone, (await client.GetAsync(details)).StatusCode);
        Assert.Equal(HttpStatusCode.Gone, (await PostAsync("extend", "extendHours", "2")).StatusCode);
        Assert.False(await _factory.Services.GetRequiredService<IInformationRequestStore>().TryExtendAsync(request.Id, expired, expired.AddHours(1)));
        Assert.DoesNotContain(email, await client.GetStringAsync(queue));
    }

    [Fact]
    public void Audit_CalendarFiltersUseTheOffsetAtTheBoundary()
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Stockholm");
        var now = new DateTimeOffset(2026, 3, 29, 10, 0, 0, TimeSpan.Zero);

        Assert.Equal(new DateTime(2026, 3, 22, 23, 0, 0, DateTimeKind.Utc),
            AdminAuditRangeOption.StartUtc(AdminAuditRangeOption.ThisWeek, now, zone));
        Assert.Equal(new DateTime(2026, 2, 28, 23, 0, 0, DateTimeKind.Utc),
            AdminAuditRangeOption.StartUtc(AdminAuditRangeOption.ThisMonth, now, zone));
        Assert.Equal(now.UtcDateTime.AddDays(-1),
            AdminAuditRangeOption.StartUtc(AdminAuditRangeOption.LastDay, now, zone));
    }

    [Fact]
    public async Task Audit_AuditorOnly_CanReadAllMatchesWithoutSharePrivileges()
    {
        await using var factory = new TestWebApplicationFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        var users = factory.Services.GetRequiredService<ILocalUserService>();
        var account = new LocalUserUpsertRequest
        {
            Username = $"audit-{Guid.NewGuid():N}",
            Password = $"Test!7{Guid.NewGuid():N}",
            Roles = [BuiltInRoleNames.Auditor]
        };
        Assert.True((await users.CreateAsync(account, TestAdminAuth.Username)).Succeeded);
        var now = DateTime.UtcNow;
        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        db.AuditLogs.Add(new AuditLog { Operation = "review.first", ActorIdentifier = "first-event", Success = true, TimestampUtc = now.AddDays(-1) });
        db.AuditLogs.Add(new AuditLog { Operation = "oidc.login.success", Details = "historical-marker", TimestampUtc = now });
        db.AuditLogs.AddRange(Enumerable.Range(0, 5000).Select(_ => new AuditLog
        {
            Operation = "review.new",
            Success = true,
            TimestampUtc = now
        }));
        await db.SaveChangesAsync();

        var landing = await LoginLocalUserAndFollowToHtmlAsync(client, account.Username, account.Password);
        Assert.Contains("Export JSON", landing);
        Assert.Contains("Export JSON", await client.GetStringAsync("/"));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/admin/create")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/informationrequests")).StatusCode);
        Assert.Contains("first-event", await client.GetStringAsync("/admin/audit?search=FIRST-EVENT"));
        var exported = await client.GetStringAsync("/admin/exportauditjson?range=all");
        Assert.DoesNotContain("historical-marker", exported);
        using var json = JsonDocument.Parse(exported);
        var rows = json.RootElement.EnumerateArray().Where(x => x.GetProperty("Operation").GetString()!.StartsWith("review.", StringComparison.Ordinal)).ToList();
        Assert.Equal(5001, rows.Count);
        Assert.Equal("review.first", rows.Last().GetProperty("Operation").GetString());
        Assert.True(rows.First().GetProperty("Id").GetInt64() > rows[1].GetProperty("Id").GetInt64());
        using var standard = factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        account.Roles = ["User"];
        account.Username = $"standard-{Guid.NewGuid():N}";
        Assert.True((await users.CreateAsync(account, TestAdminAuth.Username)).Succeeded);
        await LoginLocalUserAndFollowToHtmlAsync(standard, account.Username, account.Password);
        Assert.Equal(HttpStatusCode.Forbidden, (await standard.GetAsync("/admin/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await standard.GetAsync("/admin/exportauditjson")).StatusCode);
    }

    [Fact]
    public async Task HistoryCleanup_PrunesOldRecordsAndPreservesCounters()
    {
        await using var factory = new TestWebApplicationFactory();
        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var now = DateTime.UtcNow;
        db.AuditLogs.Add(new AuditLog { Operation = "old", TimestampUtc = now.AddDays(-91) });
        db.AuditLogs.Add(new AuditLog { Operation = "keep", TimestampUtc = now });
        db.UsageMetricEvents.Add(new UsageMetricEvent { MetricKey = "test", ActorIdentifier = "historic", TimestampUtc = now });
        await db.SaveChangesAsync();
        var metrics = factory.Services.GetRequiredService<IUsageMetricsService>();
        await metrics.RecordAsync("test", "user", "new", 3);
        await factory.Services.GetRequiredService<HistoryCleanup>().PruneAsync(now, CancellationToken.None);
        Assert.False(await db.AuditLogs.AnyAsync(x => x.Operation == "old"));
        Assert.True(await db.AuditLogs.AnyAsync(x => x.Operation == "keep"));
        Assert.False(await db.UsageMetricEvents.AnyAsync());
        Assert.Equal(3, (await db.UsageMetricCounters.SingleAsync(x => x.Key == "test")).Count);
    }

    private sealed class LostCommitRunner : IDatabaseOperationRunner
    {
        public Task ExecuteAsync(string operationName, DatabaseOperationPurpose purpose, Func<CancellationToken, Task> operation,
            CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public async Task<T> ExecuteAsync<T>(string operationName, DatabaseOperationPurpose purpose,
            Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken = default)
        {
            var result = await operation(cancellationToken);
            if (operationName == "consume secure share" && purpose == DatabaseOperationPurpose.Write && result is true)
            {
                throw new DatabaseOperationException(operationName, "Unknown result", "Lost acknowledgment", true);
            }

            return result;
        }
    }
}
