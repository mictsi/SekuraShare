using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using System.Text.Json;
using System.Security.Claims;
using SekuraShare.Models;
using SekuraShare.Options;
using SekuraShare.Services;
using SekuraShare.ViewModels;

namespace SekuraShare.Controllers;

[Authorize]
public class AdminController : Controller
{
    private readonly IShareStore _shareStore;
    private readonly IAuditLogReader _auditLogReader;
    private readonly IPasswordCryptoService _passwordCryptoService;
    private readonly IAccessCodeService _accessCodeService;
    private readonly IAuditLogger _auditLogger;
    private readonly IApplicationTime _applicationTime;
    private readonly ILocalUserService _localUserService;
    private readonly IUsageMetricsService _usageMetricsService;
    private readonly ShareOptions _shareOptions;
    private readonly OidcAuthOptions _oidcAuthOptions;
    private readonly DashboardQueries _dashboards;
    private readonly string _adminRoleName;

    public AdminController(
        IShareStore shareStore,
        IAuditLogReader auditLogReader,
        IPasswordCryptoService passwordCryptoService,
        IAccessCodeService accessCodeService,
        IAuditLogger auditLogger,
        IApplicationTime applicationTime,
        ILocalUserService localUserService,
        IUsageMetricsService usageMetricsService,
        DashboardQueries dashboards,
        IOptions<ShareOptions> shareOptions,
        IOptions<OidcAuthOptions> oidcAuthOptions)
    {
        _shareStore = shareStore;
        _auditLogReader = auditLogReader;
        _passwordCryptoService = passwordCryptoService;
        _accessCodeService = accessCodeService;
        _auditLogger = auditLogger;
        _applicationTime = applicationTime;
        _localUserService = localUserService;
        _usageMetricsService = usageMetricsService;
        _dashboards = dashboards;
        _shareOptions = shareOptions.Value;
        _oidcAuthOptions = oidcAuthOptions.Value;
        _adminRoleName = string.IsNullOrWhiteSpace(_oidcAuthOptions.AdminRoleName) ? "Admin" : _oidcAuthOptions.AdminRoleName.Trim();
    }

    [HttpGet]
    [Authorize(Policy = "UserOrAdmin")]
    public async Task<IActionResult> Index(string? search, string? status = null, int page = 1)
    {
        var normalizedSearch = NormalizeFilter(search) ?? string.Empty;
        var normalizedStatus = AdminShareStatusOption.Normalize(status);

        try
        {
            if (SignInIdentity.GetOwnerKey(User) is not { } owner)
            {
                return Forbid();
            }

            var model = await _dashboards.SharesAsync(owner, User.IsInRole(_adminRoleName),
                _applicationTime.UtcNow, normalizedSearch, normalizedStatus, page, HttpContext.RequestAborted);
            model.ErrorMessage = TempData["ErrorMessage"]?.ToString();
            var metrics = await _usageMetricsService.GetDashboardSnapshotAsync();
            model.TotalSharesCreatedKpi = metrics.TotalSharesCreated;
            model.TotalShareAccessesKpi = metrics.TotalShareAccesses;
            model.AdminLoginsKpi = metrics.AdminLogins;
            model.ExpiredSharesDeletedKpi = metrics.ExpiredSharesDeleted;
            model.ExpiredUnusedSharesDeletedKpi = metrics.ExpiredUnusedSharesDeleted;

            return View(model);
        }
        catch (DatabaseOperationException exception)
        {
            return View(new AdminDashboardViewModel
            {
                ErrorMessage = exception.UserMessage,
                Search = normalizedSearch,
                SelectedStatus = normalizedStatus
            });
        }
    }

    [HttpGet]
    [Authorize(Policy = "UserOrAdmin")]
    public IActionResult Create()
    {
        return View(BuildCreateModel(new AdminCreateShareViewModel { ExpiryHours = _shareOptions.DefaultExpiryHours }));
    }

    [HttpPost]
    [Authorize(Policy = "UserOrAdmin")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Create(AdminCreateShareViewModel model)
    {
        model.RecipientEmail = (model.RecipientEmail ?? string.Empty).Trim();
        model.SharedUsername = (model.SharedUsername ?? string.Empty).Trim();
        model.Password = (model.Password ?? string.Empty).Replace("\0", string.Empty);
        model.ClientEncryptedPasswordPayload = (model.ClientEncryptedPasswordPayload ?? string.Empty).Trim();
        model.Instructions = (model.Instructions ?? string.Empty).Replace("\0", string.Empty);

        ValidateSecretPayload(model);

        if (model.RequireOidcLogin && !_oidcAuthOptions.Enabled)
        {
            ModelState.AddModelError(nameof(model.RequireOidcLogin), "Microsoft Entra ID sign-in must be enabled before requiring it for share links.");
        }

        var recipientKey = model.RequireOidcLogin ? SignInIdentity.GetRecipientKey(model.RecipientEmail, _oidcAuthOptions) : null;
        if (model.RequireOidcLogin && _oidcAuthOptions.Enabled && recipientKey is null)
        {
            ModelState.AddModelError(nameof(model.RecipientEmail), "This address has no approved Microsoft Entra identity.");
        }

        if (SignInIdentity.GetOwnerKey(User) is not { } owner)
        {
            return Forbid();
        }

        BuildCreateModel(model);

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        var accessCode = _accessCodeService.GenerateCode();
        var token = Convert.ToHexString(Guid.NewGuid().ToByteArray()).ToLowerInvariant();
        var now = _applicationTime.UtcNow;
        var actorIdentifier = owner;
        var actorType = GetCurrentActorType();
        var secretEncryptionMode = model.UseClientEncryption
            ? SecretEncryptionModes.ClientAesGcm
            : SecretEncryptionModes.ServerManaged;
        var encryptedPassword = model.UseClientEncryption
            ? _passwordCryptoService.Encrypt(model.ClientEncryptedPasswordPayload, SecretPurpose.ClientShare)
            : _passwordCryptoService.Encrypt(model.Password);

        var share = new SecureShare
        {
            Id = Guid.NewGuid(),
            RecipientEmail = model.RecipientEmail.Trim().ToLowerInvariant(),
            SharedUsername = model.SharedUsername.Trim(),
            EncryptedPassword = encryptedPassword,
            SecretEncryptionMode = secretEncryptionMode,
            Instructions = model.Instructions,
            AccessCodeHash = _accessCodeService.HashCode(accessCode),
            AccessToken = token,
            CreatedAtUtc = now,
            ExpiresAtUtc = now.AddHours(model.ExpiryHours),
            OwnerKey = owner,
            RecipientKey = recipientKey,
            CreatedBy = GetCurrentUserIdentifier(),
            RequireOidcLogin = model.RequireOidcLogin
        };

        try
        {
            await _shareStore.CreateShareAsync(share);
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync(
                actorType,
                actorIdentifier,
                "share.create",
                false,
                targetType: "SecureShare",
                targetId: share.Id.ToString(),
                details: exception.DiagnosticMessage);

            ModelState.AddModelError(string.Empty, exception.UserMessage);
            return View(model);
        }

        await _auditLogger.LogAsync(
            actorType,
            actorIdentifier,
            "share.create",
            true,
            targetType: "SecureShare",
            targetId: share.Id.ToString(),
            details: null);
        await _usageMetricsService.RecordAsync(DbUsageMetricsService.ShareCreatedKey, actorType, actorIdentifier);
        await _localUserService.RecordShareCreatedAsync(actorIdentifier);

        var link = ApplicationPathHelper.BuildAbsoluteAppUrl(Request, $"/s/{share.AccessToken}");

        return View("Created", new AdminShareCreatedViewModel
        {
            IsClientEncrypted = model.UseClientEncryption,
            ShareId = share.Id,
            RecipientEmail = share.RecipientEmail,
            ShareLink = link,
            AccessCode = accessCode,
            ExpiresAtUtc = share.ExpiresAtUtc,
            RequireOidcLogin = share.RequireOidcLogin
        });
    }

    [HttpPost]
    [Authorize(Policy = "UserOrAdmin")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Revoke(Guid id)
    {
        if (SignInIdentity.GetOwnerKey(User) is not { } actorIdentifier)
        {
            return Forbid();
        }

        var actorType = GetCurrentActorType();
        try
        {
            var share = await _shareStore.GetShareByIdAsync(id);
            if (share is null)
            {
                await _auditLogger.LogAsync(actorType, actorIdentifier, "share.revoke", false, "SecureShare", id.ToString(), "Share not found.");
                return NotFound();
            }

            if (!User.IsInRole(_adminRoleName) && share.OwnerKey != actorIdentifier)
            {
                await _auditLogger.LogAsync(actorType, actorIdentifier, "share.revoke", false, "SecureShare", id.ToString(), "User attempted to revoke share they do not own.");
                return Forbid();
            }

            if (!await _shareStore.TryRevokeAsync(share))
            {
                TempData["ErrorMessage"] = "The share was released or removed before this change. Check its current status.";
                return RedirectToAction(nameof(Index));
            }

            var inactive = share.LastAccessedAtUtc.HasValue || share.ExpiresAtUtc <= _applicationTime.UtcNow;
            await _auditLogger.LogAsync(actorType, actorIdentifier, inactive ? "share.remove" : "share.revoke", true, "SecureShare", id.ToString());
            if (!inactive)
            {
                await _usageMetricsService.RecordAsync(DbUsageMetricsService.ShareRevokedKey, actorType, actorIdentifier, relatedId: id.ToString(), details: "Share revoked.");
            }
            return RedirectToAction(nameof(Index));
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync(actorType, actorIdentifier, "share.revoke", false, "SecureShare", id.ToString(), exception.DiagnosticMessage);
            TempData["ErrorMessage"] = exception.UserMessage;
            return RedirectToAction(nameof(Index));
        }
    }

    [HttpGet]
    [Authorize(Policy = "AuditAccess")]
    public async Task<IActionResult> Audit(string? search, string? actor, string? operation, string? success, string? range = null, int page = 1, int pageSize = 100)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 10, 200);
        var normalizedRange = AdminAuditRangeOption.Normalize(range);
        var normalizedSearch = NormalizeFilter(search);
        var normalizedActor = NormalizeFilter(actor);
        var normalizedOperation = NormalizeOperation(operation);
        var normalizedSuccess = AdminAuditSuccessOption.Normalize(success);

        try
        {
            var filter = AuditQuery(normalizedRange, normalizedSearch, normalizedActor, normalizedOperation, normalizedSuccess);
            var result = await _auditLogReader.SearchAsync(filter, page, pageSize, HttpContext.RequestAborted);
            var model = new AdminAuditViewModel
            {
                Logs = result.Rows,
                Search = normalizedSearch,
                Actor = normalizedActor,
                SelectedRange = normalizedRange,
                SelectedOperation = normalizedOperation,
                SelectedSuccess = normalizedSuccess,
                AvailableOperations = result.Operations,
                Page = result.Page,
                PageSize = pageSize,
                TotalCount = result.Total
            };

            return View(model);
        }
        catch (DatabaseOperationException exception)
        {
            return View(new AdminAuditViewModel
            {
                ErrorMessage = exception.UserMessage,
                Search = normalizedSearch,
                Actor = normalizedActor,
                SelectedRange = normalizedRange,
                SelectedOperation = normalizedOperation,
                SelectedSuccess = normalizedSuccess,
                Page = page,
                PageSize = pageSize
            });
        }
    }

    [HttpGet]
    [Authorize(Policy = "AuditAccess")]
    public IActionResult ExportAuditJson(string? search, string? actor, string? operation, string? success, string? range = null)
    {
        var normalizedRange = AdminAuditRangeOption.Normalize(range);
        var filter = AuditQuery(normalizedRange, NormalizeFilter(search), NormalizeFilter(actor),
            NormalizeOperation(operation), AdminAuditSuccessOption.Normalize(success));
        var fileName = $"audit-logs-{normalizedRange}-{_applicationTime.UtcNow:yyyyMMddHHmmss}.json";
        Response.Headers.ContentDisposition = $"attachment; filename={fileName}";
        return new JsonResult(ExportRows(filter), new JsonSerializerOptions { WriteIndented = true });
    }

    private async IAsyncEnumerable<object> ExportRows(AuditFilter filter)
    {
        await foreach (var log in _auditLogReader.ExportAsync(filter, HttpContext.RequestAborted))
        {
            yield return new
            {
                log.Id,
                log.TimestampUtc,
                Timestamp = _applicationTime.FormatUtcForDisplay(log.TimestampUtc),
                TimeZone = _applicationTime.TimeZoneId,
                log.ActorType,
                log.ActorIdentifier,
                log.Operation,
                log.Success,
                log.TargetType,
                log.TargetId,
                log.IpAddress,
                log.UserAgent,
                log.CorrelationId,
                log.Details
            };
        }
    }

    private static string? NormalizeFilter(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static string NormalizeOperation(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? AdminAuditOperationOption.All : value.Trim();
    }

    private AuditFilter AuditQuery(string normalizedRange, string? search, string? actor, string operation, string success)
    {
        var rangeStartUtc = AdminAuditRangeOption.StartUtc(normalizedRange, _applicationTime.Now, _applicationTime.TimeZone);
        return new AuditFilter(rangeStartUtc, search, actor, operation == AdminAuditOperationOption.All ? null : operation,
            success switch
            {
                AdminAuditSuccessOption.Success => true,
                AdminAuditSuccessOption.Failure => false,
                _ => null
            });
    }

    private string GetCurrentUserIdentifier()
    {
        return User.FindFirstValue("preferred_username")
                     ?? User.FindFirstValue("email")
                     ?? User.FindFirstValue("upn")
                     ?? User.FindFirstValue("unique_name")
                     ?? User.FindFirstValue(ClaimTypes.Name)
                     ?? User.Identity?.Name
                     ?? User.FindFirstValue(ClaimTypes.Email)
                     ?? User.FindFirstValue("oid")
                     ?? User.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? "unknown";
    }

    private string GetCurrentActorType()
    {
        return User.IsInRole(_adminRoleName) ? "admin" : "user";
    }

    private AdminCreateShareViewModel BuildCreateModel(AdminCreateShareViewModel model)
    {
        model.IsOidcLoginRequirementAvailable = _oidcAuthOptions.Enabled;
        if (!_oidcAuthOptions.Enabled)
        {
            model.RequireOidcLogin = false;
        }

        return model;
    }

    private void ValidateSecretPayload(AdminCreateShareViewModel model)
    {
        if (model.UseClientEncryption)
        {
            model.Password = string.Empty;
            ModelState.Remove(nameof(model.Password));

            if (!ClientEncryptedSecretPayload.TryValidate(model.ClientEncryptedPasswordPayload, out var errorMessage))
            {
                ModelState.AddModelError(nameof(model.ClientEncryptedPasswordPayload), errorMessage);
                ModelState.AddModelError(string.Empty, "The secret must be encrypted in your browser before the share can be created.");
            }

            return;
        }

        model.ClientEncryptedPasswordPayload = string.Empty;
        ModelState.Remove(nameof(model.ClientEncryptedPasswordPayload));
        if (string.IsNullOrWhiteSpace(model.Password))
        {
            ModelState.AddModelError(nameof(model.Password), "Password or secret is required.");
        }
    }
}
