using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using SekuraShare.Models;
using SekuraShare.Options;
using SekuraShare.Services;
using SekuraShare.ViewModels;

namespace SekuraShare.Controllers;

[Authorize(Policy = "UserOrAdmin")]
public class InformationRequestsController : Controller
{
    private readonly IInformationRequestStore _informationRequestStore;
    private readonly IPasswordCryptoService _passwordCryptoService;
    private readonly IAccessCodeService _accessCodeService;
    private readonly IAuditLogger _auditLogger;
    private readonly IApplicationTime _applicationTime;
    private readonly IUsageMetricsService _usageMetricsService;
    private readonly ShareOptions _shareOptions;
    private readonly OidcAuthOptions _oidcAuthOptions;
    private readonly DashboardQueries _dashboards;
    private readonly string _adminRoleName;

    public InformationRequestsController(
        IInformationRequestStore informationRequestStore,
        IPasswordCryptoService passwordCryptoService,
        IAccessCodeService accessCodeService,
        IAuditLogger auditLogger,
        IApplicationTime applicationTime,
        IUsageMetricsService usageMetricsService,
        DashboardQueries dashboards,
        IOptions<ShareOptions> shareOptions,
        IOptions<OidcAuthOptions> oidcAuthOptions)
    {
        _informationRequestStore = informationRequestStore;
        _passwordCryptoService = passwordCryptoService;
        _accessCodeService = accessCodeService;
        _auditLogger = auditLogger;
        _applicationTime = applicationTime;
        _usageMetricsService = usageMetricsService;
        _dashboards = dashboards;
        _shareOptions = shareOptions.Value;
        _oidcAuthOptions = oidcAuthOptions.Value;
        _adminRoleName = string.IsNullOrWhiteSpace(_oidcAuthOptions.AdminRoleName) ? "Admin" : _oidcAuthOptions.AdminRoleName.Trim();
    }

    [HttpGet]
    public async Task<IActionResult> Index(string? search, string? status = null, int page = 1)
    {
        var normalizedSearch = NormalizeFilter(search) ?? string.Empty;
        var normalizedStatus = AdminInformationRequestStatusOption.Normalize(status);

        try
        {
            if (SignInIdentity.GetOwnerKey(User) is not { } owner)
            {
                return Forbid();
            }

            var model = await _dashboards.RequestsAsync(owner, User.IsInRole(_adminRoleName),
                _applicationTime.UtcNow, normalizedSearch, normalizedStatus, page, HttpContext.RequestAborted);
            model.ErrorMessage = TempData["ErrorMessage"]?.ToString();

            return View(model);
        }
        catch (DatabaseOperationException exception)
        {
            return View(new AdminInformationRequestDashboardViewModel
            {
                ErrorMessage = exception.UserMessage,
                Search = normalizedSearch,
                SelectedStatus = normalizedStatus
            });
        }
    }

    [HttpGet]
    public IActionResult Create()
    {
        return View(BuildCreateModel(new AdminCreateInformationRequestViewModel { ExpiryHours = _shareOptions.DefaultExpiryHours }));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Create(AdminCreateInformationRequestViewModel model)
    {
        model.PartnerEmail = (model.PartnerEmail ?? string.Empty).Trim();
        model.RequestInstructions = (model.RequestInstructions ?? string.Empty).Replace("\0", string.Empty);

        if (model.RequireOidcLogin && !_oidcAuthOptions.Enabled)
        {
            ModelState.AddModelError(nameof(model.RequireOidcLogin), "Microsoft Entra ID sign-in must be enabled before requiring it for request links.");
        }

        var recipientKey = model.RequireOidcLogin ? SignInIdentity.GetRecipientKey(model.PartnerEmail, _oidcAuthOptions) : null;
        if (model.RequireOidcLogin && _oidcAuthOptions.Enabled && recipientKey is null)
        {
            ModelState.AddModelError(nameof(model.PartnerEmail), "This address has no approved Microsoft Entra identity.");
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

        var accessCode = _accessCodeService.GenerateCode(InformationRequestAccessCodeFormat.Length);
        var token = Convert.ToHexString(Guid.NewGuid().ToByteArray()).ToLowerInvariant();
        var now = _applicationTime.UtcNow;
        var actorIdentifier = owner;
        var actorType = GetCurrentActorType();

        var request = new InformationRequest
        {
            Id = Guid.NewGuid(),
            PartnerEmail = model.PartnerEmail.Trim().ToLowerInvariant(),
            RequestInstructions = model.RequestInstructions,
            EncryptedPartnerResponse = string.Empty,
            ResponseEncryptionMode = SecretEncryptionModes.ServerManaged,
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
            await _informationRequestStore.CreateInformationRequestAsync(request);
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync(
                actorType,
                actorIdentifier,
                "information-request.create",
                false,
                targetType: "InformationRequest",
                targetId: request.Id.ToString(),
                details: exception.DiagnosticMessage);

            ModelState.AddModelError(string.Empty, exception.UserMessage);
            return View(model);
        }

        await _auditLogger.LogAsync(
            actorType,
            actorIdentifier,
            "information-request.create",
            true,
            targetType: "InformationRequest",
            targetId: request.Id.ToString(),
            details: null);
        await _usageMetricsService.RecordAsync(DbUsageMetricsService.InformationRequestCreatedKey, actorType, actorIdentifier);

        var link = ApplicationPathHelper.BuildAbsoluteAppUrl(Request, $"/r/{request.AccessToken}");

        return View("Created", new AdminInformationRequestCreatedViewModel
        {
            RequestId = request.Id,
            PartnerEmail = request.PartnerEmail,
            RequestLink = link,
            AccessCode = accessCode,
            ExpiresAtUtc = request.ExpiresAtUtc,
            RequireOidcLogin = request.RequireOidcLogin
        });
    }

    [HttpGet]
    public async Task<IActionResult> Details(Guid id)
    {
        if (SignInIdentity.GetOwnerKey(User) is not { } actorIdentifier)
        {
            return Forbid();
        }

        try
        {
            var request = await _informationRequestStore.GetInformationRequestByIdAsync(id);
            if (request is null)
            {
                return NotFound();
            }

            if (!CanManageRequest(request, actorIdentifier))
            {
                await _auditLogger.LogAsync(GetCurrentActorType(), actorIdentifier, "information-request.details", false, "InformationRequest", id.ToString(), "User attempted to view a request they do not own.");
                return Forbid();
            }

            if (request.ExpiresAtUtc <= _applicationTime.UtcNow)
            {
                return StatusCode(StatusCodes.Status410Gone);
            }

            var model = BuildDetailsModel(request);
            model.ErrorMessage = TempData["ErrorMessage"]?.ToString();
            model.SuccessMessage = TempData["SuccessMessage"]?.ToString();
            return View(model);
        }
        catch (DatabaseOperationException exception)
        {
            TempData["ErrorMessage"] = exception.UserMessage;
            return RedirectToAction(nameof(Index));
        }
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Review(Guid id, Guid responseVersion)
    {
        if (!ModelState.IsValid || SignInIdentity.GetOwnerKey(User) is not { } owner)
        {
            return BadRequest();
        }

        try
        {
            var request = await _informationRequestStore.GetInformationRequestByIdAsync(id);
            if (request is null || !CanManageRequest(request, owner))
            {
                return NotFound();
            }

            var now = _applicationTime.UtcNow;
            if (!await _informationRequestStore.TryReviewAsync(id, responseVersion, now))
            {
                TempData["ErrorMessage"] = "The response changed, expired or was already reviewed. Check its current status.";
                return RedirectToAction(nameof(Index));
            }

            await _auditLogger.LogAsync(GetCurrentActorType(), owner, "information-request.review", true, "InformationRequest", id.ToString());
            var elapsed = now - request.LastSubmittedAtUtc!.Value;
            var band = elapsed.TotalHours < 1 ? "under-hour" : elapsed.TotalDays < 1 ? "under-day" : "day-or-more";
            await _usageMetricsService.RecordAsync($"information-request.review.{band}", "system", "aggregate");
            return RedirectToAction(nameof(Index), new { status = AdminInformationRequestStatusOption.Pending });
        }
        catch (DatabaseOperationException exception)
        {
            TempData["ErrorMessage"] = exception.UserMessage;
            return RedirectToAction(nameof(Index));
        }
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Extend(Guid id, int extendHours)
    {
        if (!ModelState.IsValid || extendHours is < 1 or > 168)
        {
            return BadRequest("Choose a valid extension between 1 and 168 hours.");
        }

        if (SignInIdentity.GetOwnerKey(User) is not { } actorIdentifier)
        {
            return Forbid();
        }

        var actorType = GetCurrentActorType();

        try
        {
            var request = await _informationRequestStore.GetInformationRequestByIdAsync(id);
            if (request is null)
            {
                await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.extend", false, "InformationRequest", id.ToString(), "Information request not found.");
                return NotFound();
            }

            if (!CanManageRequest(request, actorIdentifier))
            {
                await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.extend", false, "InformationRequest", id.ToString(), "User attempted to extend a request they do not own.");
                return Forbid();
            }

            var nowUtc = _applicationTime.UtcNow;
            if (request.ExpiresAtUtc <= nowUtc)
            {
                return StatusCode(StatusCodes.Status410Gone);
            }

            var expiry = request.ExpiresAtUtc.AddHours(extendHours);
            if (!await _informationRequestStore.TryExtendAsync(id, request.ExpiresAtUtc, expiry))
            {
                TempData["ErrorMessage"] = "The request changed or was removed. Check its current expiration before extending it.";
                return RedirectToAction(nameof(Index));
            }

            request.ExpiresAtUtc = expiry;
            await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.extend", true, "InformationRequest", id.ToString(), $"Extended request expiration by {extendHours} hours to {_applicationTime.FormatUtcForDisplay(request.ExpiresAtUtc)} ({_applicationTime.TimeZoneId}).");

            TempData["SuccessMessage"] = "Information request expiration extended.";
            return RedirectToAction(nameof(Details), new { id });
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.extend", false, "InformationRequest", id.ToString(), exception.DiagnosticMessage);
            TempData["ErrorMessage"] = exception.UserMessage;
            return RedirectToAction(nameof(Details), new { id });
        }
    }

    [HttpPost]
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
            var request = await _informationRequestStore.GetInformationRequestByIdAsync(id);
            if (request is null)
            {
                await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.revoke", false, "InformationRequest", id.ToString(), "Information request not found.");
                return NotFound();
            }

            if (!CanManageRequest(request, actorIdentifier))
            {
                await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.revoke", false, "InformationRequest", id.ToString(), "User attempted to revoke a request they do not own.");
                return Forbid();
            }

            if (!await _informationRequestStore.TryRevokeAsync(request))
            {
                TempData["ErrorMessage"] = "The request changed or was removed before revocation. Check its current status.";
                return RedirectToAction(nameof(Index));
            }

            await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.revoke", true, "InformationRequest", id.ToString());
            await _usageMetricsService.RecordAsync(DbUsageMetricsService.InformationRequestRevokedKey, actorType, actorIdentifier, relatedId: id.ToString(), details: "Information request revoked.");

            return RedirectToAction(nameof(Index));
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync(actorType, actorIdentifier, "information-request.revoke", false, "InformationRequest", id.ToString(), exception.DiagnosticMessage);
            TempData["ErrorMessage"] = exception.UserMessage;
            return RedirectToAction(nameof(Index));
        }
    }

    private AdminCreateInformationRequestViewModel BuildCreateModel(AdminCreateInformationRequestViewModel model)
    {
        model.IsOidcLoginRequirementAvailable = _oidcAuthOptions.Enabled;
        if (!_oidcAuthOptions.Enabled)
        {
            model.RequireOidcLogin = false;
        }

        return model;
    }

    private AdminInformationRequestDetailsViewModel BuildDetailsModel(InformationRequest request)
    {
        var responseEncryptionMode = SecretEncryptionModes.Normalize(request.ResponseEncryptionMode);
        var responsePayload = string.Empty;

        if (!string.IsNullOrWhiteSpace(request.EncryptedPartnerResponse))
        {
            responsePayload = _passwordCryptoService.Decrypt(request.EncryptedPartnerResponse,
                SecretEncryptionModes.IsClientEncrypted(responseEncryptionMode) ? SecretPurpose.ClientResponse : SecretPurpose.Response);
        }

        return new AdminInformationRequestDetailsViewModel
        {
            Id = request.Id,
            PartnerEmail = request.PartnerEmail,
            RequestInstructions = request.RequestInstructions,
            ResponseVersion = request.ResponseVersion,
            Reviewed = request.ReviewedResponseVersion == request.ResponseVersion,
            PartnerResponse = responsePayload,
            ResponseEncryptionMode = responseEncryptionMode,
            CreatedAtUtc = request.CreatedAtUtc,
            ExpiresAtUtc = request.ExpiresAtUtc,
            LastSubmittedAtUtc = request.LastSubmittedAtUtc,
            CreatedBy = request.CreatedBy,
            RequireOidcLogin = request.RequireOidcLogin,
            IsExpired = request.ExpiresAtUtc <= _applicationTime.UtcNow,
            ExtendHours = _shareOptions.DefaultExpiryHours
        };
    }

    private bool CanManageRequest(InformationRequest request, string actorIdentifier)
    {
        return User.IsInRole(_adminRoleName)
            || request.OwnerKey == actorIdentifier;
    }

    private static string? NormalizeFilter(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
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
}
