using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.DataProtection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using SekuraShare.Models;
using SekuraShare.Options;
using SekuraShare.Services;
using SekuraShare.ViewModels;

namespace SekuraShare.Controllers;

public class ShareController : Controller
{
    private readonly IShareStore _shareStore;
    private readonly IAccessCodeService _accessCodeService;
    private readonly IPasswordCryptoService _passwordCryptoService;
    private readonly IAuditLogger _auditLogger;
    private readonly IApplicationTime _applicationTime;
    private readonly IUsageMetricsService _usageMetricsService;
    private readonly NotificationQueue _notifications;
    private readonly ITimeLimitedDataProtector _receiptProtector;
    private readonly ISystemConfigurationService _systemConfigurationService;
    private readonly OidcAuthOptions _oidcAuthOptions;

    public ShareController(
        IShareStore shareStore,
        IAccessCodeService accessCodeService,
        IPasswordCryptoService passwordCryptoService,
        IAuditLogger auditLogger,
        IApplicationTime applicationTime,
        IUsageMetricsService usageMetricsService,
        NotificationQueue notifications,
        IDataProtectionProvider protectionProvider,
        ISystemConfigurationService systemConfigurationService,
        IOptions<OidcAuthOptions> oidcAuthOptions)
    {
        _shareStore = shareStore;
        _accessCodeService = accessCodeService;
        _passwordCryptoService = passwordCryptoService;
        _auditLogger = auditLogger;
        _applicationTime = applicationTime;
        _usageMetricsService = usageMetricsService;
        _notifications = notifications;
        _receiptProtector = protectionProvider.CreateProtector("SekuraShare.ConsumedReceipt.v1").ToTimeLimitedDataProtector();
        _systemConfigurationService = systemConfigurationService;
        _oidcAuthOptions = oidcAuthOptions.Value;
    }

    [HttpGet]
    public async Task<IActionResult> Access(string token)
    {
        token = (token ?? string.Empty).Trim();
        if (!IsValidToken(token))
        {
            return BadRequest();
        }

        SecureShare? share;
        try
        {
            share = await _shareStore.GetShareByTokenAsync(token);
        }
        catch (DatabaseOperationException exception)
        {
            var unavailableModel = new ShareAccessViewModel { Token = token };
            ModelState.AddModelError(string.Empty, exception.UserMessage);
            return View(unavailableModel);
        }

        var model = new ShareAccessViewModel { Token = token, RequireOidcLogin = share?.RequireOidcLogin ?? false };

        if (share is { RequireOidcLogin: true, LastAccessedAtUtc: null })
        {
            if (!_oidcAuthOptions.Enabled)
            {
                return Forbid();
            }

            if (User.Identity?.IsAuthenticated != true || User.HasClaim("auth_source", "local"))
            {
                return Challenge(new AuthenticationProperties
                {
                    RedirectUri = ApplicationPathHelper.BuildAppPath(Request.PathBase, Url.Action(nameof(Access), new { token }) ?? "/")
                }, OpenIdConnectDefaults.AuthenticationScheme);
            }

            var oidcEmail = SignInIdentity.GetRecipientEmail(User, _oidcAuthOptions, share.RecipientKey);
            if (string.IsNullOrWhiteSpace(oidcEmail))
            {
                await _auditLogger.LogAsync("oidc-user", "unknown", "share.access", false, details: "Unapproved Entra recipient.");
                return Forbid();
            }

            if (!string.Equals(share.RecipientEmail, oidcEmail, StringComparison.OrdinalIgnoreCase))
            {
                await _auditLogger.LogAsync("oidc-user", oidcEmail, "share.access", false, "SecureShare", share.Id.ToString(), "OIDC recipient mismatch.");
                return Forbid();
            }

            model.Email = oidcEmail;
        }

        return View(model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public async Task<IActionResult> Access(ShareAccessViewModel model)
    {
        model.Token = (model.Token ?? string.Empty).Trim();
        model.Code = (model.Code ?? string.Empty).Trim();

        if (!IsValidToken(model.Token))
        {
            return BadRequest();
        }

        SecureShare? share;
        try
        {
            share = await _shareStore.GetShareByTokenAsync(model.Token);
        }
        catch (DatabaseOperationException exception)
        {
            ModelState.AddModelError(string.Empty, exception.UserMessage);
            return View(model);
        }

        model.RequireOidcLogin = share?.RequireOidcLogin ?? false;

        var email = (model.Email ?? string.Empty).Trim().ToLowerInvariant();

        if (share is { RequireOidcLogin: true, LastAccessedAtUtc: null })
        {
            if (!_oidcAuthOptions.Enabled)
            {
                return Forbid();
            }

            if (User.Identity?.IsAuthenticated != true || User.HasClaim("auth_source", "local"))
            {
                return Challenge(new AuthenticationProperties
                {
                    RedirectUri = ApplicationPathHelper.BuildAppPath(Request.PathBase, Url.Action(nameof(Access), new { token = model.Token }) ?? "/")
                }, OpenIdConnectDefaults.AuthenticationScheme);
            }

            var oidcEmail = SignInIdentity.GetRecipientEmail(User, _oidcAuthOptions, share.RecipientKey);
            if (string.IsNullOrWhiteSpace(oidcEmail))
            {
                await _auditLogger.LogAsync("oidc-user", "unknown", "share.access", false, details: "Unapproved Entra recipient.");
                return Forbid();
            }

            model.Email = oidcEmail;
            email = oidcEmail;

            if (!string.Equals(share.RecipientEmail, email, StringComparison.OrdinalIgnoreCase))
            {
                await _auditLogger.LogAsync("oidc-user", email, "share.access", false, "SecureShare", share.Id.ToString(), "OIDC recipient mismatch.");
                return Forbid();
            }
        }
        else if (string.IsNullOrWhiteSpace(email))
        {
            ModelState.AddModelError(nameof(model.Email), "Email address is required.");
            return View(model);
        }

        if (share is null || share.LastAccessedAtUtc.HasValue)
        {
            await _auditLogger.LogAsync("external-user", email, "share.access", false, details: "Unknown or consumed share.");
            ModelState.AddModelError(string.Empty, "Invalid link or access details.");
            return View(model);
        }

        if (share.ExpiresAtUtc <= _applicationTime.UtcNow)
        {
            try
            {
                await _shareStore.DeleteShareAsync(share.Id);
            }
            catch (DatabaseOperationException exception)
            {
                ModelState.AddModelError(string.Empty, exception.UserMessage);
                return View(model);
            }

            await _auditLogger.LogAsync("external-user", email, "share.access", false, "SecureShare", share.Id.ToString(), "Share expired.");
            ModelState.AddModelError(string.Empty, "This secure share has expired.");
            return View(model);
        }

        var pausedResult = await EnforceShareAccessPauseAsync(share, model, email);
        if (pausedResult is not null)
        {
            return pausedResult;
        }

        if (!string.Equals(share.RecipientEmail, email, StringComparison.OrdinalIgnoreCase))
        {
            return await RecordFailedShareAccessAsync(share, model, email, "Email mismatch.");
        }

        if (!AccessCodeFormat.IsValid(model.Code))
        {
            ModelState.AddModelError(nameof(model.Code), AccessCodeFormat.InvalidFormatErrorMessage);
            return await RecordFailedShareAccessAsync(share, model, email, "Invalid access code format.");
        }

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        if (!_accessCodeService.Verify(model.Code, share.AccessCodeHash))
        {
            return await RecordFailedShareAccessAsync(share, model, email, "Access code mismatch.");
        }

        if (!model.BrowserReady)
        {
            ModelState.AddModelError(string.Empty, "Browser checks could not complete. Enable JavaScript or open the link in another supported browser.");
            return View(model);
        }

        var secretEncryptionMode = SecretEncryptionModes.Normalize(share.SecretEncryptionMode);
        var secretPayload = _passwordCryptoService.Decrypt(share.EncryptedPassword,
            SecretEncryptionModes.IsClientEncrypted(secretEncryptionMode) ? SecretPurpose.ClientShare : SecretPurpose.Share);

        share.LastAccessedAtUtc = _applicationTime.UtcNow;
        try
        {
            if (!await _shareStore.TryConsumeAsync(share, share.LastAccessedAtUtc.Value))
            {
                ModelState.AddModelError(string.Empty, "Invalid link or access details.");
                return View(model);
            }
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync("external-user", email, "share.access", false, "SecureShare", share.Id.ToString(), exception.DiagnosticMessage);
            ModelState.AddModelError(string.Empty, "Release could not be confirmed. If the link is unavailable, ask the sender for a new share.");
            return View(model);
        }

        var receipt = _receiptProtector.Protect($"{share.Id:N}:{share.ConsumptionId:N}", TimeSpan.FromMinutes(10));
        Response.Cookies.Append(ReceiptName(share.Id), receipt, ReceiptOptions());
        await _auditLogger.LogAsync("external-user", "recipient", "share.access", true, "SecureShare", share.Id.ToString(), "Released by server.");
        await _usageMetricsService.RecordAsync(DbUsageMetricsService.ShareAccessedKey, "external-user", "recipient");

        _notifications.Enqueue(share);

        return View("Credential", new ShareCredentialViewModel
        {
            ShareId = share.Id,
            RecipientEmail = email,
            Username = share.SharedUsername,
            Password = secretPayload,
            SecretEncryptionMode = secretEncryptionMode,
            Instructions = share.Instructions,
            ExpiresAtUtc = share.ExpiresAtUtc
        });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteAfterRetrieve(Guid shareId)
    {
        var cookie = ReceiptName(shareId);
        if (!Request.Cookies.TryGetValue(cookie, out var receipt))
        {
            return NotFound();
        }

        try
        {
            var fields = _receiptProtector.Unprotect(receipt).Split(':');
            if (fields.Length != 2 || fields[0] != shareId.ToString("N")
                || !Guid.TryParseExact(fields[1], "N", out var consumptionId)
                || !await _shareStore.DeleteConsumedAsync(shareId, consumptionId))
            {
                return NotFound();
            }

            Response.Cookies.Delete(cookie, ReceiptOptions());
            await _auditLogger.LogAsync("external-user", "recipient", "share.delete-after-retrieve", true, "SecureShare", shareId.ToString());
            return View("Deleted");
        }
        catch (CryptographicException)
        {
            return NotFound();
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync("external-user", "recipient", "share.delete-after-retrieve", false, "SecureShare", shareId.ToString());
            return StatusCode(StatusCodes.Status503ServiceUnavailable, exception.UserMessage);
        }
    }

    private static string ReceiptName(Guid id) => $"SekuraShare.Receipt.{id:N}";

    private CookieOptions ReceiptOptions() => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        IsEssential = true,
        Path = Request.PathBase.HasValue ? Request.PathBase.Value : "/",
        MaxAge = TimeSpan.FromMinutes(10)
    };

    private async Task<IActionResult?> EnforceShareAccessPauseAsync(SecureShare share, ShareAccessViewModel model, string email)
    {
        if (share.AccessPausedUntilUtc is not { } pausedUntilUtc)
        {
            return null;
        }

        var utcNow = _applicationTime.UtcNow;
        if (pausedUntilUtc > utcNow)
        {
            await _auditLogger.LogAsync("external-user", GetAuditIdentifier(email), "share.access", false, "SecureShare", share.Id.ToString(), "Share access paused after failed attempts.");
            ModelState.AddModelError(string.Empty, BuildPausedMessage(pausedUntilUtc, utcNow));
            return View(model);
        }

        return null;
    }

    private async Task<IActionResult> RecordFailedShareAccessAsync(SecureShare share, ShareAccessViewModel model, string email, string details)
    {
        SystemConfiguration configuration;
        try
        {
            configuration = await _systemConfigurationService.GetConfigurationAsync();
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync("external-user", GetAuditIdentifier(email), "share.access", false, "SecureShare", share.Id.ToString(), exception.DiagnosticMessage);
            ModelState.AddModelError(string.Empty, exception.UserMessage);
            return View(model);
        }

        var failedAttemptLimit = Math.Max(1, configuration.ShareAccessFailedAttemptLimit);
        var pauseMinutes = Math.Max(1, configuration.ShareAccessPauseMinutes);
        var utcNow = _applicationTime.UtcNow;

        try
        {
            share.AccessPausedUntilUtc = await _shareStore.RecordFailureAsync(
                share.Id, failedAttemptLimit, utcNow, utcNow.AddMinutes(pauseMinutes));
        }
        catch (DatabaseOperationException exception)
        {
            await _auditLogger.LogAsync("external-user", GetAuditIdentifier(email), "share.access", false, "SecureShare", share.Id.ToString(), exception.DiagnosticMessage);
            ModelState.AddModelError(string.Empty, exception.UserMessage);
            return View(model);
        }

        var auditDetails = share.AccessPausedUntilUtc is null
            ? details
            : $"{details} Share access paused after {failedAttemptLimit} failed attempts.";
        await _auditLogger.LogAsync("external-user", GetAuditIdentifier(email), "share.access", false, "SecureShare", share.Id.ToString(), auditDetails);

        if (share.AccessPausedUntilUtc is { } pausedUntilUtc)
        {
            ModelState.AddModelError(string.Empty, BuildPausedMessage(pausedUntilUtc, utcNow));
        }
        else
        {
            ModelState.AddModelError(string.Empty, "Invalid link or access details.");
        }

        return View(model);
    }

    private static string BuildPausedMessage(DateTime pausedUntilUtc, DateTime utcNow)
    {
        var remainingMinutes = Math.Max(1, (int)Math.Ceiling((pausedUntilUtc - utcNow).TotalMinutes));
        return $"Too many failed attempts for this share. Try again in {remainingMinutes} minute{(remainingMinutes == 1 ? string.Empty : "s")}.";
    }

    private static string GetAuditIdentifier(string email)
    {
        return string.IsNullOrWhiteSpace(email) ? "unknown" : email;
    }

    private static bool IsValidToken(string token)
    {
        return token.Length == 32 && token.All(Uri.IsHexDigit);
    }
}
