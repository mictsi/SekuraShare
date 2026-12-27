using System.Net.Mail;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using SekuraShare.Options;

namespace SekuraShare.Services;

/// <summary>Derives access keys from signed-in identities independently of display names and email claims.</summary>
internal static class SignInIdentity
{
    private const string IssuerClaim = "validated_issuer";
    private const string SubjectClaim = "validated_subject";
    private const string ObjectIdClaim = "validated_object_id";
    private static readonly HashSet<string> ReservedClaims = new(StringComparer.OrdinalIgnoreCase)
    {
        "auth_source", "local_user_id", "pending_totp_user_id", "security_stamp",
        IssuerClaim, SubjectClaim, ObjectIdClaim
    };

    /// <summary>Stamp only claims from the validated ID token. Reject provider-supplied application claims.</summary>
    internal static bool BindValidatedToken(TokenValidatedContext context, OidcAuthOptions options)
    {
        var token = context.SecurityToken;
        if (context.Principal?.Identity is not ClaimsIdentity identity
            || context.Principal.Claims.Any(claim => ReservedClaims.Contains(claim.Type))
            || !HasExpectedIssuer(token.Issuer, options)
            || string.IsNullOrWhiteSpace(token.Subject))
        {
            return false;
        }

        identity.AddClaim(new Claim("auth_source", "oidc"));
        identity.AddClaim(new Claim(IssuerClaim, token.Issuer));
        identity.AddClaim(new Claim(SubjectClaim, token.Subject));
        if (Guid.TryParse(token.Claims.FirstOrDefault(claim => claim.Type == "oid")?.Value, out var objectId))
        {
            identity.AddClaim(new Claim(ObjectIdClaim, objectId.ToString("D")));
        }

        return true;
    }

    /// <summary>Reject cookies from another authority or from before provider binding was introduced.</summary>
    internal static bool IsCurrentOidcSession(ClaimsPrincipal principal, OidcAuthOptions options) =>
        principal.Identity is { IsAuthenticated: true, AuthenticationType: OpenIdConnectDefaults.AuthenticationScheme }
        && principal.HasClaim("auth_source", "oidc")
        && HasExpectedIssuer(principal.FindFirstValue(IssuerClaim), options)
        && !string.IsNullOrWhiteSpace(principal.FindFirstValue(SubjectClaim));

    /// <summary>Only the configured HTTPS issuer may establish an external identity.</summary>
    private static bool HasExpectedIssuer(string? issuer, OidcAuthOptions options) =>
        options.Enabled && Uri.TryCreate(issuer, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && string.Equals(issuer, options.Authority.TrimEnd('/'), StringComparison.Ordinal);

    /// <summary>Do not allow multiple address or account matches for a recipient.</summary>
    internal static bool HasValidRecipients(OidcAuthOptions options)
    {
        var emails = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ids = new HashSet<Guid>();
        return options.Recipients.All(recipient =>
            MailAddress.TryCreate(recipient.Email, out var address) && address.Address == recipient.Email
            && emails.Add(recipient.Email) && recipient.ObjectId != Guid.Empty && ids.Add(recipient.ObjectId));
    }

    /// <summary>Bind the approved object to the invitation so later address reassignment cannot transfer access.</summary>
    internal static string? GetRecipientKey(string? email, OidcAuthOptions options)
    {
        if (!HasExpectedIssuer(options.Authority.TrimEnd('/'), options))
        {
            return null;
        }

        var recipient = options.Recipients.SingleOrDefault(entry =>
            string.Equals(entry.Email, email?.Trim(), StringComparison.OrdinalIgnoreCase));
        return recipient is null ? null : ExternalKey(options.Authority.TrimEnd('/'), recipient.ObjectId.ToString("D"));
    }

    /// <summary>Look up the approved address only when the current identity matches the stored invitation.</summary>
    internal static string? GetRecipientEmail(ClaimsPrincipal principal, OidcAuthOptions options, string? recipientKey)
    {
        if (recipientKey is null || !IsCurrentOidcSession(principal, options)
            || !Guid.TryParse(principal.FindFirstValue(ObjectIdClaim), out var objectId)
            || ExternalKey(options.Authority.TrimEnd('/'), objectId.ToString("D")) != recipientKey)
        {
            return null;
        }

        return options.Recipients.SingleOrDefault(entry => entry.ObjectId == objectId)?.Email.ToLowerInvariant();
    }

    /// <summary>Return no owner for incomplete sessions or legacy cookies.</summary>
    internal static string? GetOwnerKey(ClaimsPrincipal principal)
    {
        if (principal.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        if (principal.HasClaim("auth_source", "local")
            && Guid.TryParse(principal.FindFirstValue("local_user_id"), out var localId))
        {
            return LocalOwnerKey(localId);
        }

        var issuer = principal.FindFirstValue(IssuerClaim);
        var subject = principal.FindFirstValue(SubjectClaim);
        return principal.Identity.AuthenticationType == OpenIdConnectDefaults.AuthenticationScheme
            && principal.HasClaim("auth_source", "oidc")
            && !string.IsNullOrWhiteSpace(issuer) && !string.IsNullOrWhiteSpace(subject)
            ? ExternalKey(issuer, subject)
            : null;
    }

    /// <summary>Keep local user IDs in their own namespace.</summary>
    internal static string LocalOwnerKey(Guid localId) => $"local:{localId:N}";

    /// <summary>Legacy names, email addresses and external keys never identify a local account.</summary>
    internal static bool TryGetLocalOwnerId(string? key, out Guid userId)
    {
        userId = default;
        return key?.StartsWith("local:", StringComparison.Ordinal) == true
            && Guid.TryParseExact(key.AsSpan("local:".Length), "N", out userId);
    }

    /// <summary>Use a fixed-length, case-insensitive-database-safe representation of the issuer and identity.</summary>
    private static string ExternalKey(string issuer, string identity) =>
        "oidc:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{issuer.Length}:{issuer}{identity}")));
}
