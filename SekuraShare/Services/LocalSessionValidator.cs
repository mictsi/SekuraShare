using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using SekuraShare.Options;

namespace SekuraShare.Services;

internal static class LocalSessionValidator
{
    internal const string PendingScheme = "PendingSecondFactor";
    internal const string EnrollmentSchemes = CookieAuthenticationDefaults.AuthenticationScheme + "," + PendingScheme;
    internal static readonly TimeSpan EnrollmentLifetime = TimeSpan.FromMinutes(10);

    /// <summary>Validate the account stamp on both schemes and reject old pending tickets on the main scheme.</summary>
    public static async Task ValidateAsync(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal!;
        var source = principal.FindFirst("auth_source")?.Value;
        var pending = context.Scheme.Name == PendingScheme;
        if (!pending && source == "oidc" && SignInIdentity.IsCurrentOidcSession(principal,
                context.HttpContext.RequestServices.GetRequiredService<IOptions<OidcAuthOptions>>().Value))
        {
            return;
        }

        var idClaim = pending ? "pending_totp_user_id" : "local_user_id";
        if ((!pending || context.HttpContext.User.Identity?.IsAuthenticated != true)
            && source == (pending ? "local-totp-pending" : "local")
            && Guid.TryParse(principal.FindFirst(idClaim)?.Value, out var id)
            && Guid.TryParse(principal.FindFirst("security_stamp")?.Value, out var stamp))
        {
            var users = context.HttpContext.RequestServices.GetRequiredService<ILocalUserService>();
            var user = await users.GetByIdAsync(id, context.HttpContext.RequestAborted);
            if (user is { IsDisabled: false } && user.SecurityStamp == stamp)
            {
                return;
            }
        }

        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(context.Scheme.Name);
    }
}
