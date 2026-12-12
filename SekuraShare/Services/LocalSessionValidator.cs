using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace SekuraShare.Services;

internal static class LocalSessionValidator
{
    public static async Task ValidateAsync(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal!;
        var source = principal.FindFirst("auth_source")?.Value;
        if (source is not ("local" or "local-totp-pending" or "config-admin"))
        {
            return;
        }

        var idClaim = source == "local" ? "local_user_id" : "pending_totp_user_id";
        if (Guid.TryParse(principal.FindFirst(idClaim)?.Value, out var id)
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
