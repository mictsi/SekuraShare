namespace SekuraShare.Options;

public class OidcAuthOptions
{
    public const string SectionName = "OidcAuth";

    public bool Enabled { get; set; } = false;
    public string Authority { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;
    public string CallbackPath { get; set; } = "/signin-oidc";
    public string SignedOutCallbackPath { get; set; } = "/signout-callback-oidc";
    public bool RequireHttpsMetadata { get; set; } = true;
    public string[] Scopes { get; set; } = ["openid", "profile", "email"];
    public string GroupClaimType { get; set; } = "groups";
    public string AdminRoleName { get; set; } = "Admin";
    public string UserRoleName { get; set; } = "User";
    public string[] AdminGroups { get; set; } = [];
    public string[] UserGroups { get; set; } = [];
    /// <summary>Approved recipient addresses and their immutable object IDs in the configured tenant.</summary>
    public OidcRecipient[] Recipients { get; set; } = [];

    /// <summary>
    /// Controls whether the username/password login form stays reachable while OIDC is enabled.
    /// "LoopbackOnly" (default) allows it only for requests from the local machine,
    /// "Always" allows it for everyone, and "Never" forces every sign-in through OIDC.
    /// </summary>
    public string LocalLoginFallback { get; set; } = LocalLoginFallbackModes.LoopbackOnly;
}

/// <summary>One administrator-approved address and Entra account.</summary>
public sealed class OidcRecipient
{
    /// <summary>Address the sender uses for this recipient.</summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>Object ID in the tenant that issues the ID token.</summary>
    public Guid ObjectId { get; set; }
}

public static class LocalLoginFallbackModes
{
    public const string LoopbackOnly = "LoopbackOnly";
    public const string Always = "Always";
    public const string Never = "Never";

    public static bool IsValid(string? value)
    {
        return string.Equals(value, LoopbackOnly, StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, Always, StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, Never, StringComparison.OrdinalIgnoreCase);
    }
}
