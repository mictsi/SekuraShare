using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;
using SekuraShare.Services;

namespace SekuraShare.Tests;

public partial class WebIntegrationTests
{
    private const string RecipientAddress = "approved@example.test";
    private const string Issuer = "https://issuer.example.test/tenant/v2.0";
    private static readonly Guid RecipientId = Guid.NewGuid();

    [Fact]
    public async Task OwnerKey_IdenticalLocalAndExternalNames_NeverSharesOwnershipOrStatistics()
    {
        using var factory = new EntraFactory();
        using var local = IdentityClient(factory);
        using var external = IdentityClient(factory);
        var users = factory.Services.GetRequiredService<ILocalUserService>();
        var user = await AddLocalUserAsync(users, RecipientAddress);
        await StartSignInAsync(local, user.Username);
        await factory.BindTokenAsync(external, RecipientId);
        await CreateShareAsync(external, "external@example.test", "label", Guid.NewGuid().ToString());
        await CreateInformationRequestAsync(local, "local@example.test", "Example");
        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var share = await db.SecureShares.AsNoTracking().SingleAsync();
        var request = await db.InformationRequests.AsNoTracking().SingleAsync();
        Assert.Equal(share.CreatedBy, request.CreatedBy);
        Assert.StartsWith("oidc:", share.OwnerKey);
        Assert.NotEqual(request.OwnerKey, share.OwnerKey);
        Assert.Equal(0, (await users.GetByIdAsync(user.Id))!.TotalSharesCreated);
        Assert.Null(await users.ResolveEmailAsync(share.OwnerKey));
        Assert.DoesNotContain(share.RecipientEmail, await local.GetStringAsync("/admin"));
        Assert.Contains(share.RecipientEmail, await external.GetStringAsync("/admin"));
        Assert.Equal(HttpStatusCode.Forbidden, (await external.GetAsync($"/informationrequests/details/{request.Id}")).StatusCode);
    }

    [Fact]
    public async Task OwnerKey_AfterRenameOrAccountReuse_PreservesOwnerAndNotificationAddress()
    {
        using var factory = new TestWebApplicationFactory();
        using var owner = IdentityClient(factory);
        var users = factory.Services.GetRequiredService<ILocalUserService>();
        var user = await AddLocalUserAsync(users, "original");
        await StartSignInAsync(owner, user.Username);
        const string target = "separate@example.test";
        await CreateShareAsync(owner, target, "label", Guid.NewGuid().ToString());
        await CreateInformationRequestAsync(owner, target, "Example");
        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var share = await db.SecureShares.AsNoTracking().SingleAsync();
        var request = await db.InformationRequests.AsNoTracking().SingleAsync();
        Assert.Equal($"local:{user.Id:N}", share.OwnerKey);
        Assert.Equal(share.OwnerKey, request.OwnerKey);
        Assert.Equal(user.Username, share.CreatedBy);
        Assert.Equal(1, (await users.GetByIdAsync(user.Id))!.TotalSharesCreated);
        Assert.Null(await users.ResolveEmailAsync(RecipientAddress));
        Assert.Null(await users.ResolveEmailAsync(user.Username));

        var update = new LocalUserUpsertRequest { Username = "renamed", Email = "renamed@example.test", Roles = ["User"] };
        Assert.True((await users.UpdateAsync(user.Id, update, "admin")).Succeeded);
        Assert.Null(await users.ResolveEmailAsync(share.OwnerKey));
        update.VerifiedNotificationEmail = update.Email;
        Assert.True((await users.UpdateAsync(user.Id, update, "admin")).Succeeded);
        Assert.Equal(update.Email, await users.ResolveEmailAsync(share.OwnerKey));
        update.Email = "changed@example.test";
        Assert.True((await users.UpdateAsync(user.Id, update, "admin")).Succeeded);
        Assert.Null(await users.ResolveEmailAsync(share.OwnerKey));
        var replacement = await AddLocalUserAsync(users, user.Username);
        using var other = IdentityClient(factory);
        await StartSignInAsync(other, replacement.Username);
        var path = $"/informationrequests/details/{request.Id}";
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync(path)).StatusCode);
        Assert.DoesNotContain(target, await other.GetStringAsync("/admin"));
        Assert.DoesNotContain(target, await other.GetStringAsync("/informationrequests"));
        await StartSignInAsync(owner, update.Username);
        Assert.Equal(HttpStatusCode.OK, (await owner.GetAsync(path)).StatusCode);
        Assert.Contains(target, await owner.GetStringAsync("/admin"));
        Assert.True((await users.DeleteAsync(user.Id, "admin")).Succeeded);
        Assert.Null(await users.ResolveEmailAsync(share.OwnerKey));
    }

    [Fact]
    public async Task LegacyAccess_ExplicitAdminConfirmation_AssignsOnceAndAuditsWithoutChangingContent()
    {
        using var factory = new EntraFactory();
        using var admin = IdentityClient(factory);
        var users = factory.Services.GetRequiredService<ILocalUserService>();
        var owner = await AddLocalUserAsync(users, "previous");
        await StartSignInAsync(admin, TestAdminAuth.Username);
        using var other = IdentityClient(factory);
        await StartSignInAsync(other, owner.Username);
        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var request = new InformationRequest
        {
            Id = Guid.NewGuid(),
            CreatedBy = owner.Username,
            PartnerEmail = RecipientAddress,
            RequireOidcLogin = true,
            CreatedAtUtc = DateTime.UtcNow,
            ExpiresAtUtc = DateTime.UtcNow.AddHours(1),
            AccessToken = Guid.NewGuid().ToString("N")
        };
        db.InformationRequests.Add(request);
        var share = new SecureShare
        {
            Id = Guid.NewGuid(),
            CreatedBy = owner.Username,
            RecipientEmail = RecipientAddress,
            RequireOidcLogin = true,
            CreatedAtUtc = DateTime.UtcNow,
            ExpiresAtUtc = DateTime.UtcNow.AddHours(1),
            AccessToken = Guid.NewGuid().ToString("N"),
            EncryptedPassword = factory.Services.GetRequiredService<IPasswordCryptoService>().Encrypt(Guid.NewGuid().ToString())
        };
        db.SecureShares.Add(share);
        await db.SaveChangesAsync();
        var path = $"/informationrequests/details/{request.Id}";
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync("/users/legacyaccess")).StatusCode);
        var review = await admin.GetStringAsync("/users/legacyaccess");
        Assert.Contains(owner.Id.ToString(), review);
        Assert.Contains(RecipientId.ToString(), review);
        Assert.DoesNotContain(share.AccessToken, review);
        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(review),
            ["targetType"] = nameof(InformationRequest),
            ["kind"] = "owner",
            ["accountId"] = owner.Id.ToString(),
            ["id"] = request.Id.ToString()
        };
        const string assign = "/users/assignlegacyaccess";
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync(assign, new FormUrlEncodedContent(fields))).StatusCode);
        fields["confirmed"] = "true";
        Assert.Equal(HttpStatusCode.Redirect, (await admin.PostAsync(assign, new FormUrlEncodedContent(fields))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await other.GetAsync(path)).StatusCode);
        fields["accountId"] = (await users.GetByUsernameAsync(TestAdminAuth.Username))!.Id.ToString();
        await admin.PostAsync(assign, new FormUrlEncodedContent(fields));
        fields["targetType"] = nameof(SecureShare);
        fields["id"] = share.Id.ToString();
        fields["kind"] = "recipient";
        await admin.PostAsync(assign, new FormUrlEncodedContent(fields));
        Assert.Null((await db.SecureShares.AsNoTracking().SingleAsync()).RecipientKey);
        fields["accountId"] = RecipientId.ToString();
        await admin.PostAsync(assign, new FormUrlEncodedContent(fields));
        var assigned = await db.SecureShares.AsNoTracking().SingleAsync();
        Assert.NotNull(assigned.RecipientKey);
        Assert.Equal(share.EncryptedPassword, assigned.EncryptedPassword);
        Assert.Equal($"local:{owner.Id:N}", (await db.InformationRequests.AsNoTracking().SingleAsync()).OwnerKey);
        Assert.Equal(2, await db.AuditLogs.CountAsync(x => x.Operation.StartsWith("legacy.assign-") && x.Success));
    }

    [Fact]
    public async Task EntraSignIn_RecipientRestrictedLinks_RequireIssuerApprovedObjectAndValidCode()
    {
        using var factory = new EntraFactory();
        using var admin = IdentityClient(factory);
        await StartSignInAsync(admin, TestAdminAuth.Username);
        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(await admin.GetStringAsync("/admin/create")),
            ["RequireOidcLogin"] = "true",
            ["RecipientEmail"] = RecipientAddress,
            ["Password"] = Guid.NewGuid().ToString(),
            ["SharedUsername"] = "test",
            ["ExpiryHours"] = "1"
        };
        var created = await admin.PostAsync("/admin/create", new FormUrlEncodedContent(fields));
        var html = await created.Content.ReadAsStringAsync();
        var sharePath = ExtractSharePath(html);
        var shareCode = ExtractAccessCode(html);
        fields.Remove("Password");
        fields["PartnerEmail"] = RecipientAddress;
        fields["RequestInstructions"] = "Example";
        var requestCreated = await admin.PostAsync("/informationrequests/create", new FormUrlEncodedContent(fields));
        var requestHtml = await requestCreated.Content.ReadAsStringAsync();
        var requestPath = ExtractInformationRequestPath(requestHtml);
        var requestCode = ExtractInformationRequestAccessCode(requestHtml);

        var users = factory.Services.GetRequiredService<ILocalUserService>();
        foreach (var pending in new[] { false, true })
        {
            var user = await AddLocalUserAsync(users, pending ? "pending-login" : "local-login", required: pending);
            using var local = IdentityClient(factory);
            await StartSignInAsync(local, user.Username);
            foreach (var path in new[] { sharePath, requestPath })
            {
                var challenge = await local.GetAsync(path);
                Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
                Assert.Equal("issuer.example.test", challenge.Headers.Location?.Host);
            }
        }

        using var wrong = IdentityClient(factory);
        var rejected = await factory.BindTokenAsync(wrong, RecipientId, "https://other.example.test/tenant/v2.0");
        Assert.NotNull(rejected.Result?.Failure);
        await factory.BindTokenAsync(wrong, Guid.NewGuid());
        Assert.Equal(HttpStatusCode.Forbidden, (await wrong.GetAsync(sharePath)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await wrong.GetAsync(requestPath)).StatusCode);
        var attempted = await wrong.PostAsync("/informationrequest/update", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(await wrong.GetStringAsync("/account/profile")),
            ["Token"] = ExtractShareTokenFromPath(requestPath),
            ["Email"] = RecipientAddress,
            ["Code"] = requestCode,
            ["PartnerResponse"] = "unauthorized"
        }));
        Assert.Equal(HttpStatusCode.Forbidden, attempted.StatusCode);

        using var approved = IdentityClient(factory);
        await factory.BindTokenAsync(approved, RecipientId);
        var invalid = await AccessShareAsync(approved, sharePath, RecipientAddress, "invalid");
        Assert.DoesNotContain("ShareId", await invalid.Content.ReadAsStringAsync());
        var released = await AccessShareAsync(approved, sharePath, RecipientAddress, shareCode);
        Assert.Contains("ShareId", await released.Content.ReadAsStringAsync());
        var denied = await AccessInformationRequestAsync(approved, requestPath, RecipientAddress, "invalid");
        Assert.DoesNotContain("Example", await denied.Content.ReadAsStringAsync());
        var allowed = await AccessInformationRequestAsync(approved, requestPath, RecipientAddress, requestCode);
        var response = await allowed.Content.ReadAsStringAsync();
        Assert.Contains("Example", response);
        var submitted = await UpdateInformationRequestAsync(approved, response, RecipientAddress, requestCode, "approved");
        Assert.Equal(HttpStatusCode.Redirect, submitted.StatusCode);
    }

    [Fact]
    public async Task EntraSignIn_TokenAndFailureMarkers_AreAbsentFromAuditAndExport()
    {
        using var factory = new EntraFactory();
        using var admin = IdentityClient(factory);
        await StartSignInAsync(admin, TestAdminAuth.Username);
        var marker = Guid.NewGuid().ToString("N");
        await admin.GetAsync("/account/externallogin?returnUrl=/s/" + marker);
        using var recipient = IdentityClient(factory);
        var context = await factory.BindTokenAsync(recipient, RecipientId);
        var options = context.Options;
        Assert.False(options.SaveTokens);
        var properties = new AuthenticationProperties();
        properties.StoreTokens(new[] { "id_token", "access_token", "refresh_token" }
            .Select(name => new AuthenticationToken { Name = name, Value = marker }));
        var ticket = new AuthenticationTicket(context.Principal!, properties, context.Scheme.Name);
        var http = context.HttpContext;
        using var scope = factory.Services.CreateScope();
        http.RequestServices = scope.ServiceProvider;
        await options.Events.TicketReceived(new TicketReceivedContext(http, context.Scheme, options, ticket));
        await options.Events.AuthenticationFailed(new AuthenticationFailedContext(http, context.Scheme, options) { Exception = new Exception(marker) });
        await options.Events.RemoteFailure(new RemoteFailureContext(http, context.Scheme, options, new Exception(marker)));
        var logs = await factory.Services.GetRequiredService<IAuditLogReader>().GetLatestAsync(20);
        Assert.Contains(logs, entry => entry.Details == "authentication-failed");
        Assert.Contains(logs, entry => entry.Details == "remote-failure");
        Assert.Contains(logs, entry => entry.Details == "sign-in-completed");
        Assert.DoesNotContain(logs, entry => entry.Details?.Contains(marker) == true);
        Assert.DoesNotContain(marker, await admin.GetStringAsync("/admin/audit"));
        Assert.DoesNotContain(marker, await admin.GetStringAsync("/admin/exportauditjson"));
    }

    private sealed class EntraFactory : TestWebApplicationFactory
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.UseSetting("OidcAuth:Enabled", "true");
            builder.UseSetting("OidcAuth:Authority", Issuer);
            builder.UseSetting("OidcAuth:ClientId", "test-client");
            builder.UseSetting("OidcAuth:LocalLoginFallback", LocalLoginFallbackModes.Always);
            builder.UseSetting("OidcAuth:Recipients:0:Email", RecipientAddress);
            builder.UseSetting("OidcAuth:Recipients:0:ObjectId", RecipientId.ToString());
            builder.UseSetting("OidcAuth:LogTokensForTroubleshooting", "true");
            builder.ConfigureTestServices(services =>
                services.PostConfigure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
                    options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(
                        new OpenIdConnectConfiguration { Issuer = Issuer, AuthorizationEndpoint = Issuer + "/authorize" })));
        }

        public async Task<TokenValidatedContext> BindTokenAsync(HttpClient client, Guid objectId, string issuer = Issuer)
        {
            var scheme = (await Services.GetRequiredService<IAuthenticationSchemeProvider>()
                .GetSchemeAsync(OpenIdConnectDefaults.AuthenticationScheme))!;
            var options = Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(scheme.Name);
            Claim[] claims = [new("sub", objectId.ToString()), new("oid", objectId.ToString()), new("email", RecipientAddress), new("roles", "User")];
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, options.TokenValidationParameters.AuthenticationType));
            var context = new TokenValidatedContext(new DefaultHttpContext { RequestServices = Services }, scheme, options,
                principal, new AuthenticationProperties())
            { SecurityToken = new JwtSecurityToken(issuer: issuer, claims: claims) };
            await options.Events.TokenValidated(context);
            if (context.Result?.Failure is null)
            {
                var cookies = Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
                    .Get(CookieAuthenticationDefaults.AuthenticationScheme);
                var ticket = new AuthenticationTicket(principal, CookieAuthenticationDefaults.AuthenticationScheme);
                client.DefaultRequestHeaders.Add("Cookie", $"{cookies.Cookie.Name}={cookies.TicketDataFormat.Protect(ticket)}");
            }

            return context;
        }
    }

    [Fact]
    public async Task InitializeAsync_AfterBootstrapAccountChanges_PreservesDatabaseAuthority()
    {
        using var factory = new TestWebApplicationFactory();
        var users = factory.Services.GetRequiredService<ILocalUserService>();
        var startup = factory.Services.GetRequiredService<IPlatformInitializationService>();
        var admin = (await users.GetByUsernameAsync(TestAdminAuth.Username))!;
        var replacement = Guid.NewGuid().ToString("N") + "!Ab1";
        Assert.True((await users.ResetPasswordAsync(admin.Id, replacement, "admin")).Succeeded);
        await startup.InitializeAsync();
        Assert.False((await users.AuthenticateAsync(admin.Username, TestAdminAuth.Password)).Succeeded);
        Assert.True((await users.AuthenticateAsync(admin.Username, replacement)).Succeeded);

        var update = new LocalUserUpsertRequest { Username = "renamed", Roles = ["Admin"] };
        Assert.True((await users.UpdateAsync(admin.Id, update, "admin")).Succeeded);
        await startup.InitializeAsync();
        Assert.Null(await users.GetByUsernameAsync(admin.Username));
        Assert.Equal(admin.Id, (await users.GetByUsernameAsync(update.Username))!.Id);

        await AddLocalUserAsync(users, "backup", admin: true);
        update.IsDisabled = true;
        Assert.True((await users.UpdateAsync(admin.Id, update, "backup")).Succeeded);
        await startup.InitializeAsync();
        Assert.True((await users.GetByIdAsync(admin.Id))!.IsDisabled);
        Assert.True((await users.DeleteAsync(admin.Id, "backup")).Succeeded);
        await startup.InitializeAsync();
        Assert.Equal("backup", Assert.Single(await users.GetAllAsync()).Username);
    }

    [Fact]
    public async Task TotpSetup_StaleOrPasswordReset_RejectsPreviousSetupAndPendingCookie()
    {
        using var factory = new TestWebApplicationFactory();
        using var client = IdentityClient(factory);
        var users = factory.Services.GetRequiredService<ILocalUserService>();
        var user = await AddLocalUserAsync(users, "pending", required: true);
        var response = await StartSignInAsync(client, user.Username);
        Assert.Contains(response.Headers.GetValues("Set-Cookie"), value => value.StartsWith(".AspNetCore.PendingSecondFactor="));
        var setup = await client.GetStringAsync("/account/totpsetup");
        var original = ExtractTotpManualKey(setup);
        Assert.DoesNotContain("My profile", setup);
        foreach (var route in new[] { "/account/profile", "/account/postlogin", "/admin", "/users", "/informationrequests" })
        {
            var denied = await client.GetAsync(route);
            Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
            Assert.Contains("/account/login", denied.Headers.Location!.ToString(), StringComparison.OrdinalIgnoreCase);
        }

        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        await db.LocalUsers.Where(x => x.Id == user.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(x => x.PendingTotpCreatedAtUtc, DateTime.UtcNow.AddMinutes(-10)));
        Assert.False((await users.ConfirmTotpAsync(user.Id, ComputeTotpCode(original), user.SecurityStamp)).Succeeded);
        var stalePost = await client.PostAsync("/account/totpsetup", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(setup),
            ["Code"] = ComputeTotpCode(original)
        }));
        Assert.Equal(HttpStatusCode.Redirect, stalePost.StatusCode);
        var replacement = ExtractTotpManualKey(await client.GetStringAsync("/account/totpsetup"));
        Assert.NotEqual(original, replacement);
        var password = Guid.NewGuid().ToString("N") + "!Ab1";
        Assert.True((await users.ResetPasswordAsync(user.Id, password, "admin")).Succeeded);
        var reset = (await users.GetByIdAsync(user.Id))!;
        Assert.Empty(reset.PendingTotpSecretEncrypted);
        Assert.Null(reset.PendingTotpCreatedAtUtc);
        Assert.Equal(HttpStatusCode.Redirect, (await client.GetAsync("/account/totpsetup")).StatusCode);
        await StartSignInAsync(client, user.Username, password);
        Assert.NotEqual(replacement, ExtractTotpManualKey(await client.GetStringAsync("/account/totpsetup")));
    }

    [Fact]
    public async Task RemovePasskeyAsync_RequiredFactorAndAdminReset_InvalidatesActiveAndPendingSessions()
    {
        using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>
        {
            ["Passkey:Enabled"] = "true",
            ["Passkey:ServerDomain"] = "localhost",
            ["Passkey:Origins:0"] = "https://localhost"
        });
        using var active = IdentityClient(factory);
        using var pending = IdentityClient(factory);
        using var scope = factory.Services.CreateScope();
        var keys = scope.ServiceProvider.GetRequiredService<IPasskeyService>();
        var users = scope.ServiceProvider.GetRequiredService<ILocalUserService>();
        var user = await AddLocalUserAsync(users, "passkey");
        await StartSignInAsync(active, user.Username);
        Assert.Equal(HttpStatusCode.OK, (await active.GetAsync("/account/profile")).StatusCode);
        await using var db = await factory.Services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var key = NewPasskey(user.Id);
        db.LocalUserPasskeys.Add(key);
        await db.SaveChangesAsync();
        await db.LocalUsers.Where(x => x.Id == user.Id).ExecuteUpdateAsync(update => update.SetProperty(x => x.IsTotpRequired, true));
        var login = await StartSignInAsync(pending, user.Username);
        Assert.Contains("passkeylogin", login.Headers.Location!.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(HttpStatusCode.OK, (await pending.GetAsync("/account/passkeylogin")).StatusCode);
        Assert.False((await keys.RemovePasskeyAsync(user.Id, key.Id)).Succeeded);
        Assert.Equal(1, await keys.RemoveAllPasskeysAsync(user.Id));
        var refreshed = (await users.GetByIdAsync(user.Id))!;
        Assert.NotEqual(user.SecurityStamp, refreshed.SecurityStamp);
        Assert.True(refreshed.IsTotpRequired);
        Assert.Equal(HttpStatusCode.Redirect, (await active.GetAsync("/account/profile")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await pending.GetAsync("/account/passkeylogin")).StatusCode);
        var next = await StartSignInAsync(pending, user.Username);
        Assert.Contains("secondfactorsetup", next.Headers.Location!.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompleteAssertionAsync_WhileCredentialMayBeRemoved_RequiresCurrentCredentialUpdate(bool remove)
    {
        using var factory = new TestWebApplicationFactory();
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var users = services.GetRequiredService<ILocalUserService>();
        var user = (await users.GetByUsernameAsync(TestAdminAuth.Username))!;
        await using var db = await services.GetRequiredService<ISekuraShareDbContextFactory>().CreateDbContextAsync();
        var key = NewPasskey(user.Id);
        db.LocalUserPasskeys.Add(key);
        await db.SaveChangesAsync();
        var options = await services.GetRequiredService<IPasskeyService>().BeginAssertionAsync(user.Id);
        var verifier = new TestAssertionVerifier(async () =>
        {
            if (remove)
            {
                var result = await services.GetRequiredService<IPasskeyService>().RemovePasskeyAsync(user.Id, key.Id);
                Assert.True(result.Succeeded);
                Assert.NotEqual(user.SecurityStamp, result.SecurityStamp);
            }
        });
        var service = ActivatorUtilities.CreateInstance<PasskeyService>(services, verifier);
        const string assertion = """
            {"id":"AQID","rawId":"AQID","type":"public-key","response":{"authenticatorData":"AQID","clientDataJSON":"AQID","signature":"AQID"},"clientExtensionResults":{}}
            """;
        var completed = await service.CompleteAssertionAsync(user.Id, options!, assertion, expectedStamp: user.SecurityStamp);
        Assert.True(verifier.Called);
        Assert.Equal(!remove, completed.Succeeded);
        if (!remove)
        {
            Assert.NotNull((await db.LocalUserPasskeys.AsNoTracking().SingleAsync()).LastUsedAtUtc);
        }
    }

    private sealed class TestAssertionVerifier(Func<Task> beforeReturning) : IFido2
    {
        public bool Called { get; private set; }

        public async Task<VerifyAssertionResult> MakeAssertionAsync(MakeAssertionParams parameters, CancellationToken cancellationToken = default)
        {
            Called = true;
            await beforeReturning();
            return new VerifyAssertionResult { CredentialId = [1, 2, 3], SignCount = 1 };
        }

        public CredentialCreateOptions RequestNewCredential(RequestNewCredentialParams parameters) => throw new NotSupportedException();
        public AssertionOptions GetAssertionOptions(GetAssertionOptionsParams parameters) => throw new NotSupportedException();
        public Task<RegisteredPublicKeyCredential> MakeNewCredentialAsync(MakeNewCredentialParams parameters, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private static LocalUserPasskey NewPasskey(Guid userId) => new()
    {
        Id = Guid.NewGuid(),
        LocalUserId = userId,
        CredentialId = "AQID",
        PublicKey = "AQID",
        CreatedAtUtc = DateTime.UtcNow
    };

    private static HttpClient IdentityClient(WebApplicationFactory<Program> factory) => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false
    });

    private static async Task<HttpResponseMessage> StartSignInAsync(HttpClient client, string username, string password = TestAdminAuth.Password) =>
        await client.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Username"] = username,
            ["Password"] = password,
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(await client.GetStringAsync("/account/login"))
        }));

    private static async Task<LocalUser> AddLocalUserAsync(ILocalUserService users, string username, bool admin = false, bool required = false)
    {
        var result = await users.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            Email = RecipientAddress,
            Password = TestAdminAuth.Password,
            IsTotpRequired = required,
            Roles = admin ? ["Admin"] : ["User"]
        }, TestAdminAuth.Username);
        Assert.True(result.Succeeded, result.ErrorMessage);
        return result.User!;
    }
}
