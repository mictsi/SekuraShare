using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Logging;
using Microsoft.EntityFrameworkCore;
using OtpNet;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;
using SekuraShare.Services;

namespace SekuraShare.Tests;

internal static class TestAdminAuth
{
    public const string Username = "admin";
    public const string Password = "admin123!ChangeMe";
    public static string PasswordHash { get; } = AdminPasswordHash.Create(Password);
}

internal static class TestSqliteDatabase
{
    public static string CreateConnectionString(string databasePath) =>
        $"Data Source={databasePath};Mode=ReadWriteCreate;Pooling=False";

    public static void EnsureDatabaseFile(string databasePath)
    {
        var directory = Path.GetDirectoryName(databasePath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        using var connection = new SqliteConnection(CreateConnectionString(databasePath));
        connection.Open();
    }

    public static DbContextOptions<SqliteSekuraShareDbContext> CreateOptions(string databasePath)
    {
        EnsureDatabaseFile(databasePath);

        var builder = new DbContextOptionsBuilder<SqliteSekuraShareDbContext>();
        builder.UseSqlite(
            CreateConnectionString(databasePath),
            sqlite => sqlite.MigrationsAssembly(typeof(SqliteSekuraShareDbContext).Assembly.FullName));
        return builder.Options;
    }
}

internal sealed class TestSqliteSekuraShareDbContextFactory : ISekuraShareDbContextFactory
{
    private readonly DbContextOptions<SqliteSekuraShareDbContext> _options;

    public TestSqliteSekuraShareDbContextFactory(DbContextOptions<SqliteSekuraShareDbContext> options)
    {
        _options = options;
    }

    public Task<SekuraShareDbContext> CreateDbContextAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult<SekuraShareDbContext>(new SqliteSekuraShareDbContext(_options));
    }
}

public class WebIntegrationTests : IClassFixture<TestWebApplicationFactory>
{
    private readonly TestWebApplicationFactory _factory;

    public WebIntegrationTests(TestWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Get_AdminLogin_ReturnsSuccess()
    {
        using var client = CreateClient();

        var response = await client.GetAsync("/account/login");
        var content = await response.Content.ReadAsStringAsync();

        response.EnsureSuccessStatusCode();
        Assert.Contains("<title>Sign in - SekuraShare</title>", content, StringComparison.Ordinal);
        Assert.Contains("<span>SekuraShare</span>", content, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminLogin_SetsSessionCookie_WithoutPersistentExpiry()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = false
        });

        var loginPageResponse = await client.GetAsync("/account/login");
        var loginPage = await loginPageResponse.Content.ReadAsStringAsync();
        var antiForgery = ExtractAntiForgeryToken(loginPage);

        var loginRequest = new HttpRequestMessage(HttpMethod.Post, "/account/login")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = TestAdminAuth.Password
            })
        };

        loginRequest.Headers.Referrer = new Uri("https://localhost/account/login");
        var loginResponse = await client.SendAsync(loginRequest);

        Assert.Equal(HttpStatusCode.Redirect, loginResponse.StatusCode);
        Assert.True(loginResponse.Headers.TryGetValues("Set-Cookie", out var cookieHeaders));

        var authCookie = cookieHeaders.FirstOrDefault(x => x.StartsWith(".AspNetCore.Cookies=", StringComparison.Ordinal));
        Assert.False(string.IsNullOrWhiteSpace(authCookie));
        Assert.DoesNotContain("expires=", authCookie!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("max-age=", authCookie!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AdminLogin_WithPasswordHashOnly_Succeeds()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = false
        });

        var loginPage = await client.GetAsync("/account/login");
        var loginHtml = await loginPage.Content.ReadAsStringAsync();
        var antiForgery = ExtractAntiForgeryToken(loginHtml);

        var loginRequest = new HttpRequestMessage(HttpMethod.Post, "/account/login")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = TestAdminAuth.Password
            })
        };

        loginRequest.Headers.Referrer = new Uri("https://localhost/account/login");
        var loginResponse = await client.SendAsync(loginRequest);

        Assert.Equal(HttpStatusCode.Redirect, loginResponse.StatusCode);
    }

    [Fact]
    public async Task AdminLogin_WhenOidcDisabled_AllowsRemotePasswordLogin()
    {
        await using var factory = new RemoteIpWebApplicationFactory(
            new Dictionary<string, string?>
            {
                ["OidcAuth:Enabled"] = "false"
            },
            IPAddress.Parse("203.0.113.10"));

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = false
        });

        var loginPageResponse = await client.GetAsync("/account/login");
        var loginPage = await loginPageResponse.Content.ReadAsStringAsync();
        var antiForgery = ExtractAntiForgeryToken(loginPage);

        loginPageResponse.EnsureSuccessStatusCode();

        var loginRequest = new HttpRequestMessage(HttpMethod.Post, "/account/login")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = TestAdminAuth.Password
            })
        };

        loginRequest.Headers.Referrer = new Uri("https://localhost/account/login");
        var loginResponse = await client.SendAsync(loginRequest);

        Assert.Equal(HttpStatusCode.Redirect, loginResponse.StatusCode);
        Assert.NotEqual(HttpStatusCode.Forbidden, loginResponse.StatusCode);
    }

    [Fact]
    public async Task ConfiguredPathBase_AndAuthenticationSessionSettings_AreApplied()
    {
        const string pathBase = "/published-app";

        await using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>
        {
            ["Application:PathBase"] = pathBase,
            ["Application:AuthenticationSessionTimeoutMinutes"] = "25",
            ["Application:AuthenticationSlidingExpiration"] = "false"
        });

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = false
        });

        var cookieOptionsMonitor = factory.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>();
        var cookieOptions = cookieOptionsMonitor.Get(CookieAuthenticationDefaults.AuthenticationScheme);

        Assert.Equal(TimeSpan.FromMinutes(25), cookieOptions.ExpireTimeSpan);
        Assert.False(cookieOptions.SlidingExpiration);
        Assert.Equal(pathBase, cookieOptions.Cookie.Path);

        var loginPath = CombineAppPath(pathBase, "/account/login");
        var loginPageResponse = await client.GetAsync(loginPath);
        var loginPage = await loginPageResponse.Content.ReadAsStringAsync();
        var antiForgery = ExtractAntiForgeryToken(loginPage);

        var loginRequest = new HttpRequestMessage(HttpMethod.Post, loginPath)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = TestAdminAuth.Password
            })
        };

        loginRequest.Headers.Referrer = new Uri($"https://localhost{loginPath}");
        var loginResponse = await client.SendAsync(loginRequest);

        Assert.Equal(HttpStatusCode.Redirect, loginResponse.StatusCode);
        Assert.True(loginResponse.Headers.TryGetValues("Set-Cookie", out var cookieHeaders));

        var authCookie = cookieHeaders.FirstOrDefault(x => x.StartsWith(".AspNetCore.Cookies=", StringComparison.Ordinal));
        Assert.False(string.IsNullOrWhiteSpace(authCookie));
        Assert.DoesNotContain("expires=", authCookie!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("max-age=", authCookie!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains($"path={pathBase}", authCookie!, StringComparison.OrdinalIgnoreCase);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        var created = await CreateShareAsync(client, recipientEmail, "basepath.user", "BasePathPassword!123", pathBase);

        Assert.StartsWith($"{pathBase}/s/", created.SharePath, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ConfiguredTimeZone_IsShownInAdminCreatePage()
    {
        await using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>
        {
            ["Application:TimeZoneId"] = "Europe/Stockholm"
        });

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var html = await client.GetStringAsync("/admin/create");
        var applicationTime = factory.Services.GetRequiredService<IApplicationTime>();

        Assert.Contains(applicationTime.TimeZoneId, html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AdminCreate_WhenOidcDisabled_RendersRequireOidcLoginReadOnly()
    {
        await using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>
        {
            ["OidcAuth:Enabled"] = "false"
        });

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var html = await client.GetStringAsync("/admin/create");
        var input = ExtractInputById(html, "RequireOidcLogin");

        Assert.Contains("disabled=\"disabled\"", input, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("aria-disabled=\"true\"", input, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Microsoft Entra ID sign-in is disabled in application configuration.", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AdminCreate_WhenOidcEnabled_RendersRequireOidcLoginEditable()
    {
        await using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>
        {
            ["OidcAuth:Enabled"] = "true"
        });

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var html = await client.GetStringAsync("/admin/create");
        var input = ExtractInputById(html, "RequireOidcLogin");

        Assert.DoesNotContain("disabled=", input, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Require the signed-in Microsoft Entra ID account to match the recipient email before the access code can be used.", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AdminCreate_LoadsJQueryCompatibilityBeforeUnobtrusiveValidation()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var html = await client.GetStringAsync("/admin/create");
        var compatibilityScriptIndex = html.IndexOf("/js/jquery-compat.js", StringComparison.OrdinalIgnoreCase);
        var unobtrusiveScriptIndex = html.IndexOf("/lib/jquery-validation-unobtrusive/dist/jquery.validate.unobtrusive.min.js", StringComparison.OrdinalIgnoreCase);

        Assert.True(compatibilityScriptIndex >= 0, "jQuery compatibility script was not rendered.");
        Assert.True(unobtrusiveScriptIndex >= 0, "jQuery unobtrusive validation script was not rendered.");
        Assert.True(compatibilityScriptIndex < unobtrusiveScriptIndex, "jQuery compatibility script must load before unobtrusive validation.");
    }

    [Fact]
    public async Task SecurityHeaders_AllowDataImagesForBootstrapFormControls()
    {
        using var client = CreateClient();

        var response = await client.GetAsync("/account/login");

        response.EnsureSuccessStatusCode();
        Assert.True(response.Headers.TryGetValues("Content-Security-Policy", out var values));
        Assert.Contains("img-src 'self' data:", values.Single(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(SecretPurpose.ClientShare)]
    [InlineData(SecretPurpose.ClientResponse)]
    public void Decrypt_LegacyBrowserPayload_PreservesOpaqueJson(SecretPurpose purpose)
    {
        var crypto = _factory.Services.GetRequiredService<IPasswordCryptoService>();
        var payload = CreateValidClientEncryptedPayload();

        Assert.Equal(payload, crypto.Decrypt(payload, purpose));
    }

    [Fact]
    public async Task AdminCreate_OptionalInstructions_DoesNotRequireClientInput()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);
        var html = await client.GetStringAsync("/admin/create");
        var field = Regex.Match(html, """<textarea[^>]*id="instructionsText"[^>]*>""");

        Assert.True(field.Success);
        Assert.DoesNotContain("data-val-required", field.Value);
    }

    [Fact]
    public async Task AdminCreate_WithClientEncryptedPayload_StoresOpaqueSecret()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var recipientEmail = $"client-encrypted-{Guid.NewGuid():N}@example.com";
        const string plaintextSecret = "ThisShouldNeverBeStoredByServer";
        var encryptedPayload = CreateValidClientEncryptedPayload();
        var createPage = await client.GetStringAsync("/admin/create");
        var antiForgery = ExtractAntiForgeryToken(createPage);

        var createRequest = new HttpRequestMessage(HttpMethod.Post, "/admin/create")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["RecipientEmail"] = recipientEmail,
                ["SharedUsername"] = "client.encrypted.user",
                ["Password"] = plaintextSecret,
                ["UseClientEncryption"] = "true",
                ["ClientEncryptedPasswordPayload"] = encryptedPayload,
                ["Instructions"] = string.Empty,
                ["ExpiryHours"] = "4"
            })
        };

        createRequest.Headers.Referrer = new Uri("https://localhost/admin/create");
        var createResponse = await client.SendAsync(createRequest);
        var createHtml = await createResponse.Content.ReadAsStringAsync();

        createResponse.EnsureSuccessStatusCode();

        var shareStore = _factory.Services.GetRequiredService<IShareStore>();
        var share = (await shareStore.GetAllSharesAsync()).Single(x => x.RecipientEmail == recipientEmail);

        Assert.Equal(SecretEncryptionModes.ClientAesGcm, share.SecretEncryptionMode);
        Assert.StartsWith("SS2$", share.EncryptedPassword);
        var crypto = _factory.Services.GetRequiredService<IPasswordCryptoService>();
        Assert.Equal(encryptedPayload, crypto.Decrypt(share.EncryptedPassword, SecretPurpose.ClientShare));
        Assert.DoesNotContain(plaintextSecret, share.EncryptedPassword, StringComparison.Ordinal);

        var created = (ExtractSharePath(createHtml), ExtractAccessCode(createHtml));
        var accessResponse = await AccessShareAsync(client, created.Item1, recipientEmail, created.Item2);
        var credentialHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();
        Assert.Contains("Decrypt secret", credentialHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("for=\"credentialUsername\"", credentialHtml);
        Assert.Matches("""<textarea id="credentialSecretRaw"[^>]*hidden[^>]*>""", credentialHtml);
        Assert.Matches("""<textarea id="credentialSecretEncryptedPayload"[^>]*hidden[^>]*>""", credentialHtml);
        Assert.Contains("Extra password required", credentialHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(plaintextSecret, credentialHtml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminCreate_WithClientEncryptionMissingPayload_RejectsShare()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var recipientEmail = $"client-encrypted-missing-{Guid.NewGuid():N}@example.com";
        var createPage = await client.GetStringAsync("/admin/create");
        var antiForgery = ExtractAntiForgeryToken(createPage);

        var createRequest = new HttpRequestMessage(HttpMethod.Post, "/admin/create")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["RecipientEmail"] = recipientEmail,
                ["SharedUsername"] = "client.encrypted.user",
                ["Password"] = "RejectedPlaintextSecret",
                ["UseClientEncryption"] = "true",
                ["ExpiryHours"] = "4"
            })
        };

        createRequest.Headers.Referrer = new Uri("https://localhost/admin/create");
        var createResponse = await client.SendAsync(createRequest);
        var createHtml = await createResponse.Content.ReadAsStringAsync();

        createResponse.EnsureSuccessStatusCode();
        Assert.Contains("must be encrypted in your browser", createHtml, StringComparison.OrdinalIgnoreCase);

        var shareStore = _factory.Services.GetRequiredService<IShareStore>();
        var shares = await shareStore.GetAllSharesAsync();

        Assert.DoesNotContain(shares, x => string.Equals(x.RecipientEmail, recipientEmail, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("RejectedPlaintextSecret", createHtml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task InformationRequest_CreateAndPartnerUpdate_AllowsRequesterToReadResponse()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var partnerEmail = $"partner-{Guid.NewGuid():N}@example.com";
        const string instructions = "Please provide the onboarding reference and billing contact.";
        const string partnerResponse = "Reference ABC-123; billing contact is finance@example.com.";

        var created = await CreateInformationRequestAsync(client, partnerEmail, instructions);

        Assert.StartsWith("/r/", created.RequestPath, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(InformationRequestAccessCodeFormat.Length, created.AccessCode.Length);

        var accessResponse = await AccessInformationRequestAsync(client, created.RequestPath, partnerEmail, created.AccessCode);
        var responseHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();
        Assert.Contains(instructions, responseHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Available until", responseHtml, StringComparison.OrdinalIgnoreCase);

        var updateResponse = await UpdateInformationRequestAsync(client, responseHtml, partnerEmail, created.AccessCode, partnerResponse);
        var updateHtml = await updateResponse.Content.ReadAsStringAsync();

        updateResponse.EnsureSuccessStatusCode();
        Assert.Contains("Information submitted", updateHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Contact the requester", updateHtml, StringComparison.OrdinalIgnoreCase);

        var requestStore = _factory.Services.GetRequiredService<IInformationRequestStore>();
        var request = (await requestStore.GetAllInformationRequestsAsync()).Single(x => x.PartnerEmail == partnerEmail);

        Assert.Equal(SecretEncryptionModes.ServerManaged, request.ResponseEncryptionMode);
        Assert.NotNull(request.LastSubmittedAtUtc);
        Assert.DoesNotContain(partnerResponse, request.EncryptedPartnerResponse, StringComparison.Ordinal);

        var dashboardHtml = await client.GetStringAsync("/informationrequests");

        Assert.Contains("request-table", dashboardHtml, StringComparison.Ordinal);
        Assert.Contains(partnerEmail, dashboardHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Response received", dashboardHtml, StringComparison.OrdinalIgnoreCase);

        var detailsHtml = await client.GetStringAsync($"/informationrequests/details/{request.Id}");

        Assert.Contains(partnerResponse, detailsHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("User response", detailsHtml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InformationRequest_AccessExistingSubmission_ShowsUpdateSubmittedRequestPrompt()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var partnerEmail = $"partner-update-{Guid.NewGuid():N}@example.com";
        var created = await CreateInformationRequestAsync(client, partnerEmail, "Update the supplier contact details.");
        var accessResponse = await AccessInformationRequestAsync(client, created.RequestPath, partnerEmail, created.AccessCode);
        var responseHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();

        var updateResponse = await UpdateInformationRequestAsync(client, responseHtml, partnerEmail, created.AccessCode, "Supplier contact is operations@example.com.");
        updateResponse.EnsureSuccessStatusCode();

        var stale = await UpdateInformationRequestAsync(client, responseHtml, partnerEmail, created.AccessCode, "Outdated response");
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        var conflict = await stale.Content.ReadAsStringAsync();
        Assert.Contains("Response not saved", conflict);
        Assert.Contains(created.RequestPath, conflict);
        Assert.DoesNotContain("Outdated response", conflict);
        Assert.DoesNotContain(created.AccessCode, conflict);
        var revisitHtml = await client.GetStringAsync(created.RequestPath);

        Assert.Contains("Update submitted request", revisitHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Last submitted", revisitHtml, StringComparison.OrdinalIgnoreCase);

        var updateAccessResponse = await AccessInformationRequestAsync(client, created.RequestPath, partnerEmail, created.AccessCode);
        var updateAccessHtml = await updateAccessResponse.Content.ReadAsStringAsync();

        updateAccessResponse.EnsureSuccessStatusCode();
        Assert.Contains("Update submitted information", updateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Update submitted request", updateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Protect with extra password", updateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Confirm extra password", updateAccessHtml, StringComparison.OrdinalIgnoreCase);
        var updated = await UpdateInformationRequestAsync(client, updateAccessHtml, partnerEmail, created.AccessCode, "Updated response");
        updated.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task InformationRequest_WithClientEncryptedResponse_StoresOpaqueResponse()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var partnerEmail = $"client-encrypted-response-{Guid.NewGuid():N}@example.com";
        const string plaintextResponse = "Sensitive partner response that must not be stored by the server.";
        var encryptedPayload = CreateValidClientEncryptedPayload();
        var created = await CreateInformationRequestAsync(client, partnerEmail, "Upload the protected integration secret.");
        var accessResponse = await AccessInformationRequestAsync(client, created.RequestPath, partnerEmail, created.AccessCode);
        var responseHtml = await accessResponse.Content.ReadAsStringAsync();

        var updateResponse = await UpdateInformationRequestAsync(client, responseHtml, partnerEmail, created.AccessCode, plaintextResponse, useClientEncryption: true, encryptedPayload: encryptedPayload);
        var updateHtml = await updateResponse.Content.ReadAsStringAsync();

        updateResponse.EnsureSuccessStatusCode();
        Assert.Contains("Information submitted", updateHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Contact the requester", updateHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Share the extra password", updateHtml, StringComparison.OrdinalIgnoreCase);

        var requestStore = _factory.Services.GetRequiredService<IInformationRequestStore>();
        var request = (await requestStore.GetAllInformationRequestsAsync()).Single(x => x.PartnerEmail == partnerEmail);

        Assert.Equal(SecretEncryptionModes.ClientAesGcm, request.ResponseEncryptionMode);
        Assert.StartsWith("SS2$", request.EncryptedPartnerResponse);
        var crypto = _factory.Services.GetRequiredService<IPasswordCryptoService>();
        Assert.Equal(encryptedPayload, crypto.Decrypt(request.EncryptedPartnerResponse, SecretPurpose.ClientResponse));
        Assert.DoesNotContain(plaintextResponse, request.EncryptedPartnerResponse, StringComparison.Ordinal);

        var detailsHtml = await client.GetStringAsync($"/informationrequests/details/{request.Id}");

        Assert.Contains("Decrypt response", detailsHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Extra password required", detailsHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(plaintextResponse, detailsHtml, StringComparison.Ordinal);

        var protectedUpdateAccessResponse = await AccessInformationRequestAsync(client, created.RequestPath, partnerEmail, created.AccessCode);
        var protectedUpdateAccessHtml = await protectedUpdateAccessResponse.Content.ReadAsStringAsync();

        protectedUpdateAccessResponse.EnsureSuccessStatusCode();
        Assert.Contains("Provide the extra password to decrypt request", protectedUpdateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Decrypt request", protectedUpdateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Update submitted information", protectedUpdateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Protect with extra password", protectedUpdateAccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Confirm extra password", protectedUpdateAccessHtml, StringComparison.OrdinalIgnoreCase);
    }
    [Fact]
    public async Task UsersCreate_WithSelectedRole_CreatesLocalUser()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var username = $"local-{Guid.NewGuid():N}";
        var createPage = await client.GetStringAsync("/users/create");
        var antiForgery = ExtractAntiForgeryToken(createPage);

        Assert.Contains("data-generate-password", createPage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("data-password-strength=\"NewPassword\"", createPage, StringComparison.OrdinalIgnoreCase);

        var createRequest = new HttpRequestMessage(HttpMethod.Post, "/users/create")
        {
            Content = new FormUrlEncodedContent(
            [
                new KeyValuePair<string, string>("__RequestVerificationToken", antiForgery),
                new KeyValuePair<string, string>("Username", username),
                new KeyValuePair<string, string>("DisplayName", "Local User"),
                new KeyValuePair<string, string>("Email", $"{username}@example.com"),
                new KeyValuePair<string, string>("SelectedRoles", "User"),
                new KeyValuePair<string, string>("IsTotpRequired", "true"),
                new KeyValuePair<string, string>("NewPassword", "LocalPassword!123"),
                new KeyValuePair<string, string>("ConfirmPassword", "LocalPassword!123")
            ])
        };

        createRequest.Headers.Referrer = new Uri("https://localhost/users/create");
        var createResponse = await client.SendAsync(createRequest);
        var html = await createResponse.Content.ReadAsStringAsync();

        createResponse.EnsureSuccessStatusCode();
        Assert.Contains("User created.", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(username, html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("At least one built-in role must be selected.", html, StringComparison.OrdinalIgnoreCase);

        var localUserService = _factory.Services.GetRequiredService<ILocalUserService>();
        var createdUser = await localUserService.GetByUsernameAsync(username);
        Assert.NotNull(createdUser);
        Assert.True(createdUser.IsTotpRequired);
    }

    [Fact]
    public async Task UsersCreate_WithWeakPassword_ShowsValidationAndDoesNotCreateUser()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var username = $"weak-{Guid.NewGuid():N}";
        var createPage = await client.GetStringAsync("/users/create");
        var antiForgery = ExtractAntiForgeryToken(createPage);

        var createRequest = new HttpRequestMessage(HttpMethod.Post, "/users/create")
        {
            Content = new FormUrlEncodedContent(
            [
                new KeyValuePair<string, string>("__RequestVerificationToken", antiForgery),
                new KeyValuePair<string, string>("Username", username),
                new KeyValuePair<string, string>("DisplayName", "Weak User"),
                new KeyValuePair<string, string>("Email", $"{username}@example.com"),
                new KeyValuePair<string, string>("SelectedRoles", "User"),
                new KeyValuePair<string, string>("NewPassword", "weak"),
                new KeyValuePair<string, string>("ConfirmPassword", "weak")
            ])
        };

        createRequest.Headers.Referrer = new Uri("https://localhost/users/create");
        var createResponse = await client.SendAsync(createRequest);
        var html = await createResponse.Content.ReadAsStringAsync();

        createResponse.EnsureSuccessStatusCode();
        Assert.Contains("Password must be at least 12 characters long.", html, StringComparison.OrdinalIgnoreCase);

        var localUserService = _factory.Services.GetRequiredService<ILocalUserService>();
        var createdUser = await localUserService.GetByUsernameAsync(username);
        Assert.Null(createdUser);
    }

    [Fact]
    public async Task LocalUserCreate_WithWeakPassword_ReturnsAuditSafeFailureDetails()
    {
        var username = $"weak-service-{Guid.NewGuid():N}";
        var localUserService = _factory.Services.GetRequiredService<ILocalUserService>();

        var result = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "Weak Service User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = "weak"
        }, TestAdminAuth.Username);

        Assert.False(result.Succeeded);
        Assert.Equal("Password must be at least 12 characters long.", result.ErrorMessage);
        Assert.Equal("Password policy validation failed.", result.AuditDetails);
    }

    [Fact]
    public async Task UsersResetPassword_WithPostedResetFields_UpdatesPassword()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var username = $"reset-{Guid.NewGuid():N}";
        const string oldPassword = "OldLocalPassword!123";
        const string newPassword = "NewLocalPassword!456";
        var localUserService = _factory.Services.GetRequiredService<ILocalUserService>();
        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "Reset User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = oldPassword
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        var editPage = await client.GetStringAsync($"/users/edit/{createResult.User!.Id}");
        Assert.Contains("name=\"UserId\"", editPage, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("name=\"ResetPassword.UserId\"", editPage, StringComparison.OrdinalIgnoreCase);
        var antiForgery = ExtractAntiForgeryToken(editPage);

        var resetRequest = new HttpRequestMessage(HttpMethod.Post, "/users/resetpassword")
        {
            Content = new FormUrlEncodedContent(
            [
                new KeyValuePair<string, string>("__RequestVerificationToken", antiForgery),
                new KeyValuePair<string, string>("UserId", createResult.User.Id.ToString()),
                new KeyValuePair<string, string>("Username", username),
                new KeyValuePair<string, string>("NewPassword", newPassword),
                new KeyValuePair<string, string>("ConfirmPassword", newPassword)
            ])
        };

        resetRequest.Headers.Referrer = new Uri($"https://localhost/users/edit/{createResult.User.Id}");
        var resetResponse = await client.SendAsync(resetRequest);
        var html = await resetResponse.Content.ReadAsStringAsync();

        resetResponse.EnsureSuccessStatusCode();
        Assert.Contains("Password reset.", html, StringComparison.OrdinalIgnoreCase);

        var oldPasswordAuthentication = await localUserService.AuthenticateAsync(username, oldPassword);
        var newPasswordAuthentication = await localUserService.AuthenticateAsync(username, newPassword);

        Assert.False(oldPasswordAuthentication.Succeeded);
        Assert.True(newPasswordAuthentication.Succeeded, newPasswordAuthentication.ErrorMessage);
    }

    [Fact]
    public async Task LocalUserResetPassword_WithWeakPassword_ReturnsAuditSafeFailureDetails()
    {
        var username = $"weak-reset-{Guid.NewGuid():N}";
        var localUserService = _factory.Services.GetRequiredService<ILocalUserService>();
        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "Weak Reset User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = "InitialPassword!123"
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        var result = await localUserService.ResetPasswordAsync(createResult.User!.Id, "weak", TestAdminAuth.Username);

        Assert.False(result.Succeeded);
        Assert.Equal("Password must be at least 12 characters long.", result.ErrorMessage);
        Assert.Equal("Password policy validation failed.", result.AuditDetails);
    }

    [Fact]
    public async Task Profile_WithWeakNewPassword_ShowsValidationAndKeepsExistingPassword()
    {
        using var client = CreateClient();

        var username = $"profile-{Guid.NewGuid():N}";
        const string currentPassword = "ProfileCurrent!123";
        var localUserService = _factory.Services.GetRequiredService<ILocalUserService>();
        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "Profile User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = currentPassword
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        await LoginLocalUserAndFollowToHtmlAsync(client, username, currentPassword);
        var profilePage = await client.GetStringAsync("/account/profile");
        var antiForgery = ExtractAntiForgeryToken(profilePage);

        Assert.Contains("data-password-strength=\"NewPassword\"", profilePage, StringComparison.OrdinalIgnoreCase);

        var profileResponse = await client.PostAsync("/account/profile", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = antiForgery,
            ["CurrentPassword"] = currentPassword,
            ["NewPassword"] = "weak",
            ["ConfirmPassword"] = "weak"
        }));
        var html = await profileResponse.Content.ReadAsStringAsync();

        profileResponse.EnsureSuccessStatusCode();
        Assert.Contains("Password must be at least 12 characters long.", html, StringComparison.OrdinalIgnoreCase);

        var oldPasswordAuthentication = await localUserService.AuthenticateAsync(username, currentPassword);
        var weakPasswordAuthentication = await localUserService.AuthenticateAsync(username, "weak");

        Assert.True(oldPasswordAuthentication.Succeeded, oldPasswordAuthentication.ErrorMessage);
        Assert.False(weakPasswordAuthentication.Succeeded);
    }

    [Fact]
    public async Task LocalUser_WithRequiredTotp_CompletesAuthenticatorOnboardingBeforeSignIn()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        var localUserService = factory.Services.GetRequiredService<ILocalUserService>();
        var username = $"totp-required-{Guid.NewGuid():N}";
        const string password = "TotpRequired!123";

        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "TOTP Required User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = password,
            IsTotpRequired = true
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        var loginPage = await client.GetStringAsync("/account/login");
        var antiForgery = ExtractAntiForgeryToken(loginPage);
        var loginResponse = await client.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = antiForgery,
            ["Username"] = username,
            ["Password"] = password
        }));
        var setupHtml = await loginResponse.Content.ReadAsStringAsync();

        loginResponse.EnsureSuccessStatusCode();
        Assert.Contains("Authenticator app setup", setupHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("data:image/png;base64,", setupHtml, StringComparison.OrdinalIgnoreCase);

        var manualKey = ExtractTotpManualKey(setupHtml);
        var setupCode = ComputeTotpCode(manualKey);
        var setupAntiForgery = ExtractAntiForgeryToken(setupHtml);

        var setupResponse = await client.PostAsync("/account/totpsetup", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = setupAntiForgery,
            ["Code"] = setupCode
        }));
        var dashboardHtml = await setupResponse.Content.ReadAsStringAsync();

        setupResponse.EnsureSuccessStatusCode();
        Assert.Contains("Secure shares", dashboardHtml, StringComparison.OrdinalIgnoreCase);

        var configuredUser = await localUserService.GetByIdAsync(createResult.User!.Id);
        Assert.NotNull(configuredUser);
        Assert.NotNull(configuredUser.TotpConfirmedAtUtc);
        Assert.False(string.IsNullOrWhiteSpace(configuredUser.TotpSecretEncrypted));
        Assert.NotEqual(manualKey, configuredUser.TotpSecretEncrypted);
    }

    [Fact]
    public async Task TotpSetup_AfterConfirmation_ShowsReplacementSetupWithoutRevealingCurrentSecret()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        var localUserService = factory.Services.GetRequiredService<ILocalUserService>();
        var passwordCryptoService = factory.Services.GetRequiredService<IPasswordCryptoService>();
        var username = $"totp-change-{Guid.NewGuid():N}";
        const string password = "TotpChange!123";

        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "TOTP Change User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = password,
            IsTotpRequired = true
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        var initialSetupHtml = await LoginLocalUserAndFollowToHtmlAsync(client, username, password);
        var originalManualKey = ExtractTotpManualKey(initialSetupHtml);
        var initialSetupResponse = await client.PostAsync("/account/totpsetup", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(initialSetupHtml),
            ["Code"] = ComputeTotpCode(originalManualKey)
        }));

        initialSetupResponse.EnsureSuccessStatusCode();

        var replacementHtml = await client.GetStringAsync("/account/totpsetup");
        var replacementManualKey = ExtractTotpManualKey(replacementHtml);

        Assert.Contains("Change authenticator app", replacementHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(originalManualKey, replacementHtml, StringComparison.Ordinal);
        Assert.NotEqual(originalManualKey, replacementManualKey);

        var userWithPendingReplacement = await localUserService.GetByIdAsync(createResult.User!.Id);
        Assert.NotNull(userWithPendingReplacement);
        Assert.Equal(originalManualKey, passwordCryptoService.Decrypt(userWithPendingReplacement.TotpSecretEncrypted, SecretPurpose.Totp));
        Assert.Equal(replacementManualKey, passwordCryptoService.Decrypt(userWithPendingReplacement.PendingTotpSecretEncrypted, SecretPurpose.Totp));

        var replacementResponse = await client.PostAsync("/account/totpsetup", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(replacementHtml),
            ["Code"] = ComputeTotpCode(replacementManualKey)
        }));
        var replacementResponseHtml = await replacementResponse.Content.ReadAsStringAsync();

        replacementResponse.EnsureSuccessStatusCode();
        Assert.Contains("Authenticator app setup changed.", replacementResponseHtml, StringComparison.OrdinalIgnoreCase);

        var reloadedUser = await localUserService.GetByIdAsync(createResult.User.Id);
        Assert.NotNull(reloadedUser);
        Assert.Equal(replacementManualKey, passwordCryptoService.Decrypt(reloadedUser.TotpSecretEncrypted, SecretPurpose.Totp));
        Assert.Equal(string.Empty, reloadedUser.PendingTotpSecretEncrypted);
        Assert.NotEqual(originalManualKey, passwordCryptoService.Decrypt(reloadedUser.TotpSecretEncrypted, SecretPurpose.Totp));
    }

    [Fact]
    public async Task PlatformInitialization_EncryptsLegacyPlaintextTotpSecretsAtRest()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        var dbContextFactory = factory.Services.GetRequiredService<ISekuraShareDbContextFactory>();
        var localUserService = factory.Services.GetRequiredService<ILocalUserService>();
        var passwordCryptoService = factory.Services.GetRequiredService<IPasswordCryptoService>();
        var totpService = factory.Services.GetRequiredService<ITotpService>();
        var userId = Guid.NewGuid();
        var username = $"totp-legacy-{Guid.NewGuid():N}";
        var confirmedSecret = totpService.GenerateSecretKey();
        var pendingSecret = totpService.GenerateSecretKey();
        var now = DateTime.UtcNow;

        await using (var dbContext = await dbContextFactory.CreateDbContextAsync())
        {
            dbContext.LocalUsers.Add(new LocalUser
            {
                Id = userId,
                Username = username,
                DisplayName = "Legacy TOTP User",
                Email = $"{username}@example.com",
                PasswordHash = AdminPasswordHash.Create("TotpLegacy!123"),
                Roles = "User",
                IsDisabled = false,
                IsSeededAdmin = false,
                IsTotpRequired = true,
                TotpSecretEncrypted = confirmedSecret,
                TotpConfirmedAtUtc = now,
                PendingTotpSecretEncrypted = pendingSecret,
                PendingTotpCreatedAtUtc = now,
                CreatedAtUtc = now,
                UpdatedAtUtc = now,
                LastPasswordResetAtUtc = now
            });

            await dbContext.SaveChangesAsync();
        }

        await factory.Services.GetRequiredService<IPlatformInitializationService>().InitializeAsync();

        LocalUser? reloaded;
        await using (var dbContext = await dbContextFactory.CreateDbContextAsync())
        {
            reloaded = await dbContext.LocalUsers.FindAsync([userId]);
        }

        Assert.NotNull(reloaded);
        Assert.StartsWith("SS2$", reloaded.TotpSecretEncrypted);
        Assert.StartsWith("SS2$", reloaded.PendingTotpSecretEncrypted);
        Assert.NotEqual(pendingSecret, reloaded.PendingTotpSecretEncrypted);
        Assert.Equal(confirmedSecret, passwordCryptoService.Decrypt(reloaded.TotpSecretEncrypted, SecretPurpose.Totp));
        Assert.Equal(pendingSecret, passwordCryptoService.Decrypt(reloaded.PendingTotpSecretEncrypted, SecretPurpose.Totp));

        var verifyResult = await localUserService.VerifyTotpAsync(userId, ComputeTotpCode(confirmedSecret), reloaded.SecurityStamp);
        Assert.True(verifyResult.Succeeded, verifyResult.ErrorMessage);
    }

    [Fact]
    public async Task TotpSetup_DuringPendingLogin_WithConfirmedTotp_RedirectsToVerification()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        var localUserService = factory.Services.GetRequiredService<ILocalUserService>();
        var username = $"totp-pending-{Guid.NewGuid():N}";
        const string password = "TotpPending!123";

        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "TOTP Pending User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = password,
            IsTotpRequired = true
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        var setupResult = await localUserService.EnsureTotpSetupAsync(createResult.User!.Id, TestAdminAuth.Username);
        Assert.True(setupResult.Succeeded, setupResult.ErrorMessage);
        Assert.NotNull(setupResult.Setup);

        var confirmResult = await localUserService.ConfirmTotpAsync(createResult.User.Id, ComputeTotpCode(setupResult.Setup.SecretKey), createResult.User.SecurityStamp);
        Assert.True(confirmResult.Succeeded, confirmResult.ErrorMessage);

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = false
        });

        var loginPage = await client.GetStringAsync("/account/login");
        var loginResponse = await client.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(loginPage),
            ["Username"] = username,
            ["Password"] = password
        }));

        Assert.Equal(HttpStatusCode.Redirect, loginResponse.StatusCode);
        Assert.Contains("/Account/Totp", loginResponse.Headers.Location?.OriginalString ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        var setupAttempt = await client.GetAsync("/account/totpsetup");

        Assert.Equal(HttpStatusCode.Redirect, setupAttempt.StatusCode);
        Assert.Contains("/Account/Totp", setupAttempt.Headers.Location?.OriginalString ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UsersRemoveTotp_ClearsLocalUserAuthenticatorSetup()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        var localUserService = factory.Services.GetRequiredService<ILocalUserService>();
        var username = $"totp-reset-{Guid.NewGuid():N}";

        var createResult = await localUserService.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username,
            DisplayName = "TOTP Reset User",
            Email = $"{username}@example.com",
            Roles = ["User"],
            Password = "TotpReset!123",
            IsTotpRequired = true
        }, TestAdminAuth.Username);

        Assert.True(createResult.Succeeded, createResult.ErrorMessage);

        var setupResult = await localUserService.EnsureTotpSetupAsync(createResult.User!.Id, TestAdminAuth.Username);
        Assert.True(setupResult.Succeeded, setupResult.ErrorMessage);
        Assert.NotNull(setupResult.Setup);

        var confirmResult = await localUserService.ConfirmTotpAsync(createResult.User.Id, ComputeTotpCode(setupResult.Setup.SecretKey), createResult.User.SecurityStamp);
        Assert.True(confirmResult.Succeeded, confirmResult.ErrorMessage);

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var editPage = await client.GetStringAsync($"/users/edit/{createResult.User.Id}");
        Assert.Contains("Authenticator app", editPage, StringComparison.OrdinalIgnoreCase);
        var antiForgery = ExtractAntiForgeryToken(editPage);

        var resetResponse = await client.PostAsync($"/users/removetotp/{createResult.User.Id}", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = antiForgery
        }));
        var resetHtml = await resetResponse.Content.ReadAsStringAsync();

        resetResponse.EnsureSuccessStatusCode();
        Assert.Contains("Authenticator app setup reset.", resetHtml, StringComparison.OrdinalIgnoreCase);

        var reloaded = await localUserService.GetByIdAsync(createResult.User.Id);
        Assert.NotNull(reloaded);
        Assert.Equal(string.Empty, reloaded.TotpSecretEncrypted);
        Assert.Null(reloaded.TotpConfirmedAtUtc);
        Assert.Null(reloaded.LastTotpTimeStepMatched);
        Assert.Equal(string.Empty, reloaded.PendingTotpSecretEncrypted);
        Assert.Null(reloaded.PendingTotpCreatedAtUtc);
        Assert.True(reloaded.IsTotpRequired);
    }

    [Fact]
    public async Task Get_Health_ReturnsSuccess()
    {
        using var client = CreateClient();

        var response = await client.GetAsync("/health");

        response.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task AdminDashboard_CurrentShares_RendersScalableMetadataList()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        const string sharedUsername = "dashboard.user";
        await CreateShareAsync(client, recipientEmail, sharedUsername, "DashboardPassword!123");

        var dashboardHtml = await client.GetStringAsync("/admin");

        Assert.Contains("share-list", dashboardHtml, StringComparison.Ordinal);
        Assert.Contains("CREATED ON", dashboardHtml, StringComparison.Ordinal);
        Assert.Contains("EXPIRES ON", dashboardHtml, StringComparison.Ordinal);
        Assert.Contains("Created by", dashboardHtml, StringComparison.Ordinal);
        Assert.Contains("ACCESS MODE", dashboardHtml, StringComparison.Ordinal);
        Assert.Contains(recipientEmail, dashboardHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(sharedUsername, dashboardHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("share-card-grid", dashboardHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("Created (", dashboardHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Expires (", dashboardHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch("data-label=\"CREATED ON\"[\\s\\S]*?share-list__value\">[^<]*UTC", dashboardHtml);
        Assert.DoesNotMatch("data-label=\"EXPIRES ON\"[\\s\\S]*?share-list__value\">[^<]*UTC", dashboardHtml);
    }

    [Fact]
    public async Task AdminCanCreateShare_ExternalUserCanAccessWithEmailAndCode()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        const string sharedUsername = "external.user";
        const string sharedPassword = "S3cur3Password!";

        var created = await CreateShareAsync(client, recipientEmail, sharedUsername, sharedPassword);
        var accessResponse = await AccessShareAsync(client, created.SharePath, recipientEmail, created.AccessCode);
        var accessHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();
        Assert.Contains("Shared Credentials", accessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(sharedUsername, accessHtml, StringComparison.Ordinal);
        Assert.Contains(sharedPassword, accessHtml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ShareAccess_FailedAttemptsPauseOnlyThatShare_UsingConfiguredSettings()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var settingsPage = await client.GetStringAsync("/configuration/settings");
        Assert.Contains("ShareAccessFailedAttemptLimit", settingsPage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ShareAccessPauseMinutes", settingsPage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Save time display", settingsPage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Save share access pause", settingsPage, StringComparison.OrdinalIgnoreCase);
        var settingsAntiForgery = ExtractAntiForgeryToken(settingsPage);

        var settingsResponse = await client.PostAsync("/configuration/saveshareaccesspause", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = settingsAntiForgery,
            ["ShareAccessPause.ShareAccessFailedAttemptLimit"] = "2",
            ["ShareAccessPause.ShareAccessPauseMinutes"] = "5"
        }));
        var settingsHtml = await settingsResponse.Content.ReadAsStringAsync();

        settingsResponse.EnsureSuccessStatusCode();
        Assert.Contains("Share access pause settings saved.", settingsHtml, StringComparison.OrdinalIgnoreCase);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        var created = await CreateShareAsync(client, recipientEmail, "locked.share", "LockedSekuraShare!123");
        var wrongCode = string.Equals(created.AccessCode, "AAAAAAAAAA", StringComparison.Ordinal) ? "BBBBBBBBBB" : "AAAAAAAAAA";

        var firstFailure = await AccessShareAsync(client, created.SharePath, recipientEmail, wrongCode);
        var firstFailureHtml = await firstFailure.Content.ReadAsStringAsync();
        firstFailure.EnsureSuccessStatusCode();
        Assert.Contains("Invalid link or access details.", firstFailureHtml, StringComparison.OrdinalIgnoreCase);

        var secondFailure = await AccessShareAsync(client, created.SharePath, recipientEmail, wrongCode);
        var secondFailureHtml = await secondFailure.Content.ReadAsStringAsync();
        secondFailure.EnsureSuccessStatusCode();
        Assert.Contains("Too many failed attempts for this share.", secondFailureHtml, StringComparison.OrdinalIgnoreCase);

        var blockedSuccess = await AccessShareAsync(client, created.SharePath, recipientEmail, created.AccessCode);
        var blockedSuccessHtml = await blockedSuccess.Content.ReadAsStringAsync();
        blockedSuccess.EnsureSuccessStatusCode();
        Assert.Contains("Too many failed attempts for this share.", blockedSuccessHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("LockedSekuraShare!123", blockedSuccessHtml, StringComparison.Ordinal);

        var shareStore = factory.Services.GetRequiredService<IShareStore>();
        var lockedShare = await shareStore.GetShareByTokenAsync(ExtractShareTokenFromPath(created.SharePath));
        Assert.NotNull(lockedShare);
        Assert.Equal(2, lockedShare.FailedAccessAttempts);
        Assert.NotNull(lockedShare.AccessPausedUntilUtc);
    }

    [Fact]
    public async Task AdminCanCreateShare_WithMultilineYamlJsonAndSpecialText_PreservesExactValue()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        const string sharedUsername = "external.user";
        var prefix = "plain text line 1\nline 2 with symbols !@#$%^&*()[]{}<>\\\"'\n---\nkey: value\nlist:\n  - one\n  - two\n{\"json\":true,\"count\":2}\n";
        var secret = prefix + new string('x', 10000 - prefix.Length);

        var created = await CreateShareAsync(client, recipientEmail, sharedUsername, secret);
        var accessResponse = await AccessShareAsync(client, created.SharePath, recipientEmail, created.AccessCode);
        var accessHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();

        var textareaMatch = Regex.Match(
            accessHtml,
            "<textarea[^>]*readonly[^>]*>(?<secret>.*?)</textarea>",
            RegexOptions.Singleline | RegexOptions.IgnoreCase);

        Assert.True(textareaMatch.Success, "Readonly secret textarea was not found.");

        var decodedSecret = WebUtility.HtmlDecode(textareaMatch.Groups["secret"].Value);
        Assert.Equal(secret, decodedSecret);
    }

    [Fact]
    public async Task ExternalUserCanDeleteRetrievedPassword_AfterViewingCredential()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        const string sharedUsername = "external.user";
        const string sharedPassword = "S3cur3Password!";

        var created = await CreateShareAsync(client, recipientEmail, sharedUsername, sharedPassword);
        var accessResponse = await AccessShareAsync(client, created.SharePath, recipientEmail, created.AccessCode);
        var credentialHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();

        var antiForgery = ExtractAntiForgeryToken(credentialHtml);
        var shareId = ExtractShareIdFromCredentialPage(credentialHtml);

        var deleteRequest = new HttpRequestMessage(HttpMethod.Post, "/share/deleteafterretrieve")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["ShareId"] = shareId,
                ["RecipientEmail"] = recipientEmail
            })
        };

        deleteRequest.Headers.Referrer = new Uri($"https://localhost{created.SharePath}");
        var deleteResponse = await client.SendAsync(deleteRequest);
        var deleteHtml = await deleteResponse.Content.ReadAsStringAsync();

        deleteResponse.EnsureSuccessStatusCode();
        Assert.Contains("Password Deleted", deleteHtml, StringComparison.OrdinalIgnoreCase);

        var secondAccess = await AccessShareAsync(client, created.SharePath, recipientEmail, created.AccessCode);
        var secondAccessHtml = await secondAccess.Content.ReadAsStringAsync();

        secondAccess.EnsureSuccessStatusCode();
        Assert.Contains("Invalid link or access details.", secondAccessHtml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AdminLoginFailure_IsAudited()
    {
        using var client = CreateClient();

        var loginPage = await client.GetStringAsync("/account/login");
        var antiForgery = ExtractAntiForgeryToken(loginPage);

        var loginRequest = new HttpRequestMessage(HttpMethod.Post, "/account/login")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = "wrong-password"
            })
        };

        loginRequest.Headers.Referrer = new Uri("https://localhost/account/login");
        var response = await client.SendAsync(loginRequest);
        var html = await response.Content.ReadAsStringAsync();

        response.EnsureSuccessStatusCode();
        Assert.Contains("Invalid login attempt.", html, StringComparison.OrdinalIgnoreCase);

        await LoginAsAdminAsync(client);
        var auditHtml = await client.GetStringAsync("/admin/audit");
        Assert.Contains("admin.login", auditHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Invalid login attempt.", auditHtml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuditLogs_CanBeFilteredByDateRange()
    {
        await using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>());
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        var auditStore = factory.Services.GetRequiredService<InMemoryAuditStore>();
        await auditStore.AddAuditAsync(new AuditLog
        {
            TimestampUtc = DateTime.UtcNow.AddMonths(-7),
            ActorType = "admin",
            ActorIdentifier = "old-admin",
            Operation = "share.create",
            Success = true,
            Details = "Too old"
        });
        await auditStore.AddAuditAsync(new AuditLog
        {
            TimestampUtc = DateTime.UtcNow.AddDays(-3),
            ActorType = "admin",
            ActorIdentifier = "recent-admin",
            Operation = "share.revoke",
            Success = true,
            Details = "Recent enough"
        });

        await LoginAsAdminAsync(client);

        var filteredHtml = await client.GetStringAsync("/admin/audit?range=last-6-months");

        Assert.Contains("recent-admin", filteredHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("old-admin", filteredHtml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuditLogs_CanBeExportedAsJson()
    {
        await using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>());
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        var auditStore = factory.Services.GetRequiredService<InMemoryAuditStore>();
        await auditStore.AddAuditAsync(new AuditLog
        {
            TimestampUtc = DateTime.UtcNow,
            ActorType = "admin",
            ActorIdentifier = "export-admin",
            Operation = "share.create",
            Success = true,
            Details = "Export me"
        });

        await LoginAsAdminAsync(client);

        var response = await client.GetAsync("/admin/exportauditjson?search=export-admin&range=all");
        var json = await response.Content.ReadAsStringAsync();

        response.EnsureSuccessStatusCode();
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("export-admin", json, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"TimeZone\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpdateMailConfigurationAsync_SmtpPassword_StoresAuthenticatedEnvelope()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        var settings = factory.Services.GetRequiredService<ISystemConfigurationService>();
        var password = new string('å', 256);
        await settings.UpdateMailConfigurationAsync(new MailConfigurationUpdateRequest { SmtpPassword = password }, "test");
        Assert.Equal(password, (await settings.GetConfigurationAsync()).SmtpPassword);

        var contexts = factory.Services.GetRequiredService<ISekuraShareDbContextFactory>();
        await using var db = await contexts.CreateDbContextAsync();
        var row = await db.SystemConfigurations.SingleAsync();
        Assert.StartsWith("SS2$", row.SmtpPassword);

        row.SmtpPassword = "SS2$AAAA";
        await db.SaveChangesAsync();
        await Assert.ThrowsAsync<System.Security.Cryptography.CryptographicException>(() => settings.GetConfigurationAsync());
        await db.Entry(row).ReloadAsync();
        Assert.Equal("SS2$AAAA", row.SmtpPassword);
    }

    [Fact]
    public async Task SqliteProvider_InitializesSchema_AndPersistsInformationRequests()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var partnerEmail = $"sqlite-request-{Guid.NewGuid():N}@example.com";
        const string instructions = "Return the supplier onboarding details.";
        const string partnerResponse = "Supplier ID SUP-987 with primary contact procurement@example.com.";

        var created = await CreateInformationRequestAsync(client, partnerEmail, instructions);
        var accessResponse = await AccessInformationRequestAsync(client, created.RequestPath, partnerEmail, created.AccessCode);
        var responseHtml = await accessResponse.Content.ReadAsStringAsync();
        var updateResponse = await UpdateInformationRequestAsync(client, responseHtml, partnerEmail, created.AccessCode, partnerResponse);

        updateResponse.EnsureSuccessStatusCode();

        var requestStore = factory.Services.GetRequiredService<IInformationRequestStore>();
        var request = (await requestStore.GetAllInformationRequestsAsync()).Single(x => x.PartnerEmail == partnerEmail);
        var crypto = factory.Services.GetRequiredService<IPasswordCryptoService>();

        Assert.Equal(SecretEncryptionModes.ServerManaged, request.ResponseEncryptionMode);
        Assert.StartsWith("SS2$", request.EncryptedPartnerResponse);
        Assert.Equal(partnerResponse, crypto.Decrypt(request.EncryptedPartnerResponse, SecretPurpose.Response));

        var auditHtml = await client.GetStringAsync("/admin/audit");
        Assert.Contains("information-request.create", auditHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("information-request.response.update", auditHtml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SqliteProvider_InitializesSchema_AndPersistsSharesAndAuditLogs()
    {
        await using var factory = new SqliteTestWebApplicationFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });

        await LoginAsAdminAsync(client);

        var recipientEmail = $"recipient-{Guid.NewGuid():N}@example.com";
        const string sharedUsername = "sqlite.user";
        const string sharedPassword = "SqlitePassword!123";

        var created = await CreateShareAsync(client, recipientEmail, sharedUsername, sharedPassword);
        var accessResponse = await AccessShareAsync(client, created.SharePath, recipientEmail, created.AccessCode);
        var accessHtml = await accessResponse.Content.ReadAsStringAsync();

        accessResponse.EnsureSuccessStatusCode();
        Assert.Contains("Shared Credentials", accessHtml, StringComparison.OrdinalIgnoreCase);

        var auditHtml = await client.GetStringAsync("/admin/audit");
        Assert.Contains("share.create", auditHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("share.access", auditHtml, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("disable")]
    [InlineData("roles")]
    [InlineData("password")]
    [InlineData("pending")]
    public async Task LocalCookie_AccountSecurityChanges_RequiresFreshLogin(string change)
    {
        var users = _factory.Services.GetRequiredService<ILocalUserService>();
        var account = new LocalUserUpsertRequest
        {
            Username = $"session-{Guid.NewGuid():N}",
            Password = "LocalSession!456",
            Roles = ["User"],
            IsTotpRequired = change == "pending"
        };
        var created = await users.CreateAsync(account, TestAdminAuth.Username);
        Assert.True(created.Succeeded, created.ErrorMessage);
        using var first = CreateClient();
        using var second = CreateClient();
        var path = account.IsTotpRequired ? "/account/totpsetup" : "/account/profile";
        foreach (var client in new[] { first, second })
        {
            await LoginLocalUserAndFollowToHtmlAsync(client, account.Username, account.Password);
            var active = await client.GetAsync(path);
            Assert.Equal(path, active.RequestMessage!.RequestUri!.AbsolutePath, ignoreCase: true);
        }

        if (change == "disable" || change == "roles")
        {
            account.IsDisabled = change == "disable";
            account.Roles = change == "roles" ? ["Admin", "User"] : ["User"];
            Assert.True((await users.UpdateAsync(created.User!.Id, account, TestAdminAuth.Username)).Succeeded);
        }
        else
        {
            Assert.True((await users.ResetPasswordAsync(created.User!.Id, "Replacement!456", TestAdminAuth.Username)).Succeeded);
        }

        foreach (var client in new[] { first, second })
        {
            var revoked = await client.GetAsync(path);
            Assert.Equal("/account/login", revoked.RequestMessage!.RequestUri!.AbsolutePath, ignoreCase: true);
        }
    }

    [Fact]
    public async Task LoginThrottle_ConcurrentReplicas_ReserveOnlyConfiguredAttempts()
    {
        var first = _factory.Services.GetRequiredService<ILoginThrottleService>();
        var second = ActivatorUtilities.CreateInstance<LoginThrottleService>(_factory.Services);
        var limit = _factory.Services.GetRequiredService<IOptions<LoginThrottleOptions>>().Value.FailedAttemptLimit;
        var username = Guid.NewGuid().ToString("N");
        var attempts = await Task.WhenAll(Enumerable.Range(0, limit + 3).Select(i => Task.Run(() =>
            i % 2 == 0 ? first.ReserveAsync(username) : second.ReserveAsync(" " + username.ToUpperInvariant() + " "))));
        Assert.Equal(limit, attempts.Count(x => x.Allowed));
        Assert.NotNull(await second.GetPauseExpiryUtcAsync(username));
        await first.CompleteAsync(attempts.First(x => x.Allowed && x.PausedUntilUtc == null));
        Assert.False((await second.ReserveAsync(username)).Allowed);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Totp_FailedAttemptsAcrossNewPasswordLogins_PauseAccount(bool enrolling)
    {
        var users = _factory.Services.GetRequiredService<ILocalUserService>();
        var username = $"factor-{Guid.NewGuid():N}";
        const string password = "LocalSession!456";
        var created = await users.CreateAsync(new LocalUserUpsertRequest
        {
            Username = username, Password = password, Roles = ["User"], IsTotpRequired = true
        }, TestAdminAuth.Username);
        Assert.True(created.Succeeded, created.ErrorMessage);
        var setup = await users.EnsureTotpSetupAsync(created.User!.Id, username);
        var secret = setup.Setup!.SecretKey;
        if (!enrolling)
        {
            Assert.True((await users.ConfirmTotpAsync(created.User.Id, ComputeTotpCode(secret), created.User.SecurityStamp)).Succeeded);
        }

        var totp = new Totp(Base32Encoding.ToBytes(secret));
        var codes = Enumerable.Range(-2, 6).Select(i => totp.ComputeTotp(DateTime.UtcNow.AddSeconds(i * 30))).ToArray();
        var invalid = Enumerable.Range(0, 10).Select(i => i.ToString("D6")).First(x => !codes.Contains(x));
        var limit = _factory.Services.GetRequiredService<IOptions<LoginThrottleOptions>>().Value.FailedAttemptLimit;
        var path = enrolling ? "/account/totpsetup" : "/account/totp";
        for (var i = 0; i < limit; i++)
        {
            using var client = CreateClient();
            var page = await LoginLocalUserAndFollowToHtmlAsync(client, username, password);
            var response = await client.PostAsync(path, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = ExtractAntiForgeryToken(page),
                ["Code"] = invalid
            }));
            response.EnsureSuccessStatusCode();
            if (i == limit - 1)
            {
                Assert.Contains("Too many failed sign-in attempts", await response.Content.ReadAsStringAsync());
            }
        }

        using var retry = CreateClient();
        Assert.Contains("Too many failed sign-in attempts", await LoginLocalUserAndFollowToHtmlAsync(retry, username, password));
    }

    [Fact]
    public async Task ShareAccess_ConcurrentValidRetrievals_ReleasesOneCopyAndErasesSecret()
    {
        using var sender = CreateClient();
        await LoginAsAdminAsync(sender);
        const string email = "once@example.com";
        var secret = Guid.NewGuid().ToString("N");
        var created = await CreateShareAsync(sender, email, "once", secret);
        async Task<string> RetrieveAsync()
        {
            using var recipient = CreateClient();
            var response = await AccessShareAsync(recipient, created.SharePath, email, created.AccessCode);
            response.EnsureSuccessStatusCode();
            Assert.True(response.Headers.CacheControl?.NoStore);
            return await response.Content.ReadAsStringAsync();
        }

        var pages = await Task.WhenAll(RetrieveAsync(), RetrieveAsync());
        Assert.Single(pages, page => page.Contains(secret, StringComparison.Ordinal));
        Assert.DoesNotContain(secret, await RetrieveAsync());
        var store = _factory.Services.GetRequiredService<IShareStore>();
        var share = await store.GetShareByTokenAsync(ExtractShareTokenFromPath(created.SharePath));
        Assert.NotNull(share!.LastAccessedAtUtc);
        Assert.Empty(share.AccessCodeHash);
        Assert.Empty(share.EncryptedPassword);
    }

    [Fact]
    public async Task Stores_ConcurrentFailuresAndStaleWrites_PreserveCountersAndDeletions()
    {
        var shares = _factory.Services.GetRequiredService<IShareStore>();
        var requests = _factory.Services.GetRequiredService<IInformationRequestStore>();
        var now = DateTime.UtcNow;
        var share = new SecureShare { Id = Guid.NewGuid(), AccessToken = Guid.NewGuid().ToString("N"), ExpiresAtUtc = now.AddHours(1) };
        var request = new InformationRequest { Id = Guid.NewGuid(), AccessToken = Guid.NewGuid().ToString("N"), ExpiresAtUtc = now.AddHours(1) };
        await shares.CreateShareAsync(share);
        await requests.CreateInformationRequestAsync(request);
        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
        {
            await shares.RecordFailureAsync(share.Id, 4, now, now.AddMinutes(5));
            await requests.RecordFailureAsync(request.Id, 4, now, now.AddMinutes(5));
        })));
        Assert.Equal(4, (await shares.GetShareByIdAsync(share.Id))!.FailedAccessAttempts);
        Assert.Equal(4, (await requests.GetInformationRequestByIdAsync(request.Id))!.FailedAccessAttempts);
        Assert.False(await shares.TryConsumeAsync(share, now));
        Assert.False(await requests.TryAuthorizeAsync(request, now));
        await shares.RecordFailureAsync(share.Id, 4, now.AddMinutes(6), now.AddMinutes(11));
        Assert.Equal(1, (await shares.GetShareByIdAsync(share.Id))!.FailedAccessAttempts);
        await shares.DeleteShareAsync(share.Id);
        await requests.DeleteInformationRequestAsync(request.Id);
        Assert.False(await shares.TryConsumeAsync(share, now));
        Assert.False(await requests.TrySubmitAsync(request, Guid.Empty, now));
        Assert.False(await requests.TryExtendAsync(request.Id, request.ExpiresAtUtc, now.AddHours(2)));
        Assert.Null(await shares.GetShareByIdAsync(share.Id));
        Assert.Null(await requests.GetInformationRequestByIdAsync(request.Id));
    }

    [Theory]
    [InlineData("/admin/create", "secretText")]
    [InlineData("/admin/create", "instructionsText")]
    [InlineData("/informationrequests/create", "instructionsText")]
    public async Task CreateForm_CustomTextareaIds_LinkLabelsAndCounters(string path, string id)
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);
        var page = await client.GetStringAsync(path);
        Assert.Matches($"""<label [^>]*for="{id}"[^>]*>""", page);
        Assert.Contains($"aria-describedby=\"{id}Counter {id}Warning\"", page);
        Assert.Contains("<fieldset>", page);
    }

    private HttpClient CreateClient()
    {
        return _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = true
        });
    }

    private static async Task LoginAsAdminAsync(HttpClient client)
    {
        var loginPage = await client.GetStringAsync("/account/login");
        var antiForgery = ExtractAntiForgeryToken(loginPage);

        var loginRequest = new HttpRequestMessage(HttpMethod.Post, "/account/login")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Username"] = TestAdminAuth.Username,
                ["Password"] = TestAdminAuth.Password
            })
        };

        loginRequest.Headers.Referrer = new Uri("https://localhost/account/login");
        var loginResponse = await client.SendAsync(loginRequest);

        Assert.Equal(HttpStatusCode.OK, loginResponse.StatusCode);
    }

    private static async Task<string> LoginLocalUserAndFollowToHtmlAsync(HttpClient client, string username, string password)
    {
        var loginPage = await client.GetStringAsync("/account/login");
        var loginResponse = await client.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(loginPage),
            ["Username"] = username,
            ["Password"] = password
        }));

        loginResponse.EnsureSuccessStatusCode();
        return await loginResponse.Content.ReadAsStringAsync();
    }

    private static async Task<(string SharePath, string AccessCode)> CreateShareAsync(
        HttpClient client,
        string recipientEmail,
        string sharedUsername,
        string sharedPassword,
        string pathBase = "")
    {
        var createPath = CombineAppPath(pathBase, "/admin/create");
        var createPage = await client.GetStringAsync(createPath);
        var antiForgery = ExtractAntiForgeryToken(createPage);

        var createRequest = new HttpRequestMessage(HttpMethod.Post, createPath)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["RecipientEmail"] = recipientEmail,
                ["SharedUsername"] = sharedUsername,
                ["Password"] = sharedPassword,
                ["ExpiryHours"] = "4"
            })
        };

        createRequest.Headers.Referrer = new Uri($"https://localhost{createPath}");
        var createResponse = await client.SendAsync(createRequest);
        var createHtml = await createResponse.Content.ReadAsStringAsync();

        createResponse.EnsureSuccessStatusCode();
        return (ExtractSharePath(createHtml), ExtractAccessCode(createHtml));
    }

    private static async Task<(string RequestPath, string AccessCode)> CreateInformationRequestAsync(
        HttpClient client,
        string partnerEmail,
        string requestInstructions,
        string pathBase = "")
    {
        var createPath = CombineAppPath(pathBase, "/informationrequests/create");
        var createPage = await client.GetStringAsync(createPath);
        var antiForgery = ExtractAntiForgeryToken(createPage);

        var createRequest = new HttpRequestMessage(HttpMethod.Post, createPath)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["PartnerEmail"] = partnerEmail,
                ["RequestInstructions"] = requestInstructions,
                ["ExpiryHours"] = "4"
            })
        };

        createRequest.Headers.Referrer = new Uri($"https://localhost{createPath}");
        var createResponse = await client.SendAsync(createRequest);
        var createHtml = await createResponse.Content.ReadAsStringAsync();

        createResponse.EnsureSuccessStatusCode();
        return (ExtractInformationRequestPath(createHtml), ExtractInformationRequestAccessCode(createHtml));
    }

    private static async Task<HttpResponseMessage> AccessInformationRequestAsync(HttpClient client, string requestPath, string email, string code)
    {
        var accessPage = await client.GetStringAsync(requestPath);
        var antiForgery = ExtractAntiForgeryToken(accessPage);
        var token = ExtractTokenFromAccessPage(accessPage);

        var request = new HttpRequestMessage(HttpMethod.Post, "/informationrequest/access")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Email"] = email,
                ["Code"] = code,
                ["Token"] = token
            })
        };

        request.Headers.Referrer = new Uri($"https://localhost{requestPath}");
        return await client.SendAsync(request);
    }

    private static async Task<HttpResponseMessage> UpdateInformationRequestAsync(
        HttpClient client,
        string responseHtml,
        string email,
        string code,
        string partnerResponse,
        bool useClientEncryption = false,
        string? encryptedPayload = null)
    {
        var antiForgery = ExtractAntiForgeryToken(responseHtml);
        var token = ExtractTokenFromAccessPage(responseHtml);
        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = antiForgery,
            ["Token"] = token,
            ["Email"] = email,
            ["Code"] = code,
            ["ResponseVersion"] = Regex.Match(responseHtml, """name="ResponseVersion"[^>]*value="([^"]+)""").Groups[1].Value,
            ["PartnerResponse"] = partnerResponse,
            ["UseClientEncryption"] = useClientEncryption ? "true" : "false",
            ["ClientEncryptedPartnerResponsePayload"] = encryptedPayload ?? string.Empty
        };

        var request = new HttpRequestMessage(HttpMethod.Post, "/informationrequest/update")
        {
            Content = new FormUrlEncodedContent(fields)
        };

        request.Headers.Referrer = new Uri("https://localhost/informationrequest/response");
        return await client.SendAsync(request);
    }
    private static async Task<HttpResponseMessage> AccessShareAsync(HttpClient client, string sharePath, string email, string code)
    {
        var accessPage = await client.GetStringAsync(sharePath);
        var antiForgery = ExtractAntiForgeryToken(accessPage);
        var token = ExtractTokenFromAccessPage(accessPage);

        var request = new HttpRequestMessage(HttpMethod.Post, "/share/access")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = antiForgery,
                ["Email"] = email,
                ["Code"] = code,
                ["Token"] = token
            })
        };

        request.Headers.Referrer = new Uri($"https://localhost{sharePath}");
        return await client.SendAsync(request);
    }

    private static string ExtractAntiForgeryToken(string html)
    {
        var match = Regex.Match(html, "name=\"__RequestVerificationToken\"\\s+type=\"hidden\"\\s+value=\"(?<value>[^\"]+)\"");
        if (!match.Success)
        {
            throw new InvalidOperationException("Anti-forgery token not found in HTML.");
        }

        return WebUtility.HtmlDecode(match.Groups["value"].Value);
    }

    private static string CreateValidClientEncryptedPayload()
    {
        return JsonSerializer.Serialize(new
        {
            version = ClientEncryptedSecretPayload.Version,
            algorithm = ClientEncryptedSecretPayload.AlgorithmName,
            kdf = ClientEncryptedSecretPayload.KdfName,
            iterations = ClientEncryptedSecretPayload.KdfIterations,
            salt = CreateBase64Bytes(16, 1),
            nonce = CreateBase64Bytes(12, 2),
            ciphertext = CreateBase64Bytes(32, 3)
        });
    }

    private static string CreateBase64Bytes(int length, byte value)
    {
        return Convert.ToBase64String(Enumerable.Repeat(value, length).ToArray());
    }

    private static string ExtractInformationRequestPath(string html)
    {
        var match = Regex.Match(html, "https?://[^/\"<>]+(?<path>/(?:[^\"<>/]+/)*r/[a-z0-9]+)");
        if (!match.Success)
        {
            throw new InvalidOperationException("Information request path not found in created page.");
        }

        return match.Groups["path"].Value;
    }

    private static string ExtractInformationRequestAccessCode(string html)
    {
        var match = Regex.Match(html, "id=\"createdRequestAccessCode\"[^>]*value=\"(?<code>[^\"]+)\"", RegexOptions.IgnoreCase);
        if (!match.Success)
        {
            throw new InvalidOperationException("Information request access code not found in created page.");
        }

        return WebUtility.HtmlDecode(match.Groups["code"].Value);
    }
    private static string ExtractSharePath(string html)
    {
        var match = Regex.Match(html, "https?://[^/\"<>]+(?<path>/(?:[^\"<>/]+/)*s/[a-z0-9]+)");
        if (!match.Success)
        {
            throw new InvalidOperationException("Share path not found in created page.");
        }

        return match.Groups["path"].Value;
    }

    private static string ExtractAccessCode(string html)
    {
        var match = Regex.Match(html, "id=\"createdAccessCode\"[^>]*value=\"(?<code>[^\"]+)\"", RegexOptions.IgnoreCase);
        if (!match.Success)
        {
            match = Regex.Match(html, "<dd class=\"col-sm-9\"><strong>(?<code>[A-Za-z0-9#-]+)</strong></dd>", RegexOptions.IgnoreCase);
        }

        if (!match.Success)
        {
            throw new InvalidOperationException("Access code not found in created page.");
        }

        return WebUtility.HtmlDecode(match.Groups["code"].Value);
    }

    private static string ExtractTokenFromAccessPage(string html)
    {
        var match = Regex.Match(html, "name=\"Token\"\\s+value=\"(?<token>[^\"]+)\"");
        if (!match.Success)
        {
            throw new InvalidOperationException("Share token not found in access page.");
        }

        return match.Groups["token"].Value;
    }

    private static string ExtractInputById(string html, string id)
    {
        var escapedId = Regex.Escape(id);
        var match = Regex.Match(html, $"<input[^>]*id=\"{escapedId}\"[^>]*>", RegexOptions.IgnoreCase);
        if (!match.Success)
        {
            throw new InvalidOperationException($"Input '{id}' not found in HTML.");
        }

        return match.Value;
    }

    private static string ExtractShareIdFromCredentialPage(string html)
    {
        var match = Regex.Match(html, "name=\"ShareId\"[^>]*value=\"(?<id>[^\"]+)\"");
        if (!match.Success)
        {
            throw new InvalidOperationException("ShareId not found in credential page.");
        }

        return match.Groups["id"].Value;
    }

    private static string ExtractTotpManualKey(string html)
    {
        var match = Regex.Match(html, "<label class=\"form-label\">Manual key</label>\\s*<input[^>]*value=\"(?<key>[A-Z2-7=]+)\"", RegexOptions.IgnoreCase);
        if (!match.Success)
        {
            throw new InvalidOperationException("TOTP manual key not found in setup page.");
        }

        return WebUtility.HtmlDecode(match.Groups["key"].Value);
    }

    private static string ComputeTotpCode(string secretKey)
    {
        return new Totp(Base32Encoding.ToBytes(secretKey)).ComputeTotp();
    }

    private static string ExtractShareTokenFromPath(string sharePath)
    {
        var index = sharePath.LastIndexOf('/');
        if (index < 0 || index == sharePath.Length - 1)
        {
            throw new InvalidOperationException("Share token not found in share path.");
        }

        return sharePath[(index + 1)..];
    }

    private static string CombineAppPath(string pathBase, string path)
    {
        var normalizedPath = path.StartsWith('/') ? path : "/" + path;

        if (string.IsNullOrWhiteSpace(pathBase) || string.Equals(pathBase, "/", StringComparison.Ordinal))
        {
            return normalizedPath;
        }

        return pathBase.TrimEnd('/') + normalizedPath;
    }

}

public class ApplicationTimeTests
{
    [Fact]
    public void FormatUtcForDisplay_UsesConfiguredTimeZone()
    {
        var service = new ApplicationTime(new TestTimeZoneSettingsProvider("Europe/Stockholm"));

        var formatted = service.FormatUtcForDisplay(new DateTime(2026, 4, 19, 12, 0, 0, DateTimeKind.Utc));

        Assert.Equal("2026-04-19 14:00:00 +02:00", formatted);
    }

    private sealed class TestTimeZoneSettingsProvider : ITimeZoneSettingsProvider
    {
        private readonly TimeZoneInfo _timeZone;

        public TestTimeZoneSettingsProvider(string timeZoneId)
        {
            _timeZone = TimeZoneInfo.FindSystemTimeZoneById(timeZoneId);
        }

        public string GetCurrentTimeZoneId()
        {
            return _timeZone.Id;
        }

        public TimeZoneInfo GetCurrentTimeZone()
        {
            return _timeZone;
        }
    }
}

public class TestWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _databaseDirectory = Path.Combine(Path.GetTempPath(), "sekurashare-tests", Guid.NewGuid().ToString("N"));

    private string DatabasePath => Path.Combine(_databaseDirectory, "testwebfactory.sqlite");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        TestSqliteDatabase.EnsureDatabaseFile(DatabasePath);
        builder.ConfigureLogging(logging => logging.ClearProviders());

        builder.ConfigureAppConfiguration((_, config) =>
        {
            var overrides = new Dictionary<string, string?>
            {
                ["Storage:Backend"] = "sqlite",
                ["SqliteStorage:ConnectionString"] = TestSqliteDatabase.CreateConnectionString(DatabasePath),
                ["SqliteStorage:ApplyMigrationsOnStartup"] = "false",
                ["AdminAuth:Username"] = TestAdminAuth.Username,
                ["AdminAuth:PasswordHash"] = TestAdminAuth.PasswordHash,
                ["Encryption:Passphrase"] = "unit-test-passphrase-1234567890-abcdef",
                ["Share:CleanupIntervalSeconds"] = "3600"
            };

            config.AddInMemoryCollection(overrides);
        });

        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<DbContextOptions<SqliteSekuraShareDbContext>>();
            services.RemoveAll<ISekuraShareDbContextFactory>();
            services.RemoveAll<IAuditLogSink>();
            services.RemoveAll<IAuditLogReader>();
            services.RemoveAll<IPlatformInitializationService>();

            services.AddSingleton(TestSqliteDatabase.CreateOptions(DatabasePath));
            services.AddSingleton<ISekuraShareDbContextFactory, TestSqliteSekuraShareDbContextFactory>();
            services.AddSingleton<IPlatformInitializationService, TestSqlitePlatformInitializationService>();
            services.AddSingleton<InMemoryAuditStore>();
            services.AddSingleton<IAuditLogSink>(provider => provider.GetRequiredService<InMemoryAuditStore>());
            services.AddSingleton<IAuditLogReader>(provider => provider.GetRequiredService<InMemoryAuditStore>());
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (disposing && Directory.Exists(_databaseDirectory))
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(_databaseDirectory, recursive: true);
        }
    }
}

internal class ConfiguredApplicationWebApplicationFactory : TestWebApplicationFactory
{
    private readonly IReadOnlyDictionary<string, string?> _overrides;

    public ConfiguredApplicationWebApplicationFactory(IReadOnlyDictionary<string, string?> overrides)
    {
        _overrides = overrides;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(_overrides);
        });
    }
}

internal sealed class RemoteIpWebApplicationFactory : ConfiguredApplicationWebApplicationFactory
{
    private readonly IPAddress _remoteIpAddress;

    public RemoteIpWebApplicationFactory(IReadOnlyDictionary<string, string?> overrides, IPAddress remoteIpAddress)
        : base(overrides)
    {
        _remoteIpAddress = remoteIpAddress;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IStartupFilter>(new RemoteIpStartupFilter(_remoteIpAddress));
        });
    }
}

internal sealed class RemoteIpStartupFilter : IStartupFilter
{
    private readonly IPAddress _remoteIpAddress;

    public RemoteIpStartupFilter(IPAddress remoteIpAddress)
    {
        _remoteIpAddress = remoteIpAddress;
    }

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
    {
        return app =>
        {
            app.Use(async (context, nextMiddleware) =>
            {
                context.Connection.RemoteIpAddress = _remoteIpAddress;
                await nextMiddleware();
            });

            next(app);
        };
    }
}

internal sealed class SqliteTestWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _databaseDirectory = Path.Combine(Path.GetTempPath(), "sekurashare-tests", Guid.NewGuid().ToString("N"));

    public string DatabasePath => Path.Combine(_databaseDirectory, "sekurashare.sqlite");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        TestSqliteDatabase.EnsureDatabaseFile(DatabasePath);
        builder.ConfigureLogging(logging => logging.ClearProviders());

        builder.ConfigureAppConfiguration((_, config) =>
        {
            var overrides = new Dictionary<string, string?>
            {
                ["Storage:Backend"] = "sqlite",
                ["SqliteStorage:ApplyMigrationsOnStartup"] = "false",
                ["SqliteStorage:ConnectionString"] = TestSqliteDatabase.CreateConnectionString(DatabasePath),
                ["AdminAuth:Username"] = TestAdminAuth.Username,
                ["AdminAuth:PasswordHash"] = TestAdminAuth.PasswordHash,
                ["Encryption:Passphrase"] = "unit-test-passphrase-1234567890-abcdef",
                ["Share:CleanupIntervalSeconds"] = "3600",
                ["OidcAuth:Enabled"] = "false"
            };

            config.AddInMemoryCollection(overrides);
        });

        builder.ConfigureTestServices(services =>
        {
            // SQLite migration locks can block indefinitely in test hosts; provider tests create the current schema directly.
            services.RemoveAll<DbContextOptions<SqliteSekuraShareDbContext>>();
            services.RemoveAll<ISekuraShareDbContextFactory>();
            services.RemoveAll<IPlatformInitializationService>();

            services.AddSingleton(TestSqliteDatabase.CreateOptions(DatabasePath));
            services.AddSingleton<ISekuraShareDbContextFactory, TestSqliteSekuraShareDbContextFactory>();
            services.AddSingleton<IPlatformInitializationService, TestSqlitePlatformInitializationService>();
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (disposing && Directory.Exists(_databaseDirectory))
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(_databaseDirectory, recursive: true);
        }
    }
}

internal sealed class TestSqlitePlatformInitializationService : IPlatformInitializationService
{
    private readonly ISekuraShareDbContextFactory _dbContextFactory;
    private readonly ILocalUserService _localUserService;
    private readonly ISystemConfigurationService _systemConfigurationService;
    private readonly AdminAuthOptions _adminAuthOptions;
    private bool _schemaInitialized;

    public TestSqlitePlatformInitializationService(
        ISekuraShareDbContextFactory dbContextFactory,
        ILocalUserService localUserService,
        ISystemConfigurationService systemConfigurationService,
        IOptions<AdminAuthOptions> adminAuthOptions)
    {
        _dbContextFactory = dbContextFactory;
        _localUserService = localUserService;
        _systemConfigurationService = systemConfigurationService;
        _adminAuthOptions = adminAuthOptions.Value;
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        if (!_schemaInitialized)
        {
            await using var dbContext = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            dbContext.Database.EnsureDeleted();
            dbContext.Database.EnsureCreated();
            _schemaInitialized = true;
        }

        await _systemConfigurationService.GetConfigurationAsync(cancellationToken);

        await _localUserService.EnsureTotpSecretsEncryptedAsync(cancellationToken);

        if (!string.IsNullOrWhiteSpace(_adminAuthOptions.Username)
            && !string.IsNullOrWhiteSpace(_adminAuthOptions.PasswordHash))
        {
            await _localUserService.EnsureBuiltInAdminAsync(_adminAuthOptions.Username, _adminAuthOptions.PasswordHash, cancellationToken);
        }
    }
}

internal sealed class InMemoryAuditStore : IAuditLogSink, IAuditLogReader
{
    private readonly List<AuditLog> _logs = [];
    private readonly object _sync = new();

    public Task AddAuditAsync(AuditLog auditLog, CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            _logs.Add(Clone(auditLog));
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyCollection<AuditLog>> GetLatestAsync(int take, CancellationToken cancellationToken = default)
    {
        List<AuditLog> latest;

        lock (_sync)
        {
            latest = _logs
                .OrderByDescending(x => x.TimestampUtc)
                .Take(take)
                .Select(Clone)
                .ToList();
        }

        return Task.FromResult<IReadOnlyCollection<AuditLog>>(latest);
    }

    private static AuditLog Clone(AuditLog audit)
    {
        return new AuditLog
        {
            Id = audit.Id,
            TimestampUtc = audit.TimestampUtc,
            ActorType = audit.ActorType,
            ActorIdentifier = audit.ActorIdentifier,
            Operation = audit.Operation,
            TargetType = audit.TargetType,
            TargetId = audit.TargetId,
            Success = audit.Success,
            IpAddress = audit.IpAddress,
            UserAgent = audit.UserAgent,
            CorrelationId = audit.CorrelationId,
            Details = audit.Details
        };
    }
}
