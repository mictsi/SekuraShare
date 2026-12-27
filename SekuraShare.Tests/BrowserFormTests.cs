using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;

namespace SekuraShare.Tests;

public partial class WebIntegrationTests
{
    /// <summary>Both create forms post the chosen hours even when scripts are unavailable.</summary>
    [Theory]
    [InlineData(2)]
    [InlineData(7)]
    public async Task BrowserForms_ConfiguredExpiry_BindsSelectedRadioDirectly(int hours)
    {
        using var factory = new ConfiguredApplicationWebApplicationFactory(new Dictionary<string, string?>
        {
            ["Share:DefaultExpiryHours"] = hours.ToString()
        });
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        await LoginAsAdminAsync(client);

        foreach (var route in new[] { "/admin/create", "/informationrequests/create" })
        {
            var html = await client.GetStringAsync(route);
            var choices = Regex.Matches(html, """<input[^>]*name="ExpiryHours"[^>]*>""").Select(match => match.Value).ToList();

            Assert.All(choices, input => Assert.Contains("""type="radio" """, input));
            Assert.Contains($"value=\"{hours}\"", Assert.Single(choices, choice => choice.Contains("checked", StringComparison.Ordinal)));
            foreach (var duration in new[] { 1, 2, 4, 168 })
            {
                Assert.Contains(choices, input => input.Contains($"value=\"{duration}\"", StringComparison.Ordinal));
            }

            Assert.Contains("<time datetime=", html);
        }
    }

    /// <summary>Only a valid encrypted draft is returned for unlocking on a validation retry.</summary>
    [Fact]
    public async Task BrowserForms_ProtectedStandaloneSecret_RequiresScriptAndKeepsInvitationSeparate()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);
        var page = await client.GetStringAsync("/admin/create");
        Assert.DoesNotContain("name=\"Password\"", page);
        Assert.Matches("""<button type="submit"[^>]*disabled[^>]*>Create secure share""", page);

        var fields = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = ExtractAntiForgeryToken(page),
            ["UseClientEncryption"] = "true",
            ["ClientEncryptedPasswordPayload"] = CreateValidClientEncryptedPayload(),
            ["ExpiryHours"] = "168"
        };
        var retry = await client.PostAsync("/admin/create", new FormUrlEncodedContent(fields));
        var retryHtml = await retry.Content.ReadAsStringAsync();
        Assert.Contains("Unlock your unsaved draft", retryHtml);
        Assert.DoesNotContain("name=\"Password\"", retryHtml);
        Assert.Contains(fields["ClientEncryptedPasswordPayload"], WebUtility.HtmlDecode(retryHtml));
        Assert.Matches("""name="ExpiryHours" value="168" checked""", retryHtml);

        var email = $"recipient-{Guid.NewGuid():N}@example.org";
        fields["RecipientEmail"] = email;
        fields["__RequestVerificationToken"] = ExtractAntiForgeryToken(retryHtml);
        var created = await client.PostAsync("/admin/create", new FormUrlEncodedContent(fields));
        var html = await created.Content.ReadAsStringAsync();
        var invitation = Regex.Match(html, """<textarea id="linkInvitation"[^>]*>([^<]*)</textarea>""").Groups[1].Value;
        var link = ExtractSharePath(html);
        var code = ExtractAccessCode(html);
        Assert.Contains(link, invitation);
        Assert.Contains("extra password", invitation);
        Assert.DoesNotContain(code, invitation);
        Assert.DoesNotContain(email, invitation);

        var access = await client.GetStringAsync(link);
        Assert.Matches("""name="BrowserReady" value="false"[^>]*disabled""", access);
        Assert.Contains("/Home/Privacy", access, StringComparison.OrdinalIgnoreCase);
        var result = await AccessShareAsync(client, link, email, code);
        var viewer = await result.Content.ReadAsStringAsync();
        Assert.Contains("credentialSecretEncryptedPayload", viewer);
        Assert.DoesNotContain("credentialUsername", viewer);
        Assert.DoesNotContain("name=\"RecipientEmail\"", viewer);
    }

    /// <summary>Opening a protected response for editing must require a successful unlock first.</summary>
    [Fact]
    public async Task BrowserForms_ProtectedResponse_DisablesEditorUntilDecryption()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);
        var email = $"partner-{Guid.NewGuid():N}@example.org";
        var created = await CreateInformationRequestAsync(client, email, "Provide the requested information.");
        var response = await AccessInformationRequestAsync(client, created.RequestPath, email, created.AccessCode);
        var html = await response.Content.ReadAsStringAsync();

        Assert.DoesNotContain("name=\"PartnerResponse\"", html);
        Assert.Matches("""<button type="submit"[^>]*disabled[^>]*>Save information""", html);
        var submitted = await UpdateInformationRequestAsync(client, html, email, created.AccessCode, string.Empty, true, CreateValidClientEncryptedPayload());
        submitted.EnsureSuccessStatusCode();

        var reopened = await AccessInformationRequestAsync(client, created.RequestPath, email, created.AccessCode);
        var protectedHtml = await reopened.Content.ReadAsStringAsync();
        var editor = Regex.Match(protectedHtml, """<textarea[^>]*id="PartnerResponse"[^>]*>""").Value;
        Assert.Contains("disabled", editor);
        Assert.DoesNotContain("name=", editor);
        Assert.Contains("responseDecryptButton", protectedHtml);
        Assert.DoesNotContain("confirmExtraPassword", protectedHtml);
    }

    /// <summary>Both setup values have associated labels and the setup needs no inline scripts.</summary>
    [Fact]
    public async Task BrowserForms_AuthenticatorSetup_AssociatesLabelsWithSensitiveControls()
    {
        using var client = CreateClient();
        await LoginAsAdminAsync(client);

        var html = await client.GetStringAsync("/account/totpsetup");

        Assert.Matches("""<label for="manualKey"[^>]*>Manual key</label>\s*<input id="manualKey" """, html);
        Assert.Matches("""<label for="provisioningUri"[^>]*>Provisioning URI</label>\s*<textarea id="provisioningUri" """, html);
        Assert.DoesNotContain("onclick=", html);
    }
}
