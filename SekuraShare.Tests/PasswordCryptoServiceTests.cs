using System.Security.Cryptography;
using SekuraShare.Options;
using SekuraShare.Services;

namespace SekuraShare.Tests;

public class PasswordCryptoServiceTests
{
    private static PasswordCryptoService CreateService(string? passphrase = null)
    {
        var options = Microsoft.Extensions.Options.Options.Create(new EncryptionOptions
        {
            Passphrase = passphrase ?? "unit-test-passphrase-1234567890-abcdef"
        });

        return new PasswordCryptoService(options);
    }

    [Fact]
    public void EncryptThenDecrypt_ReturnsOriginalValue()
    {
        var service = CreateService();
        const string plain = "P@ssw0rd!";

        var encrypted = service.Encrypt(plain);
        var decrypted = service.Decrypt(encrypted);

        Assert.Equal(plain, decrypted);
    }

    [Fact]
    public void Encrypt_SameInputTwice_ProducesDifferentCiphertext()
    {
        var service = CreateService();
        const string plain = "same-input";

        var encrypted1 = service.Encrypt(plain);
        var encrypted2 = service.Encrypt(plain);

        Assert.NotEqual(encrypted1, encrypted2);
    }

    [Fact]
    public void EncryptThenDecrypt_PreservesMultilineAndSpecialCharacters()
    {
        var service = CreateService();
        var prefix = "plain text line 1\nline 2 with symbols !@#$%^&*()[]{}<>\\\"'\n---\nkey: value\nlist:\n  - one\n  - two\n{\"json\":true,\"count\":2}\n";
        var fillerLength = 10000 - prefix.Length;
        var plain = prefix + new string('x', fillerLength);

        Assert.Equal(10000, plain.Length);

        var encrypted = service.Encrypt(plain);
        var decrypted = service.Decrypt(encrypted);

        Assert.Equal(plain, decrypted);
    }

    [Fact]
    public void Encrypt_NewRecord_CanBeReadByAnotherInstance()
    {
        var encrypted = CreateService().Encrypt("Sensitive value");

        Assert.StartsWith("SS2$", encrypted);
        Assert.Equal("Sensitive value", CreateService().Decrypt(encrypted));
    }

    [Theory]
    [InlineData(SecretPurpose.Share)]
    [InlineData(SecretPurpose.Response)]
    [InlineData(SecretPurpose.Smtp)]
    [InlineData(SecretPurpose.Totp)]
    public void Decrypt_PreUpgradeAesGcmRecord_PreservesValue(SecretPurpose purpose)
    {
        // Fixed fixture from the pre-upgrade salt/nonce/tag/ciphertext format.
        const string legacy = "LvWOYNgC9ZBYlTOrZPqidv1VgphwkCi1PlwxUVihmUddMJO7VLCVh81T+gOHjSHilUBkq/b26V5iZ3xj";
        Assert.Equal("Legacy entry ✓", CreateService().Decrypt(legacy, purpose));
    }

    [Fact]
    public void Decrypt_WrongPassphraseOrPurpose_FailsAuthentication()
    {
        var service = CreateService();
        var encrypted = service.Encrypt("Sensitive value");

        Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt(encrypted, SecretPurpose.ClientShare));
        Assert.Throws<AuthenticationTagMismatchException>(() => CreateService(Guid.NewGuid().ToString()).Decrypt(encrypted));
    }

    [Theory]
    [InlineData(0)]    // Salt
    [InlineData(16)]   // Nonce
    [InlineData(28)]   // Tag
    [InlineData(44)]   // ML-KEM encapsulation
    [InlineData(1612)] // Ciphertext
    public void Decrypt_TamperedEnvelope_FailsAuthentication(int index)
    {
        var service = CreateService();
        var payload = Convert.FromBase64String(service.Encrypt("Sensitive value")[4..]);
        payload[index] ^= 1;

        Assert.Throws<AuthenticationTagMismatchException>(() => service.Decrypt("SS2$" + Convert.ToBase64String(payload)));
    }

    [Fact]
    public void Decrypt_TruncatedOrUnknownEnvelope_RejectsInput()
    {
        var service = CreateService();
        Assert.Throws<CryptographicException>(() => service.Decrypt("SS2$AAAA"));
        Assert.Throws<FormatException>(() => service.Decrypt("SS3$AAAA"));
        Assert.Throws<CryptographicException>(() => service.Decrypt("{}", SecretPurpose.ClientResponse));
    }
}
