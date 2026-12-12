using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using SekuraShare.Models;
using SekuraShare.Options;

namespace SekuraShare.Services;

public sealed class PasswordCryptoService : IPasswordCryptoService
{
    // '$' is outside the legacy Base64 alphabet. Never retry failed v2 authentication as v1.
    internal const string Prefix = "SS2$";
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int EncapsulationSize = 1568;
    private const int HeaderSize = SaltSize + NonceSize + TagSize;
    private const int KeySize = 32;
    private const int SeedSize = 64;
    private static readonly MLKemParameters Parameters = MLKemParameters.ml_kem_1024;
    private readonly string _passphrase;

    public PasswordCryptoService(IOptions<EncryptionOptions> options)
    {
        _passphrase = options.Value.Passphrase;

        if (string.IsNullOrWhiteSpace(_passphrase))
        {
            throw new InvalidOperationException("Encryption passphrase is not configured.");
        }
    }

    /// <summary>Protects a new value with ML-KEM-1024 and AES-256-GCM, including opaque browser payloads.</summary>
    public string Encrypt(string plainText, SecretPurpose purpose = SecretPurpose.Share)
    {
        var plaintext = Encoding.UTF8.GetBytes(plainText);
        var payload = new byte[HeaderSize + EncapsulationSize + plaintext.Length];
        var salt = payload.AsSpan(0, SaltSize);
        var nonce = payload.AsSpan(SaltSize, NonceSize);
        var tag = payload.AsSpan(SaltSize + NonceSize, TagSize);
        var encapsulation = payload.AsSpan(HeaderSize, EncapsulationSize);
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            DeriveEnvelopeKey(salt, encapsulation, key, encrypting: true);
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, payload.AsSpan(HeaderSize + EncapsulationSize), tag, AssociatedData(purpose));
            return Prefix + Convert.ToBase64String(payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Authenticates the envelope or reads the original server or browser format.</summary>
    public string Decrypt(string cipherText, SecretPurpose purpose = SecretPurpose.Share)
    {
        var current = cipherText.StartsWith(Prefix, StringComparison.Ordinal);
        if (!current && purpose is SecretPurpose.ClientShare or SecretPurpose.ClientResponse)
        {
            // Old browser ciphertext was stored directly. Never return arbitrary data as browser JSON.
            if (!ClientEncryptedSecretPayload.TryValidate(cipherText, out _))
            {
                throw new CryptographicException("Invalid browser-encrypted payload.");
            }

            return cipherText;
        }

        var payload = Convert.FromBase64String(current ? cipherText[Prefix.Length..] : cipherText);
        var offset = current ? HeaderSize + EncapsulationSize : HeaderSize;
        if (payload.Length < offset)
        {
            throw new CryptographicException("Invalid encrypted payload.");
        }

        var salt = payload.AsSpan(0, SaltSize);
        var nonce = payload.AsSpan(SaltSize, NonceSize);
        var tag = payload.AsSpan(SaltSize + NonceSize, TagSize);
        var plaintext = new byte[payload.Length - offset];
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            if (current)
            {
                DeriveEnvelopeKey(salt, payload.AsSpan(HeaderSize, EncapsulationSize), key, encrypting: false);
            }
            else
            {
                Rfc2898DeriveBytes.Pbkdf2(_passphrase, salt, key, 100_000, HashAlgorithmName.SHA256);
            }

            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, payload.AsSpan(offset), tag, plaintext, current ? AssociatedData(purpose) : default);
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] AssociatedData(SecretPurpose purpose) => [(byte)'S', (byte)'S', (byte)'2', (byte)'$', (byte)purpose];

    // A record-specific salt lets any replica reconstruct the private key without storing a seed.
    // Retain a symmetric contribution so a KEM failure alone cannot reveal an AES key.
    private void DeriveEnvelopeKey(ReadOnlySpan<byte> salt, Span<byte> encapsulation, Span<byte> key, bool encrypting)
    {
        Span<byte> root = stackalloc byte[64];
        Span<byte> sharedSecret = stackalloc byte[KeySize];
        var seed = new byte[SeedSize];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(_passphrase, salt, root, 210_000, HashAlgorithmName.SHA512);
            HKDF.Expand(HashAlgorithmName.SHA512, root, seed, "SekuraShare/SS2/ML-KEM-1024"u8);
            var privateKey = MLKemPrivateKeyParameters.FromSeed(Parameters, seed);
            if (encrypting)
            {
                var encapsulator = new MLKemEncapsulator(Parameters);
                encapsulator.Init(privateKey.GetPublicKey());
                encapsulator.Encapsulate(encapsulation, sharedSecret);
            }
            else
            {
                var decapsulator = new MLKemDecapsulator(Parameters);
                decapsulator.Init(privateKey);
                decapsulator.Decapsulate(encapsulation, sharedSecret);
            }

            HKDF.DeriveKey(HashAlgorithmName.SHA512, sharedSecret, key, root, "SekuraShare/SS2/AES-256-GCM"u8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(root);
        }
    }
}
