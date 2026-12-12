namespace SekuraShare.Services;

/// <summary>Stable identifiers authenticated with each new encrypted value.</summary>
public enum SecretPurpose : byte
{
    Share = 1,
    ClientShare = 2,
    Response = 3,
    ClientResponse = 4,
    Totp = 5,
    Smtp = 6
}

public interface IPasswordCryptoService
{
    string Encrypt(string plainText, SecretPurpose purpose = SecretPurpose.Share);
    string Decrypt(string cipherText, SecretPurpose purpose = SecretPurpose.Share);
}
