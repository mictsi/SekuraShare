using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;

namespace SekuraShare.Services;

/// <summary>Explicit offline maintenance commands. Never starts the web host or applies migrations.</summary>
public static class StorageMaintenance
{
    /// <summary>Returns true only when maintenance mode was requested, including on failure.</summary>
    public static async Task<bool> TryRunAsync(string[] args, IServiceProvider services, IConfiguration configuration)
    {
        if (args is not ["maintenance", ..])
        {
            return false;
        }

        if (args is not (["maintenance", "invalidate-restored-links", "confirm-delete-all-links"]
            or ["maintenance", "rotate-passphrase", "confirm-offline"]))
        {
            return Fail("An explicit maintenance command and confirmation are required. See CONFIGURATION.md.");
        }

        try
        {
            var factory = services.GetRequiredService<ISekuraShareDbContextFactory>();
            await using var db = await factory.CreateDbContextAsync();
            if (!await db.IsSchemaReadyAsync(CancellationToken.None))
            {
                return Fail("Maintenance requires an accessible database with the current schema.");
            }

            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            if (args[1] == "invalidate-restored-links")
            {
                await db.SecureShares.ExecuteDeleteAsync();
                await db.InformationRequests.ExecuteDeleteAsync();
            }
            else
            {
                // Access code hashes cannot be re-keyed without the original codes.
                if (await db.SecureShares.AnyAsync(x => x.LastAccessedAtUtc == null || x.EncryptedPassword != "" || x.AccessCodeHash != "")
                    || await db.InformationRequests.AnyAsync())
                {
                    return Fail("Finish or revoke outstanding links and complete expiry cleanup before rotation.");
                }

                var next = configuration["Encryption:NewPassphrase"];
                var current = services.GetRequiredService<IOptions<EncryptionOptions>>().Value.Passphrase;
                if (!EncryptionOptions.IsValidPassphrase(next) || next == current)
                {
                    return Fail("Supply a distinct valid Encryption__NewPassphrase for this process only.");
                }

                var replacement = new PasswordCryptoService(Microsoft.Extensions.Options.Options.Create(new EncryptionOptions { Passphrase = next! }));
                await RotateCredentialsAsync(db, services.GetRequiredService<IPasswordCryptoService>(), replacement);
            }

            db.AuditLogs.Add(new AuditLog
            {
                TimestampUtc = DateTime.UtcNow,
                ActorType = "system",
                ActorIdentifier = "offline-maintenance",
                Operation = "maintenance." + args[1],
                Success = true
            });
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
            Console.WriteLine("Maintenance committed. Verify the isolated database before reopening traffic.");
            return true;
        }
        catch (Exception)
        {
            return Fail("Maintenance could not confirm success. Keep the service offline and check the database, schema and recovery secrets.");
        }
    }

    // Reuse the normal legacy reader and verify every new envelope before committing.
    private static async Task RotateCredentialsAsync(SekuraShareDbContext db, IPasswordCryptoService current, IPasswordCryptoService replacement)
    {
        string Rotate(string value, SecretPurpose purpose)
        {
            if (value.Length == 0)
            {
                return value;
            }

            var plaintext = current.Decrypt(value, purpose);
            var rotated = replacement.Encrypt(plaintext, purpose);
            if (replacement.Decrypt(rotated, purpose) != plaintext)
            {
                throw new InvalidOperationException("Could not verify the replacement credential.");
            }

            return rotated;
        }

        var users = await db.LocalUsers.Where(x => x.TotpSecretEncrypted != "" || x.PendingTotpSecretEncrypted != "").ToListAsync();
        foreach (var user in users)
        {
            user.TotpSecretEncrypted = Rotate(user.TotpSecretEncrypted, SecretPurpose.Totp);
            user.PendingTotpSecretEncrypted = Rotate(user.PendingTotpSecretEncrypted, SecretPurpose.Totp);
        }

        foreach (var settings in await db.SystemConfigurations.Where(x => x.SmtpPassword != "").ToListAsync())
        {
            settings.SmtpPassword = Rotate(settings.SmtpPassword, SecretPurpose.Smtp);
        }
    }

    // Report a nonzero process status without printing provider errors or credential material.
    private static bool Fail(string message)
    {
        Console.Error.WriteLine(message);
        Environment.ExitCode = 1;
        return true;
    }
}
