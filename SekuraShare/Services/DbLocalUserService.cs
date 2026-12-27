using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SekuraShare.Data;
using SekuraShare.Models;
using SekuraShare.Options;

namespace SekuraShare.Services;

public sealed class DbLocalUserService : ILocalUserService
{
    private const string PasswordPolicyAuditFailureDetails = "Password policy validation failed.";
    private const string PasswordMutationAuditFailureDetails = "Password mutation failed.";

    private readonly ISekuraShareDbContextFactory _dbContextFactory;
    private readonly IDatabaseOperationRunner _databaseOperationRunner;
    private readonly IPasswordCryptoService _passwordCryptoService;
    private readonly ITotpService _totpService;
    private readonly ILogger<DbLocalUserService> _logger;
    private readonly IReadOnlyList<string> _availableRoles;
    private readonly string _adminRoleName;
    private readonly string _userRoleName;

    public DbLocalUserService(
        ISekuraShareDbContextFactory dbContextFactory,
        IOptions<OidcAuthOptions> oidcOptions,
        IDatabaseOperationRunner databaseOperationRunner,
        IPasswordCryptoService passwordCryptoService,
        ITotpService totpService,
        ILogger<DbLocalUserService> logger)
    {
        _dbContextFactory = dbContextFactory;
        _databaseOperationRunner = databaseOperationRunner;
        _passwordCryptoService = passwordCryptoService;
        _totpService = totpService;
        _logger = logger;

        var options = oidcOptions.Value;
        _adminRoleName = string.IsNullOrWhiteSpace(options.AdminRoleName) ? "Admin" : options.AdminRoleName.Trim();
        _userRoleName = string.IsNullOrWhiteSpace(options.UserRoleName) ? "User" : options.UserRoleName.Trim();
        _availableRoles = BuiltInRoleNames.GetAvailableRoles(_adminRoleName, _userRoleName);
    }

    public IReadOnlyList<string> GetAvailableRoles() => _availableRoles;

    public async Task EnsureBuiltInAdminAsync(string username, string passwordHash, CancellationToken cancellationToken = default)
    {
        var normalizedUsername = NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normalizedUsername) || string.IsNullOrWhiteSpace(passwordHash))
        {
            return;
        }

        await ExecuteWriteAsync(
            "ensure built-in admin account",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                // Configuration bootstraps an empty directory only. Subsequent account changes belong to the database.
                if (await dbContext.LocalUsers.AnyAsync(innerCancellationToken))
                {
                    return;
                }

                var now = DateTime.UtcNow;
                dbContext.LocalUsers.Add(new LocalUser
                {
                    Id = Guid.NewGuid(),
                    Username = normalizedUsername,
                    DisplayName = normalizedUsername,
                    PasswordHash = passwordHash.Trim(),
                    Roles = SerializeRoles(NormalizeRoles([_adminRoleName, _userRoleName])),
                    IsSeededAdmin = true,
                    CreatedAtUtc = now,
                    UpdatedAtUtc = now,
                    LastPasswordResetAtUtc = now
                });
                await dbContext.SaveChangesAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task EnsureTotpSecretsEncryptedAsync(CancellationToken cancellationToken = default)
    {
        await ExecuteWriteAsync(
            "ensure local user totp secrets are encrypted",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var users = await dbContext.LocalUsers
                    .Where(x => x.TotpSecretEncrypted != string.Empty || x.PendingTotpSecretEncrypted != string.Empty)
                    .ToListAsync(innerCancellationToken);

                var updatedSecretCount = 0;
                var now = DateTime.UtcNow;

                foreach (var user in users)
                {
                    if (TryEncryptPlaintextTotpSecret(user.TotpSecretEncrypted, out var encryptedTotpSecret))
                    {
                        user.TotpSecretEncrypted = encryptedTotpSecret;
                        user.UpdatedAtUtc = now;
                        updatedSecretCount++;
                    }

                    if (user.PendingTotpSecretEncrypted.Length != 0 && !HasCurrentSetup(user, now))
                    {
                        ClearPendingSetup(user);
                        user.UpdatedAtUtc = now;
                    }
                    else if (TryEncryptPlaintextTotpSecret(user.PendingTotpSecretEncrypted, out var encryptedPendingTotpSecret))
                    {
                        user.PendingTotpSecretEncrypted = encryptedPendingTotpSecret;
                        user.UpdatedAtUtc = now;
                        updatedSecretCount++;
                    }
                }

                await dbContext.SaveChangesAsync(innerCancellationToken);
                if (updatedSecretCount > 0)
                {
                    _logger.LogInformation("Encrypted {TotpSecretCount} legacy local user TOTP secret value(s) at rest.", updatedSecretCount);
                }
            },
            cancellationToken);
    }

    public async Task<LocalUserAuthenticationResult> AuthenticateAsync(string username, string password, CancellationToken cancellationToken = default)
    {
        var normalizedUsername = NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normalizedUsername))
        {
            return LocalUserAuthenticationResult.Failed("Invalid login attempt.");
        }

        try
        {
            return await ExecuteWriteAsync(
                "authenticate local user",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers
                        .SingleOrDefaultAsync(x => x.Username == normalizedUsername, innerCancellationToken);

                    if (user is null || user.IsDisabled)
                    {
                        return LocalUserAuthenticationResult.Failed("Invalid login attempt.");
                    }

                    if (!AdminPasswordHash.Verify(password, user.PasswordHash))
                    {
                        return LocalUserAuthenticationResult.Failed("Invalid login attempt.");
                    }

                    if (AdminPasswordHash.NeedsUpgrade(user.PasswordHash))
                    {
                        user.PasswordHash = AdminPasswordHash.Create(password);
                        user.UpdatedAtUtc = DateTime.UtcNow;
                        await dbContext.SaveChangesAsync(innerCancellationToken);
                    }

                    return LocalUserAuthenticationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserAuthenticationResult.Failed(exception.UserMessage);
        }
    }

    public async Task<IReadOnlyCollection<LocalUser>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        return await ExecuteReadAsync(
            "load local users",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var users = await dbContext.LocalUsers
                    .AsNoTracking()
                    .OrderBy(x => x.Username)
                    .ToListAsync(innerCancellationToken);

                return users.Select(Clone).ToList();
            },
            cancellationToken);
    }

    public async Task<LocalUser?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        return await ExecuteReadAsync(
            "load local user by id",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var user = await dbContext.LocalUsers.AsNoTracking().SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                return user is null ? null : Clone(user);
            },
            cancellationToken);
    }

    public async Task<LocalUser?> GetByUsernameAsync(string username, CancellationToken cancellationToken = default)
    {
        var normalizedUsername = NormalizeUsername(username);
        return await ExecuteReadAsync(
            "load local user by username",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var user = await dbContext.LocalUsers.AsNoTracking().SingleOrDefaultAsync(x => x.Username == normalizedUsername, innerCancellationToken);
                return user is null ? null : Clone(user);
            },
            cancellationToken);
    }

    public async Task<LocalUserMutationResult> CreateAsync(LocalUserUpsertRequest request, string actorIdentifier, CancellationToken cancellationToken = default)
    {
        var normalizedUsername = NormalizeUsername(request.Username);
        if (string.IsNullOrWhiteSpace(normalizedUsername))
        {
            return LocalUserMutationResult.Failed("Username is required.");
        }

        if (string.IsNullOrWhiteSpace(request.Password))
        {
            return LocalUserMutationResult.FailedWithAuditDetails("A password is required when creating a local user.", PasswordPolicyAuditFailureDetails);
        }

        var passwordValidationErrors = LocalUserPasswordPolicy.Validate(request.Password);
        if (passwordValidationErrors.Count > 0)
        {
            return LocalUserMutationResult.FailedWithAuditDetails(passwordValidationErrors[0], PasswordPolicyAuditFailureDetails);
        }

        var normalizedRoles = NormalizeRoles(request.Roles);
        if (normalizedRoles.Count == 0)
        {
            return LocalUserMutationResult.Failed("At least one built-in role must be selected.");
        }

        try
        {
            return await ExecuteWriteAsync(
                "create local user",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var existing = await dbContext.LocalUsers.AnyAsync(x => x.Username == normalizedUsername, innerCancellationToken);
                    if (existing)
                    {
                        return LocalUserMutationResult.Failed("That username is already in use.");
                    }

                    var now = DateTime.UtcNow;
                    var user = new LocalUser
                    {
                        Id = Guid.NewGuid(),
                        Username = normalizedUsername,
                        DisplayName = NormalizeDisplayName(request.DisplayName, normalizedUsername),
                        Email = NormalizeEmail(request.Email),
                        PasswordHash = AdminPasswordHash.Create(request.Password),
                        Roles = SerializeRoles(normalizedRoles),
                        IsDisabled = request.IsDisabled,
                        IsTotpRequired = request.IsTotpRequired,
                        CreatedAtUtc = now,
                        UpdatedAtUtc = now,
                        LastPasswordResetAtUtc = now,
                        IsSeededAdmin = false
                    };

                    dbContext.LocalUsers.Add(user);
                    await dbContext.SaveChangesAsync(innerCancellationToken);
                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    public async Task<LocalUserMutationResult> UpdateAsync(Guid id, LocalUserUpsertRequest request, string actorIdentifier, CancellationToken cancellationToken = default)
    {
        var normalizedUsername = NormalizeUsername(request.Username);
        if (string.IsNullOrWhiteSpace(normalizedUsername))
        {
            return LocalUserMutationResult.Failed("Username is required.");
        }

        var normalizedRoles = NormalizeRoles(request.Roles);
        if (normalizedRoles.Count == 0)
        {
            return LocalUserMutationResult.Failed("At least one built-in role must be selected.");
        }

        try
        {
            return await ExecuteWriteAsync(
                "update local user",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserMutationResult.Failed("The selected user could not be found.");
                    }

                    var duplicate = await dbContext.LocalUsers.AnyAsync(x => x.Id != id && x.Username == normalizedUsername, innerCancellationToken);
                    if (duplicate)
                    {
                        return LocalUserMutationResult.Failed("That username is already in use.");
                    }

                    if (await WouldRemoveLastEnabledAdminAsync(dbContext, user, normalizedRoles, request.IsDisabled, innerCancellationToken))
                    {
                        return LocalUserMutationResult.Failed("At least one enabled administrator must remain available.");
                    }

                    user.SecurityStamp = Guid.NewGuid();
                    ClearPendingSetup(user);
                    user.Username = normalizedUsername;
                    user.DisplayName = NormalizeDisplayName(request.DisplayName, normalizedUsername);
                    var email = NormalizeEmail(request.Email);
                    user.IsNotificationEmailVerified = !request.IsDisabled && email == user.Email
                        && email == request.VerifiedNotificationEmail
                        && System.Net.Mail.MailAddress.TryCreate(email, out var address) && address.Address == email;
                    user.Email = email;
                    user.Roles = SerializeRoles(normalizedRoles);
                    user.IsDisabled = request.IsDisabled;
                    user.IsTotpRequired = request.IsTotpRequired;
                    user.UpdatedAtUtc = DateTime.UtcNow;

                    await dbContext.SaveChangesAsync(innerCancellationToken);
                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    public async Task<LocalUserMutationResult> DeleteAsync(Guid id, string actorIdentifier, CancellationToken cancellationToken = default)
    {
        try
        {
            return await ExecuteWriteAsync(
                "delete local user",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserMutationResult.Failed("The selected user could not be found.");
                    }

                    if (await WouldRemoveLastEnabledAdminAsync(dbContext, user, Array.Empty<string>(), true, innerCancellationToken))
                    {
                        return LocalUserMutationResult.Failed("At least one enabled administrator must remain available.");
                    }

                    dbContext.LocalUsers.Remove(user);
                    await dbContext.SaveChangesAsync(innerCancellationToken);
                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    public async Task<LocalUserMutationResult> ResetPasswordAsync(Guid id, string newPassword, string actorIdentifier, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newPassword))
        {
            return LocalUserMutationResult.FailedWithAuditDetails("A new password is required.", PasswordPolicyAuditFailureDetails);
        }

        var passwordValidationErrors = LocalUserPasswordPolicy.Validate(newPassword);
        if (passwordValidationErrors.Count > 0)
        {
            return LocalUserMutationResult.FailedWithAuditDetails(passwordValidationErrors[0], PasswordPolicyAuditFailureDetails);
        }

        try
        {
            return await ExecuteWriteAsync(
                "reset local user password",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserMutationResult.Failed("The selected user could not be found.");
                    }

                    user.SecurityStamp = Guid.NewGuid();
                    ClearPendingSetup(user);
                    user.PasswordHash = AdminPasswordHash.Create(newPassword);
                    user.LastPasswordResetAtUtc = DateTime.UtcNow;
                    user.UpdatedAtUtc = DateTime.UtcNow;
                    await dbContext.SaveChangesAsync(innerCancellationToken);

                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    public async Task<LocalUserMutationResult> ChangeOwnPasswordAsync(Guid id, string currentPassword, string newPassword, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newPassword))
        {
            return LocalUserMutationResult.FailedWithAuditDetails("A new password is required.", PasswordPolicyAuditFailureDetails);
        }

        var passwordValidationErrors = LocalUserPasswordPolicy.Validate(newPassword);
        if (passwordValidationErrors.Count > 0)
        {
            return LocalUserMutationResult.FailedWithAuditDetails(passwordValidationErrors[0], PasswordPolicyAuditFailureDetails);
        }

        try
        {
            return await ExecuteWriteAsync(
                "change local user password",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserMutationResult.Failed("The selected user could not be found.");
                    }

                    if (!AdminPasswordHash.Verify(currentPassword, user.PasswordHash))
                    {
                        return LocalUserMutationResult.FailedWithAuditDetails("The current password is incorrect.", PasswordMutationAuditFailureDetails);
                    }

                    user.SecurityStamp = Guid.NewGuid();
                    ClearPendingSetup(user);
                    user.PasswordHash = AdminPasswordHash.Create(newPassword);
                    user.LastPasswordResetAtUtc = DateTime.UtcNow;
                    user.UpdatedAtUtc = DateTime.UtcNow;
                    await dbContext.SaveChangesAsync(innerCancellationToken);

                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    public async Task<LocalUserTotpSetupResult> EnsureTotpSetupAsync(Guid id, string actorIdentifier, CancellationToken cancellationToken = default, Guid? expectedStamp = null, bool allowCreate = true)
    {
        try
        {
            return await ExecuteWriteAsync(
                "ensure local user totp setup",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserTotpSetupResult.Failed("The selected user could not be found.");
                    }

                    if (user.IsDisabled || (expectedStamp.HasValue && user.SecurityStamp != expectedStamp))
                    {
                        return LocalUserTotpSetupResult.Failed("Your session has expired. Sign in again.");
                    }

                    var now = DateTime.UtcNow;
                    string secretKey;
                    if (HasCurrentSetup(user, now))
                    {
                        secretKey = _passwordCryptoService.Decrypt(user.PendingTotpSecretEncrypted, SecretPurpose.Totp);
                    }
                    else
                    {
                        if (!allowCreate)
                        {
                            return LocalUserTotpSetupResult.Failed("Authenticator setup expired. Start setup again.");
                        }

                        secretKey = _totpService.GenerateSecretKey();
                        user.PendingTotpSecretEncrypted = _passwordCryptoService.Encrypt(secretKey, SecretPurpose.Totp);
                        user.PendingTotpCreatedAtUtc = now;
                        user.UpdatedAtUtc = now;
                        await dbContext.SaveChangesAsync(innerCancellationToken);
                    }

                    return LocalUserTotpSetupResult.Success(Clone(user), _totpService.BuildSetup(secretKey, GetTotpAccountName(user)));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserTotpSetupResult.Failed(exception.UserMessage);
        }
    }

    public async Task<LocalUserMutationResult> ConfirmTotpAsync(Guid id, string code, Guid expectedStamp, CancellationToken cancellationToken = default)
    {
        return await VerifyTotpCoreAsync(id, code, expectedStamp, requireConfirmedSecret: false, confirmSetup: true, cancellationToken);
    }

    public async Task<LocalUserMutationResult> VerifyTotpAsync(Guid id, string code, Guid expectedStamp, CancellationToken cancellationToken = default)
    {
        return await VerifyTotpCoreAsync(id, code, expectedStamp, requireConfirmedSecret: true, confirmSetup: false, cancellationToken);
    }

    public async Task<LocalUserMutationResult> RemoveTotpAsync(Guid id, string actorIdentifier, CancellationToken cancellationToken = default)
    {
        try
        {
            return await ExecuteWriteAsync(
                "remove local user totp",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserMutationResult.Failed("The selected user could not be found.");
                    }

                    user.TotpSecretEncrypted = string.Empty;
                    user.SecurityStamp = Guid.NewGuid();
                    user.TotpConfirmedAtUtc = null;
                    user.LastTotpTimeStepMatched = null;
                    ClearPendingSetup(user);
                    user.LastTotpResetAtUtc = DateTime.UtcNow;
                    user.UpdatedAtUtc = DateTime.UtcNow;
                    await dbContext.SaveChangesAsync(innerCancellationToken);

                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    public async Task RecordSuccessfulLoginAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await ExecuteBestEffortWriteAsync(
            "record local user login statistics",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                if (user is null)
                {
                    return;
                }

                user.LastLoginAtUtc = DateTime.UtcNow;
                user.TotalSuccessfulLogins += 1;
                user.UpdatedAtUtc = DateTime.UtcNow;
                await dbContext.SaveChangesAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task RecordShareCreatedAsync(string ownerKey, CancellationToken cancellationToken = default)
    {
        if (!SignInIdentity.TryGetLocalOwnerId(ownerKey, out var userId))
        {
            return;
        }

        await ExecuteBestEffortWriteAsync(
            "record local user share statistics",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == userId, innerCancellationToken);
                if (user is null)
                {
                    return;
                }

                user.TotalSharesCreated += 1;
                user.LastShareCreatedAtUtc = DateTime.UtcNow;
                user.UpdatedAtUtc = DateTime.UtcNow;
                await dbContext.SaveChangesAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    public async Task<string?> ResolveEmailAsync(string? ownerKey, CancellationToken cancellationToken = default)
    {
        if (!SignInIdentity.TryGetLocalOwnerId(ownerKey, out var userId))
        {
            return null;
        }

        return await ExecuteReadAsync(
            "resolve local user email",
            async innerCancellationToken =>
            {
                await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                return await dbContext.LocalUsers
                    .Where(x => x.Id == userId && !x.IsDisabled && x.IsNotificationEmailVerified && x.Email != string.Empty)
                    .Select(x => x.Email)
                    .SingleOrDefaultAsync(innerCancellationToken);
            },
            cancellationToken);
    }

    private Task<T> ExecuteReadAsync<T>(string operationName, Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Read, operation, cancellationToken);
    }

    private Task ExecuteWriteAsync(string operationName, Func<CancellationToken, Task> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Write, operation, cancellationToken);
    }

    private Task<T> ExecuteWriteAsync<T>(string operationName, Func<CancellationToken, Task<T>> operation, CancellationToken cancellationToken)
    {
        return _databaseOperationRunner.ExecuteAsync(operationName, DatabaseOperationPurpose.Write, operation, cancellationToken);
    }

    private async Task ExecuteBestEffortWriteAsync(string operationName, Func<CancellationToken, Task> operation, CancellationToken cancellationToken)
    {
        try
        {
            await ExecuteWriteAsync(operationName, operation, cancellationToken);
        }
        catch (DatabaseOperationException)
        {
            _logger.LogWarning("Best-effort local user database operation {OperationName} failed.", operationName);
        }
    }

    private async Task<LocalUserMutationResult> VerifyTotpCoreAsync(Guid id, string code, Guid expectedStamp, bool requireConfirmedSecret, bool confirmSetup, CancellationToken cancellationToken)
    {
        try
        {
            return await ExecuteWriteAsync(
                confirmSetup ? "confirm local user totp" : "verify local user totp",
                async innerCancellationToken =>
                {
                    await using var dbContext = await _dbContextFactory.CreateDbContextAsync(innerCancellationToken);
                    var user = await dbContext.LocalUsers.SingleOrDefaultAsync(x => x.Id == id, innerCancellationToken);
                    if (user is null)
                    {
                        return LocalUserMutationResult.Failed("The selected user could not be found.");
                    }

                    if (user.IsDisabled || user.SecurityStamp != expectedStamp)
                    {
                        return LocalUserMutationResult.Failed("Your session has expired. Sign in again.");
                    }

                    var secretKey = GetTotpSecretForVerification(user, requireConfirmedSecret, confirmSetup, out var lastTimeStepMatched, out var errorMessage);
                    if (secretKey is null)
                    {
                        return LocalUserMutationResult.Failed(errorMessage ?? "Authenticator app setup is required.");
                    }

                    if (!_totpService.VerifyCode(secretKey, code, lastTimeStepMatched, out var timeStepMatched))
                    {
                        return LocalUserMutationResult.Failed("Invalid authenticator code.");
                    }

                    if (confirmSetup)
                    {
                        user.TotpSecretEncrypted = user.PendingTotpSecretEncrypted;
                        user.SecurityStamp = Guid.NewGuid();
                        user.TotpConfirmedAtUtc = DateTime.UtcNow;
                        ClearPendingSetup(user);
                    }

                    user.LastTotpTimeStepMatched = timeStepMatched;
                    user.UpdatedAtUtc = DateTime.UtcNow;
                    await dbContext.SaveChangesAsync(innerCancellationToken);

                    return LocalUserMutationResult.Success(Clone(user));
                },
                cancellationToken);
        }
        catch (DatabaseOperationException exception)
        {
            return LocalUserMutationResult.Failed(exception.UserMessage);
        }
    }

    private async Task<bool> WouldRemoveLastEnabledAdminAsync(SekuraShareDbContext dbContext, LocalUser user, IReadOnlyCollection<string> resultingRoles, bool resultingDisabled, CancellationToken cancellationToken)
    {
        var currentRoles = ParseRoles(user.Roles);
        var currentlyEnabledAdmin = !user.IsDisabled && currentRoles.Contains(_adminRoleName, StringComparer.OrdinalIgnoreCase);
        var stillEnabledAdmin = !resultingDisabled && resultingRoles.Contains(_adminRoleName, StringComparer.OrdinalIgnoreCase);

        if (!currentlyEnabledAdmin || stillEnabledAdmin)
        {
            return false;
        }

        var users = await dbContext.LocalUsers.AsNoTracking().ToListAsync(cancellationToken);
        var enabledAdminCount = users.Count(candidate => !candidate.IsDisabled && ParseRoles(candidate.Roles).Contains(_adminRoleName, StringComparer.OrdinalIgnoreCase));
        return enabledAdminCount <= 1;
    }

    private IReadOnlyCollection<string> NormalizeRoles(IEnumerable<string> roles)
    {
        var availableRoles = GetAvailableRoles();
        var normalized = roles
            .Where(role => !string.IsNullOrWhiteSpace(role))
            .Select(role => role.Trim())
            .Where(role => availableRoles.Contains(role, StringComparer.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (normalized.Contains(_adminRoleName, StringComparer.OrdinalIgnoreCase)
            && !normalized.Contains(_userRoleName, StringComparer.OrdinalIgnoreCase))
        {
            normalized.Add(_userRoleName);
        }

        return normalized;
    }

    private static IReadOnlyCollection<string> ParseRoles(string? roles)
    {
        return (roles ?? string.Empty)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string SerializeRoles(IReadOnlyCollection<string> roles)
    {
        return string.Join(';', roles.OrderBy(role => role, StringComparer.OrdinalIgnoreCase));
    }

    private static string NormalizeUsername(string? username)
    {
        return string.IsNullOrWhiteSpace(username) ? string.Empty : username.Trim().ToLowerInvariant();
    }

    private static string NormalizeDisplayName(string? displayName, string fallbackUsername)
    {
        var normalized = (displayName ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return fallbackUsername;
        }

        return normalized.Length <= 256 ? normalized : normalized[..256];
    }

    private static string NormalizeEmail(string? email)
    {
        var normalized = string.IsNullOrWhiteSpace(email) ? string.Empty : email.Trim().ToLowerInvariant();
        return normalized.Length <= 256 ? normalized : normalized[..256];
    }

    private static string GetTotpAccountName(LocalUser user)
    {
        return string.IsNullOrWhiteSpace(user.Email) ? user.Username : user.Email;
    }

    private string? GetTotpSecretForVerification(LocalUser user, bool requireConfirmedSecret, bool confirmSetup, out long? lastTimeStepMatched, out string? errorMessage)
    {
        lastTimeStepMatched = user.LastTotpTimeStepMatched;
        errorMessage = null;

        if (confirmSetup)
        {
            if (!HasCurrentSetup(user, DateTime.UtcNow))
            {
                errorMessage = "Authenticator setup expired. Start setup again.";
                return null;
            }

            lastTimeStepMatched = null;
            return _passwordCryptoService.Decrypt(user.PendingTotpSecretEncrypted, SecretPurpose.Totp);
        }

        if (string.IsNullOrWhiteSpace(user.TotpSecretEncrypted))
        {
            errorMessage = "Authenticator app setup is required.";
            return null;
        }

        if (requireConfirmedSecret && user.TotpConfirmedAtUtc is null)
        {
            errorMessage = "Authenticator app setup must be confirmed before sign-in.";
            return null;
        }

        return _passwordCryptoService.Decrypt(user.TotpSecretEncrypted, SecretPurpose.Totp);
    }

    /// <summary>A pending key is usable only within the fixed enrollment window.</summary>
    private static bool HasCurrentSetup(LocalUser user, DateTime now) =>
        !string.IsNullOrWhiteSpace(user.PendingTotpSecretEncrypted)
        && user.PendingTotpCreatedAtUtc is { } created
        && created <= now && now - created < LocalSessionValidator.EnrollmentLifetime;

    /// <summary>Clear both values together on every change of account credentials.</summary>
    private static void ClearPendingSetup(LocalUser user)
    {
        user.PendingTotpSecretEncrypted = string.Empty;
        user.PendingTotpCreatedAtUtc = null;
    }

    private bool TryEncryptPlaintextTotpSecret(string storedValue, out string encryptedValue)
    {
        encryptedValue = storedValue;

        if (string.IsNullOrWhiteSpace(storedValue) || storedValue.Length > 128)
        {
            return false;
        }

        var normalizedSecret = NormalizeTotpSecretCandidate(storedValue);
        if (!LooksLikePlaintextTotpSecret(normalizedSecret) || CanDecrypt(storedValue))
        {
            return false;
        }

        encryptedValue = _passwordCryptoService.Encrypt(normalizedSecret, SecretPurpose.Totp);
        return true;
    }

    private bool CanDecrypt(string storedValue)
    {
        try
        {
            _passwordCryptoService.Decrypt(storedValue, SecretPurpose.Totp);
            return true;
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException or InvalidOperationException)
        {
            return false;
        }
    }

    private static string NormalizeTotpSecretCandidate(string storedValue)
    {
        return storedValue.Trim().Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
    }

    private static bool LooksLikePlaintextTotpSecret(string value)
    {
        return value.Length is >= 16 and <= 128
            && value.All(character => character is >= 'A' and <= 'Z' or >= '2' and <= '7');
    }

    private static LocalUser Clone(LocalUser source)
    {
        return new LocalUser
        {
            Id = source.Id,
            SecurityStamp = source.SecurityStamp,
            Username = source.Username,
            DisplayName = source.DisplayName,
            Email = source.Email,
            IsNotificationEmailVerified = source.IsNotificationEmailVerified,
            PasswordHash = source.PasswordHash,
            Roles = source.Roles,
            IsDisabled = source.IsDisabled,
            IsSeededAdmin = source.IsSeededAdmin,
            IsTotpRequired = source.IsTotpRequired,
            TotpSecretEncrypted = source.TotpSecretEncrypted,
            TotpConfirmedAtUtc = source.TotpConfirmedAtUtc,
            LastTotpTimeStepMatched = source.LastTotpTimeStepMatched,
            PendingTotpSecretEncrypted = source.PendingTotpSecretEncrypted,
            PendingTotpCreatedAtUtc = source.PendingTotpCreatedAtUtc,
            LastTotpResetAtUtc = source.LastTotpResetAtUtc,
            CreatedAtUtc = source.CreatedAtUtc,
            UpdatedAtUtc = source.UpdatedAtUtc,
            LastLoginAtUtc = source.LastLoginAtUtc,
            LastShareCreatedAtUtc = source.LastShareCreatedAtUtc,
            LastPasswordResetAtUtc = source.LastPasswordResetAtUtc,
            TotalSuccessfulLogins = source.TotalSuccessfulLogins,
            TotalSharesCreated = source.TotalSharesCreated
        };
    }
}
