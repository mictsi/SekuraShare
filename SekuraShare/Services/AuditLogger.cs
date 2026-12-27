using Microsoft.Extensions.Options;
using SekuraShare.Options;
using SekuraShare.Models;

namespace SekuraShare.Services;

public class AuditLogger : IAuditLogger
{
    private readonly IAuditLogSink _auditLogSink;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly IApplicationTime _applicationTime;
    private readonly ILogger<AuditLogger> _logger;
    private readonly ConsoleAuditLoggingOptions _consoleAuditLoggingOptions;

    public AuditLogger(
        IAuditLogSink auditLogSink,
        IHttpContextAccessor httpContextAccessor,
        IApplicationTime applicationTime,
        ILogger<AuditLogger> logger,
        IOptions<ConsoleAuditLoggingOptions> consoleAuditLoggingOptions)
    {
        _auditLogSink = auditLogSink;
        _httpContextAccessor = httpContextAccessor;
        _applicationTime = applicationTime;
        _logger = logger;
        _consoleAuditLoggingOptions = consoleAuditLoggingOptions.Value;
    }

    private static string? SanitizeForLogging(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        // Remove line breaks to mitigate log forging in plain-text logs
        return value
            .Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", string.Empty, StringComparison.Ordinal);
    }

    public async Task LogAsync(
        string actorType,
        string actorIdentifier,
        string operation,
        bool success,
        string? targetType = null,
        string? targetId = null,
        string? details = null,
        CancellationToken cancellationToken = default)
    {
        var context = _httpContextAccessor.HttpContext;
        var sanitizedActorType = SanitizeForLogging(actorType) ?? string.Empty;
        var external = actorType is "external-user" or "oidc-user";
        var sanitizedActorIdentifier = external ? "recipient" : SanitizeForLogging(actorIdentifier) ?? string.Empty;
        var sanitizedOperation = SanitizeForLogging(operation) ?? string.Empty;
        var sanitizedTargetType = SanitizeForLogging(targetType);
        var sanitizedTargetId = SanitizeForLogging(targetId);
        // Only fixed messages may enter history. Exception text, tokens and form values are excluded.
        var sanitizedDetails = details switch
        {
            "sign-in-completed" or "authentication-failed" or "remote-failure" or "challenge-issued"
                or "Invalid login attempt." or "Password policy validation failed." or "Released by server."
                or "Share expired." or "Information request expired." or "Access code mismatch."
                or "Unapproved Entra recipient." or "Email mismatch." or "Invalid access code format." => details,
            _ => null
        };
        var sanitizedCorrelationId = SanitizeForLogging(context?.TraceIdentifier);

        var audit = new AuditLog
        {
            TimestampUtc = _applicationTime.UtcNow,
            ActorType = sanitizedActorType,
            ActorIdentifier = sanitizedActorIdentifier,
            Operation = sanitizedOperation,
            Success = success,
            TargetType = sanitizedTargetType,
            TargetId = sanitizedTargetId,
            Details = sanitizedDetails,
            CorrelationId = sanitizedCorrelationId
        };

        try
        {
            await _auditLogSink.AddAuditAsync(audit, cancellationToken);
        }
        catch (Exception)
        {
            _logger.LogError("Audit persistence failed for {Operation}, correlation {CorrelationId}.",
                sanitizedOperation, sanitizedCorrelationId);
        }

        if (!_consoleAuditLoggingOptions.Enabled)
        {
            return;
        }

        var configuredLevel = _consoleAuditLoggingOptions.Level?.Trim().ToUpperInvariant();
        if (success && configuredLevel == "ERROR")
        {
            return;
        }

        var level = !success ? LogLevel.Error : configuredLevel == "DEBUG" ? LogLevel.Debug : LogLevel.Information;
        _logger.Log(level, "Audit {Operation} success={Success} actorType={ActorType} correlation={CorrelationId}",
            sanitizedOperation, success, sanitizedActorType, sanitizedCorrelationId);
    }
}
