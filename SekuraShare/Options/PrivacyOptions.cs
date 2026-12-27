namespace SekuraShare.Options;

/// <summary>Maximum age of identifiable application audit history before scheduled pruning.</summary>
public sealed class PrivacyOptions
{
    public int AuditRetentionDays { get; set; } = 90;
}
