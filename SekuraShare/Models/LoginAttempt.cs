namespace SekuraShare.Models;

public sealed class LoginAttempt
{
    public string AccountKey { get; set; } = string.Empty;
    public Guid Revision { get; set; }
    public int Attempts { get; set; }
    public DateTime LastAttemptUtc { get; set; }
    public DateTime? PausedUntilUtc { get; set; }
}
