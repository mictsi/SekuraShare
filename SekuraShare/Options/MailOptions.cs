namespace SekuraShare.Options;

public class MailOptions
{
    public const string SectionName = "Mail";

    public string SmtpHost { get; set; } = string.Empty;
    public int Port { get; set; } = 587;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public bool UseTls { get; set; } = true;
    public string SenderEmail { get; set; } = string.Empty;
    public string SenderDisplayName { get; set; } = "SekuraShare";
    public string AdminNotificationRecipients { get; set; } = string.Empty;
    public bool NotifyAdminsOnShareAccess { get; set; } = true;
    public bool NotifyCreatorOnShareAccess { get; set; } = true;
    public string ShareAccessedSubjectTemplate { get; set; } = "One-time share released";
    public string ShareAccessedBodyTemplate { get; set; } = "A share was released at {{AccessedAt}} ({{TimeZoneId}}). Sign in to check the dashboard. Release does not confirm that the recipient viewed the secret.";
}
