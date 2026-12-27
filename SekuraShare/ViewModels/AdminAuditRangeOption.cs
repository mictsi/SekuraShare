namespace SekuraShare.ViewModels;

public static class AdminAuditRangeOption
{
    public const string LastDay = "last-day";
    public const string ThisWeek = "this-week";
    public const string ThisMonth = "this-month";
    public const string Last3Months = "last-3-months";
    public const string Last6Months = "last-6-months";
    public const string All = "all";

    public static readonly IReadOnlyList<string> AllValues =
    [
        LastDay,
        ThisWeek,
        ThisMonth,
        Last3Months,
        Last6Months,
        All
    ];

    public static string Normalize(string? value)
    {
        var normalized = string.IsNullOrWhiteSpace(value) ? All : value.Trim().ToLowerInvariant();
        return AllValues.Contains(normalized, StringComparer.Ordinal) ? normalized : All;
    }

    public static DateTime? StartUtc(string normalizedRange, DateTimeOffset now, TimeZoneInfo zone)
    {
        if (normalizedRange == LastDay)
        {
            return now.UtcDateTime.AddDays(-1);
        }

        var local = TimeZoneInfo.ConvertTime(now, zone).DateTime;
        var start = normalizedRange switch
        {
            ThisWeek => local.Date.AddDays(-(((int)local.DayOfWeek + 6) % 7)),
            ThisMonth => new DateTime(local.Year, local.Month, 1),
            Last3Months => local.AddMonths(-3),
            Last6Months => local.AddMonths(-6),
            _ => (DateTime?)null
        };
        if (start is not DateTime boundary)
        {
            return null;
        }

        // Include the first occurrence of a repeated boundary, or the first valid time after a gap.
        while (zone.IsInvalidTime(boundary))
        {
            boundary = boundary.AddMinutes(1);
        }

        return zone.IsAmbiguousTime(boundary)
            ? new DateTimeOffset(boundary, zone.GetAmbiguousTimeOffsets(boundary).Max()).UtcDateTime
            : TimeZoneInfo.ConvertTimeToUtc(boundary, zone);
    }

    public static string GetLabel(string value)
    {
        return Normalize(value) switch
        {
            LastDay => "Last day",
            ThisWeek => "This week",
            ThisMonth => "This month",
            Last3Months => "Last 3 months",
            Last6Months => "Last 6 months",
            _ => "All logs"
        };
    }
}