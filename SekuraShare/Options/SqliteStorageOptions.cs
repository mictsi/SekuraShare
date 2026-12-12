namespace SekuraShare.Options;

public class SqliteStorageOptions
{
    public const string SectionName = "SqliteStorage";

    public string ConnectionString { get; set; } = "Data Source=App_Data/sekurashare.db";
    public bool ApplyMigrationsOnStartup { get; set; } = true;
}