using Microsoft.AspNetCore.DataProtection;

namespace SekuraShare.Services;

/// <summary>Shares the authentication and antiforgery key ring across replicas of one deployment.</summary>
internal static class PersistentKeyRing
{
    public static void AddPersistentKeyRing(this IServiceCollection services, IConfiguration configuration, IWebHostEnvironment environment)
    {
        var path = configuration["DataProtection:KeyRingPath"];
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var webRoot = environment.WebRootPath ?? Path.Combine(environment.ContentRootPath, "wwwroot");
        if (!Path.IsPathFullyQualified(path) || IsInsideWebRoot(path, webRoot))
        {
            throw new InvalidOperationException("DataProtection:KeyRingPath must be an absolute path outside the web root.");
        }

        var directory = OperatingSystem.IsWindows()
            ? Directory.CreateDirectory(path)
            : Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        services.AddDataProtection()
            .SetApplicationName("SekuraShare")
            .PersistKeysToFileSystem(directory);
    }

    private static bool IsInsideWebRoot(string path, string webRoot)
    {
        var relative = Path.GetRelativePath(webRoot, path);
        return !Path.IsPathRooted(relative) && relative != ".."
            && !relative.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal);
    }
}
