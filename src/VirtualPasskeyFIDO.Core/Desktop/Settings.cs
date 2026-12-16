using System.Text.Json;
using System.Text.Json.Serialization;

namespace VirtualPasskeyFIDO.Desktop;

public static class AppInfo
{
    public static string Version => typeof(AppInfo).Assembly.GetName().Version?.ToString(3) ?? "unknown";
    public const string Author = "K-M19";
    public const string AuthorURL = "https://github.com/K-M19";
}

public sealed class Settings
{
    public const int DefaultAutoLogoutMinutes = 5;
    public const int MaxAutoLogoutMinutes = 24 * 60;
    public const string SettingsFileName = "settings.json";
    public const string VaultExtension = ".vpkf";

    [JsonPropertyName("vault_path")] public string VaultPath { get; set; } = "";
    [JsonPropertyName("backup_dir"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public string BackupDir { get; set; } = "";
    [JsonPropertyName("backup_timestamps"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool BackupTimestamps { get; set; }
    [JsonPropertyName("usbip_path"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public string UsbipPath { get; set; } = "";
    [JsonPropertyName("approval_timeout_seconds")] public int ApprovalTimeoutSeconds { get; set; } = 30;
    [JsonPropertyName("auto_attach")] public bool AutoAttach { get; set; } = true;
    [JsonPropertyName("auto_logout_enabled")] public bool AutoLogoutEnabled { get; set; } = true;
    [JsonPropertyName("auto_logout_minutes")] public int AutoLogoutMinutes { get; set; } = DefaultAutoLogoutMinutes;
    [JsonPropertyName("ignored_update_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public string IgnoredUpdateVersion { get; set; } = "";

    [JsonIgnore] public string Dir { get; private set; } = "";
    [JsonIgnore] string FilePath => Path.Combine(Dir, SettingsFileName);

    static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static string DefaultSettingsDir()
    {
        var appImage = Environment.GetEnvironmentVariable("APPIMAGE");
        if (!string.IsNullOrEmpty(appImage)) return Path.GetDirectoryName(appImage)!;
        var exe = Environment.ProcessPath;
        if (exe != null)
        {
            try { var target = File.ResolveLinkTarget(exe, true); if (target != null) exe = target.FullName; } catch { }
            return Path.GetDirectoryName(exe)!;
        }
        return AppContext.BaseDirectory;
    }

    public static Settings DefaultSettings(string dir) => new() { Dir = dir };

    public static (Settings, Exception?) Load(string dir)
    {
        var path = Path.Combine(dir, SettingsFileName);
        if (!File.Exists(path)) return (DefaultSettings(dir), null);
        try
        {
            var s = JsonSerializer.Deserialize<Settings>(File.ReadAllBytes(path)) ?? DefaultSettings(dir);
            s.Dir = dir;
            if (s.AutoLogoutMinutes < 1 || s.AutoLogoutMinutes > MaxAutoLogoutMinutes) s.AutoLogoutMinutes = DefaultAutoLogoutMinutes;
            s.VaultPath = s.Absolute(s.VaultPath);
            s.BackupDir = s.Absolute(s.BackupDir);
            return (s, null);
        }
        catch (Exception e) { return (DefaultSettings(dir), e); }
    }

    string Absolute(string p) => p == "" || Path.IsPathRooted(p) ? p : Path.GetFullPath(Path.Combine(Dir, p));

    string Relative(string p)
    {
        if (p == "" || Dir == "") return p;
        var rel = Path.GetRelativePath(Dir, p);
        if (rel == "." || rel == ".." || rel.StartsWith(".." + Path.DirectorySeparatorChar) || Path.IsPathRooted(rel)) return p;
        return rel;
    }

    public void Save()
    {
        var copy = (Settings)MemberwiseClone();
        copy.VaultPath = Relative(VaultPath);
        copy.BackupDir = Relative(BackupDir);
        FileUtil.WriteFileAtomic(FilePath, JsonSerializer.SerializeToUtf8Bytes(copy, JsonOptions));
    }
}

public static class FileUtil
{
    public static bool SamePath(string a, string b)
    {
        a = Path.GetFullPath(a).TrimEnd(Path.DirectorySeparatorChar);
        b = Path.GetFullPath(b).TrimEnd(Path.DirectorySeparatorChar);
        return string.Equals(a, b, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    public static void WriteFileAtomic(string path, byte[] data, bool overwrite = true)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path))!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $"{Path.GetFileName(path)}.tmp-{Guid.NewGuid():N}");
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var fs = new FileStream(tmp, options)) { fs.Write(data); fs.Flush(true); }
            File.Move(tmp, path, overwrite);
        }
        catch
        {
            try { File.Delete(tmp); } catch { }
            throw;
        }
    }
}
