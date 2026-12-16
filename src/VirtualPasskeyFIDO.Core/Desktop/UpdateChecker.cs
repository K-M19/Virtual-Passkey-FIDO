using System.Text.RegularExpressions;

namespace VirtualPasskeyFIDO.Desktop;

public static partial class UpdateChecker
{
    public const string VersionUrl = "https://raw.githubusercontent.com/K-M19/Virtual-Passkey-FIDO/refs/heads/main/Version.txt";
    public const string ReleasesUrl = "https://github.com/K-M19/Virtual-Passkey-FIDO/releases/latest";

    static readonly HttpClient Http = CreateClient();

    static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("VirtualPasskeyFIDO-UpdateCheck");
        return client;
    }

    [GeneratedRegex(@"^\d+(\.\d+){1,3}$")] private static partial Regex VersionPattern();


    public static string? ParseVersion(string? text)
    {
        var line = (text ?? "").TrimStart('﻿').Split('\n', 2)[0].Trim();
        if (line.StartsWith('v') || line.StartsWith('V')) line = line[1..];
        return VersionPattern().IsMatch(line) ? line : null;
    }

    public static bool IsDifferent(string current, string latest)
    {
        static Version? Norm(string v) =>
            Version.TryParse(v, out var x) ? new Version(x.Major, x.Minor, Math.Max(x.Build, 0), Math.Max(x.Revision, 0)) : null;
        var a = Norm(current); var b = Norm(latest);
        return a == null || b == null ? !string.Equals(current.Trim(), latest.Trim(), StringComparison.OrdinalIgnoreCase) : a != b;
    }

    public static async Task<string?> CheckAsync(Settings settings, CancellationToken ct = default)
    {
        try
        {
            var latest = ParseVersion(await Http.GetStringAsync(VersionUrl, ct).ConfigureAwait(false));
            if (latest == null || !IsDifferent(AppInfo.Version, latest)) return null;
            if (settings.IgnoredUpdateVersion != "" && !IsDifferent(settings.IgnoredUpdateVersion, latest)) return null;
            return latest;
        }
        catch { return null; }
    }
}
