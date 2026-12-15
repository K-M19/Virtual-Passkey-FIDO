using System.Diagnostics;

namespace VirtualPasskeyFIDO.App.Platform;

public static class Os
{
    public static void OpenUrl(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows()) Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            else Process.Start(new ProcessStartInfo("xdg-open", url) { UseShellExecute = false });
        }
        catch { }
    }

    static string ExePath => Environment.GetEnvironmentVariable("APPIMAGE") is { Length: > 0 } appImage ? appImage
        : Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "vfido");

    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string RunValue = "Virtual Passkey FIDO";
    static string AutostartFile => Path.Combine(
        Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } c ? c : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config"),
        "autostart", "virtual-passkey-fido.desktop");

    public static bool RunAtSignIn()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RunKey);
                return key?.GetValue(RunValue) is string;
            }
            return File.Exists(AutostartFile);
        }
        catch { return false; }
    }

    public static void SetRunAtSignIn(bool enabled)
    {
        if (OperatingSystem.IsWindows())
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RunKey);
            if (enabled) key.SetValue(RunValue, $"\"{ExePath}\"");
            else key.DeleteValue(RunValue, false);
            return;
        }
        if (enabled)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(AutostartFile)!);
            File.WriteAllText(AutostartFile,
                $"[Desktop Entry]\nType=Application\nName=Virtual Passkey FIDO\nExec=\"{ExePath}\"\nX-GNOME-Autostart-enabled=true\nTerminal=false\n");
        }
        else if (File.Exists(AutostartFile)) File.Delete(AutostartFile);
    }

    public static string DriverName => OperatingSystem.IsWindows() ? "usbip-win2" : "usbip (linux-tools) + vhci-hcd";
    public static string HostName => OperatingSystem.IsWindows() ? "Windows" : "Linux";
}
