using System.Diagnostics;
using System.Runtime.InteropServices;

namespace VirtualPasskeyFIDO.UI.Platform;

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

    [DllImport("user32.dll")]
    static extern short GetKeyState(int virtualKey);

    public static bool IsCapsLockOn()
    {
        try
        {
            if (OperatingSystem.IsWindows()) return (GetKeyState(0x14) & 1) != 0;
            return Console.CapsLock;
        }
        catch { return false; }
    }

    [DllImport("user32.dll")]
    static extern uint GetDpiForSystem();

    public static float DisplayScale()
    {
        try
        {
            if (OperatingSystem.IsWindows()) return Math.Clamp(GetDpiForSystem() / 96f, 1f, 4f);
            if (float.TryParse(Environment.GetEnvironmentVariable("GDK_SCALE"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var f) && f >= 1) return Math.Min(f, 4f);
        }
        catch { }
        return 1f;
    }

    public static string? FindUiFont()
    {
        var candidates = OperatingSystem.IsWindows()
            ? new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts", "segoeui.ttf"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts", "tahoma.ttf"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts", "arial.ttf"),
            }
            : new[]
            {
                "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-Regular.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
                "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
            };
        return candidates.FirstOrDefault(File.Exists);
    }

    public static string DriverName => OperatingSystem.IsWindows() ? "usbip-win2" : "usbip (linux-tools) + vhci-hcd";
    public static string HostName => OperatingSystem.IsWindows() ? "Windows" : "Linux";
}
