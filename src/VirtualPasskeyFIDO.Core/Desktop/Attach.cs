using System.Diagnostics;
using System.Text.RegularExpressions;

namespace VirtualPasskeyFIDO.Desktop;

public enum DriverFlavor { None, UsbipWin2, Legacy }

public sealed record DriverInfo(bool Found = false, string Path = "", DriverFlavor Flavor = DriverFlavor.None, string Version = "")
{
    public override string ToString() => !Found ? "not installed"
        : Flavor == DriverFlavor.UsbipWin2 ? (Version != "" ? $"usbip-win2 {Version}" : "usbip-win2")
        : $"usbip ({Path})";
}

public interface IAttacher
{
    DriverInfo Driver();
    Task<int> AttachAsync(CancellationToken ct);
    void Detach(int port);
    void StopAttempts();
}

public sealed class DriverNotFoundException() : Exception("the USB/IP driver (usbip-win2) is not installed");

public sealed partial class UsbipAttacher : IAttacher
{
    public const string BusID = "2-2";
    public const string UsbipWin2DownloadURL = "https://github.com/vadimgrn/usbip-win2/releases/latest";
    const string VhciDir = "/sys/devices/platform/vhci_hcd.0";

    readonly Func<string> _override;
    readonly object _mu = new();
    DriverInfo _cached = new();
    DateTime _cachedAt;
    public string Address { get; set; } = "127.0.0.1";

    public UsbipAttacher(Func<string> overridePath) => _override = overridePath;

    IEnumerable<string> Candidates()
    {
        yield return _override();
        if (OperatingSystem.IsWindows())
        {
            foreach (var env in new[] { "ProgramFiles", "ProgramW6432" })
                if (Environment.GetEnvironmentVariable(env) is { Length: > 0 } dir) yield return System.IO.Path.Combine(dir, "USBip", "usbip.exe");
            var exeDir = AppContext.BaseDirectory;
            yield return System.IO.Path.Combine(exeDir, "usbip.exe");
            yield return System.IO.Path.Combine(exeDir, "usbip", "bin", "usbip.exe");
            foreach (var p in FindOnPath("usbip.exe")) yield return p;
        }
        else
        {
            foreach (var p in FindOnPath("usbip")) yield return p;
            if (Directory.Exists("/usr/lib/linux-tools"))
            {
                var found = Directory.GetDirectories("/usr/lib/linux-tools").Select(d => System.IO.Path.Combine(d, "usbip")).Where(File.Exists).Order().ToList();
                if (found.Count > 0) yield return found[^1];
            }
            foreach (var p in new[] { "/usr/sbin/usbip", "/usr/bin/usbip", "/usr/local/sbin/usbip", "/usr/local/bin/usbip" }) yield return p;
        }
    }

    static IEnumerable<string> FindOnPath(string name) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(System.IO.Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(d => System.IO.Path.Combine(d, name)).Where(File.Exists).Take(1);


    static string? FindSystemTool(string name)
    {
        var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(System.IO.Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Concat(["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]);
        return dirs.Select(d => System.IO.Path.Combine(d, name)).FirstOrDefault(File.Exists);
    }

    public DriverInfo Driver()
    {
        lock (_mu)
        {
            if (_cachedAt != default && DateTime.UtcNow - _cachedAt < TimeSpan.FromSeconds(5)) return _cached;
            _cached = FindDriver();
            _cachedAt = DateTime.UtcNow;
            return _cached;
        }
    }

    [GeneratedRegex(@"^v?\d+(\.\d+)+\S*$")] private static partial Regex VersionPattern();
    [GeneratedRegex(@"port\s+(\d+)", RegexOptions.IgnoreCase)] private static partial Regex PortPattern();

    DriverInfo FindDriver()
    {
        foreach (var path in Candidates())
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
            if (_cached.Found && _cached.Path == path) return _cached;
            var driver = new DriverInfo(true, path, DriverFlavor.Legacy);
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                var (output, code) = Task.Run(() => RunPlain(path, ["--version"], cts.Token)).GetAwaiter().GetResult();
                var version = output.Trim();
                if (code == 0 && VersionPattern().IsMatch(version)) driver = driver with { Flavor = DriverFlavor.UsbipWin2, Version = version };
            }
            catch { }
            return driver;
        }
        return new DriverInfo();
    }

    public async Task<int> AttachAsync(CancellationToken ct)
    {
        var driver = Driver();
        if (!driver.Found) throw new DriverNotFoundException();
        var args = new List<string> { "attach", "-r", Address, "-b", BusID };
        if (driver.Flavor == DriverFlavor.UsbipWin2) args.AddRange(["--once", "--terse"]);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(30));
        var before = OperatingSystem.IsLinux() ? LinuxUsedPorts() : null;
        var (output, code) = await Run(driver.Path, args, cts.Token).ConfigureAwait(false);
        if (code != 0) throw new IOException($"usbip attach failed: {Describe(output, code)}");
        var port = ParseAttachedPort(output);
        if (port == 0 && before != null)
            foreach (var p in LinuxUsedPorts()) if (!before.Contains(p)) port = p;
        return port;
    }

    public void Detach(int port)
    {
        var driver = Driver();
        if (!driver.Found) throw new DriverNotFoundException();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var (output, code) = Task.Run(() => Run(driver.Path, ["detach", "-p", port.ToString()], cts.Token)).GetAwaiter().GetResult();
        if (code != 0) throw new IOException($"usbip detach failed: {Describe(output, code)}");
    }

    public void StopAttempts()
    {
        var driver = Driver();
        if (driver.Flavor != DriverFlavor.UsbipWin2) return;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { Task.Run(() => Run(driver.Path, ["attach", "-x", "-r", Address, "-b", BusID], cts.Token)).GetAwaiter().GetResult(); } catch { }
    }

    internal static int ParseAttachedPort(string output)
    {
        if (int.TryParse(output.Trim(), out var port)) return port;
        var m = PortPattern().Match(output);
        return m.Success ? int.Parse(m.Groups[1].Value) : 0;
    }

    static string Describe(string output, int code) => output.Trim() is { Length: > 0 } t ? t : $"exit code {code}";

    static async Task<(string, int)> Run(string path, List<string> args, CancellationToken ct)
    {
        if (OperatingSystem.IsLinux() && args.Count > 0 && args[0] is "attach" or "detach")
        {
            if (args[0] == "attach" && !Directory.Exists(VhciDir))
            {
                var modprobe = FindSystemTool("modprobe") ?? throw new IOException("modprobe not found (install the 'kmod' package)");
                var (o, c) = await Elevated(modprobe, ["vhci-hcd"], ct).ConfigureAwait(false);
                if (c != 0) return (o, c);
            }
            return await Elevated(path, args, ct).ConfigureAwait(false);
        }
        return await RunPlain(path, args, ct).ConfigureAwait(false);
    }

    static Task<(string, int)> Elevated(string path, List<string> args, CancellationToken ct)
    {
        if (Environment.UserName == "root" || IsRoot()) return RunPlain(path, args, ct);
        var hasDisplay = (Environment.GetEnvironmentVariable("DISPLAY") ?? "") + (Environment.GetEnvironmentVariable("WAYLAND_DISPLAY") ?? "") != "";
        var pkexec = FindSystemTool("pkexec");
        if (pkexec != null && hasDisplay) return RunPlain(pkexec, [path, .. args], ct);
        var sudo = FindSystemTool("sudo");
        if (sudo != null) return RunPlain(sudo, ["-n", path, .. args], ct);
        return RunPlain(path, args, ct);
    }

    static bool IsRoot()
    {
        try { return File.ReadAllLines("/proc/self/status").FirstOrDefault(l => l.StartsWith("Uid:"))?.Split('\t', ' ', StringSplitOptions.RemoveEmptyEntries)[1] == "0"; }
        catch { return false; }
    }

    static async Task<(string, int)> RunPlain(string path, IEnumerable<string> args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(path)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = System.IO.Path.GetDirectoryName(path) ?? "",
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi) ?? throw new IOException($"could not start {path}");
        var stdout = proc.StandardOutput.ReadToEndAsync(ct);
        var stderr = proc.StandardError.ReadToEndAsync(ct);
        try { await proc.WaitForExitAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { try { proc.Kill(true); } catch { } throw; }
        return ((await stdout.ConfigureAwait(false)) + (await stderr.ConfigureAwait(false)), proc.ExitCode);
    }

    static HashSet<int> LinuxUsedPorts()
    {
        var used = new HashSet<int>();
        foreach (var name in new[] { "status", "status.1", "status.2" })
        {
            string[] lines;
            try { lines = File.ReadAllLines(System.IO.Path.Combine(VhciDir, name)); } catch { continue; }
            foreach (var line in lines.Skip(1))
            {
                var f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (f.Length >= 3 && f[2] == "006" && int.TryParse(f[1], out var port)) used.Add(port);
            }
        }
        return used;
    }
}
