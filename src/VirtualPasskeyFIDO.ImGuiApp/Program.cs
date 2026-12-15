using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.UI.Platform;

namespace VirtualPasskeyFIDO.UI;

internal static class Program
{
    public static SingleInstance? Instance { get; private set; }

    [STAThread]
    public static int Main(string[] args)
    {
        NativePreload.Run();
        Instance = SingleInstance.TryAcquire();
        if (Instance == null) return 0;
        var dir = Settings.DefaultSettingsDir();
        try
        {
            var (settings, loadError) = Settings.Load(dir);
            using var app = new UiApp(settings, loadError);
            app.Run();
            return 0;
        }
        catch (Exception e)
        {
            try { File.WriteAllText(Path.Combine(dir, "vfido-crash.log"), $"{DateTime.Now:O}\n{e}\n"); } catch { }
            return 1;
        }
        finally { Instance.Dispose(); }
    }
}
