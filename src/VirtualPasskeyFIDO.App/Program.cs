using Avalonia;
using VirtualPasskeyFIDO.App.Platform;

namespace VirtualPasskeyFIDO.App;

internal static class Program
{
    public static SingleInstance? Instance { get; private set; }

    [STAThread]
    public static int Main(string[] args)
    {
        Instance = SingleInstance.TryAcquire();
        if (Instance == null) return 0;

        try
        {
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args, Avalonia.Controls.ShutdownMode.OnExplicitShutdown);
        }
        finally { Instance.Dispose(); }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace();
}
