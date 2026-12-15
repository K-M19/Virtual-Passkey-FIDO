using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using VirtualPasskeyFIDO.Desktop;

namespace VirtualPasskeyFIDO.App;

public sealed class App : Application
{
    public override void Initialize()
    {
        Styles.Add(new FluentTheme());
        RequestedThemeVariant = ThemeVariant.Default;
        Name = "Virtual Passkey FIDO";
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var (settings, loadError) = Settings.Load(Settings.DefaultSettingsDir());
            var controller = new AppController(desktop, settings);
            _ = controller.RunAsync(loadError);
        }
        base.OnFrameworkInitializationCompleted();
    }
}
