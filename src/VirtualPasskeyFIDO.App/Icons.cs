using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Platform;

namespace VirtualPasskeyFIDO.App;

public static class Icons
{
    static Bitmap? _logo;
    static WindowIcon? _window;

    public static Bitmap Logo => _logo ??= Load();
    public static WindowIcon Window() => _window ??= new WindowIcon(Logo);

    static Bitmap Load()
    {
        using var stream = AssetLoader.Open(new Uri("avares://vfido/app.png"));
        return new Bitmap(stream);
    }
}
