using System.Net.Sockets;
using System.Text;

namespace VirtualPasskeyFIDO.App.Platform;

public sealed class SingleInstance : IDisposable
{
    readonly Socket _listener;
    readonly string _path;
    readonly CancellationTokenSource _cts = new();

    public event Action? ShowRequested;

    SingleInstance(Socket listener, string path) { _listener = listener; _path = path; _ = AcceptLoop(); }

    static string SocketPath()
    {
        var name = $"vfido-{Environment.UserName}.sock";
        var dir = OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") is { Length: > 0 } run ? run : Path.GetTempPath();
        return Path.Combine(dir, name);
    }

    public static SingleInstance? TryAcquire()
    {
        var path = SocketPath();
        try
        {
            using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            client.Connect(new UnixDomainSocketEndPoint(path));
            client.Send(Encoding.ASCII.GetBytes("show\n"));
            return null;
        }
        catch (SocketException) {  }

        try { File.Delete(path); } catch { }
        try
        {
            var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(path));
            listener.Listen(4);
            return new SingleInstance(listener, path);
        }
        catch (Exception)
        {
            var dummy = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            return new SingleInstance(dummy, "");
        }
    }

    async Task AcceptLoop()
    {
        if (_path == "") return;
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                using var conn = await _listener.AcceptAsync(_cts.Token);
                var buffer = new byte[16];
                var n = await conn.ReceiveAsync(buffer, SocketFlags.None, _cts.Token);
                if (Encoding.ASCII.GetString(buffer, 0, n).StartsWith("show")) ShowRequested?.Invoke();
            }
            catch (OperationCanceledException) { return; }
            catch (Exception) { await Task.Delay(200); }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _listener.Dispose(); } catch { }
        if (_path != "") try { File.Delete(_path); } catch { }
    }
}
