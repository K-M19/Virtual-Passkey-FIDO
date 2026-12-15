using System.Text;

namespace VirtualPasskeyFIDO.Desktop;

public sealed class LogRing(int maxLines) : TextWriter
{
    readonly object _mu = new();
    readonly List<string> _lines = new();
    string _partial = "";
    long _version;
    TextWriter? _tee;

    public override Encoding Encoding => Encoding.UTF8;
    public void SetTee(TextWriter? w) { lock (_mu) _tee = w; }

    public override void Write(char value) => Write(value.ToString());

    public override void Write(string? value)
    {
        if (string.IsNullOrEmpty(value)) return;
        lock (_mu)
        {
            try { _tee?.Write(value); _tee?.Flush(); } catch { }
            var parts = (_partial + value).Split('\n');
            _partial = parts[^1];
            var stamp = DateTime.Now.ToString("HH:mm:ss ");
            foreach (var raw in parts[..^1])
            {
                var line = raw.TrimEnd('\r');
                if (string.IsNullOrWhiteSpace(line)) continue;
                _lines.Add(stamp + line);
            }
            if (_lines.Count > maxLines) _lines.RemoveRange(0, _lines.Count - maxLines);
            _version++;
        }
    }

    public void Printf(string message) => Write(message + "\n");

    public (List<string> Lines, long Version) Snapshot() { lock (_mu) return (_lines.ToList(), _version); }
    public long Version { get { lock (_mu) return _version; } }
}
