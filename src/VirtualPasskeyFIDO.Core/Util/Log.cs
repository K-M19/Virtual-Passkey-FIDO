namespace VirtualPasskeyFIDO.Util;

public enum LogLevel : byte { Unsafe = 0, Trace = 1, Debug = 2, Enabled = 3 }

public static class Log
{
    const int MaxBufferedLog = 256 * 1024;
    static readonly object Lock = new();
    static LogLevel _level = LogLevel.Enabled;
    static TextWriter? _output;
    static readonly System.Text.StringBuilder Pending = new();

    public static LogLevel Level { get { lock (Lock) return _level; } }

    public static void SetLogLevel(LogLevel level)
    {
        lock (Lock) _level = level;
        Write(LogLevel.Enabled, "[LOG] ", $"Log Level Set: {(byte)level}");
    }

    public static void SetLogOutput(TextWriter output)
    {
        lock (Lock)
        {
            if (Pending.Length > 0) { output.Write(Pending.ToString()); output.Flush(); Pending.Clear(); }
            _output = output;
        }
    }

    internal static void Write(LogLevel level, string prefix, string message)
    {
        lock (Lock)
        {
            if (level < _level) return;
            var line = prefix + message.TrimEnd('\n') + "\n";
            if (_output == null)
            {
                if (Pending.Length + line.Length <= MaxBufferedLog) Pending.Append(line);
                return;
            }
            try { _output.Write(line); _output.Flush(); } catch {  }
        }
    }
}

public sealed class Logger(string prefix, LogLevel level)
{
    public void Printf(string message) => Log.Write(level, prefix, message);
    public bool Enabled => level >= Log.Level;
}
