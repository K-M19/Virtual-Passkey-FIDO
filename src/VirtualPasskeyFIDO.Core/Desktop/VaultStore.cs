using System.Security.Cryptography;
using System.Text;
using System.Runtime.InteropServices;
using VirtualPasskeyFIDO.FidoClient;

namespace VirtualPasskeyFIDO.Desktop;

// Writes the encrypted vault file and its backup.
public sealed class VaultStore(string path, string passphrase, byte[]? initial, string backupDir, bool backupTimestamps = false) : IClientDataSaver
{
    readonly object _mu = new();
    char[] _passphrase = passphrase.ToCharArray();
    string _backupDir = backupDir;
    bool _backupTimestamps = backupTimestamps;
    Exception? _lastErr;

    public string Path { get; } = path;
    public Action<Exception>? OnError { get; set; }
    public Action<Exception>? OnBackupError { get; set; }

    /// <summary>Set for a new vault: the first write fails instead of replacing a file that appeared in the meantime.</summary>
    public bool CreateOnly { get; set; }

    public void SaveData(byte[] data)
    {
        Exception? err = null;
        try
        {
            FileUtil.WriteFileAtomic(Path, data, overwrite: !CreateOnly);
            CreateOnly = false;
        }
        catch (Exception e) { err = e; }
        string backup;
        bool timestamped;
        lock (_mu) { _lastErr = err; backup = _backupDir; timestamped = _backupTimestamps; }
        if (err != null) { OnError?.Invoke(err); return; }
        if (backup != "")
        {
            try { WriteBackup(Path, backup, data, timestamped); } catch (Exception e) { OnBackupError?.Invoke(e); }
        }
    }

    internal static void WriteBackup(string vaultPath, string dir, byte[] data, bool timestamped = false)
    {
        if (FileUtil.SamePath(dir, System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(vaultPath))!))
            throw new IOException("the backup folder is the vault's own folder");

        var vaultName = System.IO.Path.GetFileNameWithoutExtension(vaultPath);
        if (!timestamped)
        {
            var backupPath = System.IO.Path.Combine(dir, vaultName + ".bkup" + Settings.VaultExtension);
            FileUtil.WriteFileAtomic(backupPath, data);
            return;
        }

        var timestamp = DateTime.Now;
        for (var attempt = 0; attempt < 1000; attempt++)
        {
            var stamp = timestamp.ToString("yyyyMMdd-HHmmss-fffffff", System.Globalization.CultureInfo.InvariantCulture);
            var backupPath = System.IO.Path.Combine(dir, $"{vaultName}.{stamp}{Settings.VaultExtension}");
            try
            {
                FileUtil.WriteFileAtomic(backupPath, data, overwrite: false);
                return;
            }
            catch (IOException) when (File.Exists(backupPath))
            {
                timestamp = timestamp.AddTicks(1);
            }
        }
        throw new IOException("could not create a unique timestamped backup filename");
    }

    public void SetBackupDir(string dir) { lock (_mu) _backupDir = dir; }
    public void SetBackupTimestamps(bool enabled) { lock (_mu) _backupTimestamps = enabled; }

    public byte[]? RetrieveData() { lock (_mu) return initial; }

    public string Passphrase() { lock (_mu) return new string(_passphrase); }

    public bool MatchesPassphrase(string candidate) => MatchesPassphrase(candidate.AsSpan());

    public bool MatchesPassphrase(ReadOnlySpan<char> candidate)
    {
        var supplied = new byte[Encoding.UTF8.GetByteCount(candidate)];
        Encoding.UTF8.GetBytes(candidate, supplied);
        byte[] stored;
        lock (_mu)
        {
            stored = new byte[Encoding.UTF8.GetByteCount(_passphrase.AsSpan())];
            Encoding.UTF8.GetBytes(_passphrase.AsSpan(), stored);
        }
        try { return CryptographicOperations.FixedTimeEquals(supplied, stored); }
        finally
        {
            CryptographicOperations.ZeroMemory(supplied);
            CryptographicOperations.ZeroMemory(stored);
        }
    }

    public void SetPassphrase(string p)
    {
        var replacement = p.ToCharArray();
        lock (_mu)
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_passphrase.AsSpan()));
            _passphrase = replacement;
        }
    }

    public void ClearPassphrase()
    {
        lock (_mu)
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_passphrase.AsSpan()));
            _passphrase = [];
        }
    }

    public Exception? TakeError() { lock (_mu) { var e = _lastErr; _lastErr = null; return e; } }
}
