using System.Text;

namespace VirtualPasskeyFIDO.Desktop;

// PIN, vault password and backups.
public sealed partial class Service
{
    public static void ValidatePIN(string pin)
    {
        if (pin.EnumerateRunes().Count() < 4) throw new VaultException("the PIN must be at least 4 characters");
        if (Encoding.UTF8.GetByteCount(pin) > 63) throw new VaultException("the PIN must be at most 63 bytes");
        if (pin.Contains('\0')) throw new VaultException("the PIN contains an invalid character");
    }

    public void SetPIN(string pin)
    {
        ValidatePIN(pin);
        var client = UnlockedClient();
        if (!client.SupportsPIN()) client.EnablePIN();
        client.SetPIN(Encoding.UTF8.GetBytes(pin));
        Log.Printf("PIN changed");
        Changed();
    }

    public void ClearPIN() { UnlockedClient().ClearPIN(); Log.Printf("PIN removed"); Changed(); }

    public string Passphrase() { lock (_mu) return _store?.Passphrase() ?? throw new VaultException(ErrLocked); }

    public void ChangePassphrase(string current, string next)
    {
        Touch();
        var client = UnlockedClient();
        VaultStore store;
        lock (_mu) store = _store!;
        if (!store.MatchesPassphrase(current))
        {
            Log.Printf("Vault password change refused: current password is wrong");
            throw new VaultException("the current password is not correct");
        }
        RequireLongPassphrase(next);
        store.SetPassphrase(next);
        client.SaveState();
        if (store.TakeError() is { } err)
        {
            store.SetPassphrase(current);
            throw new VaultException($"could not re-encrypt the vault: {err.Message}", err);
        }
        Log.Printf("Vault passphrase changed");
    }

    public void SetBackupDir(string dir)
    {
        dir = dir.Trim();
        VaultStore? store;
        lock (_mu) store = _store;
        if (dir != "")
        {
            dir = Path.GetFullPath(dir);
            if (Settings.VaultPath != "" && FileUtil.SamePath(dir, Path.GetDirectoryName(Path.GetFullPath(Settings.VaultPath))!))
                throw new VaultException("the backup folder must be different from the folder of the vault");
            try { Directory.CreateDirectory(dir); }
            catch (Exception e) { throw new VaultException($"cannot use that folder: {e.Message}", e); }
        }
        store?.SetBackupDir(dir);
        Settings.BackupDir = dir;
        if (dir != "" && VaultExists())
        {
            BackupNow(dir, Settings.BackupTimestamps);
            Log.Printf($"Backup folder set to {dir}");
        }
        else if (dir == "") Log.Printf("Backups turned off");
        Changed();
    }

    public void SetBackupTimestamps(bool enabled)
    {
        VaultStore? store;
        lock (_mu) store = _store;
        var previous = Settings.BackupTimestamps;
        store?.SetBackupTimestamps(enabled);
        Settings.BackupTimestamps = enabled;
        try
        {
            if (Settings.BackupDir != "" && VaultExists()) BackupNow(Settings.BackupDir, enabled);
        }
        catch (VaultException)
        {
            Settings.BackupTimestamps = previous;
            store?.SetBackupTimestamps(previous);
            throw;
        }
        Log.Printf(enabled ? "Timestamped backups enabled" : "Timestamped backups disabled");
        Changed();
    }

    void BackupNow(string dir, bool timestamped)
    {
        try { VaultStore.WriteBackup(Settings.VaultPath, dir, File.ReadAllBytes(Settings.VaultPath), timestamped); }
        catch (Exception e) { throw new VaultException($"could not write the backup: {e.Message}", e); }
    }
}
