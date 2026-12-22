using System.Security.Cryptography;
using System.Text;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.Ctap;
using VirtualPasskeyFIDO.CtapHid;
using VirtualPasskeyFIDO.FidoClient;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.Kdbx;
using VirtualPasskeyFIDO.U2f;
using VirtualPasskeyFIDO.Usb;

namespace VirtualPasskeyFIDO.Desktop;

// Create and unlock a vault.
public sealed partial class Service
{
    public bool VaultExists() => Settings.VaultPath != "" && File.Exists(Settings.VaultPath);

    public static string NormalizeVaultPath(string path) => Path.GetExtension(path) == "" ? path + Settings.VaultExtension : path;

    VaultStore NewStore(string path, string passphrase, byte[]? initial) =>
        new(path, passphrase, initial, Settings.BackupDir, Settings.BackupTimestamps) { OnBackupError = e => SetError(new IOException($"could not write the backup: {e.Message}", e)) };

    const int MaxVaultNameBytes = 200;

    /// <summary>Builds "folder/name.vpkf" for a new vault and rejects names that are not safe file names.</summary>
    public static string NewVaultPath(string folder, string name)
    {
        folder = folder.Trim();
        name = name.Trim();
        if (name.EndsWith(Settings.VaultExtension, StringComparison.OrdinalIgnoreCase)) name = name[..^Settings.VaultExtension.Length].TrimEnd();
        if (folder == "") throw new VaultException("choose the folder to save the vault in");
        if (!Directory.Exists(folder)) throw new VaultException("that folder does not exist");
        if (name == "") throw new VaultException("enter a name for the vault");
        // The Windows rules are applied everywhere, so that a vault can be copied between Windows and Linux.
        if (name.Any(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c)) || name.EndsWith('.'))
            throw new VaultException("the vault name cannot contain < > : \" / \\ | ? * or end with a dot");
        var stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" ||
            (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && char.IsDigit(stem[3])))
            throw new VaultException("that name is reserved by Windows");
        if (Encoding.UTF8.GetByteCount(name) > MaxVaultNameBytes) throw new VaultException("the vault name is too long");
        return Path.Combine(Path.GetFullPath(folder), name + Settings.VaultExtension);
    }

    /// <summary>True when a file or folder with this name is already there. Letter case is ignored on every system.</summary>
    public static bool NameTaken(string path)
    {
        if (File.Exists(path) || Directory.Exists(path)) return true;
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (dir == null || !Directory.Exists(dir)) return false;
        var name = Path.GetFileName(full);
        return Directory.EnumerateFileSystemEntries(dir).Any(e => string.Equals(Path.GetFileName(e), name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Why a new vault cannot be created at this path, or "" when nothing would be overwritten.</summary>
    public string NewVaultConflict(string path)
    {
        if (NameTaken(path)) return ErrVaultExists;
        // Without timestamps the backup is always "<name>.bkup.vpkf": a new vault must not replace another vault's backup.
        if (Settings.BackupDir != "" && !Settings.BackupTimestamps &&
            NameTaken(Path.Combine(Settings.BackupDir, Path.GetFileNameWithoutExtension(path) + ".bkup" + Settings.VaultExtension)))
            return "the backup folder already has a backup with this vault name; choose another name";
        return "";
    }

    public void CreateVaultAt(string path, string passphrase)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new VaultException("choose a name and a folder for the vault");
        CreateVaultInternal(NormalizeVaultPath(path), passphrase);
    }

    void CreateVaultInternal(string path, string passphrase)
    {
        if (path == "") throw new VaultException(ErrNoVault);
        if (NewVaultConflict(path) is { Length: > 0 } conflict) throw new VaultException(conflict);
        RequireLongPassphrase(passphrase);
        var store = NewStore(path, passphrase, null);
        store.CreateOnly = true;
        var client = NewClient(store);
        client.SaveState();
        if (store.TakeError() is { } err) throw new VaultException($"could not create the vault: {err.Message}", err);
        Settings.VaultPath = path;
        Log.Printf($"Created a new vault at {path}");
        Install(client, store);
    }

    public void UnlockAt(string path, string passphrase)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new VaultException("choose a vault file to open");
        UnlockInternal(path, passphrase);
    }

    void UnlockInternal(string path, string passphrase)
    {
        if (path == "") throw new VaultException(ErrNoVault);
        byte[] data;
        try { data = File.ReadAllBytes(path); }
        catch (FileNotFoundException) { throw new VaultException(ErrNoVault); }
        catch (Exception e) { throw new VaultException($"could not read the vault: {e.Message}", e); }
        var store = NewStore(path, passphrase, data);
        DefaultFidoClient client;
        try { client = NewClient(store); }
        catch (Exception e)
        {
            Log.Printf($"Unlock failed: {e.Message}");
            var structured = SecureFile.IsSecureFile(data) || KdbxFile.IsKDBX(data);
            if (structured && e is not (KdbxFile.WrongPasswordException or SecureFile.WrongPasswordException)) throw new VaultException($"could not open the file: {e.Message}", e);
            throw new VaultException(ErrWrongPassphrase, e);
        }
        Settings.VaultPath = path;
        Log.Printf($"Unlocked the vault at {path}");
        Install(client, store);
    }

    sealed class UnlockedVerifier : IUserVerifier
    {
        public bool SupportsUserVerification() => true;
        public bool VerifyUser(ClientAction action, ClientActionRequestParams p) => true;
    }

    DefaultFidoClient NewClient(VaultStore store)
    {
        var caKey = Attestation.CreateCAPrivateKey();
        var ca = Attestation.CreateSelfSignedCA(caKey);
        var client = new DefaultFidoClient(ca, caKey, RandomNumberGenerator.GetBytes(32), false, Approvals, new UnlockedVerifier(), store);
        if (client.SupportsPIN()) client.DisablePIN();
        if (!client.FingerprintEnabled()) client.EnableFingerprint();
        return client;
    }

    void Install(DefaultFidoClient client, VaultStore store)
    {
        var hid = new CtapHidServer(new CtapServer(client), new U2fServer(client));
        var device = new UsbDevice(hid);
        store.OnError = e => SetError(new IOException($"could not save the vault: {e.Message}", e));
        var stop = new CancellationTokenSource();
        lock (_mu)
        {
            _client = client; _store = store; _device = device;
            _lastActivity = DateTime.UtcNow;
            _idleStop = stop;
        }
        _ = Task.Run(() => WatchIdle(stop.Token));
        Changed();
    }

    static void RequireLongPassphrase(string passphrase)
    {
        if (passphrase.EnumerateRunes().Count() < MinPassphraseLength)
            throw new VaultException($"use a password of at least {MinPassphraseLength} characters");
    }
}
