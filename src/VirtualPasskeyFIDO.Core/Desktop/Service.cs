using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Runtime.InteropServices;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.Ctap;
using VirtualPasskeyFIDO.CtapHid;
using VirtualPasskeyFIDO.FidoClient;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.Kdbx;
using VirtualPasskeyFIDO.U2f;
using VirtualPasskeyFIDO.Usb;
using VirtualPasskeyFIDO.UsbIp;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.Desktop;

public sealed class VaultException(string message, Exception? inner = null) : Exception(message, inner);

public sealed record ServiceStatus
{
    public string VaultPath { get; init; } = "";
    public string BackupDir { get; init; } = "";
    public bool VaultExists { get; init; }
    public bool Unlocked { get; init; }
    public bool Running { get; init; }
    public bool HostAttached { get; init; }
    public bool Attaching { get; init; }
    public int AttachedPort { get; init; }
    public DriverInfo Driver { get; init; } = new();
    public string LastError { get; init; } = "";
    public bool PINSupported { get; init; }
    public bool PINSet { get; init; }
    public int PINRetries { get; init; }
    public int Credentials { get; init; }
    public TimeSpan? AutoLogoutIn { get; init; }
}

public sealed record CredentialInfo(byte[] ID, string Site, string SiteName, string UserName, bool Passkey, int SignCount)
{
    public string Title { get; init; } = "";
    public string Notes { get; init; } = "";
    public Guid FolderId { get; init; }
    public string FolderPath { get; init; } = "";
    public DateTime? Created { get; init; }
    public DateTime? Modified { get; init; }
}

public sealed class Service
{
    public const int MinPassphraseLength = 8;
    public static readonly string ErrNoVault = "that vault file does not exist";
    public static readonly string ErrVaultExists = "a file with that name already exists";
    public static readonly string ErrWrongPassphrase = "wrong password (or the vault file is damaged)";
    public static readonly string ErrLocked = "the vault is locked";

    public Settings Settings { get; }
    public ApprovalBroker Approvals { get; }
    public LogRing Log { get; } = new(2000);
    public IPEndPoint ListenAddress { get; set; } = UsbIpServer.DefaultAddress;
    public Action? OnChange { get; set; }
    public Action<bool>? OnLogout { get; set; }

    readonly IAttacher? _attacher;
    readonly object _mu = new();
    VaultStore? _store;
    DefaultFidoClient? _client;
    UsbDevice? _device;
    UsbIpServer? _server;
    bool _hostAttached, _attaching, _loggingOut;
    int _attachedPort;
    string _lastError = "";
    DateTime _lastActivity = DateTime.UtcNow;
    CancellationTokenSource? _idleStop;

    public Service(Settings settings, IAttacher? attacher)
    {
        Settings = settings;
        _attacher = attacher;
        Approvals = new ApprovalBroker(TimeSpan.FromSeconds(settings.ApprovalTimeoutSeconds)) { OnActivity = Touch, Log = s => Log.Printf(s) };
    }

    public void RouteLogOutput()
    {
        Util.Log.SetLogOutput(Log);
        Util.Log.SetLogLevel(LogLevel.Enabled);
    }

    string CredLabel(byte[] id)
    {
        try
        {
            var c = Credentials().FirstOrDefault(x => x.ID.AsSpan().SequenceEqual(id));
            if (c == null) return "a passkey";
            var name = c.Title != "" ? c.Title : c.Site;
            return c.UserName != "" ? $"\"{name}\" ({c.UserName})" : $"\"{name}\"";
        }
        catch { return "a passkey"; }
    }

    string FolderName(Guid id)
    {
        if (id == Guid.Empty) return "(top level)";
        try { return Folders().FirstOrDefault(f => f.Id == id)?.Name is { Length: > 0 } n ? $"\"{n}\"" : "(top level)"; }
        catch { return "a folder"; }
    }

    void Changed() => OnChange?.Invoke();

    void SetError(Exception? err)
    {
        lock (_mu) _lastError = err?.Message ?? "";
        if (err != null) Log.Printf($"ERROR: {err.Message}");
        Changed();
    }

    public bool VaultExists() => Settings.VaultPath != "" && File.Exists(Settings.VaultPath);

    public static string NormalizeVaultPath(string path) => Path.GetExtension(path) == "" ? path + Settings.VaultExtension : path;

    VaultStore NewStore(string path, string passphrase, byte[]? initial) =>
        new(path, passphrase, initial, Settings.BackupDir, Settings.BackupTimestamps) { OnBackupError = e => SetError(new IOException($"could not write the backup: {e.Message}", e)) };

    public void CreateVault(string passphrase) => CreateVaultInternal(Settings.VaultPath, passphrase);

    public void CreateVaultAt(string path, string passphrase)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new VaultException("choose a name and a folder for the vault");
        CreateVaultInternal(NormalizeVaultPath(path), passphrase);
    }

    void CreateVaultInternal(string path, string passphrase)
    {
        if (path == "") throw new VaultException(ErrNoVault);
        if (File.Exists(path)) throw new VaultException(ErrVaultExists);
        if (passphrase.EnumerateRunes().Count() < MinPassphraseLength) throw new VaultException($"use a password of at least {MinPassphraseLength} characters");
        var store = NewStore(path, passphrase, null);
        var client = NewClient(store);
        client.SaveState();
        if (store.TakeError() is { } err) throw new VaultException($"could not create the vault: {err.Message}", err);
        Settings.VaultPath = path;
        Log.Printf($"Created a new vault at {path}");
        Install(client, store);
    }

    public void Unlock(string passphrase) => UnlockInternal(Settings.VaultPath, passphrase);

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

    public void Touch() { lock (_mu) _lastActivity = DateTime.UtcNow; }

    public void SetAutoLogout(bool enabled, int minutes)
    {
        if (minutes < 1 || minutes > Settings.MaxAutoLogoutMinutes)
            throw new ArgumentOutOfRangeException(nameof(minutes), $"the auto-logout time must be between 1 and {Settings.MaxAutoLogoutMinutes} minutes");
        lock (_mu)
        {
            Settings.AutoLogoutEnabled = enabled;
            Settings.AutoLogoutMinutes = minutes;
            _lastActivity = DateTime.UtcNow;
        }
        Log.Printf(enabled ? $"Auto-logout set to {minutes} minute(s)" : "Auto-logout turned off");
        Changed();
    }

    TimeSpan? IdleRemainingLocked(DateTime now)
    {
        if (_client == null || !Settings.AutoLogoutEnabled) return null;
        var left = TimeSpan.FromMinutes(Settings.AutoLogoutMinutes) - (now - _lastActivity);
        return left < TimeSpan.Zero ? TimeSpan.Zero : left;
    }

    bool CheckIdle(DateTime now)
    {
        TimeSpan? left;
        lock (_mu) left = IdleRemainingLocked(now);
        return left is { } l && l <= TimeSpan.Zero && Approvals.Current == null;
    }

    async Task WatchIdle(CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stop))
                if (CheckIdle(DateTime.UtcNow)) { LogoutInternal(true); return; }
        }
        catch (OperationCanceledException) { }
    }

    public void Logout() => LogoutInternal(false);

    void LogoutInternal(bool auto)
    {
        lock (_mu)
        {
            if (_client == null || _loggingOut) return;
            _loggingOut = true;
            _idleStop?.Cancel();
            _idleStop = null;
        }
        Approvals.DenyCurrent();
        Stop();
        int minutes;
        VaultStore? oldStore;
        lock (_mu)
        {
            oldStore = _store;
            _client = null; _store = null; _device = null;
            _hostAttached = false; _attaching = false; _attachedPort = 0;
            _loggingOut = false;
            minutes = Settings.AutoLogoutMinutes;
        }
        oldStore?.ClearPassphrase();
        KdbxFile.ForgetKeys();
        SecureFile.ForgetKeys();
        Log.Printf(auto ? $"Logged out after {minutes} minutes without activity" : "Logged out");
        Changed();
        OnLogout?.Invoke(auto);
    }

    public void Start()
    {
        Touch();
        UsbIpServer server;
        lock (_mu)
        {
            if (_client == null) throw new VaultException(ErrLocked);
            if (_server != null) return;
            server = new UsbIpServer([_device!]) { OnImportChanged = OnImportChanged };
            _server = server;
            _lastError = "";
        }
        var started = new TaskCompletionSource<Exception?>();
        _ = Task.Run(async () =>
        {
            try
            {
                var serve = server.ListenAndServeAsync(ListenAddress);
                if (!serve.IsCompleted) started.TrySetResult(null);
                await serve;
                started.TrySetResult(null);
            }
            catch (Exception e)
            {
                if (!started.TrySetResult(e)) SetError(new IOException($"USB/IP server stopped: {e.Message}", e));
            }
        });
        if (started.Task.GetAwaiter().GetResult() is { } err)
        {
            lock (_mu) if (_server == server) _server = null;
            var e = new IOException($"could not listen on {ListenAddress} (is another Virtual Passkey FIDO or USB/IP server running?): {err.Message}", err);
            SetError(e);
            throw e;
        }
        Log.Printf($"Authenticator running on {ListenAddress}");
        Changed();
    }

    void OnImportChanged(string busId, bool imported)
    {
        Touch();
        lock (_mu)
        {
            _hostAttached = imported;
            if (!imported) _attachedPort = 0;
        }
        Log.Printf(imported ? "The computer attached the authenticator" : "The computer detached the authenticator");
        Changed();
    }

    public async Task AttachAsync(CancellationToken ct = default)
    {
        Touch();
        lock (_mu)
        {
            if (_server == null) throw new InvalidOperationException("the authenticator is not running");
            if (_hostAttached || _attaching) return;
            if (_attacher == null) throw new InvalidOperationException("no USB/IP driver is configured");
            _attaching = true;
        }
        Changed();
        int port;
        try { port = await _attacher.AttachAsync(ct); }
        catch (Exception e)
        {
            lock (_mu) _attaching = false;
            SetError(e);
            throw;
        }
        lock (_mu)
        {
            _attaching = false;
            if (port > 0) _attachedPort = port;
        }
        Log.Printf($"Attached through the USB/IP driver (port {port})");
        Changed();
    }

    public async Task AutoAttachAsync(CancellationToken ct = default)
    {
        var deadline = DateTime.UtcNow.AddSeconds(2);
        while (DateTime.UtcNow < deadline)
        {
            if (Status().HostAttached) return;
            await Task.Delay(100, ct);
        }
        await AttachAsync(ct);
    }

    public void Stop()
    {
        UsbIpServer? server;
        int port;
        lock (_mu) { server = _server; port = _attachedPort; _server = null; }
        if (server == null) return;
        if (_attacher != null && port > 0)
        {
            try { _attacher.Detach(port); } catch (Exception e) { Log.Printf($"Detach failed: {e.Message}"); }
        }
        server.Close();
        _attacher?.StopAttempts();
        lock (_mu) { _hostAttached = false; _attachedPort = 0; }
        Log.Printf("Authenticator stopped");
        Changed();
    }

    public ServiceStatus Status()
    {
        DefaultFidoClient? client;
        ServiceStatus status;
        lock (_mu)
        {
            status = new ServiceStatus
            {
                VaultPath = Settings.VaultPath, BackupDir = Settings.BackupDir, Unlocked = _client != null, Running = _server != null,
                HostAttached = _hostAttached, Attaching = _attaching, AttachedPort = _attachedPort, LastError = _lastError,
                AutoLogoutIn = IdleRemainingLocked(DateTime.UtcNow),
            };
            client = _client;
        }
        status = status with { VaultExists = VaultExists(), Driver = _attacher?.Driver() ?? new DriverInfo() };
        if (client != null)
            status = status with
            {
                PINSupported = client.SupportsPIN(), PINSet = client.PINHash() != null,
                PINRetries = client.PINRetries(), Credentials = client.Identities().Count,
            };
        return status;
    }

    DefaultFidoClient UnlockedClient() { lock (_mu) return _client ?? throw new VaultException(ErrLocked); }

    public List<CredentialInfo> Credentials()
    {
        DefaultFidoClient client;
        try { client = UnlockedClient(); } catch (VaultException) { return []; }
        var meta = client.ListEntries().ToDictionary(e => Convert.ToHexString(e.CredentialId));
        return client.Identities()
            .Select(s =>
            {
                meta.TryGetValue(Convert.ToHexString(s.ID), out var m);
                return new CredentialInfo(s.ID, s.RelyingParty?.ID ?? "", s.RelyingParty?.Name ?? "",
                    s.User == null ? "" : (s.User.Name != "" ? s.User.Name : s.User.DisplayName), s.Discoverable, s.SignatureCounter)
                {
                    Title = m?.Title ?? "", Notes = m?.Notes ?? "",
                    FolderId = m?.FolderId ?? Guid.Empty, FolderPath = m?.FolderPath ?? "", Created = m?.Created, Modified = m?.Modified,
                };
            })
            .OrderBy(c => c.Site, StringComparer.Ordinal).ThenBy(c => c.UserName, StringComparer.Ordinal).ToList();
    }

    public List<FolderView> Folders()
    {
        try { return UnlockedClient().ListFolders(); } catch (VaultException) { return []; }
    }

    public TokenView? GetToken(byte[] id)
    {
        try { return UnlockedClient().GetToken(id); } catch (VaultException) { return null; }
    }

    public void VerifyPassphrase(ReadOnlySpan<char> passphrase)
    {
        Touch();
        VaultStore store;
        lock (_mu) store = _store ?? throw new VaultException(ErrLocked);
        if (!store.MatchesPassphrase(passphrase))
        {
            Log.Printf("Password check failed (wrong vault password)");
            throw new VaultException("the vault password is not correct");
        }
        Log.Printf("Password check succeeded - private key details can be shown");
    }

    public void UpdateCredential(byte[] id, EntryMeta meta)
    {
        Touch();
        var before = Credentials().FirstOrDefault(x => x.ID.AsSpan().SequenceEqual(id));
        var label = CredLabel(id);
        var oldFolder = before != null ? FolderName(before.FolderId) : "";
        if (!UnlockedClient().UpdateEntry(id, meta)) throw new VaultException("that credential no longer exists");
        var changes = new List<string>();
        if (before != null && before.Title != meta.Title) changes.Add($"title \"{before.Title}\" -> \"{meta.Title}\"");
        if (before != null && before.Notes != meta.Notes) changes.Add("notes changed");
        if (before != null && before.FolderId != meta.FolderId) changes.Add($"folder {oldFolder} -> {FolderName(meta.FolderId)}");
        Log.Printf($"Edited passkey {label}: {(changes.Count > 0 ? string.Join("; ", changes) : "no changes")}");
        Changed();
    }

    public void MoveCredential(byte[] id, Guid folderId)
    {
        Touch();
        var label = CredLabel(id);
        if (!UnlockedClient().MoveEntry(id, folderId)) throw new VaultException("that passkey or folder no longer exists");
        Log.Printf($"Moved passkey {label} to folder {FolderName(folderId)}");
        Changed();
    }

    public Guid CreateFolder(Guid parentId, string name)
    {
        Touch();
        var id = UnlockedClient().CreateFolder(parentId, name);
        Log.Printf($"Created the folder \"{name.Trim()}\" inside {FolderName(parentId)}");
        Changed();
        return id;
    }

    public void RenameFolder(Guid id, string name)
    {
        Touch();
        var old = FolderName(id);
        if (!UnlockedClient().RenameFolder(id, name)) throw new VaultException("that folder cannot be renamed");
        Log.Printf($"Renamed the folder {old} -> \"{name.Trim()}\"");
        Changed();
    }

    public void DeleteFolder(Guid id)
    {
        Touch();
        var old = FolderName(id);
        if (!UnlockedClient().DeleteFolder(id)) throw new VaultException("that folder cannot be deleted");
        Log.Printf($"Deleted the folder {old} (its passkeys moved up)");
        Changed();
    }

    public void MoveCredentialToRecycleBin(byte[] id)
    {
        Touch();
        var label = CredLabel(id);
        if (!UnlockedClient().MoveIdentityToRecycleBin(id)) throw new VaultException("that credential no longer exists");
        Log.Printf($"Moved passkey {label} to the Recycle Bin");
        Changed();
    }

    public void PermanentlyDeleteRecycledCredential(byte[] id, char[] passphrase, bool acknowledged)
    {
        try
        {
            if (!acknowledged)
                throw new VaultException("confirm the permanent deletion before continuing");
            Touch();
            var label = CredLabel(id);
            lock (_mu)
            {
                var store = _store ?? throw new VaultException(ErrLocked);
                var client = _client ?? throw new VaultException(ErrLocked);
                if (!store.MatchesPassphrase(passphrase))
                {
                    Log.Printf("Permanent deletion refused: wrong vault password");
                    throw new VaultException("the vault password is not correct");
                }
                if (!client.DeleteRecycledIdentity(id))
                    throw new VaultException("that passkey is no longer in the Recycle Bin");
            }
            Log.Printf($"Permanently deleted passkey {label} from the Recycle Bin");
            Changed();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(passphrase.AsSpan()));
        }
    }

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

    public void SetPINSupport(bool enabled)
    {
        var client = UnlockedClient();
        if (enabled) client.EnablePIN(); else client.DisablePIN();
        Log.Printf(enabled ? "PIN support turned on" : "PIN support turned off");
        Changed();
    }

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
        if (next.EnumerateRunes().Count() < MinPassphraseLength) throw new VaultException($"use a password of at least {MinPassphraseLength} characters");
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
        if (dir != "" && Settings.VaultPath != "" && File.Exists(Settings.VaultPath))
        {
            try { VaultStore.WriteBackup(Settings.VaultPath, dir, File.ReadAllBytes(Settings.VaultPath), Settings.BackupTimestamps); }
            catch (Exception e) { throw new VaultException($"could not write the backup: {e.Message}", e); }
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
            if (Settings.BackupDir != "" && Settings.VaultPath != "" && File.Exists(Settings.VaultPath))
                VaultStore.WriteBackup(Settings.VaultPath, Settings.BackupDir, File.ReadAllBytes(Settings.VaultPath), enabled);
        }
        catch (Exception e)
        {
            Settings.BackupTimestamps = previous;
            store?.SetBackupTimestamps(previous);
            throw new VaultException($"could not write the backup: {e.Message}", e);
        }
        Log.Printf(enabled ? "Timestamped backups enabled" : "Timestamped backups disabled");
        Changed();
    }
}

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

    public void SaveData(byte[] data)
    {
        Exception? err = null;
        try { FileUtil.WriteFileAtomic(Path, data); } catch (Exception e) { err = e; }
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
