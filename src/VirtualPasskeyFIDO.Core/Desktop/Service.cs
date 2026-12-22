using System.Net;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.FidoClient;
using VirtualPasskeyFIDO.Kdbx;
using VirtualPasskeyFIDO.Usb;
using VirtualPasskeyFIDO.UsbIp;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.Desktop;

// State, errors, auto-logout and logout.
public sealed partial class Service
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

    void Changed() => OnChange?.Invoke();

    void SetError(Exception? err)
    {
        lock (_mu) _lastError = err?.Message ?? "";
        if (err != null) Log.Printf($"ERROR: {err.Message}");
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
}
