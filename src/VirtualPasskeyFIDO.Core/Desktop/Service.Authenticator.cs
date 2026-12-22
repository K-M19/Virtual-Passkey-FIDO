using VirtualPasskeyFIDO.FidoClient;
using VirtualPasskeyFIDO.UsbIp;

namespace VirtualPasskeyFIDO.Desktop;

// Start, stop and attach the virtual USB key; status.
public sealed partial class Service
{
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
}
