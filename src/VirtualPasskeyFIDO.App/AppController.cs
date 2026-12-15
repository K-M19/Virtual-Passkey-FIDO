using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Threading;
using VirtualPasskeyFIDO.App.Platform;
using VirtualPasskeyFIDO.Desktop;

namespace VirtualPasskeyFIDO.App;

public sealed class AppController
{
    readonly IClassicDesktopStyleApplicationLifetime _lifetime;
    public Service Service { get; }
    readonly MainWindow _main;
    ApprovalWindow? _approval;
    bool _exiting, _loggingIn;
    DispatcherTimer? _timer;

    public AppController(IClassicDesktopStyleApplicationLifetime lifetime, Settings settings)
    {
        _lifetime = lifetime;
        Service = new Service(settings, new UsbipAttacher(() => settings.UsbipPath));
        Service.RouteLogOutput();
        _main = new MainWindow(this);
    }

    public async Task RunAsync(Exception? settingsError)
    {
        if (Program.Instance != null) Program.Instance.ShowRequested += () => Dispatcher.UIThread.Post(BringForward);

        Service.OnChange = () => Dispatcher.UIThread.Post(RefreshStatus);
        Service.OnLogout = _ => Dispatcher.UIThread.Post(async () => await LoginAsync());
        Service.Approvals.OnRequest = r => Dispatcher.UIThread.Post(() => ShowApproval(r));
        Service.Approvals.OnResolved = r => Dispatcher.UIThread.Post(() => CloseApproval(r));

        if (settingsError != null)
            await MessageBox.Show(null, "Your settings could not be read and were reset: " + settingsError.Message, MessageKind.Warning);

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) =>
        {
            if (!_main.IsVisible) return;
            var status = await Task.Run(Service.Status);
            if (_exiting) return;
            _main.ApplyStatus(status, _approval != null);
            _main.RefreshCredentials();
            _main.RefreshLog();
        };
        _timer.Start();

        await LoginAsync();
    }

    async Task LoginAsync()
    {
        if (_loggingIn || _exiting) return;
        _loggingIn = true;
        try
        {
            _approval?.CloseQuietly();
            _approval = null;
            foreach (var owned in _main.OwnedWindows.ToList()) owned.Close();
            _main.Hide();

            if (!await VaultDialog.Run(null, Service)) { Exit(); return; }

            SaveSettings();
            _main.LoadSettingsIntoUI();
            _main.RefreshCredentials();
            _lifetime.MainWindow ??= _main;
            _main.Show();
            _main.Activate();
            StartAuthenticator();
        }
        finally { _loggingIn = false; }
    }

    void BringForward()
    {
        if (VaultDialog.Current is { } dialog) { dialog.Activate(); return; }
        if (!_main.IsVisible) return;
        if (_main.WindowState == WindowState.Minimized) _main.WindowState = WindowState.Normal;
        _main.Activate();
    }

    public void SaveSettings()
    {
        try { Service.Settings.Save(); }
        catch (Exception e) { Service.Log.Printf($"Could not save settings: {e.Message}"); }
    }

    void StartAuthenticator()
    {
        try { Service.Start(); }
        catch (Exception) { Dispatcher.UIThread.Post(RefreshStatus); return; }
        if (Service.Settings.AutoAttach)
            _ = Task.Run(async () => { try { await Service.AutoAttachAsync(); } catch {  } });
    }

    public void StartStop() => _ = Task.Run(() =>
    {
        if (Service.Status().Running) { Service.Stop(); return; }
        StartAuthenticator();
    });

    public void Logout() => _ = Task.Run(Service.Logout);

    public void Attach() => _ = Task.Run(async () =>
    {
        try { await Service.AttachAsync(); }
        catch (Exception e) { Dispatcher.UIThread.Post(() => Service.Log.Printf("Could not attach: " + e.Message)); }
    });

    void RefreshStatus()
    {
        if (_exiting || !_main.IsVisible) return;
        var showingApproval = _approval != null;
        _ = Task.Run(Service.Status).ContinueWith(t =>
        {
            if (t.IsCompletedSuccessfully)
                Dispatcher.UIThread.Post(() => { if (!_exiting && _main.IsVisible) _main.ApplyStatus(t.Result, showingApproval); });
        }, TaskScheduler.Default);
    }

    void ShowApproval(ApprovalRequest request)
    {
        if (request.Done.IsCompleted) return;
        _approval?.CloseQuietly();
        _approval = new ApprovalWindow(request);
        _approval.Show();
        _approval.Activate();
        RefreshStatus();
    }

    void CloseApproval(ApprovalRequest request)
    {
        if (_approval == null || _approval.Request != request) return;
        _approval.CloseQuietly();
        _approval = null;
        RefreshStatus();
    }

    public void Exit() => _ = ExitAsync();

    async Task ExitAsync()
    {
        if (_exiting) return;
        _exiting = true;
        _timer?.Stop();
        _approval?.CloseQuietly();
        _approval = null;
        _main.AllowClose = true;
        _main.Hide();

        try { await Task.WhenAny(Task.Run(Service.Stop), Task.Delay(TimeSpan.FromSeconds(8))); }
        catch { }

        _lifetime.Shutdown();
    }
}
