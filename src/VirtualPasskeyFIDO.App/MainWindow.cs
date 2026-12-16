using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using VirtualPasskeyFIDO.App.Platform;
using VirtualPasskeyFIDO.Desktop;

namespace VirtualPasskeyFIDO.App;

public sealed class MainWindow : Window
{
    readonly AppController _app;
    Service Service => _app.Service;
    Settings Settings => _app.Service.Settings;

    readonly Image _statusImage = new() { Width = 40, Height = 40, Source = Icons.Logo };
    readonly TextBlock _statusText = Ui.Text("", 15, bold: true);
    readonly TextBlock _statusDetail = Ui.Text("", color: Ui.Muted);
    readonly Button _driverButton, _attachButton, _startButton, _logoutButton;

    readonly ListBox _credentials = new() { SelectionMode = SelectionMode.Single };
    readonly Button _deleteButton;
    List<CredentialInfo> _items = new();

    readonly NumericUpDown _timeout = new() { Minimum = 0, Maximum = 600, Increment = 5, FormatString = "0", Width = 140 };

    readonly CheckBox _autoAttach = new(), _signIn = new(), _autoLogout = new();
    readonly NumericUpDown _autoLogoutMinutes = new() { Minimum = 1, Maximum = Settings.MaxAutoLogoutMinutes, FormatString = "0", Width = 140 };
    readonly TextBlock _vaultLabel = Ui.Text("", color: Ui.Muted);
    readonly TextBox _backupEdit = new() { IsReadOnly = true, MinWidth = 320 };
    readonly Button _backupOff;
    readonly TextBlock _backupStatus = Ui.Text("");
    readonly TextBlock _autoLogoutLeft = Ui.Text("", color: Ui.Muted);

    readonly TextBox _log = new()
    {
        IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap,
        FontFamily = new FontFamily("Cascadia Mono,Consolas,DejaVu Sans Mono,monospace"), FontSize = 12,
    };
    long _logVersion = -1;
    bool _loading;
    public bool AllowClose { get; set; }

    public MainWindow(AppController app)
    {
        _app = app;
        Title = "Virtual Passkey FIDO";
        Icon = Icons.Window();
        Width = 820; Height = 580; MinWidth = 640; MinHeight = 460;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        _driverButton = Ui.Button("Get the USB/IP driver…", (_, _) => Os.OpenUrl(UsbipAttacher.UsbipWin2DownloadURL));
        _attachButton = Ui.Button("Attach", (_, _) => _app.Attach());
        _startButton = Ui.Button("Stop", (_, _) => _app.StartStop());
        _logoutButton = Ui.Button("Logout", (_, _) => _app.Logout());
        _deleteButton = Ui.Button("Delete…", async (_, _) => await DeleteSelected());
        _deleteButton.IsEnabled = false;
        _backupOff = Ui.Button("Turn off", async (_, _) => await SetBackupDir(""));

        var texts = Ui.Column(2, _statusText, _statusDetail);
        var statusRow = new DockPanel { LastChildFill = true };
        var buttons = Ui.Row(_driverButton, _attachButton, _startButton, _logoutButton);
        buttons.VerticalAlignment = VerticalAlignment.Center;
        DockPanel.SetDock(_statusImage, Dock.Left);
        DockPanel.SetDock(buttons, Dock.Right);
        statusRow.Children.Add(_statusImage);
        statusRow.Children.Add(buttons);
        texts.Margin = new Thickness(10, 0);
        texts.VerticalAlignment = VerticalAlignment.Center;
        statusRow.Children.Add(texts);

        var tabs = new TabControl();
        tabs.Items.Add(new TabItem { Header = "Passkeys", Content = PasskeysTab() });
        tabs.Items.Add(new TabItem { Header = "Settings", Content = new ScrollViewer { Content = SettingsTab() } });
        tabs.Items.Add(new TabItem { Header = "About", Content = AboutTab() });
        tabs.Items.Add(new TabItem { Header = "Log", Content = LogTab() });

        var root = new DockPanel { Margin = new Thickness(14, 12) };
        DockPanel.SetDock(statusRow, Dock.Top);
        root.Children.Add(statusRow);
        tabs.Margin = new Thickness(0, 10, 0, 0);
        root.Children.Add(tabs);
        Content = root;

        Closing += (_, e) =>
        {
            if (AllowClose) return;
            e.Cancel = true;
            _app.Exit();
        };
        PointerMoved += (_, _) => Service.Touch();
        KeyDown += (_, _) => Service.Touch();
    }

    Control PasskeysTab()
    {
        static Grid RowGrid(params Control[] cells)
        {
            var g = new Grid { ColumnDefinitions = new ColumnDefinitions("2*,2*,*,*,80"), Margin = new Thickness(4, 2) };
            for (var i = 0; i < cells.Length; i++) { Grid.SetColumn(cells[i], i); g.Children.Add(cells[i]); }
            return g;
        }
        var header = RowGrid(Ui.Text("Website", bold: true), Ui.Text("Account", bold: true), Ui.Text("Type", bold: true), Ui.Text("Folder", bold: true), Ui.Text("Sign-ins", bold: true));
        header.Margin = new Thickness(16, 4);
        _credentials.ItemTemplate = new FuncDataTemplate<CredentialInfo>((item, _) =>
        {
            if (item == null) return new TextBlock();
            var site = item.SiteName != "" && item.SiteName != item.Site ? $"{item.Site} ({item.SiteName})" : item.Site;
            return RowGrid(Ui.Text(site, wrap: false), Ui.Text(item.UserName, wrap: false),
                Ui.Text(item.Passkey ? "Passkey" : "Security key", wrap: false),
                Ui.Text(item.FolderPath == "" ? "—" : item.FolderPath, wrap: false),
                Ui.Text(item.SignCount.ToString(), wrap: false));
        });
        _credentials.SelectionChanged += (_, _) => _deleteButton.IsEnabled = _credentials.SelectedItem != null;

        var footer = new DockPanel();
        DockPanel.SetDock(_deleteButton, Dock.Right);
        footer.Children.Add(_deleteButton);
        footer.Children.Add(Ui.Text("Passkeys are created when a website asks for a security key and you approve.", color: Ui.Muted));

        var panel = new DockPanel { Margin = new Thickness(0, 8) };
        DockPanel.SetDock(header, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        footer.Margin = new Thickness(0, 8, 0, 0);
        panel.Children.Add(header);
        panel.Children.Add(footer);
        panel.Children.Add(_credentials);
        return panel;
    }

    Control SettingsTab()
    {
        _autoAttach.Content = $"Attach the security key to {Os.HostName} when Virtual Passkey FIDO starts";
        _signIn.Content = $"Start Virtual Passkey FIDO when I sign in to {Os.HostName}";
        _autoLogout.Content = "Log out and detach after (5 mins is default)";
        _autoAttach.IsCheckedChanged += (_, _) => GeneralSettingChanged();
        _signIn.IsCheckedChanged += async (_, _) => await SignInToggled();
        _autoLogout.IsCheckedChanged += async (_, _) => await AutoLogoutChanged();
        _autoLogoutMinutes.ValueChanged += async (_, _) => await AutoLogoutChanged();

        var applyTimeout = Ui.Button("Apply", async (_, _) => await ApplyTimeout());
        return Ui.Column(10,
            _autoAttach, _signIn,
            Ui.Row(Ui.Text("Deny an approval automatically after:"), _timeout, Ui.Text("seconds (0 = never)", color: Ui.Muted), applyTimeout),
            Ui.Row(_autoLogout, _autoLogoutMinutes, Ui.Text("minutes", color: Ui.Muted)),
            _autoLogoutLeft,
            Ui.Row(Ui.Button("Change vault password", async (_, _) => await new ChangePasswordDialog(Service).ShowDialog(this)),
                   Ui.Button("Open program folder", (_, _) => Os.OpenUrl(Settings.Dir))),
            _vaultLabel,
            Ui.Text("Backup: a copy of the open vault file is saved to this folder after every save.", bold: true),
            Ui.Row(Ui.Text("Backup folder:"), _backupEdit, Ui.Button("Browse…", async (_, _) => await ChooseBackupDir()), _backupOff),
            _backupStatus);
    }

    Control AboutTab()
    {
        var author = new Button
        {
            Content = Ui.Text(AppInfo.Author, 20, bold: true, color: Ui.Accent),
            Background = Brushes.Transparent, BorderThickness = new Thickness(0), Padding = new Thickness(0),
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
        };
        author.Click += (_, _) => Os.OpenUrl(AppInfo.AuthorURL);
        return Ui.Column(8,
            Ui.Row(new Image { Source = Icons.Logo, Width = 56, Height = 56 }, Ui.Text("Virtual Passkey FIDO", 24, bold: true)),
            Ui.Text($"Version {AppInfo.Version}", color: Ui.Muted),
            author,
            Ui.Text("A Virtual Passkey FIDO2 / U2F security key over USB/IP. Passkeys are stored in an encrypted .vpkf vault (Argon2id + XChaCha20-Poly1305 around a KDBX 4.1 database).", color: Ui.Muted));
    }

    Control LogTab()
    {
        var copy = Ui.Button("Copy log", async (_, _) =>
        {
            var (lines, _) = Service.Log.Snapshot();
            if (Clipboard != null) await Clipboard.SetTextAsync(string.Join(Environment.NewLine, lines));
        });
        copy.HorizontalAlignment = HorizontalAlignment.Right;
        var panel = new DockPanel();
        DockPanel.SetDock(copy, Dock.Bottom);
        copy.Margin = new Thickness(0, 8, 0, 0);
        panel.Children.Add(copy);
        panel.Children.Add(_log);
        return panel;
    }

    public void ApplyStatus(ServiceStatus status, bool approvalShown)
    {
        string text, detail = "";
        if (!status.Unlocked) { text = "Logged out"; detail = "The security key is detached. Click Unlock and enter the vault password."; }
        else if (approvalShown) { text = "Waiting for your approval…"; }
        else if (!status.Running) { text = "Stopped"; detail = status.LastError; }
        else if (status.HostAttached) { text = $"Ready — {Os.HostName} can use your security key"; }
        else if (status.Attaching) { text = $"Attaching to {Os.HostName}…"; }
        else if (!status.Driver.Found)
        {
            text = $"Not attached: {Os.HostName} needs the {Os.DriverName} driver";
            detail = OperatingSystem.IsWindows() ? "Install it (Get the USB/IP driver…), then click Attach." : "Install the usbip tool (e.g. linux-tools-generic or usbip), then click Attach.";
        }
        else { text = $"Running, but not attached to {Os.HostName}"; detail = status.LastError != "" ? status.LastError : "Click Attach."; }
        if (detail == "" && status.Running)
        {
            detail = "Driver: " + status.Driver;
            if (status.AttachedPort > 0) detail += $" · virtual USB port {status.AttachedPort}";
        }
        _statusText.Text = text;
        _statusDetail.Text = detail;
        _attachButton.IsVisible = _startButton.IsVisible = _logoutButton.IsVisible = status.Unlocked;
        _driverButton.IsVisible = status.Running && !status.Driver.Found && OperatingSystem.IsWindows();
        _attachButton.IsEnabled = status.Running && !status.HostAttached && !status.Attaching && status.Driver.Found;
        _startButton.Content = status.Running ? "Stop" : "Start";
        _autoLogoutLeft.Text = status.AutoLogoutIn is { } left ? $"Auto-logout in {(int)left.TotalMinutes}:{left.Seconds:00}" : "";
    }

    public void RefreshCredentials()
    {
        var items = Service.Credentials();
        var same = items.Count == _items.Count && items.Zip(_items).All(p =>
            p.First.ID.AsSpan().SequenceEqual(p.Second.ID) &&
            p.First.SignCount == p.Second.SignCount &&
            p.First.FolderPath == p.Second.FolderPath &&
            p.First.Title == p.Second.Title);
        if (same) return;
        var selected = (_credentials.SelectedItem as CredentialInfo)?.ID;
        _items = items;
        _credentials.ItemsSource = items;
        if (selected != null) _credentials.SelectedItem = items.FirstOrDefault(i => i.ID.AsSpan().SequenceEqual(selected));
        _deleteButton.IsEnabled = _credentials.SelectedItem != null;
    }

    public void RefreshLog()
    {
        var (lines, version) = Service.Log.Snapshot();
        if (version == _logVersion) return;
        _logVersion = version;
        if (lines.Count > 400) lines = lines[^400..];
        _log.Text = string.Join(Environment.NewLine, lines);
        _log.CaretIndex = _log.Text.Length;
    }

    public void LoadSettingsIntoUI()
    {
        _loading = true;
        _timeout.Value = Settings.ApprovalTimeoutSeconds;
        _vaultLabel.Text = $"Vault: {Settings.VaultPath}   ·   Settings: {Settings.Dir}";
        ShowBackupDir();
        _autoAttach.IsChecked = Settings.AutoAttach;
        _signIn.IsChecked = Os.RunAtSignIn();
        _autoLogout.IsChecked = Settings.AutoLogoutEnabled;
        _autoLogoutMinutes.Value = Settings.AutoLogoutMinutes;
        _autoLogoutMinutes.IsEnabled = Settings.AutoLogoutEnabled;
        _loading = false;
    }

    static bool IsInRecycleBin(CredentialInfo item) =>
        item.FolderPath.Equals("Recycle Bin", StringComparison.OrdinalIgnoreCase) ||
        item.FolderPath.StartsWith("Recycle Bin/", StringComparison.OrdinalIgnoreCase);

    async Task DeleteSelected()
    {
        if (_credentials.SelectedItem is not CredentialInfo item) return;
        try
        {
            if (IsInRecycleBin(item))
                await new PermanentDeleteDialog(Service, item).ShowDialog(this);
            else
                Service.MoveCredentialToRecycleBin(item.ID);
        }
        catch (Exception e) { await MessageBox.Show(this, e.Message, MessageKind.Error); }
        RefreshCredentials();
    }

    async Task ApplyTimeout()
    {
        Settings.ApprovalTimeoutSeconds = (int)(_timeout.Value ?? 30);
        Service.Approvals.SetTimeout(TimeSpan.FromSeconds(Settings.ApprovalTimeoutSeconds));
        _app.SaveSettings();
        await MessageBox.Show(this, Settings.ApprovalTimeoutSeconds > 0
            ? $"Approvals are now denied automatically after {Settings.ApprovalTimeoutSeconds} seconds."
            : "Approvals now wait until you answer.");
    }

    void ShowBackupDir()
    {
        var dir = Settings.BackupDir;
        _backupEdit.Text = dir;
        _backupOff.IsEnabled = dir != "";
        if (dir == "") { _backupStatus.Foreground = Ui.Muted; _backupStatus.Text = "Backups are off."; return; }
        _backupStatus.Foreground = Ui.Green;
        _backupStatus.Text = "Backups are on: " + Path.Combine(dir, Path.GetFileName(Settings.VaultPath));
    }

    async Task ChooseBackupDir()
    {
        var start = Settings.BackupDir != "" ? await StorageProvider.TryGetFolderFromPathAsync(new Uri(Path.GetFullPath(Settings.BackupDir))) : null;
        var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose the folder for vault backups", AllowMultiple = false, SuggestedStartLocation = start,
        });
        if (folders.Count == 0 || folders[0].TryGetLocalPath() is not { } path) return;
        await SetBackupDir(path);
    }

    async Task SetBackupDir(string dir)
    {
        try { await Task.Run(() => Service.SetBackupDir(dir)); }
        catch (Exception e) { await MessageBox.Show(this, e.Message, MessageKind.Error); return; }
        _app.SaveSettings();
        ShowBackupDir();
    }

    void GeneralSettingChanged()
    {
        if (_loading) return;
        Settings.AutoAttach = _autoAttach.IsChecked == true;
        _app.SaveSettings();
    }

    async Task SignInToggled()
    {
        if (_loading) return;
        try { Os.SetRunAtSignIn(_signIn.IsChecked == true); }
        catch (Exception e)
        {
            await MessageBox.Show(this, "Could not change the startup setting: " + e.Message, MessageKind.Error);
            _loading = true; _signIn.IsChecked = Os.RunAtSignIn(); _loading = false;
        }
    }

    async Task AutoLogoutChanged()
    {
        if (_loading) return;
        var enabled = _autoLogout.IsChecked == true;
        _autoLogoutMinutes.IsEnabled = enabled;
        try { Service.SetAutoLogout(enabled, (int)(_autoLogoutMinutes.Value ?? Settings.DefaultAutoLogoutMinutes)); }
        catch (Exception e) { await MessageBox.Show(this, e.Message, MessageKind.Error); return; }
        _app.SaveSettings();
    }
}
