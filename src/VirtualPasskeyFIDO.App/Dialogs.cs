using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using VirtualPasskeyFIDO.Desktop;

namespace VirtualPasskeyFIDO.App;

public static class Ui
{
    public static readonly IBrush Muted = new SolidColorBrush(Color.FromRgb(0x6B, 0x72, 0x80));
    public static readonly IBrush Accent = new SolidColorBrush(Color.FromRgb(0x25, 0x63, 0xEB));
    public static readonly IBrush Green = new SolidColorBrush(Color.FromRgb(0x15, 0x80, 0x3D));
    public static readonly IBrush Red = new SolidColorBrush(Color.FromRgb(0xB9, 0x1C, 0x1C));

    public static TextBlock Text(string text, double size = 0, bool bold = false, IBrush? color = null, bool wrap = true)
    {
        var t = new TextBlock { Text = text, TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap, VerticalAlignment = VerticalAlignment.Center };
        if (size > 0) t.FontSize = size;
        if (bold) t.FontWeight = FontWeight.Bold;
        if (color != null) t.Foreground = color;
        return t;
    }

    public static Button Button(string text, EventHandler<Avalonia.Interactivity.RoutedEventArgs> onClick, bool accent = false)
    {
        var b = new Button { Content = text, MinWidth = 80, HorizontalContentAlignment = HorizontalAlignment.Center };
        if (accent) b.Classes.Add("accent");
        b.Click += onClick;
        return b;
    }

    public static StackPanel Row(params Control[] children)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var c in children) p.Children.Add(c);
        return p;
    }

    public static StackPanel Column(double spacing, params Control[] children)
    {
        var p = new StackPanel { Orientation = Orientation.Vertical, Spacing = spacing };
        foreach (var c in children) p.Children.Add(c);
        return p;
    }
}

public enum MessageKind { Info, Warning, Error, Question }

public sealed class MessageBox : Window
{
    bool _result;

    MessageBox(string title, string message, MessageKind kind, bool yesNo)
    {
        Title = title;
        Icon = Icons.Window();
        SizeToContent = SizeToContent.WidthAndHeight;
        MaxWidth = 520;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
        if (yesNo)
        {
            buttons.Children.Add(Ui.Button("Yes", (_, _) => { _result = true; Close(); }, accent: true));
            buttons.Children.Add(Ui.Button("No", (_, _) => Close()));
        }
        else buttons.Children.Add(Ui.Button("OK", (_, _) => { _result = true; Close(); }, accent: true));

        var body = Ui.Text(message);
        if (kind == MessageKind.Error) body.Foreground = Ui.Red;
        Content = new Border { Padding = new Thickness(20), Child = Ui.Column(18, body, buttons) };
        KeyDown += (_, e) => { if (e.Key == Key.Escape) Close(); };
    }

    public static async Task<bool> Show(Window? owner, string message, MessageKind kind = MessageKind.Info, bool yesNo = false, string title = "Virtual Passkey FIDO")
    {
        var box = new MessageBox(title, message, kind, yesNo);
        if (owner is { IsVisible: true }) await box.ShowDialog(owner);
        else
        {
            var closed = new TaskCompletionSource();
            box.Closed += (_, _) => closed.TrySetResult();
            box.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            box.Show();
            await closed.Task;
        }
        return box._result;
    }
}


public sealed class PermanentDeleteDialog : Window
{
    readonly Service _service;
    readonly CredentialInfo _item;
    readonly CheckBox _acknowledge = new() { Content = "I understand this permanently deletes the passkey" };
    readonly TextBox _password = new() { PasswordChar = '•', Watermark = "Current vault password", MinWidth = 320 };
    readonly TextBlock _error = Ui.Text("", color: Ui.Red);
    readonly Button _delete, _cancel;
    bool _busy;

    public PermanentDeleteDialog(Service service, CredentialInfo item)
    {
        _service = service;
        _item = item;
        Title = "Permanently delete passkey";
        Icon = Icons.Window();
        Width = 480;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        _delete = Ui.Button("Delete permanently", async (_, _) => await DeletePermanently(), accent: true);
        _cancel = Ui.Button("Cancel", (_, _) => Close());
        _delete.IsEnabled = false;
        _acknowledge.IsCheckedChanged += (_, _) => UpdateAvailability();
        _password.TextChanged += (_, _) => UpdateAvailability();

        var name = item.Title != "" ? item.Title : item.Site;
        Content = new Border
        {
            Padding = new Thickness(20),
            Child = Ui.Column(12,
                Ui.Text("This passkey will be permanently removed from the vault. This cannot be undone.", color: Ui.Red),
                Ui.Text(name, bold: true),
                _acknowledge,
                _password,
                _error,
                Ui.Row(_delete, _cancel))
        };
        Opened += (_, _) => _password.Focus();
        KeyDown += (_, e) => { if (e.Key == Key.Escape && !_busy) Close(); };
        Closing += (_, e) => { if (_busy) e.Cancel = true; };
    }

    void UpdateAvailability()
    {
        _delete.IsEnabled = !_busy && _acknowledge.IsChecked == true && !string.IsNullOrEmpty(_password.Text);
        _cancel.IsEnabled = !_busy;
    }

    async Task DeletePermanently()
    {
        if (_busy || _acknowledge.IsChecked != true || string.IsNullOrEmpty(_password.Text)) return;
        _busy = true;
        UpdateAvailability();
        var password = _password.Text.ToCharArray();
        _password.Text = "";
        _error.Text = "";
        var deleted = false;
        try
        {
            await Task.Run(() => _service.PermanentlyDeleteRecycledCredential(_item.ID, password, acknowledged: true));
            deleted = true;
        }
        catch (Exception e)
        {
            _error.Text = e.Message;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
            _password.Text = "";
            _busy = false;
            UpdateAvailability();
        }
        if (deleted) Close();
    }
}

public sealed class VaultDialog : Window
{
    readonly Service _service;
    readonly RadioButton _openRadio = new() { Content = "Open an existing vault (.vpkf)", GroupName = "mode" };
    readonly RadioButton _createRadio = new() { Content = "Create a new vault", GroupName = "mode" };
    readonly TextBox _openPath = new() { Watermark = "Vault file", MinWidth = 360 };
    readonly TextBox _createPath = new() { Watermark = "New vault file", MinWidth = 360 };
    readonly TextBox _password = new() { PasswordChar = '•', Watermark = "Password" };
    readonly TextBox _confirm = new() { PasswordChar = '•', Watermark = "Repeat the password" };
    readonly TextBlock _error = Ui.Text("", color: Ui.Red);
    readonly Button _ok;
    readonly StackPanel _openPanel, _createPanel;
    bool _busy;
    public bool Unlocked { get; private set; }
    public static VaultDialog? Current { get; private set; }

    public VaultDialog(Service service)
    {
        _service = service;
        Title = "Virtual Passkey FIDO — open your vault";
        Icon = Icons.Window();
        Width = 560;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var existing = service.Settings.VaultPath;
        _openPath.Text = existing;
        _createPath.Text = Path.Combine(service.Settings.Dir, "passkeys" + Settings.VaultExtension);
        var startWithOpen = existing != "" && File.Exists(existing);
        _openRadio.IsChecked = startWithOpen;
        _createRadio.IsChecked = !startWithOpen;

        _openPanel = Ui.Column(6, Ui.Row(_openPath, Ui.Button("Browse…", async (_, _) => await BrowseOpen())));
        _createPanel = Ui.Column(6, Ui.Row(_createPath, Ui.Button("Browse…", async (_, _) => await BrowseCreate())),
            _confirm,
            Ui.Text($"At least {Service.MinPassphraseLength} characters. There is no way to recover a forgotten password.", color: Ui.Muted));
        _openRadio.IsCheckedChanged += (_, _) => UpdateMode();
        _ok = Ui.Button("Unlock", async (_, _) => await Submit(), accent: true);
        _ok.IsDefault = true;

        Content = new Border
        {
            Padding = new Thickness(20),
            Child = Ui.Column(10,
                Ui.Text("Your passkeys live in a password-protected .vpkf file (Argon2id + XChaCha20-Poly1305 + KDBX 4.1).", color: Ui.Muted),
                _openRadio, _createRadio,
                _openPanel, _createPanel,
                _password,
                _error,
                Ui.Row(_ok, Ui.Button("Cancel", (_, _) => Close())))
        };
        UpdateMode();
        Opened += (_, _) => _password.Focus();
    }

    void UpdateMode()
    {
        var open = _openRadio.IsChecked == true;
        _openPanel.IsVisible = open;
        _createPanel.IsVisible = !open;
        _ok.Content = open ? "Unlock" : "Create vault";
        _error.Text = "";
    }

    async Task BrowseOpen()
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Open a Virtual Passkey FIDO vault",
            AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("Virtual Passkey FIDO vault") { Patterns = ["*.vpkf"] }, FilePickerFileTypes.All],
        });
        if (files.Count > 0 && files[0].TryGetLocalPath() is { } path) _openPath.Text = path;
    }

    async Task BrowseCreate()
    {
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Create a Virtual Passkey FIDO vault",
            SuggestedFileName = "passkeys.vpkf",
            DefaultExtension = "vpkf",
            FileTypeChoices = [new FilePickerFileType("Virtual Passkey FIDO vault") { Patterns = ["*.vpkf"] }],
        });
        if (file?.TryGetLocalPath() is { } path) _createPath.Text = path;
    }

    async Task Submit()
    {
        if (_busy) return;
        var open = _openRadio.IsChecked == true;
        var password = _password.Text ?? "";
        if (!open && password != (_confirm.Text ?? "")) { _error.Text = "The two passwords are different."; return; }
        _busy = true;
        _ok.IsEnabled = false;
        _error.Foreground = Ui.Muted;
        _error.Text = open ? "Unlocking… (deriving the key takes a moment)" : "Creating the vault…";
        try
        {
            var path = (open ? _openPath.Text : _createPath.Text) ?? "";
            await Task.Run(() => { if (open) _service.UnlockAt(path, password); else _service.CreateVaultAt(path, password); });
            Unlocked = true;
            Close();
        }
        catch (Exception e)
        {
            _error.Foreground = Ui.Red;
            _error.Text = e.Message;
            _password.Text = "";
            _password.Focus();
        }
        finally { _busy = false; _ok.IsEnabled = true; }
    }

    public static async Task<bool> Run(Window? owner, Service service)
    {
        var dialog = new VaultDialog(service);
        Current = dialog;
        dialog.Closed += (_, _) => { if (Current == dialog) Current = null; };
        if (owner is { IsVisible: true }) { dialog.WindowStartupLocation = WindowStartupLocation.CenterOwner; await dialog.ShowDialog(owner); }
        else
        {
            var closed = new TaskCompletionSource();
            dialog.Closed += (_, _) => closed.TrySetResult();
            dialog.Show();
            dialog.Activate();
            await closed.Task;
        }
        return dialog.Unlocked;
    }
}

public sealed class ChangePasswordDialog : Window
{
    public ChangePasswordDialog(Service service)
    {
        Title = "Change vault password";
        Icon = Icons.Window();
        Width = 420;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var current = new TextBox { PasswordChar = '•', Watermark = "Current password" };
        var next = new TextBox { PasswordChar = '•', Watermark = "New password" };
        var confirm = new TextBox { PasswordChar = '•', Watermark = "Repeat the new password" };
        var error = Ui.Text("", color: Ui.Red);
        Button? ok = null;
        ok = Ui.Button("Change", async (_, _) =>
        {
            if (next.Text != confirm.Text) { error.Text = "The two new passwords are different."; return; }
            ok!.IsEnabled = false;
            error.Foreground = Ui.Muted;
            error.Text = "Re-encrypting the vault…";
            try
            {
                string c = current.Text ?? "", n = next.Text ?? "";
                await Task.Run(() => service.ChangePassphrase(c, n));
                Close();
            }
            catch (Exception e) { error.Foreground = Ui.Red; error.Text = e.Message; }
            finally { ok.IsEnabled = true; }
        }, accent: true);
        ok.IsDefault = true;
        Content = new Border { Padding = new Thickness(20), Child = Ui.Column(10, current, next, confirm, error, Ui.Row(ok, Ui.Button("Cancel", (_, _) => Close()))) };
    }
}
