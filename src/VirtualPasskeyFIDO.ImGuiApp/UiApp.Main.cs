using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.UI.Platform;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    bool _autoAttach, _signIn, _autoLogout, _backupTimestamps;
    int _autoLogoutMinutes = Settings.DefaultAutoLogoutMinutes, _approvalTimeout = 30;
    long _logVersion = -1;
    List<string> _logLines = new();

    void LoadSettingsFields()
    {
        _autoAttach = _settings.AutoAttach;
        _signIn = Os.RunAtSignIn();
        _autoLogout = _settings.AutoLogoutEnabled;
        _autoLogoutMinutes = _settings.AutoLogoutMinutes;
        _approvalTimeout = _settings.ApprovalTimeoutSeconds;
        _backupTimestamps = _settings.BackupTimestamps;
    }

    void StartAuthenticator() => RunBackground(StartAuthenticatorBody);

    void StartAuthenticatorBody()
    {
        try { _service.Start(); }
        catch { return;  }
        if (!_settings.AutoAttach) return;
        try { _service.AutoAttachAsync().GetAwaiter().GetResult(); } catch {  }
    }

    void StartStop() => RunBackground(() =>
    {
        if (_service.Status().Running) _service.Stop();
        else StartAuthenticatorBody();
    });

    void Attach() => RunBackground(() =>
    {
        try { _service.AttachAsync().GetAwaiter().GetResult(); }
        catch (Exception e) { _service.Log.Printf("Could not attach: " + e.Message); }
    });

    void Logout() => RunBackground(_service.Logout);

    void DrawMain()
    {
        var st = Status();
        DrawHeader(st);
        ImGui.Separator();
        if (!ImGui.BeginTabBar("##tabs")) return;
        if (ImGui.BeginTabItem("Passkeys")) { DrawPasskeys(); ImGui.EndTabItem(); }
        if (_editing && ImGui.BeginTabItem("Token")) { DrawToken(); ImGui.EndTabItem(); }
        if (ImGui.BeginTabItem("Settings")) { DrawSettings(); ImGui.EndTabItem(); }
        if (ImGui.BeginTabItem("About")) { DrawAbout(); ImGui.EndTabItem(); }
        if (ImGui.BeginTabItem("Log")) { DrawLog(); ImGui.EndTabItem(); }
        ImGui.EndTabBar();
    }

    (string Text, string Detail, Vector4 Color) Describe(ServiceStatus st)
    {
        var host = Os.HostName;
        string text, detail = "";
        var color = Theme.Muted;
        if (!st.Unlocked) { text = "Logged out"; detail = "The security key is detached."; }
        else if (_approval != null) { text = "Waiting for your approval..."; color = Theme.Warn; }
        else if (!st.Running) { text = "Stopped"; detail = st.LastError; }
        else if (st.HostAttached) { text = $"Ready - {host} can use your security key"; color = Theme.Good; }
        else if (st.Attaching) { text = $"Attaching to {host}..."; color = Theme.Accent; }
        else if (!st.Driver.Found)
        {
            text = $"Not attached: {host} needs the {Os.DriverName} driver";
            detail = OperatingSystem.IsWindows() ? "Install it (Get the USB/IP driver), then click Attach." : "Install the usbip tool (e.g. linux-tools-generic or usbip), then click Attach.";
            color = Theme.Warn;
        }
        else { text = $"Running, but not attached to {host}"; detail = st.LastError != "" ? st.LastError : "Click Attach."; color = Theme.Warn; }
        if (detail == "" && st.Running)
        {
            detail = "Driver: " + st.Driver;
            if (st.AttachedPort > 0) detail += $" | virtual USB port {st.AttachedPort}";
        }
        return (text, detail, color);
    }

    void DrawHeader(ServiceStatus st)
    {
        var (text, detail, color) = Describe(st);
        var logo = 46 * _scale;
        var y0 = ImGui.GetCursorPosY();
        Logo(logo);
        ImGui.SameLine();
        ImGui.BeginGroup();
        ImGui.TextColored(color, text);
        ImGui.PushTextWrapPos(ImGui.GetWindowWidth() * 0.52f);
        ImGui.TextDisabled(detail == "" ? " " : detail);
        ImGui.PopTextWrapPos();
        ImGui.EndGroup();

        var buttons = new List<(string Label, bool Enabled, Action Click)>();
        if (st.Running && !st.Driver.Found && OperatingSystem.IsWindows())
            buttons.Add(("Get the USB/IP driver", true, () => Os.OpenUrl(UsbipAttacher.UsbipWin2DownloadURL)));
        buttons.Add(("Attach", st.Running && !st.HostAttached && !st.Attaching && st.Driver.Found, Attach));
        buttons.Add((st.Running ? "Stop" : "Start", true, StartStop));
        buttons.Add(("Logout", true, Logout));
        var spacing = ImGui.GetStyle().ItemSpacing.X;
        var total = buttons.Sum(b => ButtonWidth(b.Label)) + spacing * (buttons.Count - 1);
        var x = ImGui.GetWindowWidth() - total - ImGui.GetStyle().WindowPadding.X;
        ImGui.SetCursorPos(new Vector2(x, y0 + (logo - ImGui.GetFrameHeight()) / 2));
        for (var i = 0; i < buttons.Count; i++)
        {
            if (i > 0) ImGui.SameLine();
            ImGui.BeginDisabled(!buttons[i].Enabled);
            if (ImGui.Button(buttons[i].Label)) buttons[i].Click();
            ImGui.EndDisabled();
        }
        ImGui.SetCursorPosY(y0 + logo + ImGui.GetStyle().ItemSpacing.Y);
    }

    void Heading(string text)
    {
        ImGui.Spacing();
        ImGui.TextColored(Theme.Accent, text);
        ImGui.Separator();
    }

    void DrawSettings()
    {
        if (!ImGui.BeginChild("##settings", Vector2.Zero)) { ImGui.EndChild(); return; }
        var st = Status();

        Heading("General");
        if (ImGui.Checkbox($"Attach the security key to {Os.HostName} when Virtual Passkey FIDO starts", ref _autoAttach))
        {
            _settings.AutoAttach = _autoAttach;
            _service.Log.Printf(_autoAttach ? "Auto-attach on start turned on" : "Auto-attach on start turned off");
            SaveSettings();
        }
        if (ImGui.Checkbox($"Start Virtual Passkey FIDO when I sign in to {Os.HostName}", ref _signIn))
        {
            try { Os.SetRunAtSignIn(_signIn); _service.Log.Printf(_signIn ? "Start at sign-in turned on" : "Start at sign-in turned off"); }
            catch (Exception e)
            {
                ShowMessage("Virtual Passkey FIDO", "Could not change the startup setting: " + e.Message, error: true);
                _signIn = Os.RunAtSignIn();
            }
        }

        Heading("Security");
        if (OperatingSystem.IsWindows())
            ImGui.TextColored(_screenCaptureBlocked ? Theme.Good : Theme.Warn,
                _screenCaptureBlocked ? "Screen capture blocking is enabled for this window." : "Screen capture blocking is not active.");
        else
            ImGui.TextDisabled("Screen capture blocking is not supported by this non-Windows window backend.");
        
        ImGui.Checkbox("Log out and detach after", ref _autoLogout);
        ImGui.SameLine();
        ImGui.SetNextItemWidth(130 * _scale);
        ImGui.InputInt("minutes (5 is the default)##logout", ref _autoLogoutMinutes);
        ImGui.SameLine();
        if (ImGui.Button("Apply##logout"))
        {
            _autoLogoutMinutes = Math.Clamp(_autoLogoutMinutes, 1, Settings.MaxAutoLogoutMinutes);
            try { _service.SetAutoLogout(_autoLogout, _autoLogoutMinutes); SaveSettings(); }
            catch (Exception e) { ShowMessage("Virtual Passkey FIDO", e.Message, error: true); }
        }
        if (st.AutoLogoutIn is { } left) ImGui.TextDisabled($"Auto-logout in {(int)left.TotalMinutes}:{left.Seconds:00}");

        ImGui.SetNextItemWidth(130 * _scale);
        ImGui.InputInt("seconds before an approval is denied automatically (0 = never)##timeout", ref _approvalTimeout);
        ImGui.SameLine();
        if (ImGui.Button("Apply##timeout"))
        {
            _approvalTimeout = Math.Clamp(_approvalTimeout, 0, 600);
            _settings.ApprovalTimeoutSeconds = _approvalTimeout;
            _service.Approvals.SetTimeout(TimeSpan.FromSeconds(_approvalTimeout));
            _service.Log.Printf(_approvalTimeout == 0 ? "Approval timeout turned off" : $"Approval timeout set to {_approvalTimeout} second(s)");
            SaveSettings();
        }
        if (ImGui.Button("Change vault password...")) { _cpCurrent = _cpNew = _cpConfirm = _cpError = ""; RequestPopup(ChangePasswordPopup); }

        Heading("Vault and backup");
        ImGui.TextDisabled("Vault: " + _settings.VaultPath);
        ImGui.TextDisabled("Settings folder: " + _settings.Dir);
        if (ImGui.Button("Open program folder")) Os.OpenUrl(_settings.Dir);
        ImGui.Spacing();
        ImGui.TextWrapped("A backup is written after every successful vault save.");
        var dir = _settings.BackupDir;
        var vaultName = System.IO.Path.GetFileNameWithoutExtension(_settings.VaultPath);
        var backupName = _backupTimestamps ? vaultName + ".<yyyyMMdd-HHmmss-fffffff>" + Settings.VaultExtension : vaultName + ".bkup" + Settings.VaultExtension;
        ImGui.TextColored(dir == "" ? Theme.Muted : Theme.Good, dir == "" ? "Backups are off." : "Backups are on: " + System.IO.Path.Combine(dir, backupName));
        if (ImGui.Button("Choose backup folder..."))
            _browser.Show("Choose the folder for vault backups", BrowseMode.Folder, dir != "" ? dir : _settings.Dir, [], "", SetBackupDir);
        ImGui.SameLine();
        ImGui.BeginDisabled(dir == "");
        if (ImGui.Button("Turn off")) SetBackupDir("");
        ImGui.EndDisabled();

        ImGui.Spacing();
        if (ImGui.Checkbox("Create a new timestamped backup on every save##backup-timestamps", ref _backupTimestamps))
            SetBackupTimestamps(_backupTimestamps);
        ImGui.TextDisabled(_backupTimestamps
            ? "On: each save creates a new file using local time (yyyyMMdd-HHmmss-fffffff). Existing backups are kept."
            : "Off (default): each save overwrites the same .bkup.vpkf file.");

        ImGui.EndChild();
    }

    void SetBackupDir(string dir) => RunBackground(() =>
    {
        _service.SetBackupDir(dir);
        SaveSettings();
    }, "Could not change the backup folder: ");

    void SetBackupTimestamps(bool enabled) => RunBackground(() =>
    {
        try
        {
            _service.SetBackupTimestamps(enabled);
            SaveSettings();
        }
        catch
        {
            _backupTimestamps = _settings.BackupTimestamps;
            throw;
        }
    }, "Could not change the backup mode: ");

    void DrawAbout()
    {
        ImGui.Dummy(new Vector2(0, 6 * _scale));
        Logo(80 * _scale);
        ImGui.SameLine();
        ImGui.BeginGroup();
        ImGui.TextColored(Theme.Accent, $"Virtual Passkey FIDO - Version: {AppInfo.Version}");
        // ImGui.TextDisabled($"C# / .NET {Environment.Version.Major}  |  Dear ImGui");
        ImGui.TextDisabled($"Copyright (C) 2026 K-M19 - FurBox-Studio");
        ImGui.EndGroup();
        ImGui.Spacing();
        if (ImGui.Button(AppInfo.Author + "  (open on GitHub)")) Os.OpenUrl(AppInfo.AuthorURL);
        ImGui.Spacing();
        ImGui.PushTextWrapPos(ImGui.GetWindowWidth() - 40 * _scale);
        ImGui.TextDisabled("Virtual Passkey FIDO is software that emulates a physical passkey security device over USB/IP using the FIDO2/WebAuthn standards. Its storage files are protected using Argon2id, XChaCha20-Poly1305, and the KDBX 4.1 database format.");
        ImGui.PopTextWrapPos();
    }

    void DrawLog()
    {
        var version = _service.Log.Version;
        if (version != _logVersion)
        {
            _logVersion = version;
            var (lines, _) = _service.Log.Snapshot();
            _logLines = lines.Count > 500 ? lines.GetRange(lines.Count - 500, 500) : lines;
        }
        var footerH = ImGui.GetFrameHeightWithSpacing() + 6 * _scale;
        if (ImGui.BeginChild("##log", new Vector2(0, ImGui.GetContentRegionAvail().Y - footerH)))
        {
            var stick = ImGui.GetScrollY() >= ImGui.GetScrollMaxY() - 4;
            foreach (var line in _logLines) ImGui.TextUnformatted(line);
            if (stick) ImGui.SetScrollHereY(1.0f);
        }
        ImGui.EndChild();
        if (ImGui.Button("Copy log")) ImGui.SetClipboardText(string.Join(Environment.NewLine, _logLines));
    }
}
