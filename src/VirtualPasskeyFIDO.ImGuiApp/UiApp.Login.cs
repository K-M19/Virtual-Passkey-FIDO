using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.UI.Platform;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    int _loginMode;
    string _openPath = "", _createPath = "", _password = "", _confirm = "", _loginError = "", _loginStatus = "";
    Task? _loginTask;

    void InitLogin()
    {
        var existing = _settings.VaultPath;
        _openPath = existing;
        _createPath = Path.Combine(_settings.Dir, "passkeys" + Settings.VaultExtension);
        _loginMode = existing != "" && File.Exists(existing) ? 0 : 1;
    }

    bool PrimaryButton(string label, Vector2 size)
    {
        ImGui.PushStyleColor(ImGuiCol.Button, Theme.AccentDim);
        ImGui.PushStyleColor(ImGuiCol.ButtonHovered, Theme.Accent);
        ImGui.PushStyleColor(ImGuiCol.ButtonActive, Theme.AccentHot);
        var clicked = ImGui.Button(label, size);
        ImGui.PopStyleColor(3);
        return clicked;
    }

    static float ButtonWidth(string label) => ImGui.CalcTextSize(label).X + ImGui.GetStyle().FramePadding.X * 2;

    void DrawLogin()
    {
        PollLoginTask();
        var busy = _loginTask != null;
        var winW = ImGui.GetWindowWidth();
        var winH = ImGui.GetWindowHeight();
        var w = Math.Min(600 * _scale, winW - 40 * _scale);
        var h = Math.Min((_loginMode == 1 ? 600 : 520) * _scale, winH - 30 * _scale);
        ImGui.SetCursorPos(new Vector2((winW - w) / 2, Math.Max(12 * _scale, (winH - h) / 2)));
        ImGui.BeginChild("##logincard", new Vector2(w, h));
        ImGui.Dummy(new Vector2(0, 8 * _scale));
        ImGui.Indent(26 * _scale);
        var inner = w - 52 * _scale;

        Logo(58 * _scale);
        ImGui.SameLine();
        ImGui.BeginGroup();
        ImGui.TextColored(Theme.Accent, "Virtual Passkey FIDO");
        ImGui.TextDisabled("Log in or create a vault to continue");
        ImGui.EndGroup();
        ImGui.Spacing();
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + inner);
        ImGui.TextDisabled("Your passkeys live in a password-protected .vpkf file (Argon2id + XChaCha20-Poly1305 + KDBX 4.1).");
        ImGui.PopTextWrapPos();
        ImGui.Spacing();

        if (ImGui.RadioButton("Open an existing vault", _loginMode == 0)) { _loginMode = 0; _loginError = ""; }
        ImGui.SameLine();
        if (ImGui.RadioButton("Create a new vault", _loginMode == 1)) { _loginMode = 1; _loginError = ""; }

        ImGui.BeginDisabled(busy);
        var browseW = ButtonWidth("Browse...");
        ImGui.SetNextItemWidth(inner - browseW - ImGui.GetStyle().ItemSpacing.X);
        if (_loginMode == 0)
        {
            ImGui.InputTextWithHint("##open", "Vault file", ref _openPath, 1024, ImGuiInputTextFlags.None);
            ImGui.SameLine();
            if (ImGui.Button("Browse...##open"))
                _browser.Show("Open a Virtual Passkey FIDO vault", BrowseMode.OpenFile, _openPath, [Settings.VaultExtension], "", p => _openPath = p);
        }
        else
        {
            ImGui.InputTextWithHint("##create", "New vault file", ref _createPath, 1024, ImGuiInputTextFlags.None);
            ImGui.SameLine();
            if (ImGui.Button("Browse...##create"))
                _browser.Show("Create a Virtual Passkey FIDO vault", BrowseMode.SaveFile, _createPath, [Settings.VaultExtension], "passkeys" + Settings.VaultExtension,
                    p => _createPath = p);
        }

        var submit = false;
        ImGui.SetNextItemWidth(inner);
        if (ImGui.InputTextWithHint("##pw", "Password", ref _password, 256, ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue)) submit = true;
        if (_loginMode == 1)
        {
            ImGui.SetNextItemWidth(inner);
            if (ImGui.InputTextWithHint("##pw2", "Repeat the password", ref _confirm, 256, ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue)) submit = true;
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + inner);
            ImGui.TextDisabled($"At least {Service.MinPassphraseLength} characters. There is no way to recover a forgotten password.");
            ImGui.PopTextWrapPos();
        }
        DrawCapsLockWarning();
        ImGui.EndDisabled();

        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + inner);
        if (_loginError != "") ImGui.TextColored(Theme.Bad, _loginError);
        else if (busy) ImGui.TextColored(Theme.Muted, _loginStatus);
        else ImGui.TextDisabled(" ");
        ImGui.PopTextWrapPos();
        ImGui.Spacing();

        ImGui.BeginDisabled(busy);
        if (PrimaryButton(_loginMode == 0 ? "Unlock" : "Create vault", new Vector2(150 * _scale, 0)) || (submit && !busy)) SubmitLogin();
        ImGui.SameLine();
        if (ImGui.Button("Quit", new Vector2(100 * _scale, 0))) Exit();
        ImGui.EndDisabled();

        ImGui.Unindent(26 * _scale);
        ImGui.EndChild();
    }

    void DrawCapsLockWarning()
    {
        if (Os.IsCapsLockOn())
            ImGui.TextColored(Theme.Warn, "Caps Lock is on. Passwords are case-sensitive.");
    }

    void SubmitLogin()
    {
        if (_loginTask != null) return;
        var open = _loginMode == 0;
        var password = _password;
        var path = open ? _openPath : _createPath;
        if (!open && password != _confirm) { _loginError = "The two passwords are different."; return; }
        _loginError = "";
        _loginStatus = open ? "Unlocking... (deriving the key takes a moment)" : "Creating the vault...";
        _loginTask = Task.Run(() => { if (open) _service.UnlockAt(path, password); else _service.CreateVaultAt(path, password); });
    }

    void PollLoginTask()
    {
        if (_loginTask is not { IsCompleted: true } task) return;
        _loginTask = null;
        _loginStatus = "";
        if (task.IsFaulted)
        {
            _loginError = task.Exception!.GetBaseException().Message;
            _password = ""; _confirm = "";
            return;
        }
        OnLoggedIn();
    }

    void OnLoggedIn()
    {
        _password = ""; _confirm = ""; _loginError = "";
        SaveSettings();
        LoadSettingsFields();
        _selectedCredential = null;
        _screen = Screen.Main;
        StartAuthenticator();
    }

    void GoToLogin()
    {
        _screen = Screen.Login;
        _approval = null;
        ResetPasskeyUi();
        _cpCurrent = _cpNew = _cpConfirm = _cpError = "";
        _confirmAction = null;
        _password = ""; _confirm = ""; _loginError = "";
        _openPath = _settings.VaultPath != "" ? _settings.VaultPath : _openPath;
        _loginMode = 0;
    }
}
