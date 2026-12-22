using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.UI.Platform;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    int _loginMode;
    string _openPath = "", _createFolder = "", _createName = "", _password = "", _confirm = "", _loginError = "", _loginStatus = "";
    Task? _loginTask;
    string _createCheckKey = "", _createProblem = "", _createTarget = "";
    long _createCheckedAt;

    void InitLogin()
    {
        var existing = _settings.VaultPath;
        _openPath = existing;
        _createFolder = _settings.Dir;
        _createName = "";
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
        var w = Math.Min(620 * _scale, winW - 40 * _scale);
        var h = Math.Min((_loginMode == 1 ? 720 : 520) * _scale, winH - 30 * _scale);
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
        var submit = false;
        if (_loginMode == 0)
        {
            ImGui.SetNextItemWidth(inner - browseW - ImGui.GetStyle().ItemSpacing.X);
            ImGui.InputTextWithHint("##open", "Vault file", ref _openPath, 1024, ImGuiInputTextFlags.None);
            ImGui.SameLine();
            if (ImGui.Button("Browse...##open"))
                _browser.Show("Open a Virtual Passkey FIDO vault", BrowseMode.OpenFile, _openPath, [Settings.VaultExtension], "", p => _openPath = p);
            ImGui.SetNextItemWidth(inner);
            if (ImGui.InputTextWithHint("##pw", "Password", ref _password, 256, ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue)) submit = true;
        }
        else
        {
            ImGui.SetNextItemWidth(inner - browseW - ImGui.GetStyle().ItemSpacing.X);
            ImGui.InputTextWithHint("##folder", "Folder", ref _createFolder, 1024, ImGuiInputTextFlags.None);
            ImGui.SameLine();
            if (ImGui.Button("Browse...##folder"))
                _browser.Show("Choose the folder for the new vault", BrowseMode.Folder, _createFolder, [], "", p => _createFolder = p);

            ImGui.SetNextItemWidth(inner);
            ImGui.InputTextWithHint("##name", "Vault name", ref _createName, 200, ImGuiInputTextFlags.None);
            CheckNewVault();
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + inner);
            if (_createProblem != "") ImGui.TextColored(Theme.Bad, _createProblem);
            else if (_createTarget != "") ImGui.TextDisabled("Will create: " + _createTarget);
            else ImGui.TextDisabled($"The {Settings.VaultExtension} extension is added for you.");
            ImGui.PopTextWrapPos();

            ImGui.SetNextItemWidth(inner);
            if (ImGui.InputTextWithHint("##pw", "Password", ref _password, 256, ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue)) submit = true;

            ImGui.SetNextItemWidth(inner);
            if (ImGui.InputTextWithHint("##pw2", "Repeat the password", ref _confirm, 256, ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue)) submit = true;
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + inner);
            if (_confirm != "" && _confirm != _password) ImGui.TextColored(Theme.Warn, "The two passwords are different.");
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
        var blocked = _loginMode == 1 && (_createProblem != "" || _createTarget == "");
        ImGui.BeginDisabled(blocked);
        if (PrimaryButton(_loginMode == 0 ? "Unlock" : "Create vault", new Vector2(150 * _scale, 0)) || (submit && !busy && !blocked)) SubmitLogin();
        ImGui.EndDisabled();
        ImGui.SameLine();
        if (ImGui.Button("Quit", new Vector2(100 * _scale, 0))) Exit();
        ImGui.EndDisabled();

        ImGui.Unindent(26 * _scale);
        ImGui.EndChild();
    }

    // Runs every frame, so the folder is only read again after an edit or once a second.
    void CheckNewVault()
    {
        var key = _createFolder + "\n" + _createName;
        if (key == _createCheckKey && Environment.TickCount64 - _createCheckedAt < 1000) return;
        _createCheckKey = key;
        _createCheckedAt = Environment.TickCount64;
        _createProblem = _createTarget = "";
        if (_createName.Trim() == "") return;
        try
        {
            var path = Service.NewVaultPath(_createFolder, _createName);
            _createProblem = _service.NewVaultConflict(path);
            if (_createProblem == "") _createTarget = path;
        }
        catch (Exception e) { _createProblem = e.Message; }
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
        string path = _openPath, folder = _createFolder, name = _createName;
        if (!open && password != _confirm) { _loginError = "The two passwords are different."; return; }
        _loginError = "";
        _loginStatus = open ? "Unlocking... (deriving the key takes a moment)" : "Creating the vault...";
        _loginTask = Task.Run(() => { if (open) _service.UnlockAt(path, password); else _service.CreateVaultAt(Service.NewVaultPath(folder, name), password); });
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
        _password = ""; _confirm = ""; _loginError = ""; _createName = "";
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
