using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Collections.Concurrent;
using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Ctap;
using VirtualPasskeyFIDO.Desktop;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    const string ApprovalPopup = "Approve this request?##approval";
    const string MessagePopup = "Virtual Passkey FIDO##message";
    const string ConfirmPopup = "Please confirm##confirm";
    const string ChangePasswordPopup = "Change vault password##changepw";
    const string TokenPasswordPopup = "Verify password to view token##tokenpassword";
    const string PermanentDeletePopup = "Permanently delete passkey##permanentdelete";

    readonly ConcurrentQueue<string> _popupRequests = new();
    readonly ConcurrentQueue<(string Title, string Text, bool Error)> _messages = new();
    (string Title, string Text, bool Error)? _currentMessage;

    volatile ApprovalRequest? _approval;
    volatile bool _approvalPopupOpened;

    string _confirmTitle = "", _confirmText = "", _confirmButton = "OK";
    Action? _confirmAction;

    string _cpCurrent = "", _cpNew = "", _cpConfirm = "", _cpError = "";
    Task? _cpTask;

    void RequestPopup(string name) => _popupRequests.Enqueue(name);

    void ShowMessage(string title, string text, bool error = false) => _messages.Enqueue((title, text, error));

    void Confirm(string title, string text, string button, Action action)
    {
        _confirmTitle = title; _confirmText = text; _confirmButton = button; _confirmAction = action;
        RequestPopup(ConfirmPopup);
    }

    void CenterNextPopup(float width = 0)
    {
        var io = ImGui.GetIO();
        ImGui.SetNextWindowPos(io.DisplaySize * 0.5f, ImGuiCond.Appearing, new Vector2(0.5f, 0.5f));
        if (width > 0) ImGui.SetNextWindowSize(new Vector2(Math.Min(width, io.DisplaySize.X - 30), 0));
    }

    void DrawModals()
    {
        while (_popupRequests.TryDequeue(out var name)) ImGui.OpenPopup(name);
        if (_browser.TakeOpenRequest()) ImGui.OpenPopup(FileBrowser.PopupName);
        if (_approval != null && !_approvalPopupOpened && _screen == Screen.Main) { _approvalPopupOpened = true; ImGui.OpenPopup(ApprovalPopup); }
        if (_currentMessage == null && _messages.TryDequeue(out var next)) { _currentMessage = next; ImGui.OpenPopup(MessagePopup); }

        DrawApprovalModal();
        DrawConfirmModal();
        DrawChangePasswordModal();
        DrawTokenPasswordModal();
        DrawPermanentDeleteModal();
        DrawFolderModal();
        _browser.Draw();
        DrawMessageModal();
        DrawUpdateModal();
    }

    void DrawApprovalModal()
    {
        CenterNextPopup(520 * _scale);
        if (!ImGui.BeginPopupModal(ApprovalPopup, ImGuiWindowFlags.NoMove)) return;
        var request = _approval;
        if (request == null || _screen != Screen.Main) { ImGui.CloseCurrentPopup(); ImGui.EndPopup(); return; }

        ImGui.TextColored(Theme.Warn, request.Title);
        ImGui.Spacing();

        if (request.IsCredentialSelection)
        {
            ImGui.TextWrapped("More than one passkey matches this website. Choose the account you want to use.");
            ImGui.Spacing();
            for (var i = 0; i < request.CredentialChoices.Count; i++)
            {
                var choice = request.CredentialChoices[i];
                ImGui.PushID($"credential-choice-{i}");
                ImGui.TextUnformatted(choice.Title);
                if (choice.UserName != "") ImGui.TextDisabled("Account: " + choice.UserName);
                if (choice.DisplayName != "" && choice.DisplayName != choice.UserName)
                    ImGui.TextDisabled("Name: " + choice.DisplayName);
                if (PrimaryButton("Use this passkey", new Vector2(470 * _scale, 0))) request.SelectCredential(i);
                ImGui.PopID();
                if (i + 1 < request.CredentialChoices.Count) ImGui.Separator();
            }
            ImGui.Spacing();
            if (request.Deadline is { } selectionDeadline)
                ImGui.TextDisabled($"Selection expires in {Math.Max(0, (int)Math.Ceiling((selectionDeadline - DateTime.Now).TotalSeconds))} s.");
            if (ImGui.Button("Cancel", new Vector2(120 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Escape))
                request.CancelSelection();
        }
        else
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + 480 * _scale);
            if (request.Detail != "") ImGui.TextUnformatted(request.Detail);
            if (request.Site == "" && request.Action is ClientAction.U2FRegister or ClientAction.U2FAuthenticate)
                ImGui.TextDisabled("Legacy U2F requests do not say which website is asking.");
            if (request.Deadline is { } deadline)
                ImGui.TextDisabled($"Denied automatically in {Math.Max(0, (int)Math.Ceiling((deadline - DateTime.Now).TotalSeconds))} s.");
            ImGui.PopTextWrapPos();
            ImGui.Spacing();

            if (PrimaryButton("Approve", new Vector2(150 * _scale, 0))) request.Approve();
            ImGui.SameLine();
            if (ImGui.Button("Deny", new Vector2(120 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Escape)) request.Deny();
        }
        ImGui.EndPopup();
    }

    void DrawMessageModal()
    {
        if (_currentMessage is not { } msg) return;
        CenterNextPopup(500 * _scale);
        if (!ImGui.BeginPopupModal(MessagePopup, ImGuiWindowFlags.NoMove)) return;
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + 460 * _scale);
        if (msg.Error) ImGui.TextColored(Theme.Bad, msg.Text); else ImGui.TextUnformatted(msg.Text);
        ImGui.PopTextWrapPos();
        ImGui.Spacing();
        if (PrimaryButton("OK", new Vector2(110 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Enter) || ImGui.IsKeyPressed(ImGuiKey.Escape))
        {
            _currentMessage = null;
            ImGui.CloseCurrentPopup();
        }
        ImGui.EndPopup();
    }

    void DrawConfirmModal()
    {
        CenterNextPopup(520 * _scale);
        if (!ImGui.BeginPopupModal(ConfirmPopup, ImGuiWindowFlags.NoMove)) return;
        if (_screen != Screen.Main || _confirmAction == null) { ImGui.CloseCurrentPopup(); ImGui.EndPopup(); return; }
        ImGui.TextColored(Theme.Warn, _confirmTitle);
        ImGui.Spacing();
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + 480 * _scale);
        ImGui.TextUnformatted(_confirmText);
        ImGui.PopTextWrapPos();
        ImGui.Spacing();
        if (PrimaryButton(_confirmButton, new Vector2(130 * _scale, 0)))
        {
            var action = _confirmAction;
            _confirmAction = null;
            ImGui.CloseCurrentPopup();
            action?.Invoke();
        }
        ImGui.SameLine();
        if (ImGui.Button("Cancel", new Vector2(110 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Escape))
        {
            _confirmAction = null;
            ImGui.CloseCurrentPopup();
        }
        ImGui.EndPopup();
    }

    void DrawChangePasswordModal()
    {
        CenterNextPopup(480 * _scale);
        if (!ImGui.BeginPopupModal(ChangePasswordPopup, ImGuiWindowFlags.NoMove)) return;
        if (_screen != Screen.Main) { ImGui.CloseCurrentPopup(); ImGui.EndPopup(); return; }

        if (_cpTask is { IsCompleted: true } done)
        {
            _cpTask = null;
            if (done.IsFaulted) _cpError = done.Exception!.GetBaseException().Message;
            else { _cpCurrent = _cpNew = _cpConfirm = _cpError = ""; ImGui.CloseCurrentPopup(); ImGui.EndPopup(); return; }
        }
        var busy = _cpTask != null;
        ImGui.BeginDisabled(busy);
        var w = 440 * _scale;
        ImGui.SetNextItemWidth(w); ImGui.InputTextWithHint("##cpcur", "Current password", ref _cpCurrent, 256, ImGuiInputTextFlags.Password);
        ImGui.SetNextItemWidth(w); ImGui.InputTextWithHint("##cpnew", "New password", ref _cpNew, 256, ImGuiInputTextFlags.Password);
        ImGui.SetNextItemWidth(w); ImGui.InputTextWithHint("##cpconf", "Repeat the new password", ref _cpConfirm, 256, ImGuiInputTextFlags.Password);
        DrawCapsLockWarning();
        ImGui.EndDisabled();
        if (_cpError != "") { ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + w); ImGui.TextColored(Theme.Bad, _cpError); ImGui.PopTextWrapPos(); }
        else if (busy) ImGui.TextColored(Theme.Muted, "Re-encrypting the vault...");

        ImGui.BeginDisabled(busy);
        if (PrimaryButton("Change", new Vector2(130 * _scale, 0)))
        {
            if (_cpNew != _cpConfirm) _cpError = "The two new passwords are different.";
            else
            {
                string current = _cpCurrent, next = _cpNew;
                _cpError = "";
                _cpTask = Task.Run(() => _service.ChangePassphrase(current, next));
            }
        }
        ImGui.SameLine();
        if (ImGui.Button("Cancel", new Vector2(110 * _scale, 0))) { _cpCurrent = _cpNew = _cpConfirm = _cpError = ""; ImGui.CloseCurrentPopup(); }
        ImGui.EndDisabled();
        ImGui.EndPopup();
    }

    void DrawPermanentDeleteModal()
    {
        CenterNextPopup(500 * _scale);
        if (!ImGui.BeginPopupModal(PermanentDeletePopup, ImGuiWindowFlags.NoMove)) return;
        if (_screen != Screen.Main || _permanentDeleteId == null)
        {
            ResetPermanentDelete();
            ImGui.CloseCurrentPopup();
            ImGui.EndPopup();
            return;
        }

        if (_permanentDeleteTask is { IsCompleted: true } completed)
        {
            _permanentDeleteTask = null;
            if (completed.IsFaulted || completed.IsCanceled)
            {
                _permanentDeleteError = completed.Exception?.GetBaseException().Message ?? "The operation was cancelled.";
                _permanentDeletePassword = "";
            }
            else
            {
                ResetPermanentDelete();
                _selectedCredential = null;
                WakePoller();
                ImGui.CloseCurrentPopup();
                ImGui.EndPopup();
                return;
            }
        }

        var busy = _permanentDeleteTask != null;
        ImGui.TextColored(Theme.Bad, "Permanently delete this passkey?");
        ImGui.Spacing();
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + 460 * _scale);
        ImGui.TextWrapped($"\"{_permanentDeleteName}\" will be permanently removed from the vault. This cannot be undone.");
        ImGui.PopTextWrapPos();
        ImGui.Spacing();

        ImGui.BeginDisabled(busy);
        ImGui.Checkbox("I understand this permanently deletes the passkey", ref _permanentDeleteAcknowledged);
        ImGui.TextDisabled("Enter your current vault password to continue.");
        ImGui.SetNextItemWidth(450 * _scale);
        var submitWithEnter = ImGui.InputTextWithHint("##permanentdeletepassword", "Vault password", ref _permanentDeletePassword, 256,
            ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue);
        DrawCapsLockWarning();
        ImGui.EndDisabled();

        if (_permanentDeleteError != "") ImGui.TextColored(Theme.Bad, _permanentDeleteError);
        else if (busy) ImGui.TextColored(Theme.Muted, "Verifying password and deleting the passkey...");
        ImGui.Spacing();

        var canDelete = _permanentDeleteAcknowledged && _permanentDeletePassword.Length > 0;
        ImGui.BeginDisabled(busy || !canDelete);
        if (PrimaryButton("Delete permanently", new Vector2(175 * _scale, 0)) || (submitWithEnter && canDelete))
        {
            var id = _permanentDeleteId.ToArray();
            var password = _permanentDeletePassword.ToCharArray();
            _permanentDeletePassword = "";
            _permanentDeleteError = "";
            _permanentDeleteTask = Task.Run(() => _service.PermanentlyDeleteRecycledCredential(id, password, acknowledged: true));
        }
        ImGui.EndDisabled();
        ImGui.SameLine();
        ImGui.BeginDisabled(busy);
        var cancelRequested = ImGui.Button("Cancel", new Vector2(110 * _scale, 0));
        ImGui.EndDisabled();
        if (!busy && (cancelRequested || ImGui.IsKeyPressed(ImGuiKey.Escape)))
        {
            ResetPermanentDelete();
            ImGui.CloseCurrentPopup();
        }
        ImGui.EndPopup();
    }

    void DrawTokenPasswordModal()
    {
        CenterNextPopup(440 * _scale);
        if (!ImGui.BeginPopupModal(TokenPasswordPopup, ImGuiWindowFlags.NoMove)) return;
        if (!_editing || _editId == null)
        {
            _tokenPassword = _tokenAuthError = "";
            _tokenPromptRequested = false;
            ImGui.CloseCurrentPopup();
            ImGui.EndPopup();
            return;
        }

        ImGui.TextColored(Theme.Warn, "Confirm your vault password");
        ImGui.TextWrapped("Enter your vault password again before viewing this passkey's token data and private-key details.");
        var busy = _tokenAuthTask != null;
        ImGui.BeginDisabled(busy);
        ImGui.SetNextItemWidth(400 * _scale);
        var submitWithEnter = ImGui.InputTextWithHint("##tokenpw", "Vault password", ref _tokenPassword, 256, ImGuiInputTextFlags.Password | ImGuiInputTextFlags.EnterReturnsTrue);
        DrawCapsLockWarning();
        ImGui.EndDisabled();

        if (_tokenAuthError != "")
            ImGui.TextColored(Theme.Bad, _tokenAuthError);
        else if (busy)
            ImGui.TextColored(Theme.Muted, "Verifying password...");

        if (_tokenAuthTask is { IsCompleted: true } completed)
        {
            _tokenAuthTask = null;
            if (completed.IsFaulted)
            {
                _tokenAuthError = completed.Exception!.GetBaseException().Message;
                _tokenPassword = "";
            }
            else
            {
                _tokenAccessGranted = true;
                _tokenPromptRequested = false;
                _tokenPassword = _tokenAuthError = "";
                ImGui.CloseCurrentPopup();
                ImGui.EndPopup();
                return;
            }
        }

        ImGui.BeginDisabled(busy);
        if (PrimaryButton("Verify", new Vector2(130 * _scale, 0)) || submitWithEnter)
        {
            if (_tokenPassword == "") _tokenAuthError = "Enter your vault password.";
            else
            {
                var password = _tokenPassword.ToCharArray();
                _tokenPassword = "";
                _tokenAuthError = "";
                _tokenAuthTask = Task.Run(() =>
                {
                    try { _service.VerifyPassphrase(password); }
                    finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan())); }
                });
            }
        }
        ImGui.SameLine();
        if (ImGui.Button("Cancel", new Vector2(110 * _scale, 0)) || (!busy && ImGui.IsKeyPressed(ImGuiKey.Escape)))
        {
            _tokenPassword = _tokenAuthError = "";
            _tokenPromptRequested = false;
            ImGui.CloseCurrentPopup();
        }
        ImGui.EndDisabled();
        ImGui.EndPopup();
    }
}
