using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    bool _revealPrivateKey;
    bool _tokenAccessGranted, _tokenPromptRequested;
    string _tokenPassword = "", _tokenAuthError = "";
    Task? _tokenAuthTask;
    TokenView? _token;
    byte[]? _tokenFor;
    DateTime _tokenAt;

    void ResetTokenAccess()
    {
        _tokenAccessGranted = false;
        _tokenPromptRequested = false;
        _tokenPassword = _tokenAuthError = "";
        _tokenAuthTask = null;
        _revealPrivateKey = false;
        _token = null;
        _tokenFor = null;
    }

    static string When(DateTime? t) => t is { } d ? d.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "-";

    void TokenHeading(string text)
    {
        ImGui.TableNextRow();
        ImGui.TableSetColumnIndex(0);
        ImGui.Dummy(new Vector2(0, 4 * _scale));
        ImGui.TextColored(Theme.Accent, text);
    }

    void TokenRow(string label, string value, bool copy = true, Vector4? color = null)
    {
        ImGui.TableNextRow();
        ImGui.TableSetColumnIndex(0);
        ImGui.TextDisabled(label);
        ImGui.TableSetColumnIndex(1);
        if (color is { } c) ImGui.TextColored(c, value == "" ? "-" : value); else ImGui.TextWrapped(value == "" ? "-" : value);
        ImGui.TableSetColumnIndex(2);
        if (copy && value != "" && ImGui.SmallButton("Copy##" + label)) ImGui.SetClipboardText(value);
    }

    void DrawToken()
    {
        if (!_editing || _editId == null)
        {
            ImGui.TextDisabled("Open a passkey with Edit to access its token details.");
            return;
        }
        if (!_tokenAccessGranted)
        {
            ImGui.Dummy(new Vector2(0, 8 * _scale));
            ImGui.TextDisabled("Token data is locked. Verify your vault password to reveal it.");
            if (PrimaryButton("Verify password...", new Vector2(180 * _scale, 0)) && !_tokenPromptRequested)
            {
                _tokenPromptRequested = true;
                RequestPopup(TokenPasswordPopup);
            }
            return;
        }
        if (_tokenFor == null || !Bytes.Equal(_tokenFor, _editId) || DateTime.UtcNow - _tokenAt > TimeSpan.FromMilliseconds(500))
        {
            _token = _service.GetToken(_editId);
            _tokenFor = _editId;
            _tokenAt = DateTime.UtcNow;
        }
        if (_token is not { } t)
        {
            ImGui.TextDisabled("This passkey no longer exists.");
            return;
        }

        ImGui.TextColored(Theme.Accent, t.Title);
        ImGui.SameLine();
        ImGui.TextDisabled($"  {t.RelyingPartyId}");
        var wasRevealed = _revealPrivateKey;
        ImGui.Checkbox("Show the private key", ref _revealPrivateKey);
        if (wasRevealed != _revealPrivateKey) _service.Log.Printf(_revealPrivateKey ? "Private key shown on screen" : "Private key hidden again");
        ImGui.SameLine();
        ImGui.TextColored(Theme.Warn, "Anyone who can read it can sign in as you.");

        if (!ImGui.BeginChild("##tokenscroll", Vector2.Zero)) { ImGui.EndChild(); return; }
        if (ImGui.BeginTable("##tokentable", 3, ImGuiTableFlags.RowBg | ImGuiTableFlags.BordersInnerH))
        {
            ImGui.TableSetupColumn("Field", ImGuiTableColumnFlags.WidthFixed, 190 * _scale);
            ImGui.TableSetupColumn("Value", ImGuiTableColumnFlags.WidthStretch, 1f);
            ImGui.TableSetupColumn("Copy", ImGuiTableColumnFlags.WidthFixed, 64 * _scale);

            TokenHeading("Account");
            TokenRow("Website (RP ID)", t.RelyingPartyId);
            TokenRow("Website name", t.RelyingPartyName);
            TokenRow("URL", t.Url);
            TokenRow("User name", t.UserName);
            TokenRow("Display name", t.DisplayName);
            TokenRow("User handle (hex)", t.UserHandleHex);
            TokenRow("User handle (base64url)", t.UserHandleBase64Url);

            TokenHeading("Credential");
            TokenRow("Type", t.Discoverable ? "Discoverable passkey (resident key)" : "Credential that needs the site's allow list", copy: false);
            TokenRow("hmac-secret", t.HmacSecret ? "Enabled" : "Not enabled", copy: false);
            TokenRow("Sign-in counter", t.SignCount.ToString());
            TokenRow("Credential ID (hex)", t.CredentialIdHex);
            TokenRow("Credential ID (base64url)", t.CredentialIdBase64Url);

            TokenHeading("Keys");
            TokenRow("Algorithm", t.Algorithm, copy: false);
            if (t.Curve != "") TokenRow("Curve", t.Curve, copy: false);
            if (t.PublicKeyXHex != "") { TokenRow("Public key X", t.PublicKeyXHex); TokenRow("Public key Y", t.PublicKeyYHex); }
            TokenRow("Public key (COSE, hex)", t.PublicKeyCoseHex);
            TokenRow("Public key (PEM)", t.PublicKeyPem);
            if (_revealPrivateKey) TokenRow("Private key (PEM)", t.PrivateKeyPem, color: Theme.Warn);
            else TokenRow("Private key (PEM)", "(hidden)", copy: false, color: Theme.Muted);

            TokenHeading("Vault entry");
            TokenRow("Folder", t.Folder, copy: false);
            TokenRow("Notes", t.Notes, copy: false);
            TokenRow("Entry UUID", t.EntryId);
            TokenRow("Created", When(t.Created), copy: false);
            TokenRow("Last changed", When(t.Modified), copy: false);
            ImGui.EndTable();
        }
        ImGui.EndChild();
    }
}
