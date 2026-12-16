using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.UI.Platform;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    const string UpdatePopup = "Update available##update";

    volatile string? _updateVersion;
    bool _updatePopupOpened;

    void StartUpdateCheck()
    {
        var token = _pollStop.Token;
        _ = Task.Run(async () =>
        {
            var latest = await UpdateChecker.CheckAsync(_settings, token).ConfigureAwait(false);
            if (latest != null)
            {
                _service.Log.Printf($"A new version is available: {latest} (current {AppInfo.Version}).");
                _updateVersion = latest;
            }
        });
    }

    void DrawUpdateModal()
    {
        var latest = _updateVersion;
        if (latest != null && !_updatePopupOpened) { _updatePopupOpened = true; ImGui.OpenPopup(UpdatePopup); }

        CenterNextPopup(480 * _scale);
        if (!ImGui.BeginPopupModal(UpdatePopup, ImGuiWindowFlags.NoMove)) return;
        latest ??= "";

        ImGui.TextColored(Theme.Accent, "A new version is available");
        ImGui.Spacing();
        ImGui.TextUnformatted($"Your version: {AppInfo.Version}");
        ImGui.TextUnformatted($"Latest version: {latest}");
        ImGui.Spacing();
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + 440 * _scale);
        ImGui.TextDisabled("OK opens the download page. Ignore hides this notice for this version.");
        ImGui.PopTextWrapPos();
        ImGui.Spacing();

        if (PrimaryButton("OK", new Vector2(120 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Enter))
        {
            Os.OpenUrl(UpdateChecker.ReleasesUrl);
            ImGui.CloseCurrentPopup();
        }
        ImGui.SameLine();
        if (ImGui.Button("Ignore", new Vector2(120 * _scale, 0)))
        {
            _settings.IgnoredUpdateVersion = latest;
            SaveSettings();
            ImGui.CloseCurrentPopup();
        }
        if (ImGui.IsKeyPressed(ImGuiKey.Escape)) ImGui.CloseCurrentPopup();
        ImGui.EndPopup();
    }
}
