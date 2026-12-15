using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.UI.Platform;

namespace VirtualPasskeyFIDO.UI;

public enum BrowseMode { OpenFile, SaveFile, Folder }

public sealed class FileBrowser
{
    public const string PopupName = "Choose a location##filebrowser";

    sealed record Entry(string Name, bool IsDir, string Full);

    readonly float _scale;
    string _dir = "", _pathInput = "", _nameInput = "", _title = "", _error = "";
    string[] _extensions = [];
    BrowseMode _mode;
    Action<string>? _onPick;
    List<Entry> _entries = new();
    int _selected = -1;
    bool _showAll, _openRequested;

    public FileBrowser(float scale) => _scale = scale;

    public void Show(string title, BrowseMode mode, string startPath, string[] extensions, string defaultName, Action<string> onPick)
    {
        var nativeDialogError = "";
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var selected = NativeFileDialog.Show(title, mode, startPath, extensions, defaultName);
                if (selected != null) onPick(selected);
                return;
            }
            catch (Exception e)
            {
                nativeDialogError = "Windows file dialog failed; using the built-in picker. " + e.Message;
            }
        }

        _title = title; _mode = mode; _extensions = extensions; _onPick = onPick; _nameInput = defaultName; _error = nativeDialogError; _selected = -1; _showAll = false;
        var dir = "";
        try
        {
            if (startPath != "" && Directory.Exists(startPath)) dir = startPath;
            else if (startPath != "" && Path.GetDirectoryName(Path.GetFullPath(startPath)) is { } d && Directory.Exists(d)) dir = d;
        }
        catch { }
        if (dir == "") dir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Navigate(dir);
        if (nativeDialogError != "") _error = nativeDialogError;
        _openRequested = true;
    }

    public bool TakeOpenRequest() { var r = _openRequested; _openRequested = false; return r; }

    void Navigate(string dir)
    {
        try
        {
            dir = Path.GetFullPath(dir);
            var list = new List<Entry>();
            foreach (var d in Directory.EnumerateDirectories(dir).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase))
            {
                var name = Path.GetFileName(d);
                if (name.StartsWith('.') && !OperatingSystem.IsWindows()) continue;
                list.Add(new Entry(name, true, d));
            }
            if (_mode != BrowseMode.Folder)
                foreach (var f in Directory.EnumerateFiles(dir).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase))
                {
                    var name = Path.GetFileName(f);
                    if (!_showAll && _extensions.Length > 0 && !_extensions.Any(e => name.EndsWith(e, StringComparison.OrdinalIgnoreCase))) continue;
                    list.Add(new Entry(name, false, f));
                }
            _entries = list; _dir = dir; _pathInput = dir; _selected = -1; _error = "";
        }
        catch (Exception e) { _error = "Cannot open that folder: " + e.Message; _pathInput = _dir; }
    }

    void Pick(string path)
    {
        var cb = _onPick;
        _onPick = null;
        ImGui.CloseCurrentPopup();
        cb?.Invoke(path);
    }

    string SaveName()
    {
        var name = _nameInput.Trim();
        if (_extensions.Length > 0 && name != "" && Path.GetExtension(name) == "") name += _extensions[0];
        return name;
    }

    public void Draw()
    {
        var io = ImGui.GetIO();
        ImGui.SetNextWindowPos(io.DisplaySize * 0.5f, ImGuiCond.Appearing, new Vector2(0.5f, 0.5f));
        ImGui.SetNextWindowSize(new Vector2(Math.Min(720 * _scale, io.DisplaySize.X - 40), Math.Min(500 * _scale, io.DisplaySize.Y - 40)), ImGuiCond.Appearing);
        if (!ImGui.BeginPopupModal(PopupName)) return;

        ImGui.TextColored(Theme.Accent, _title);
        if (OperatingSystem.IsWindows())
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                try { if (!drive.IsReady) continue; } catch { continue; }
                if (ImGui.SmallButton(drive.Name)) Navigate(drive.Name);
                ImGui.SameLine();
            }
        }
        else { if (ImGui.SmallButton("/")) Navigate("/"); ImGui.SameLine(); }
        if (ImGui.SmallButton("Home")) Navigate(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        ImGui.SameLine();
        if (ImGui.SmallButton("Desktop") && Directory.Exists(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)))
            Navigate(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));

        if (ImGui.Button("Up") && Path.GetDirectoryName(_dir) is { } parent) Navigate(parent);
        ImGui.SameLine();
        ImGui.SetNextItemWidth(-1);
        if (ImGui.InputText("##path", ref _pathInput, 1024, ImGuiInputTextFlags.EnterReturnsTrue))
        {
            if (Directory.Exists(_pathInput)) Navigate(_pathInput); else _error = "That folder does not exist.";
        }

        var footer = ImGui.GetFrameHeightWithSpacing() * (_mode == BrowseMode.OpenFile ? 2 : 3) + ImGui.GetStyle().ItemSpacing.Y * 2;
        if (ImGui.BeginChild("##entries", new Vector2(0, ImGui.GetContentRegionAvail().Y - footer)))
        {
            for (var i = 0; i < _entries.Count; i++)
            {
                var e = _entries[i];
                if (ImGui.Selectable((e.IsDir ? "[folder]  " : "          ") + e.Name + "##e" + i, _selected == i, ImGuiSelectableFlags.AllowDoubleClick))
                {
                    _selected = i;
                    if (!e.IsDir) _nameInput = e.Name;
                    if (ImGui.IsMouseDoubleClicked(ImGuiMouseButton.Left))
                    {
                        if (e.IsDir) { Navigate(e.Full); break; }
                        if (_mode == BrowseMode.OpenFile) { Pick(e.Full); break; }
                    }
                }
            }
        }
        ImGui.EndChild();

        if (_error != "") ImGui.TextColored(Theme.Bad, _error);
        if (_mode == BrowseMode.OpenFile)
        {
            if (ImGui.Checkbox("Show all files", ref _showAll)) Navigate(_dir);
        }
        else if (_mode == BrowseMode.SaveFile)
        {
            ImGui.SetNextItemWidth(-1);
            ImGui.InputTextWithHint("##name", "File name", ref _nameInput, 255, ImGuiInputTextFlags.None);
        }
        else ImGui.TextDisabled("Current folder: " + _dir);

        var label = _mode switch { BrowseMode.OpenFile => "Open", BrowseMode.SaveFile => "Save", _ => "Use this folder" };
        if (ImGui.Button(label, new Vector2(140 * _scale, 0)))
        {
            switch (_mode)
            {
                case BrowseMode.OpenFile:
                    if (_selected >= 0 && !_entries[_selected].IsDir) Pick(_entries[_selected].Full); else _error = "Select a file first.";
                    break;
                case BrowseMode.SaveFile:
                    var name = SaveName();
                    if (name == "" || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) _error = "Enter a valid file name.";
                    else Pick(Path.Combine(_dir, name));
                    break;
                default:
                    Pick(_selected >= 0 && _entries[_selected].IsDir && ImGui.GetIO().KeyCtrl ? _entries[_selected].Full : _dir);
                    break;
            }
        }
        ImGui.SameLine();
        if (ImGui.Button("Cancel", new Vector2(110 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Escape)) { _onPick = null; ImGui.CloseCurrentPopup(); }
        ImGui.EndPopup();
    }
}
