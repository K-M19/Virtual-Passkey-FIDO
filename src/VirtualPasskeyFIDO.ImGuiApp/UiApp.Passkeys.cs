using System.Numerics;
using ImGuiNET;
using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.UI.Platform;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.UI;

public sealed partial class UiApp
{
    byte[]? _selectedCredential;
    Guid _selectedFolder = Guid.Empty;
    string _search = "";
    List<FolderView> _folders = new();

    List<CredentialInfo>? _cacheSource;
    string _cacheSearch = "";
    Guid _cacheFolder;
    List<CredentialInfo> _filtered = new();
    Dictionary<Guid, int> _folderCounts = new();

    bool _editing;
    byte[]? _editId;
    string _editTitle = "", _editNotes = "", _editSite = "", _editError = "";
    Guid _editFolder;

    const string DragPasskey = "VF_PASSKEY";
    byte[]? _dragCredential;

    byte[]? _permanentDeleteId;
    string _permanentDeleteName = "", _permanentDeletePassword = "", _permanentDeleteError = "";
    bool _permanentDeleteAcknowledged;
    Task? _permanentDeleteTask;

    const string FolderPopup = "Folder##folder";
    string _folderName = "";
    Guid _folderTarget;
    bool _folderRename;

    void ResetPasskeyUi()
    {
        _selectedCredential = null; _selectedFolder = Guid.Empty; _search = ""; _editing = false; _editId = null;
        _revealPrivateKey = false; _token = null; _tokenFor = null;
        ResetTokenAccess();
        _dragCredential = null;
        _cacheSource = null;
        ResetPermanentDelete();
    }

    static string Haystack(CredentialInfo c) =>
        string.Join('\n', c.Title, c.Site, c.SiteName, c.UserName, c.Notes, c.FolderPath).ToLowerInvariant();

    bool InFolder(Guid folder, Guid ancestor)
    {
        if (ancestor == Guid.Empty) return true;
        var parents = _folders.ToDictionary(f => f.Id, f => f.ParentId);
        for (Guid? cur = folder; cur is { } id; parents.TryGetValue(id, out cur))
            if (id == ancestor) return true;
        return false;
    }

    static bool IsInRecycleBin(CredentialInfo item) =>
        item.FolderPath.Equals("Recycle Bin", StringComparison.OrdinalIgnoreCase) ||
        item.FolderPath.StartsWith("Recycle Bin/", StringComparison.OrdinalIgnoreCase);

    bool IsRecycleBinFolderOrChild(Guid folderId)
    {
        var folders = _folders.ToDictionary(f => f.Id);
        var rootId = _folders.FirstOrDefault(f => f.Depth == 0)?.Id;
        var visited = new HashSet<Guid>();
        for (var current = folderId; folders.TryGetValue(current, out var folder) && visited.Add(current);)
        {
            if (folder.ParentId == rootId && folder.Name.Equals("Recycle Bin", StringComparison.OrdinalIgnoreCase))
                return true;
            if (folder.ParentId is not { } parent) break;
            current = parent;
        }
        return false;
    }

    int CountInCurrentFolder(List<CredentialInfo> all)
    {
        var searchingOutsideRecycleBin = _search.Trim() != "" &&
            (_selectedFolder == Guid.Empty || !IsRecycleBinFolderOrChild(_selectedFolder));
        if (_selectedFolder == Guid.Empty || searchingOutsideRecycleBin)
            return all.Count(c => !IsInRecycleBin(c));
        return all.Count(c => InFolder(c.FolderId, _selectedFolder));
    }

    List<CredentialInfo> Filtered(List<CredentialInfo> all)
    {
        if (ReferenceEquals(all, _cacheSource) && _search == _cacheSearch && _selectedFolder == _cacheFolder) return _filtered;
        _cacheSource = all; _cacheSearch = _search; _cacheFolder = _selectedFolder;

        var parents = _folders.ToDictionary(f => f.Id, f => f.ParentId);
        _folderCounts = new Dictionary<Guid, int>();
        foreach (var c in all)
            for (Guid? cur = c.FolderId; cur is { } id; parents.TryGetValue(id, out cur))
                _folderCounts[id] = _folderCounts.GetValueOrDefault(id) + 1;

        var q = _search.Trim();
        var selectedRecycleBinFolder = _selectedFolder != Guid.Empty && IsRecycleBinFolderOrChild(_selectedFolder);

        IEnumerable<CredentialInfo> src;
        if (selectedRecycleBinFolder)
            src = all.Where(c => InFolder(c.FolderId, _selectedFolder));
        else if (_selectedFolder != Guid.Empty && q == "")
            src = all.Where(c => InFolder(c.FolderId, _selectedFolder) && !IsInRecycleBin(c));
        else
            src = all.Where(c => !IsInRecycleBin(c));

        if (q != "")
        {
            var terms = q.ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            src = src.Where(c => { var h = Haystack(c); return terms.All(h.Contains); });
        }
        _filtered = src.ToList();
        return _filtered;
    }

    void DrawPasskeys()
    {
        if (_editing) { DrawEditor(); return; }
        var all = Credentials();
        var list = Filtered(all);
        var visibleTotal = CountInCurrentFolder(all);
        if (_selectedCredential != null && !list.Any(c => Bytes.Equal(c.ID, _selectedCredential)))
        {
            _selectedCredential = null;
            _revealPrivateKey = false;
        }

        ImGui.SetNextItemWidth(ImGui.GetContentRegionAvail().X - ButtonWidth("Clear") - ImGui.GetStyle().ItemSpacing.X - 150 * _scale);
        ImGui.InputTextWithHint("##search", "Search: site, account, title, notes", ref _search, 200, ImGuiInputTextFlags.None);
        ImGui.SameLine();
        ImGui.BeginDisabled(_search == "");
        if (ImGui.Button("Clear")) _search = "";
        ImGui.EndDisabled();
        ImGui.SameLine();
        ImGui.TextDisabled(_search.Trim() != "" ? $"{list.Count} of {visibleTotal} found" : $"{list.Count} passkeys");

        var footerH = ImGui.GetFrameHeightWithSpacing() + 8 * _scale;
        var bodyH = ImGui.GetContentRegionAvail().Y - footerH;
        var panelW = Math.Min(240 * _scale, ImGui.GetContentRegionAvail().X * 0.32f);
        DrawFolderPanel(panelW, bodyH, all);
        ImGui.SameLine();
        DrawKeyList(bodyH, list, visibleTotal, all.Any(IsInRecycleBin));

        var chosen = _selectedCredential == null ? null : list.FirstOrDefault(c => Bytes.Equal(c.ID, _selectedCredential));
        ImGui.BeginDisabled(chosen == null);
        if (ImGui.Button("Edit...") && chosen != null) BeginEdit(chosen);
        ImGui.SameLine();
        if (ImGui.Button("Delete...") && chosen != null) AskDelete(chosen);
        ImGui.EndDisabled();
        ImGui.SameLine();
        ImGui.TextDisabled(chosen == null ? "Select a passkey to edit or delete it (double-click edits). Drag it onto a folder to move it." : $"{chosen.Title}  |  {(chosen.FolderPath == "" ? "no folder" : chosen.FolderPath)}");
    }

    List<FolderView> FolderDisplayOrder()
    {
        var folders = _folders.Skip(1).ToList();
        if (_folders.Count == 0) return folders;

        var rootId = _folders[0].Id;
        var recycleBin = folders.FirstOrDefault(f => f.ParentId == rootId &&
            f.Name.Equals("Recycle Bin", StringComparison.OrdinalIgnoreCase));
        if (recycleBin == null) return folders;

        var recycleBinTree = new HashSet<Guid> { recycleBin.Id };
        bool added;
        do
        {
            added = false;
            foreach (var folder in folders)
                if (folder.ParentId is { } parent && recycleBinTree.Contains(parent) && recycleBinTree.Add(folder.Id))
                    added = true;
        } while (added);

        return folders.Where(f => recycleBinTree.Contains(f.Id))
            .Concat(folders.Where(f => !recycleBinTree.Contains(f.Id)))
            .ToList();
    }

    void DrawFolderPanel(float width, float height, List<CredentialInfo> all)
    {
        if (ImGui.BeginChild("##folders", new Vector2(width, height)))
        {
            ImGui.TextColored(Theme.Muted, "Folders");
            DrawFolderToolbar();
            if (ImGui.Selectable($"All passkeys  ({all.Count(c => !IsInRecycleBin(c))})##f_all", _selectedFolder == Guid.Empty)) _selectedFolder = Guid.Empty;
            if (_folders.Count > 0) DropTarget(_folders[0].Id, all);
            foreach (var f in FolderDisplayOrder())
            {
                var indent = Math.Max(0, f.Depth - 1) * 14 * _scale;
                if (indent > 0) ImGui.Indent(indent);
                var count = _folderCounts.GetValueOrDefault(f.Id);
                if (ImGui.Selectable($"{f.Name}  ({count})##f_{f.Id}", _selectedFolder == f.Id)) _selectedFolder = f.Id;
                DropTarget(f.Id, all);
                if (indent > 0) ImGui.Unindent(indent);
            }
        }
        ImGui.EndChild();
    }

    unsafe void DragSource(CredentialInfo c, string title)
    {
        if (!ImGui.BeginDragDropSource(ImGuiDragDropFlags.None)) return;
        _dragCredential = c.ID;
        _selectedCredential = c.ID;
        int marker = 1;
        ImGui.SetDragDropPayload(DragPasskey, (IntPtr)(&marker), sizeof(int));
        ImGui.TextUnformatted(title);
        ImGui.TextDisabled("Drop on a folder to move it");
        ImGui.EndDragDropSource();
    }

    unsafe void DropTarget(Guid folderId, List<CredentialInfo> all)
    {
        if (!ImGui.BeginDragDropTarget()) return;
        var payload = ImGui.AcceptDragDropPayload(DragPasskey);
        if (payload.NativePtr != null && _dragCredential is { } id)
        {
            _dragCredential = null;
            var moved = all.FirstOrDefault(x => Bytes.Equal(x.ID, id));
            if (moved != null && moved.FolderId != folderId)
            {
                RunBackground(() => _service.MoveCredential(id, folderId), "Could not move the passkey: ");
                WakePoller();
            }
        }
        ImGui.EndDragDropTarget();
    }

    void DrawKeyList(float height, List<CredentialInfo> list, int total, bool hasRecycledPasskeys)
    {
        if (!ImGui.BeginChild("##keys", new Vector2(0, height))) { ImGui.EndChild(); return; }
        if (list.Count == 0)
        {
            ImGui.Dummy(new Vector2(0, 10 * _scale));
            ImGui.TextDisabled(_search.Trim() != ""
                ? "No passkey matches your search."
                : total == 0
                    ? (_selectedFolder != Guid.Empty
                        ? "This folder is empty."
                        : hasRecycledPasskeys
                            ? "No active passkeys. Items in Recycle Bin are hidden until you move them out."
                            : "No passkeys yet. They are created when a website asks for a security key and you approve.")
                    : "This folder is empty.");
            ImGui.EndChild();
            return;
        }
        if (ImGui.BeginTable("##keytable", 4, ImGuiTableFlags.RowBg | ImGuiTableFlags.BordersInnerH | ImGuiTableFlags.ScrollY))
        {
            ImGui.TableSetupColumn("Passkey", ImGuiTableColumnFlags.WidthStretch, 4f);
            ImGui.TableSetupColumn("Account", ImGuiTableColumnFlags.WidthStretch, 2.6f);
            ImGui.TableSetupColumn("Folder", ImGuiTableColumnFlags.WidthStretch, 2f);
            ImGui.TableSetupColumn("Sign-ins", ImGuiTableColumnFlags.WidthStretch, 1f);
            ImGui.TableSetupScrollFreeze(0, 1);
            ImGui.TableHeadersRow();

            var lineH = ImGui.GetTextLineHeight();
            var rowH = lineH * 2.5f;
            var pad = 6 * _scale;
            for (var i = 0; i < list.Count; i++)
            {
                var c = list[i];
                var selected = _selectedCredential != null && Bytes.Equal(_selectedCredential, c.ID);
                ImGui.TableNextRow(ImGuiTableRowFlags.None, rowH);
                ImGui.TableSetColumnIndex(0);
                var p = ImGui.GetCursorScreenPos();
                if (ImGui.Selectable("##row" + i, selected, ImGuiSelectableFlags.SpanAllColumns | ImGuiSelectableFlags.AllowDoubleClick, new Vector2(0, rowH)))
                {
                    if (!selected) { _revealPrivateKey = false; }
                    _selectedCredential = c.ID;
                    if (ImGui.IsMouseDoubleClicked(ImGuiMouseButton.Left)) BeginEdit(c);
                }
                var title = c.Title != "" ? c.Title : c.Site;
                DragSource(c, title);
                ImGui.SetCursorScreenPos(new Vector2(p.X + pad, p.Y + rowH * 0.5f - lineH));
                ImGui.TextUnformatted(title);
                ImGui.SetCursorScreenPos(new Vector2(p.X + pad, p.Y + rowH * 0.5f));
                ImGui.TextDisabled(c.Site);

                ImGui.TableSetColumnIndex(1); CellText(c.UserName, p.Y, rowH, lineH);
                ImGui.TableSetColumnIndex(2); CellText(c.FolderPath == "" ? "-" : c.FolderPath, p.Y, rowH, lineH, muted: c.FolderPath == "");
                ImGui.TableSetColumnIndex(3); CellText(c.SignCount.ToString(), p.Y, rowH, lineH);
            }
            ImGui.EndTable();
        }
        ImGui.EndChild();
    }

    static void CellText(string text, float rowTop, float rowH, float lineH, bool muted = false)
    {
        ImGui.SetCursorScreenPos(new Vector2(ImGui.GetCursorScreenPos().X, rowTop + (rowH - lineH) * 0.5f));
        if (muted) ImGui.TextDisabled(text); else ImGui.TextUnformatted(text);
    }

    void AskDelete(CredentialInfo item)
    {
        if (IsInRecycleBin(item))
        {
            _permanentDeleteId = item.ID.ToArray();
            _permanentDeleteName = item.Title != "" ? item.Title : item.Site;
            _permanentDeletePassword = _permanentDeleteError = "";
            _permanentDeleteAcknowledged = false;
            _permanentDeleteTask = null;
            RequestPopup(PermanentDeletePopup);
            return;
        }

        var id = item.ID.ToArray();
        RunBackground(() => _service.MoveCredentialToRecycleBin(id), "Could not move the passkey to Recycle Bin: ");
        _selectedCredential = null;
        WakePoller();
    }

    void ResetPermanentDelete()
    {
        _permanentDeleteId = null;
        _permanentDeleteName = _permanentDeletePassword = _permanentDeleteError = "";
        _permanentDeleteAcknowledged = false;
        _permanentDeleteTask = null;
    }

    FolderView? SelectedFolderView => _selectedFolder == Guid.Empty ? null : _folders.FirstOrDefault(f => f.Id == _selectedFolder);

    void DrawFolderToolbar()
    {
        if (ImGui.Button("New")) { _folderRename = false; _folderName = ""; _folderTarget = _selectedFolder == Guid.Empty ? (_folders.Count > 0 ? _folders[0].Id : Guid.Empty) : _selectedFolder; RequestPopup(FolderPopup); }
        ImGui.SameLine();
        var selectedFolder = SelectedFolderView;
        var protectedRecycleBin = selectedFolder is { Depth: 1 } &&
            selectedFolder.Name.Equals("Recycle Bin", StringComparison.OrdinalIgnoreCase);
        ImGui.BeginDisabled(selectedFolder == null || protectedRecycleBin);
        if (ImGui.Button("Rename") && selectedFolder is { } rename) { _folderRename = true; _folderName = rename.Name; _folderTarget = rename.Id; RequestPopup(FolderPopup); }
        ImGui.SameLine();
        if (ImGui.Button("Delete##folder") && SelectedFolderView is { } del)
        {
            var id = del.Id;
            Confirm("Delete folder", $"Delete the folder \"{del.Name}\"?\n\nThe passkeys and folders inside it are not deleted: they move up to the folder above.",
                "Delete folder", () => { _selectedFolder = Guid.Empty; RunBackground(() => _service.DeleteFolder(id), "Could not delete the folder: "); WakePoller(); });
        }
        ImGui.EndDisabled();
    }

    void DrawFolderModal()
    {
        CenterNextPopup(420 * _scale);
        if (!ImGui.BeginPopupModal(FolderPopup, ImGuiWindowFlags.NoMove)) return;
        if (_screen != Screen.Main) { ImGui.CloseCurrentPopup(); ImGui.EndPopup(); return; }
        ImGui.TextColored(Theme.Accent, _folderRename ? "Rename folder" : "New folder");
        ImGui.SetNextItemWidth(380 * _scale);
        var enter = ImGui.InputTextWithHint("##foldername", "Folder name", ref _folderName, 100, ImGuiInputTextFlags.EnterReturnsTrue);
        ImGui.Spacing();
        if (PrimaryButton(_folderRename ? "Rename" : "Create", new Vector2(120 * _scale, 0)) || enter)
        {
            var name = _folderName.Trim();
            if (name != "")
            {
                var target = _folderTarget; var rename = _folderRename;
                RunBackground(() =>
                {
                    if (rename) _service.RenameFolder(target, name);
                    else { var id = _service.CreateFolder(target, name); _selectedFolder = id; }
                }, "Could not save the folder: ");
                WakePoller();
                ImGui.CloseCurrentPopup();
            }
        }
        ImGui.SameLine();
        if (ImGui.Button("Cancel", new Vector2(110 * _scale, 0)) || ImGui.IsKeyPressed(ImGuiKey.Escape)) ImGui.CloseCurrentPopup();
        ImGui.EndPopup();
    }

    void BeginEdit(CredentialInfo c)
    {
        ResetTokenAccess();
        _editing = true; _editId = c.ID; _editError = "";
        _editTitle = c.Title; _editNotes = c.Notes;
        _editFolder = c.FolderId;
        _editSite = $"{c.Site}  |  {c.UserName}";
    }

    void DrawEditor()
    {
        var folders = _folders;
        var w = Math.Min(ImGui.GetContentRegionAvail().X - 20 * _scale, 760 * _scale);
        if (!ImGui.BeginChild("##editor", new Vector2(0, 0))) { ImGui.EndChild(); return; }
        ImGui.TextColored(Theme.Accent, "Edit passkey");
        ImGui.TextDisabled(_editSite);
        ImGui.Spacing();

        ImGui.TextDisabled("Title");
        ImGui.SetNextItemWidth(w);
        ImGui.InputText("##edittitle", ref _editTitle, 200, ImGuiInputTextFlags.None);

        ImGui.TextDisabled("Notes");
        ImGui.InputTextMultiline("##editnotes", ref _editNotes, 16 * 1024,
            new Vector2(w, 120 * _scale), ImGuiInputTextFlags.None);

        ImGui.Spacing();
        ImGui.TextDisabled("Folder");
        ImGui.SetNextItemWidth(w);
        var currentFolder = folders.FirstOrDefault(f => f.Id == _editFolder);
        if (ImGui.BeginCombo("##editfolder", currentFolder == null ? "(choose a folder)" : FolderLabel(currentFolder)))
        {
            foreach (var f in folders)
                if (ImGui.Selectable(FolderLabel(f) + "##ef" + f.Id, f.Id == _editFolder)) _editFolder = f.Id;
            ImGui.EndCombo();
        }

        if (_editError != "") ImGui.TextColored(Theme.Bad, _editError);
        ImGui.Spacing();
        if (PrimaryButton("Save", new Vector2(130 * _scale, 0))) SaveEdit();
        ImGui.SameLine();
        if (ImGui.Button("Cancel", new Vector2(110 * _scale, 0)))
        {
            _editing = false;
            _editId = null;
            ResetTokenAccess();
        }
        ImGui.EndChild();
    }

    string FolderLabel(FolderView f) => f.Depth == 0 ? "(top level)" : new string(' ', (f.Depth - 1) * 3) + f.Name;

    void SaveEdit()
    {
        if (_editId == null) { _editing = false; return; }
        var id = _editId;
        var meta = new EntryMeta(_editTitle, _editNotes, _editFolder);
        _editing = false;
        _editId = null;
        ResetTokenAccess();
        RunBackground(() => _service.UpdateCredential(id, meta), "Could not save the changes: ");
        WakePoller();
    }
}
