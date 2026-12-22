using System.Security.Cryptography;
using System.Runtime.InteropServices;
using VirtualPasskeyFIDO.FidoClient;
using VirtualPasskeyFIDO.Identities;

namespace VirtualPasskeyFIDO.Desktop;

// Passkeys, folders and the Recycle Bin.
public sealed partial class Service
{
    string CredLabel(byte[] id)
    {
        try
        {
            var c = Find(id);
            if (c == null) return "a passkey";
            var name = c.Title != "" ? c.Title : c.Site;
            return c.UserName != "" ? $"\"{name}\" ({c.UserName})" : $"\"{name}\"";
        }
        catch { return "a passkey"; }
    }

    string FolderName(Guid id)
    {
        if (id == Guid.Empty) return "(top level)";
        try { return Folders().FirstOrDefault(f => f.Id == id)?.Name is { Length: > 0 } n ? $"\"{n}\"" : "(top level)"; }
        catch { return "a folder"; }
    }

    DefaultFidoClient UnlockedClient() { lock (_mu) return _client ?? throw new VaultException(ErrLocked); }

    static void Require(bool success, string error)
    {
        if (!success) throw new VaultException(error);
    }

    CredentialInfo? Find(byte[] id) => Credentials().FirstOrDefault(x => x.ID.AsSpan().SequenceEqual(id));

    public List<CredentialInfo> Credentials()
    {
        DefaultFidoClient client;
        try { client = UnlockedClient(); } catch (VaultException) { return []; }
        var meta = client.ListEntries().ToDictionary(e => Convert.ToHexString(e.CredentialId));
        return client.Identities()
            .Select(s =>
            {
                meta.TryGetValue(Convert.ToHexString(s.ID), out var m);
                return new CredentialInfo(s.ID, s.RelyingParty?.ID ?? "", s.RelyingParty?.Name ?? "",
                    s.User == null ? "" : (s.User.Name != "" ? s.User.Name : s.User.DisplayName), s.Discoverable, s.SignatureCounter)
                {
                    Title = m?.Title ?? "", Notes = m?.Notes ?? "",
                    FolderId = m?.FolderId ?? Guid.Empty, FolderPath = m?.FolderPath ?? "", Created = m?.Created, Modified = m?.Modified,
                };
            })
            .OrderBy(c => c.Site, StringComparer.Ordinal).ThenBy(c => c.UserName, StringComparer.Ordinal).ToList();
    }

    public List<FolderView> Folders()
    {
        try { return UnlockedClient().ListFolders(); } catch (VaultException) { return []; }
    }

    public TokenView? GetToken(byte[] id)
    {
        try { return UnlockedClient().GetToken(id); } catch (VaultException) { return null; }
    }

    public void VerifyPassphrase(ReadOnlySpan<char> passphrase)
    {
        Touch();
        VaultStore store;
        lock (_mu) store = _store ?? throw new VaultException(ErrLocked);
        if (!store.MatchesPassphrase(passphrase))
        {
            Log.Printf("Password check failed (wrong vault password)");
            throw new VaultException("the vault password is not correct");
        }
        Log.Printf("Password check succeeded - private key details can be shown");
    }

    public void UpdateCredential(byte[] id, EntryMeta meta)
    {
        Touch();
        var before = Find(id);
        var label = CredLabel(id);
        var oldFolder = before != null ? FolderName(before.FolderId) : "";
        Require(UnlockedClient().UpdateEntry(id, meta), "that credential no longer exists");
        var changes = new List<string>();
        if (before != null && before.Title != meta.Title) changes.Add($"title \"{before.Title}\" -> \"{meta.Title}\"");
        if (before != null && before.Notes != meta.Notes) changes.Add("notes changed");
        if (before != null && before.FolderId != meta.FolderId) changes.Add($"folder {oldFolder} -> {FolderName(meta.FolderId)}");
        Log.Printf($"Edited passkey {label}: {(changes.Count > 0 ? string.Join("; ", changes) : "no changes")}");
        Changed();
    }

    public void MoveCredential(byte[] id, Guid folderId)
    {
        Touch();
        var label = CredLabel(id);
        Require(UnlockedClient().MoveEntry(id, folderId), "that passkey or folder no longer exists");
        Log.Printf($"Moved passkey {label} to folder {FolderName(folderId)}");
        Changed();
    }

    public Guid CreateFolder(Guid parentId, string name)
    {
        Touch();
        var id = UnlockedClient().CreateFolder(parentId, name);
        Log.Printf($"Created the folder \"{name.Trim()}\" inside {FolderName(parentId)}");
        Changed();
        return id;
    }

    public void RenameFolder(Guid id, string name)
    {
        Touch();
        var old = FolderName(id);
        Require(UnlockedClient().RenameFolder(id, name), "that folder cannot be renamed");
        Log.Printf($"Renamed the folder {old} -> \"{name.Trim()}\"");
        Changed();
    }

    public void DeleteFolder(Guid id)
    {
        Touch();
        var old = FolderName(id);
        Require(UnlockedClient().DeleteFolder(id), "that folder cannot be deleted");
        Log.Printf($"Deleted the folder {old} (its passkeys moved up)");
        Changed();
    }

    public void MoveCredentialToRecycleBin(byte[] id)
    {
        Touch();
        var label = CredLabel(id);
        Require(UnlockedClient().MoveIdentityToRecycleBin(id), "that credential no longer exists");
        Log.Printf($"Moved passkey {label} to the Recycle Bin");
        Changed();
    }

    public void PermanentlyDeleteRecycledCredential(byte[] id, char[] passphrase, bool acknowledged)
    {
        try
        {
            if (!acknowledged)
                throw new VaultException("confirm the permanent deletion before continuing");
            Touch();
            var label = CredLabel(id);
            lock (_mu)
            {
                var store = _store ?? throw new VaultException(ErrLocked);
                var client = _client ?? throw new VaultException(ErrLocked);
                if (!store.MatchesPassphrase(passphrase))
                {
                    Log.Printf("Permanent deletion refused: wrong vault password");
                    throw new VaultException("the vault password is not correct");
                }
                if (!client.DeleteRecycledIdentity(id))
                    throw new VaultException("that passkey is no longer in the Recycle Bin");
            }
            Log.Printf($"Permanently deleted passkey {label} from the Recycle Bin");
            Changed();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(passphrase.AsSpan()));
        }
    }
}
