namespace VirtualPasskeyFIDO.Identities;

public sealed record EntryView(byte[] CredentialId, Guid EntryId, string Title, string Notes,
    Guid FolderId, string FolderPath, DateTime? Created, DateTime? Modified);

public sealed record FolderView(Guid Id, Guid? ParentId, string Name, int Depth, int Count);

public sealed record EntryMeta(string Title, string Notes, Guid FolderId);

public sealed record TokenView(
    string Title, string RelyingPartyId, string RelyingPartyName, string Url, string UserName, string DisplayName,
    string UserHandleHex, string UserHandleBase64Url, string CredentialIdHex, string CredentialIdBase64Url,
    string Algorithm, string Curve, string PublicKeyXHex, string PublicKeyYHex, string PublicKeyCoseHex, string PublicKeyPem,
    string PrivateKeyPem, int SignCount, bool Discoverable, bool HmacSecret, string EntryId, string Folder,
    string Notes, DateTime? Created, DateTime? Modified);
