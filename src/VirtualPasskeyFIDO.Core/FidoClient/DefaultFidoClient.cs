using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using VirtualPasskeyFIDO.Cose;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.Ctap;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.Kdbx;
using VirtualPasskeyFIDO.U2f;
using VirtualPasskeyFIDO.Util;
using VirtualPasskeyFIDO.WebAuthn;

namespace VirtualPasskeyFIDO.FidoClient;

public interface IClientRequestApprover
{
    bool ApproveClientAction(CancellationToken ct, ClientAction action, ClientActionRequestParams p);
    int? SelectAndApproveCredential(CancellationToken ct, ClientActionRequestParams p,
        IReadOnlyList<CredentialSelectionOption> choices, Func<int, ClientActionRequestParams?> prepareApproval);
}

public interface IUserVerifier
{
    bool SupportsUserVerification();
    bool VerifyUser(ClientAction action, ClientActionRequestParams p);
}

public interface IClientDataSaver
{
    void SaveData(byte[] data);
    byte[]? RetrieveData();
    string Passphrase();
}

public sealed class DefaultFidoClient : ICtapClient, IU2fClient
{
    static readonly Logger Logger = new("[CLIENT] ", LogLevel.Debug);
    const int DefaultPINRetries = 8;

    readonly object _mu = new();
    byte[] _deviceEncryptionKey;
    X509Certificate2 _ca;
    SupportedCOSEPrivateKey _caKey;
    uint _authenticationCounter = 1;
    bool _pinEnabled;
    byte[] _pinToken = CryptoUtil.RandomBytes(32);
    ECDHKey _pinKeyAgreement = new();
    int _pinRetries = DefaultPINRetries;
    byte[]? _pinHash;
    bool _fingerprintEnabled;
    IdentityVault _vault = new();
    KdbxDocument _doc = VaultFile.NewDocument();
    readonly HashSet<Guid> _deletedEntries = new();
    readonly IClientRequestApprover _approver;
    readonly IUserVerifier _userVerifier;
    readonly IClientDataSaver _dataSaver;

    public DefaultFidoClient(X509Certificate2 ca, SupportedCOSEPrivateKey caKey, byte[] secretEncryptionKey, bool enablePIN,
        IClientRequestApprover approver, IUserVerifier? userVerifier, IClientDataSaver dataSaver)
    {
        _ca = ca; _caKey = caKey; _deviceEncryptionKey = secretEncryptionKey; _pinEnabled = enablePIN;
        _approver = approver; _userVerifier = userVerifier ?? new NoopUserVerifier(); _dataSaver = dataSaver;
        if (dataSaver.RetrieveData() is { } data)
        {
            var migrated = ImportData(data, dataSaver.Passphrase());
            if (migrated) SaveState();
        }
    }

    public bool SupportsResidentKey() => true;

    public static bool IsSupportedAlgorithm(long algorithm) => algorithm is (long)COSEAlgorithmID.ES256 or (long)COSEAlgorithmID.Ed25519;

    public List<CredentialSource> ListActiveCredentials()
    {
        lock (_mu) return _vault.CredentialSources.Where(c => c.Discoverable && IsCredentialActiveLocked(c)).ToList();
    }

    public bool RemoveCredential(byte[] id) => MoveIdentityToRecycleBin(id);

    public bool ApproveManagement(CancellationToken ct, string message) =>
        _approver.ApproveClientAction(ct, ClientAction.ManageAuthenticator, new(Message: message));

    public void ResetAuthenticator()
    {
        lock (_mu)
        {
            foreach (var id in _vault.CredentialSources.Where(IsCredentialActiveLocked).Select(c => c.ID.ToArray()).ToList())
                MoveIdentityToRecycleBin(id);
            ClearPIN();
        }
    }

    public CredentialSource? NewCredentialSource(List<PublicKeyCredentialParams> pubKeyCredParams, List<PublicKeyCredentialDescriptor>? excludeList,
        PublicKeyCredentialRPEntity rp, PublicKeyCredentialUserEntity user)
    {
        var algorithm = pubKeyCredParams.Where(p => p.Type == "public-key").Select(p => p.Algorithm).FirstOrDefault(IsSupportedAlgorithm, long.MinValue);
        if (algorithm == long.MinValue) return null;
        if (rp.ID == ".dummy")
            return new CredentialSource
            {
                ID = CryptoUtil.RandomBytes(16), PrivateKey = IdentityVault.GeneratePrivateKey(algorithm), RelyingParty = rp, User = user,
            };
        lock (_mu)
        {
            var source = _vault.NewIdentity(rp, user, algorithm);
            SaveDataLocked();
            return source;
        }
    }

    bool IsCredentialActiveLocked(CredentialSource source) =>
        ReferenceEquals(SourceOf(source.ID), source) && !IsInRecycleBinLocked(EntryOf(source));

    public List<CredentialSource> GetAssertionSources(string rpId, List<PublicKeyCredentialDescriptor>? allowList)
    {
        lock (_mu)
            return _vault.GetMatchingCredentialSources(rpId, allowList)
                .Where(IsCredentialActiveLocked)
                .ToList();
    }

    public void UpdateCredential(Action update) { lock (_mu) { update(); SaveDataLocked(); } }

    public bool UseCredentialIfActive(CredentialSource source, Action use)
    {
        lock (_mu)
        {
            if (!IsCredentialActiveLocked(source)) return false;
            use();
            SaveDataLocked();
            return true;
        }
    }

    public bool ApproveAccountCreation(CancellationToken ct, PublicKeyCredentialRPEntity rp, PublicKeyCredentialUserEntity user) =>
        _approver.ApproveClientAction(ct, ClientAction.FIDOMakeCredential, new(rp.ID, rp.Name, user.Name));

    public CredentialSource? SelectAndApproveAccountLogin(CancellationToken ct, string rpId,
        IReadOnlyList<CredentialSource> sources, Func<CredentialSource, bool>? beforeApproval)
    {
        List<CredentialSource> active;
        List<CredentialSelectionOption> choices;
        CredentialSource? onlyCandidate;
        lock (_mu)
        {
            active = sources.Where(IsCredentialActiveLocked).ToList();
            if (active.Count == 0) return null;
            onlyCandidate = active.Count == 1 ? active[0] : null;
            choices = active.Select((source, index) =>
            {
                var entry = EntryOf(source);
                var title = entry?.Title?.Trim() ?? "";
                var userName = source.User?.Name?.Trim() ?? "";
                var displayName = source.User?.DisplayName?.Trim() ?? "";
                if (title.Length == 0)
                    title = userName.Length > 0 ? userName : displayName.Length > 0 ? displayName : $"Passkey {index + 1}";
                return new CredentialSelectionOption(title, userName, displayName);
            }).ToList();
        }

        if (onlyCandidate != null)
        {
            if (beforeApproval != null && !beforeApproval(onlyCandidate)) return null;
            return ApproveAccountLogin(ct, onlyCandidate) ? onlyCandidate : null;
        }

        var selectedIndex = _approver.SelectAndApproveCredential(ct, new(rpId), choices, index =>
        {
            if (index < 0 || index >= active.Count) return null;
            var selected = active[index];
            ClientActionRequestParams approvalParams;
            lock (_mu)
            {
                if (!IsCredentialActiveLocked(selected)) return null;
                approvalParams = new(selected.RelyingParty?.ID ?? rpId,
                    selected.RelyingParty?.Name ?? "", selected.User?.Name ?? "", EntryOf(selected)?.Title?.Trim() ?? "");
            }

            if (beforeApproval != null && !beforeApproval(selected)) return null;

            lock (_mu)
                return IsCredentialActiveLocked(selected) ? approvalParams : null;
        });

        if (selectedIndex is not { } selected || selected < 0 || selected >= active.Count) return null;
        lock (_mu)
        {
            var chosen = active[selected];
            return IsCredentialActiveLocked(chosen) ? chosen : null;
        }
    }

    public bool ApproveAccountLogin(CancellationToken ct, CredentialSource s)
    {
        string credentialTitle;
        lock (_mu)
        {
            if (!IsCredentialActiveLocked(s)) return false;
            credentialTitle = EntryOf(s)?.Title?.Trim() ?? "";
        }

        var approved = _approver.ApproveClientAction(ct, ClientAction.FIDOGetAssertion,
            new(s.RelyingParty?.ID ?? "", s.RelyingParty?.Name ?? "", s.User?.Name ?? "", credentialTitle));
        if (!approved) return false;

        lock (_mu) return IsCredentialActiveLocked(s);
    }

    public void EnablePIN() { lock (_mu) { _pinEnabled = true; SaveDataLocked(); } }
    public void DisablePIN() { lock (_mu) { _pinEnabled = false; SaveDataLocked(); } }
    public bool SupportsPIN() { lock (_mu) return _pinEnabled; }
    public byte[]? PINHash() { lock (_mu) return _pinHash; }

    public void SetPIN(byte[] pin)
    {
        lock (_mu) { _pinHash = SHA256.HashData(pin)[..16]; _pinRetries = DefaultPINRetries; _pinToken = CryptoUtil.RandomBytes(32); SaveDataLocked(); }
    }

    public void ClearPIN()
    {
        lock (_mu) { _pinHash = null; _pinRetries = DefaultPINRetries; _pinToken = CryptoUtil.RandomBytes(32); SaveDataLocked(); }
    }

    public void SetPINHash(byte[] hash) { lock (_mu) { _pinHash = hash; SaveDataLocked(); } }
    public int PINRetries() { lock (_mu) return _pinRetries; }

    public void SetPINRetries(int retries)
    {
        if (retries < 0) retries = 0;
        lock (_mu)
        {
            if (_pinRetries == retries) return;
            _pinRetries = retries;
            SaveDataLocked();
        }
    }

    public ECDHKey PINKeyAgreement() { lock (_mu) return _pinKeyAgreement; }
    public void RotatePINKeyAgreement() { var k = new ECDHKey(); lock (_mu) _pinKeyAgreement = k; }
    public byte[] PINToken() { lock (_mu) return _pinToken; }
    public void RotatePINToken() { var t = CryptoUtil.RandomBytes(32); lock (_mu) _pinToken = t; }

    public bool FingerprintEnabled() { lock (_mu) return _fingerprintEnabled; }
    public bool FingerprintAvailable() => _userVerifier.SupportsUserVerification();
    public void EnableFingerprint() { lock (_mu) { _fingerprintEnabled = true; SaveDataLocked(); } }
    public void DisableFingerprint() { lock (_mu) { _fingerprintEnabled = false; SaveDataLocked(); } }
    public bool SupportsUserVerification() => FingerprintEnabled() && FingerprintAvailable();
    public bool VerifyUser(ClientAction action, ClientActionRequestParams p) => FingerprintAvailable() && _userVerifier.VerifyUser(action, p);

    public void SaveState() { lock (_mu) SaveDataLocked(); }

    public byte[] SealingEncryptionKey() { lock (_mu) return _deviceEncryptionKey; }
    public ECDsa NewPrivateKey() => CryptoUtil.GenerateECDSAKey();

    public uint NewAuthenticationCounterId()
    {
        lock (_mu) { var n = _authenticationCounter++; SaveDataLocked(); return n; }
    }

    public byte[] CreateAttestationCertificate(SupportedCOSEPrivateKey privateKey)
    {
        X509Certificate2 ca; SupportedCOSEPrivateKey caKey;
        lock (_mu) { ca = _ca; caKey = _caKey; }
        return Attestation.CreateSelfSignedAttestationCertificate(ca, caKey, privateKey).RawData;
    }

    public bool ApproveU2FRegistration(KeyHandle keyHandle) => _approver.ApproveClientAction(CancellationToken.None, ClientAction.U2FRegister, new());
    public bool ApproveU2FAuthentication(KeyHandle keyHandle) => _approver.ApproveClientAction(CancellationToken.None, ClientAction.U2FAuthenticate, new());

    FIDODeviceConfig DeviceConfigLocked() => new()
    {
        EncryptionKey = _deviceEncryptionKey,
        AttestationCertificate = _ca.RawData,
        AttestationPrivateKey = Cose.Cose.MarshalPrivateKey(_caKey),
        AuthenticationCounter = _authenticationCounter,
        PINEnabled = _pinEnabled,
        PINHash = _pinHash,
        PINRetries = _pinRetries,
        FingerprintEnabled = _fingerprintEnabled,
    };

    byte[] ExportDataLocked(string passphrase)
    {
        VaultFile.Sync(_doc, DeviceConfigLocked(), _vault.CredentialSources, _deletedEntries.ToList());
        _deletedEntries.Clear();
        return VaultFile.Save(_doc, passphrase);
    }

    bool ImportData(byte[] data, string passphrase)
    {
        var loaded = VaultFile.Load(data, passphrase);
        X509Certificate2? cert = null;
        SupportedCOSEPrivateKey? key = null;
        if (loaded.Device is { } state)
        {
            cert = X509CertificateLoader.LoadCertificate(state.AttestationCertificate);
            try { key = Cose.Cose.UnmarshalPrivateKey(state.AttestationPrivateKey); }
            catch (Exception)
            {
                try { var ec = ECDsa.Create(); ec.ImportECPrivateKey(state.AttestationPrivateKey, out _); key = new() { ECDSA = ec }; }
                catch (Exception e) { throw new InvalidDataException($"could not parse attestation private key: {e.Message}", e); }
            }
        }
        var vault = new IdentityVault();
        foreach (var c in loaded.Credentials) vault.AddIdentity(c);
        lock (_mu)
        {
            if (loaded.Device is { } d)
            {
                _deviceEncryptionKey = d.EncryptionKey;
                _ca = cert!;
                _caKey = key!;
                _authenticationCounter = d.AuthenticationCounter;
                _pinEnabled = d.PINEnabled;
                _pinHash = d.PINHash;
                if (d.PINRetries is { } r) _pinRetries = r;
                _fingerprintEnabled = d.FingerprintEnabled;
            }
            _vault = vault;
            _doc = loaded.Doc;
            _deletedEntries.Clear();
        }
        foreach (var w in loaded.Warnings) Logger.Printf(w);
        return loaded.Migrated || loaded.Device == null;
    }

    void SaveDataLocked() => _dataSaver.SaveData(ExportDataLocked(_dataSaver.Passphrase()));

    public List<CredentialSource> Identities()
    {
        lock (_mu) return _vault.CredentialSources.ToList();
    }

    public bool DeleteIdentity(byte[] id)
    {
        lock (_mu)
        {
            var entryId = _vault.CredentialSources.FirstOrDefault(c => Util.Bytes.Equal(c.ID, id))?.EntryId;
            var ok = _vault.DeleteIdentity(id);
            if (ok)
            {
                if (entryId is { } e) _deletedEntries.Add(e);
                SaveDataLocked();
            }
            return ok;
        }
    }

    static string FolderPath(KdbGroup? group)
    {
        var parts = new List<string>();
        for (var g = group; g != null && g.Parent != null; g = g.Parent) parts.Add(g.Name);
        parts.Reverse();
        return string.Join("/", parts);
    }

    EntryView ToView(CredentialSource c, KdbEntry e)
    {
        var g = e.Group;
        return new EntryView(c.ID, e.Uuid, e.Title, e.Notes, g?.Uuid ?? Guid.Empty, FolderPath(g), e.Created, e.Modified);
    }

    KdbEntry? EntryOf(CredentialSource c) => _doc.FindEntry(c.EntryId);
    CredentialSource? SourceOf(byte[] id) => _vault.CredentialSources.FirstOrDefault(c => Util.Bytes.Equal(c.ID, id));

    const string RecycleBinName = "Recycle Bin";

    KdbGroup? RecycleBinGroupLocked() => _doc.RootGroup.Groups.FirstOrDefault(g =>
        g.Name.Equals(RecycleBinName, StringComparison.OrdinalIgnoreCase));

    bool IsRecycleBinRootLocked(KdbGroup? group) => group != null &&
        group.Parent?.Uuid == _doc.RootGroup.Uuid &&
        group.Name.Equals(RecycleBinName, StringComparison.OrdinalIgnoreCase);

    bool IsInRecycleBinLocked(KdbEntry? entry)
    {
        var recycleBin = RecycleBinGroupLocked();
        if (recycleBin == null || entry?.Group == null) return false;

        for (var group = entry.Group; group != null; group = group.Parent)
            if (group.Uuid == recycleBin.Uuid) return true;
        return false;
    }

    public bool MoveIdentityToRecycleBin(byte[] id)
    {
        lock (_mu)
        {
            var source = SourceOf(id);
            var entry = source == null ? null : EntryOf(source);
            if (entry == null) return false;
            if (IsInRecycleBinLocked(entry)) return true;

            var recycleBin = RecycleBinGroupLocked();
            recycleBin ??= _doc.RootGroup.AddGroup(RecycleBinName);
            recycleBin.AddEntry(entry);
            SaveDataLocked();
            return true;
        }
    }

    public bool DeleteRecycledIdentity(byte[] id)
    {
        lock (_mu)
        {
            var source = SourceOf(id);
            var entry = source == null ? null : EntryOf(source);
            if (source == null || entry == null || !IsInRecycleBinLocked(entry)) return false;
            if (!_vault.DeleteIdentity(id)) return false;
            _deletedEntries.Add(source.EntryId);
            SaveDataLocked();
            return true;
        }
    }

    public List<EntryView> ListEntries()
    {
        lock (_mu)
        {
            var map = _doc.AllEntries().GroupBy(e => e.Uuid).ToDictionary(g => g.Key, g => g.First());
            var list = new List<EntryView>();
            foreach (var c in _vault.CredentialSources)
                if (map.TryGetValue(c.EntryId, out var e)) list.Add(ToView(c, e));
            return list;
        }
    }

    public List<FolderView> ListFolders()
    {
        lock (_mu)
        {
            bool IsPasskey(KdbEntry e) => e.Has(VaultFile.AttrCredentialId) && !VaultFile.IsDeviceEntry(e);
            var root = _doc.RootGroup;
            var result = new List<FolderView> { new(root.Uuid, null, root.Name, 0, root.Entries.Count(IsPasskey)) };
            void Walk(KdbGroup parent, int depth)
            {
                foreach (var child in parent.Groups.Where(g => !VaultFile.IsSystemGroup(g)))
                {
                    result.Add(new FolderView(child.Uuid, parent.Uuid, child.Name, depth, child.Entries.Count(IsPasskey)));
                    Walk(child, depth + 1);
                }
            }
            Walk(root, 1);
            return result;
        }
    }

    public bool UpdateEntry(byte[] credentialId, EntryMeta meta)
    {
        lock (_mu)
        {
            var source = SourceOf(credentialId);
            var entry = source == null ? null : EntryOf(source);
            if (entry == null) return false;
            entry.Title = meta.Title.Trim() == "" ? entry.Title : meta.Title.Trim();
            entry.Notes = meta.Notes;
            var folder = _doc.FindGroup(meta.FolderId);
            if (folder != null && !VaultFile.IsSystemGroup(folder) && entry.Group?.Uuid != folder.Uuid) folder.AddEntry(entry);
            SaveDataLocked();
            return true;
        }
    }

    public bool MoveEntry(byte[] credentialId, Guid folderId)
    {
        lock (_mu)
        {
            var source = SourceOf(credentialId);
            var entry = source == null ? null : EntryOf(source);
            var folder = _doc.FindGroup(folderId);
            if (entry == null || folder == null || VaultFile.IsSystemGroup(folder)) return false;
            if (entry.Group?.Uuid == folder.Uuid) return true;
            folder.AddEntry(entry);
            SaveDataLocked();
            return true;
        }
    }

    public Guid CreateFolder(Guid parentId, string name)
    {
        lock (_mu)
        {
            name = name.Trim();
            if (name == "") throw new ArgumentException("the folder needs a name");
            var parent = _doc.FindGroup(parentId) ?? _doc.RootGroup;
            if (VaultFile.IsSystemGroup(parent)) parent = _doc.RootGroup;
            if (parent.Uuid == _doc.RootGroup.Uuid && name.Equals(RecycleBinName, StringComparison.OrdinalIgnoreCase) &&
                RecycleBinGroupLocked() is { } existing) return existing.Uuid;
            var created = parent.AddGroup(name);
            SaveDataLocked();
            return created.Uuid;
        }
    }

    public bool RenameFolder(Guid id, string name)
    {
        lock (_mu)
        {
            name = name.Trim();
            var group = _doc.FindGroup(id);
            if (group == null || group.Parent == null || VaultFile.IsSystemGroup(group) || IsRecycleBinRootLocked(group)) return false;
            if (name == "") throw new ArgumentException("the folder needs a name");
            if (group.Parent.Uuid == _doc.RootGroup.Uuid && name.Equals(RecycleBinName, StringComparison.OrdinalIgnoreCase) &&
                RecycleBinGroupLocked() is { } existing && existing.Uuid != group.Uuid) return false;
            group.Name = name;
            SaveDataLocked();
            return true;
        }
    }

    public bool DeleteFolder(Guid id)
    {
        lock (_mu)
        {
            var group = _doc.FindGroup(id);
            var parent = group?.Parent;
            if (group == null || parent == null || VaultFile.IsSystemGroup(group) || IsRecycleBinRootLocked(group)) return false;
            foreach (var entry in group.Entries) parent.AddEntry(entry);
            foreach (var child in group.Groups) child.MoveTo(parent);
            group.Remove();
            _doc.PruneUnusedIcons();
            SaveDataLocked();
            return true;
        }
    }

    public TokenView? GetToken(byte[] credentialId)
    {
        lock (_mu)
        {
            var c = SourceOf(credentialId);
            var entry = c == null ? null : EntryOf(c);
            if (c == null || entry == null || IsInRecycleBinLocked(entry)) return null;
            var publicKey = c.PrivateKey.Public();
            string x = "", y = "", curve = "", algorithm, pem;
            if (publicKey.ECDSA != null)
            {
                var p = publicKey.ECDSA.ExportParameters(false);
                x = Convert.ToHexStringLower(p.Q.X!); y = Convert.ToHexStringLower(p.Q.Y!);
                curve = "P-256 (secp256r1)"; algorithm = "ES256 (ECDSA with SHA-256), COSE -7";
                pem = PemEncoding.WriteString("PUBLIC KEY", publicKey.ECDSA.ExportSubjectPublicKeyInfo());
            }
            else if (publicKey.Ed25519 != null)
            {
                x = Convert.ToHexStringLower(publicKey.Ed25519);
                curve = "Ed25519"; algorithm = "EdDSA (Ed25519), COSE -8";
                pem = PemEncoding.WriteString("PUBLIC KEY", [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00, .. publicKey.Ed25519]);
            }
            else
            {
                algorithm = "PS256 (RSASSA-PSS with SHA-256), COSE -37";
                pem = PemEncoding.WriteString("PUBLIC KEY", publicKey.RSA!.ExportSubjectPublicKeyInfo());
            }
            var user = c.User;
            return new TokenView(entry.Title, c.RelyingParty?.ID ?? "", c.RelyingParty?.Name ?? "", entry.Url, user?.Name ?? "", user?.DisplayName ?? "",
                Convert.ToHexStringLower(user?.ID ?? []), VaultFile.ToB64Url(user?.ID ?? []), Convert.ToHexStringLower(c.ID), VaultFile.ToB64Url(c.ID),
                algorithm, curve, x, y, Convert.ToHexStringLower(Cose.Cose.MarshalPublicKey(publicKey)), pem,
                VaultFile.PrivateKeyToPem(c.PrivateKey), c.SignatureCounter, c.Discoverable, c.CredRandom is { Length: > 0 },
                entry.Uuid.ToString(), FolderPath(entry.Group) is { Length: > 0 } f ? f : "(root)", entry.Notes, entry.Created, entry.Modified);
        }
    }

    sealed class NoopUserVerifier : IUserVerifier
    {
        public bool SupportsUserVerification() => false;
        public bool VerifyUser(ClientAction action, ClientActionRequestParams p) => false;
    }
}
