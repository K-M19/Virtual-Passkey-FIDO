using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VirtualPasskeyFIDO.Cose;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.Kdbx;
using VirtualPasskeyFIDO.WebAuthn;

namespace VirtualPasskeyFIDO.Identities;

public static class VaultFile
{
    public const string DatabaseName = "Virtual Passkey FIDO";
    public const string DeviceGroupName = "Virtual Passkey FIDO device";
    public const string DeviceEntryTitle = "Virtual Passkey FIDO device (do not delete)";
    public const string PasskeyTag = "Passkey";
    public const int PasskeyIconId = 13;
    public const int DeviceIconId = 34;

    public const string AttrUsername = "KPEX_PASSKEY_USERNAME", AttrCredentialId = "KPEX_PASSKEY_CREDENTIAL_ID",
        AttrPrivateKey = "KPEX_PASSKEY_PRIVATE_KEY_PEM", AttrRelyingParty = "KPEX_PASSKEY_RELYING_PARTY",
        AttrUserHandle = "KPEX_PASSKEY_USER_HANDLE", AttrFlagBE = "KPEX_PASSKEY_FLAG_BE", AttrFlagBS = "KPEX_PASSKEY_FLAG_BS";

    public const string AttrSignCount = "VF_SIGN_COUNT", AttrCredRandom = "VF_CRED_RANDOM", AttrDiscoverable = "VF_DISCOVERABLE",
        AttrRpName = "VF_RP_NAME", AttrDisplayName = "VF_DISPLAY_NAME", AttrAlgorithm = "VF_ALGORITHM",
        AttrCredProtect = "VF_CRED_PROTECT", AttrCredBlob = "VF_CRED_BLOB";

    const string DevKey = "VF_ENCRYPTION_KEY", DevCert = "VF_ATTESTATION_CERTIFICATE", DevCertKey = "VF_ATTESTATION_PRIVATE_KEY",
        DevCounter = "VF_AUTHENTICATION_COUNTER", DevPinEnabled = "VF_PIN_ENABLED", DevPinHash = "VF_PIN_HASH",
        DevPinRetries = "VF_PIN_RETRIES", DevFingerprint = "VF_FINGERPRINT_ENABLED";

    static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    public sealed class Loaded
    {
        public KdbxDocument Doc { get; init; } = null!;
        public FIDODeviceConfig? Device { get; init; }
        public List<CredentialSource> Credentials { get; init; } = new();
        public bool Migrated { get; init; }
        public List<string> Warnings { get; } = new();
    }

    public static KdbxDocument NewDocument() => KdbxDocument.CreateNew(DatabaseName, DatabaseName);

    public static byte[] Save(KdbxDocument doc, string password) => SecureFile.Seal(password, KdbxFile.Encrypt(password, doc));

    public static Loaded Load(byte[] data, string password)
    {
        if (SecureFile.IsSecureFile(data)) data = SecureFile.Open(password, data);
        if (!KdbxFile.IsKDBX(data)) return FromConfig(ParseConfig(SavedState.DecryptWithPassphrase(password, data)));

        var doc = KdbxFile.Decrypt(password, data);
        var legacy = doc.AllEntries().FirstOrDefault(e => e.Title == KdbxFile.EntryTitle && e.Has("State"));
        if (legacy != null)
        {
            byte[] json;
            try { json = Convert.FromBase64String(legacy.Get("State")!.Trim()); }
            catch (FormatException) { throw new InvalidDataException("the Virtual Passkey FIDO state entry was changed and cannot be read"); }
            return FromConfig(ParseConfig(json));
        }
        return Read(doc);
    }

    static FIDODeviceConfig ParseConfig(byte[] json) =>
        JsonSerializer.Deserialize<FIDODeviceConfig>(json, Json) ?? throw new InvalidDataException("Could not decode JSON");

    public static Loaded FromConfig(FIDODeviceConfig config)
    {
        var vault = new IdentityVault();
        vault.Import(config.Sources);
        var doc = NewDocument();
        return new Loaded { Doc = doc, Device = config, Credentials = vault.CredentialSources.ToList(), Migrated = true };
    }

    static Loaded Read(KdbxDocument doc)
    {
        FIDODeviceConfig? device = null;
        var deviceEntry = FindDeviceEntry(doc);
        if (deviceEntry != null) device = ReadDevice(deviceEntry);
        var loaded = new Loaded { Doc = doc, Device = device };
        foreach (var entry in doc.AllEntries())
        {
            if (IsDeviceEntry(entry) || !entry.Has(AttrCredentialId) || !entry.Has(AttrPrivateKey)) continue;
            try { loaded.Credentials.Add(ReadCredential(entry)); }
            catch (Exception e) { loaded.Warnings.Add($"Skipped the passkey entry \"{entry.Title}\": {e.Message}"); }
        }
        return loaded;
    }

    static byte[] FromB64Url(string? s)
    {
        s = (s ?? "").Trim().Replace('-', '+').Replace('_', '/');
        if (s.Length == 0) return [];
        s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
        return Convert.FromBase64String(s);
    }

    static readonly byte[] Ed25519Pkcs8Prefix = [0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

    public static string ToB64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string PrivateKeyToPem(SupportedCOSEPrivateKey key)
    {
        byte[] der = key.Ed25519Seed != null ? [.. Ed25519Pkcs8Prefix, .. key.Ed25519Seed]
            : key.ECDSA != null ? key.ECDSA.ExportPkcs8PrivateKey() : key.RSA!.ExportPkcs8PrivateKey();
        return PemEncoding.WriteString("PRIVATE KEY", der);
    }

    static SupportedCOSEPrivateKey PrivateKeyFromPem(string pem, string? algorithm)
    {
        var text = pem.Trim();
        if (!text.StartsWith("-----BEGIN PRIVATE KEY-----", StringComparison.Ordinal)) throw new InvalidDataException("the private key is not a PKCS#8 PEM");
        var fields = PemEncoding.Find(text);
        var der = Convert.FromBase64String(text[fields.Base64Data]);
        if (algorithm == ((long)COSEAlgorithmID.Ed25519).ToString())
        {
            if (der.Length != Ed25519Pkcs8Prefix.Length + Crypto.Ed25519.SeedLength || !der.AsSpan(0, Ed25519Pkcs8Prefix.Length).SequenceEqual(Ed25519Pkcs8Prefix))
                throw new InvalidDataException("the Ed25519 private key is not a valid PKCS#8 PEM");
            return new SupportedCOSEPrivateKey { Ed25519Seed = der[Ed25519Pkcs8Prefix.Length..] };
        }
        if (algorithm != ((long)COSEAlgorithmID.PS256).ToString())
        {
            try
            {
                var ec = ECDsa.Create();
                ec.ImportPkcs8PrivateKey(der, out _);
                if (ec.KeySize != 256) throw new InvalidDataException("only P-256 (ES256) passkeys are supported");
                return new SupportedCOSEPrivateKey { ECDSA = ec };
            }
            catch (CryptographicException) {  }
        }
        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(der, out _);
        return new SupportedCOSEPrivateKey { RSA = rsa };
    }

    static CredentialSource ReadCredential(KdbEntry entry)
    {
        var algorithm = entry.Get(AttrAlgorithm);
        var rpId = entry.Get(AttrRelyingParty) ?? "";
        if (rpId == "" && Uri.TryCreate(entry.Url, UriKind.Absolute, out var uri)) rpId = uri.Host;
        var username = entry.Get(AttrUsername) ?? entry.UserName;
        return new CredentialSource
        {
            Type = "public-key",
            ID = FromB64Url(entry.Get(AttrCredentialId)),
            PrivateKey = PrivateKeyFromPem(entry.Get(AttrPrivateKey)!, algorithm),
            RelyingParty = new PublicKeyCredentialRPEntity { ID = rpId, Name = entry.Get(AttrRpName) ?? rpId },
            User = new PublicKeyCredentialUserEntity { ID = FromB64Url(entry.Get(AttrUserHandle)), Name = username, DisplayName = entry.Get(AttrDisplayName) ?? "" },
            SignatureCounter = int.TryParse(entry.Get(AttrSignCount), out var n) ? n : 0,
            CredRandom = entry.Has(AttrCredRandom) ? Convert.FromBase64String(entry.Get(AttrCredRandom)!) : null,
            Discoverable = entry.Get(AttrDiscoverable) != "0",
            CredProtect = int.TryParse(entry.Get(AttrCredProtect), out var cp) && cp is >= 1 and <= 3 ? cp : 0,
            CredBlob = entry.Has(AttrCredBlob) && entry.Get(AttrCredBlob) is { Length: > 0 } cb ? Convert.FromBase64String(cb) : null,
            EntryId = entry.Uuid,
        };
    }

    public static bool IsDeviceEntry(KdbEntry e) => e.Has(DevKey);

    static KdbEntry? FindDeviceEntry(KdbxDocument doc) => doc.AllEntries().FirstOrDefault(IsDeviceEntry);

    public static bool IsSystemGroup(KdbGroup g) => g.Name == DeviceGroupName && g.Entries.Any(IsDeviceEntry);

    static FIDODeviceConfig ReadDevice(KdbEntry e) => new()
    {
        EncryptionKey = Convert.FromBase64String(e.Get(DevKey) ?? ""),
        AttestationCertificate = Convert.FromBase64String(e.Get(DevCert) ?? ""),
        AttestationPrivateKey = Convert.FromBase64String(e.Get(DevCertKey) ?? ""),
        AuthenticationCounter = uint.TryParse(e.Get(DevCounter), out var c) ? c : 1,
        PINEnabled = e.Get(DevPinEnabled) == "1",
        PINHash = e.Has(DevPinHash) && e.Get(DevPinHash) != "" ? Convert.FromBase64String(e.Get(DevPinHash)!) : null,
        PINRetries = int.TryParse(e.Get(DevPinRetries), out var r) ? r : null,
        FingerprintEnabled = e.Get(DevFingerprint) == "1",
    };

    static void WriteDevice(KdbEntry e, FIDODeviceConfig d)
    {
        void Put(string key, string value, bool protect = false) { if (e.Get(key) != value || e.IsProtected(key) != protect) e.Set(key, value, protect); }
        Put(DevKey, Convert.ToBase64String(d.EncryptionKey), true);
        Put(DevCert, Convert.ToBase64String(d.AttestationCertificate));
        Put(DevCertKey, Convert.ToBase64String(d.AttestationPrivateKey), true);
        Put(DevCounter, d.AuthenticationCounter.ToString());
        Put(DevPinEnabled, d.PINEnabled ? "1" : "0");
        Put(DevPinHash, d.PINHash == null ? "" : Convert.ToBase64String(d.PINHash), true);
        Put(DevPinRetries, (d.PINRetries ?? 8).ToString());
        Put(DevFingerprint, d.FingerprintEnabled ? "1" : "0");
    }

    public static void Sync(KdbxDocument doc, FIDODeviceConfig device, IReadOnlyCollection<CredentialSource> credentials, IReadOnlyCollection<Guid> deletedEntries)
    {
        var entries = doc.AllEntries().GroupBy(e => e.Uuid).ToDictionary(g => g.Key, g => g.First());

        var deviceEntry = FindDeviceEntry(doc);
        if (deviceEntry == null)
        {
            var group = doc.RootGroup.Groups.FirstOrDefault(g => g.Name == DeviceGroupName) ?? doc.RootGroup.AddGroup(DeviceGroupName);
            group.IconId = DeviceIconId;
            deviceEntry = KdbEntry.Create(DeviceEntryTitle);
            deviceEntry.Notes = "Used by Virtual Passkey FIDO: the device key, attestation key, counters and PIN state. Do not delete or edit this entry.";
            deviceEntry.Tags = ["VirtualPasskeyFIDO"];
            deviceEntry.IconId = DeviceIconId;
            group.AddEntry(deviceEntry);
        }
        WriteDevice(deviceEntry, device);

        foreach (var id in deletedEntries)
            if (entries.TryGetValue(id, out var gone)) gone.Remove();

        foreach (var cred in credentials)
        {
            if (cred.EntryId == Guid.Empty) cred.EntryId = Guid.NewGuid();
            var isNew = !entries.TryGetValue(cred.EntryId, out var entry);
            if (isNew)
            {
                var rpId = cred.RelyingParty?.ID ?? "";
                var rpName = cred.RelyingParty?.Name is { Length: > 0 } n ? n : rpId;
                entry = KdbEntry.Create($"{rpName} (Passkey)");
                entry.Uuid = cred.EntryId;
                var username = cred.User?.Name is { Length: > 0 } un ? un : cred.User?.DisplayName ?? "";
                entry.UserName = username;
                entry.Url = rpId == "" ? "" : "https://" + rpId;
                entry.Tags = [PasskeyTag];
                entry.IconId = PasskeyIconId;
                entry.Set(AttrUsername, username);
                entry.Set(AttrCredentialId, ToB64Url(cred.ID), true);
                entry.Set(AttrPrivateKey, PrivateKeyToPem(cred.PrivateKey), true);
                entry.Set(AttrRelyingParty, rpId);
                entry.Set(AttrUserHandle, ToB64Url(cred.User?.ID ?? []), true);
                entry.Set(AttrFlagBE, "1");
                entry.Set(AttrFlagBS, "1");
                entry.Set(AttrRpName, rpName);
                entry.Set(AttrDisplayName, cred.User?.DisplayName ?? "");
                entry.Set(AttrAlgorithm, cred.PrivateKey.Algorithm.ToString());
                doc.RootGroup.AddEntry(entry);
            }
            void Put(string key, string value, bool protect = false) { if (entry!.Get(key) != value || entry.IsProtected(key) != protect) entry.Set(key, value, protect); }
            Put(AttrSignCount, cred.SignatureCounter.ToString());
            Put(AttrDiscoverable, cred.Discoverable ? "1" : "0");
            if (cred.CredRandom is { Length: > 0 }) Put(AttrCredRandom, Convert.ToBase64String(cred.CredRandom), true);
            else entry!.Remove(AttrCredRandom);
            if (cred.CredProtect is >= 1 and <= 3) Put(AttrCredProtect, cred.CredProtect.ToString());
            else entry!.Remove(AttrCredProtect);
            if (cred.CredBlob is { Length: > 0 }) Put(AttrCredBlob, Convert.ToBase64String(cred.CredBlob), true);
            else entry!.Remove(AttrCredBlob);
            if (!isNew)
            {
                var name = cred.User?.Name is { Length: > 0 } un2 ? un2 : cred.User?.DisplayName ?? "";
                if (entry!.Get(AttrUsername) != name) { entry.Set(AttrUsername, name); if (entry.UserName != name) entry.UserName = name; }
                Put(AttrDisplayName, cred.User?.DisplayName ?? "");
            }
        }
    }

    public static byte[] Encrypt(FIDODeviceConfig config, string password)
    {
        var loaded = FromConfig(config);
        Sync(loaded.Doc, config, loaded.Credentials, []);
        return Save(loaded.Doc, password);
    }

    public static FIDODeviceConfig Decrypt(byte[] data, string password)
    {
        var loaded = Load(data, password);
        var vault = new IdentityVault();
        foreach (var c in loaded.Credentials) vault.AddIdentity(c);
        var device = loaded.Device ?? throw new InvalidDataException("the file has no Virtual Passkey FIDO device entry");
        device.Sources = vault.Export();
        return device;
    }
}
