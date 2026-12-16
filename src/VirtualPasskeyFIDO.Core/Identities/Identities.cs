using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using VirtualPasskeyFIDO.Cose;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.WebAuthn;

namespace VirtualPasskeyFIDO.Identities;

public sealed class CredentialSource
{
    public string Type { get; set; } = "public-key";
    public byte[] ID { get; set; } = [];
    public SupportedCOSEPrivateKey PrivateKey { get; set; } = null!;
    public PublicKeyCredentialRPEntity? RelyingParty { get; set; }
    public PublicKeyCredentialUserEntity? User { get; set; }
    public int SignatureCounter { get; set; }
    public byte[]? CredRandom { get; set; }
    public bool Discoverable { get; set; }

    public int CredProtect { get; set; }

    public byte[]? CredBlob { get; set; }
    public Guid EntryId { get; set; } = Guid.NewGuid();

    public PublicKeyCredentialDescriptor CTAPDescriptor() => new() { Type = "public-key", ID = ID, Transports = [] };
}

public sealed class IdentityVault
{
    public List<CredentialSource> CredentialSources { get; } = new();

    public static SupportedCOSEPrivateKey GeneratePrivateKey(long algorithm) => algorithm == (long)COSEAlgorithmID.Ed25519
        ? new SupportedCOSEPrivateKey { Ed25519Seed = Crypto.Ed25519.GenerateSeed() }
        : new SupportedCOSEPrivateKey { ECDSA = CryptoUtil.GenerateECDSAKey() };

    public CredentialSource NewIdentity(PublicKeyCredentialRPEntity? rp, PublicKeyCredentialUserEntity? user, long algorithm = (long)COSEAlgorithmID.ES256)
    {
        var source = new CredentialSource
        {
            Type = "public-key",
            ID = CryptoUtil.RandomBytes(16),
            PrivateKey = GeneratePrivateKey(algorithm),
            RelyingParty = rp?.Clone(),
            User = user?.Clone(),
            Discoverable = true,
        };
        AddIdentity(source);
        return source;
    }

    public void AddIdentity(CredentialSource source) => CredentialSources.Add(source);

    public bool DeleteIdentity(byte[] id)
    {
        var i = CredentialSources.FindIndex(s => Util.Bytes.Equal(s.ID, id));
        if (i < 0) return false;
        CredentialSources[i] = CredentialSources[^1];
        CredentialSources.RemoveAt(CredentialSources.Count - 1);
        return true;
    }

    public List<CredentialSource> GetMatchingCredentialSources(string rpId, List<PublicKeyCredentialDescriptor>? allowList)
    {
        var result = new List<CredentialSource>();
        foreach (var source in CredentialSources)
        {
            if (source.RelyingParty == null || source.RelyingParty.ID != rpId) continue;
            if (allowList != null)
            {
                if (allowList.Any(a => Util.Bytes.Equal(a.ID, source.ID))) result.Add(source);
            }
            else result.Add(source);
        }
        return result;
    }

    public List<SavedCredentialSource> Export() => CredentialSources.Select(s => new SavedCredentialSource
    {
        Type = s.Type, ID = s.ID, PrivateKey = Cose.Cose.MarshalPrivateKey(s.PrivateKey),
        RelyingParty = s.RelyingParty ?? new(), User = s.User ?? new(),
        SignatureCounter = s.SignatureCounter, CredRandom = s.CredRandom, NotDiscoverable = !s.Discoverable,
        CredProtect = s.CredProtect, CredBlob = s.CredBlob,
    }).ToList();

    public void Import(IEnumerable<SavedCredentialSource> sources)
    {
        foreach (var s in sources)
        {
            SupportedCOSEPrivateKey key;
            try { key = Cose.Cose.UnmarshalPrivateKey(s.PrivateKey); }
            catch (Exception)
            {
                try { var ec = ECDsa.Create(); ec.ImportECPrivateKey(s.PrivateKey, out _); key = new() { ECDSA = ec }; }
                catch (Exception e) { throw new InvalidDataException($"Invalid private key for source: {e.Message}", e); }
            }
            AddIdentity(new CredentialSource
            {
                Type = s.Type, ID = s.ID, PrivateKey = key, RelyingParty = s.RelyingParty.Clone(), User = s.User.Clone(),
                SignatureCounter = s.SignatureCounter, CredRandom = s.CredRandom, Discoverable = !s.NotDiscoverable,
                CredProtect = s.CredProtect, CredBlob = s.CredBlob,
            });
        }
    }
}

public sealed class SavedCredentialSource
{
    [JsonPropertyName("type")] public string Type { get; set; } = "";
    [JsonPropertyName("id")] public byte[] ID { get; set; } = [];
    [JsonPropertyName("private_key")] public byte[] PrivateKey { get; set; } = [];
    [JsonPropertyName("relying_party")] public PublicKeyCredentialRPEntity RelyingParty { get; set; } = new();
    [JsonPropertyName("user")] public PublicKeyCredentialUserEntity User { get; set; } = new();
    [JsonPropertyName("signature_counter")] public int SignatureCounter { get; set; }
    [JsonPropertyName("cred_random"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? CredRandom { get; set; }
    [JsonPropertyName("not_discoverable"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool NotDiscoverable { get; set; }
    [JsonPropertyName("cred_protect"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int CredProtect { get; set; }
    [JsonPropertyName("cred_blob"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? CredBlob { get; set; }
}

public sealed class FIDODeviceConfig
{
    [JsonPropertyName("encryption_key")] public byte[] EncryptionKey { get; set; } = [];
    [JsonPropertyName("attestation_certificate")] public byte[] AttestationCertificate { get; set; } = [];
    [JsonPropertyName("attestation_private_key")] public byte[] AttestationPrivateKey { get; set; } = [];
    [JsonPropertyName("authentication_counter")] public uint AuthenticationCounter { get; set; }
    [JsonPropertyName("pin_enabled"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool PINEnabled { get; set; }
    [JsonPropertyName("pin_hash"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public byte[]? PINHash { get; set; }
    [JsonPropertyName("pin_retries"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? PINRetries { get; set; }
    [JsonPropertyName("fingerprint_enabled"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FingerprintEnabled { get; set; }
    [JsonPropertyName("sources")] public List<SavedCredentialSource> Sources { get; set; } = new();
}

public sealed class PassphraseEncryptedBlob
{
    [JsonPropertyName("salt")] public byte[] Salt { get; set; } = [];
    [JsonPropertyName("encryption_key")] public byte[] EncryptionKey { get; set; } = [];
    [JsonPropertyName("key_nonce")] public byte[] KeyNonce { get; set; } = [];
    [JsonPropertyName("encrypted_data")] public byte[] EncryptedData { get; set; } = [];
    [JsonPropertyName("data_nonce")] public byte[] DataNonce { get; set; } = [];
}

public static class SavedState
{
    const int ScryptN = 32768, ScryptR = 8, ScryptP = 1, ScryptKeyLen = 32;
    static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    public static byte[] DecryptWithPassphrase(string passphrase, byte[] data)
    {
        var blob = JsonSerializer.Deserialize<PassphraseEncryptedBlob>(data, Json)
                   ?? throw new InvalidDataException("Could not unmarshal JSON into encrypted data");
        var kek = Scrypt.Key(System.Text.Encoding.UTF8.GetBytes(passphrase), blob.Salt, ScryptN, ScryptR, ScryptP, ScryptKeyLen);
        byte[] key;
        try { key = CryptoUtil.Decrypt(kek, blob.EncryptionKey, blob.KeyNonce); }
        catch (CryptographicException e) { throw new CryptographicException("Could not decrypt encryption key (wrong passphrase?)", e); }
        return CryptoUtil.Decrypt(key, blob.EncryptedData, blob.DataNonce);
    }

    public static byte[] EncryptFIDOState(FIDODeviceConfig state, string password) => VaultFile.Encrypt(state, password);
    public static FIDODeviceConfig DecryptFIDOState(byte[] data, string password) => VaultFile.Decrypt(data, password);
}

public static class Attestation
{
    static readonly X500DistinguishedName CASubject = new("O=Self-Signed Virtual Passkey FIDO, C=US");
    static readonly X500DistinguishedName LeafSubject = new("CN=Self-Signed Virtual Passkey FIDO, OU=Authenticator Attestation, O=Self-Signed Virtual Passkey FIDO, C=US");

    static void AddCommon(CertificateRequest req, bool isCa)
    {
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            isCa ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.2"), new Oid("1.3.6.1.5.5.7.3.1") }, false));
    }

    public static SupportedCOSEPrivateKey CreateCAPrivateKey() => new() { ECDSA = CryptoUtil.GenerateECDSAKey() };

    public static X509Certificate2 CreateSelfSignedCA(SupportedCOSEPrivateKey key)
    {
        var req = new CertificateRequest(CASubject, key.ECDSA!, HashAlgorithmName.SHA256);
        AddCommon(req, true);
        var now = DateTimeOffset.UtcNow;
        return req.CreateSelfSigned(now, now.AddYears(10));
    }

    public static X509Certificate2 CreateSelfSignedAttestationCertificate(X509Certificate2 ca, SupportedCOSEPrivateKey caKey, SupportedCOSEPrivateKey target)
    {
        var req = new CertificateRequest(LeafSubject, target.ECDSA!, HashAlgorithmName.SHA256);
        AddCommon(req, false);
        var now = DateTimeOffset.UtcNow;
        var notAfter = now.AddYears(10);
        if (notAfter > ca.NotAfter) notAfter = ca.NotAfter;
        var generator = X509SignatureGenerator.CreateForECDsa(caKey.ECDSA!);
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        serial[0] |= 0x01;
        return req.Create(ca.SubjectName, generator, now, notAfter, serial);
    }
}
