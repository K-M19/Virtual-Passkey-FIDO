using System.Security.Cryptography;
using VirtualPasskeyFIDO.Cbor;
using VirtualPasskeyFIDO.Cose;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.CtapHid;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.Util;
using VirtualPasskeyFIDO.WebAuthn;

namespace VirtualPasskeyFIDO.Ctap;

internal enum CtapStatus : byte
{
    Success = 0x00, InvalidCommand = 0x01, InvalidParameter = 0x02, InvalidLength = 0x03,
    InvalidCBOR = 0x12, MissingParam = 0x14, CredentialExcluded = 0x19, UnsupportedAlgorithm = 0x26,
    OperationDenied = 0x27, InvalidOption = 0x2C, KeepaliveCancel = 0x2D, NoCredentials = 0x2E, NotAllowed = 0x30,
    PINInvalid = 0x31, PINBlocked = 0x32, PINAuthInvalid = 0x33, PINAuthBlocked = 0x34, NoPINSet = 0x35,
    PINRequired = 0x36, PINPolicyViolation = 0x37, InvalidSubcommand = 0x3E, UnauthorizedPermission = 0x40, Other = 0x7F,
}

public sealed class CtapServer(ICtapClient client) : ICtapHidClient, ICtapContextHandler, IPresenceReporter
{
    static readonly Logger Logger = new("[CTAP] ", LogLevel.Debug);
    static readonly Logger UnsafeLogger = new("[CTAP] ", LogLevel.Unsafe);

    static readonly byte[] Aaguid = [117, 108, 90, 245, 236, 166, 1, 163, 47, 198, 211, 12, 226, 242, 1, 197];
    const byte CmdMakeCredential = 0x01, CmdGetAssertion = 0x02, CmdGetInfo = 0x04, CmdClientPIN = 0x06, CmdReset = 0x07,
        CmdGetNextAssertion = 0x08, CmdCredentialManagement = 0x0A, CmdSelection = 0x0B;
   
    const byte PermMakeCredential = 0x01, PermGetAssertion = 0x02, PermCredentialManagement = 0x04, SupportedPermissions = 0x07;
    const int MaxCredBlobLength = 32, MaxStoredCredentialsReported = 1000;
    static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(10);
    const int PinMaxRetries = 8, PinMaxBootFailures = 3;
    const byte FlagUP = 0x01, FlagUV = 0x04, FlagAT = 0x40, FlagED = 0x80;

    sealed class HmacSecretInput { public byte[] X = [], Y = []; public byte[] SaltEnc = [], SaltAuth = []; public long Protocol = 1; }

    sealed class AssertionSession
    {
        public string RpId = "";
        public byte[] ClientDataHash = [];
        public byte Flags;
        public Queue<CredentialSource> Remaining = new();
        public HmacSecretInput? HmacInput;
    }

    sealed record ApprovedAssertionRetry(
        byte[] Fingerprint, byte[] CredentialId, bool UvSatisfied, DateTime ExpiresUtc);

    static readonly TimeSpan ApprovedAssertionRetryLifetime = TimeSpan.FromSeconds(15);
    ApprovedAssertionRetry? _approvedAssertionRetry;

    readonly object _mu = new();
    CancellationToken _ct;
    uint _currentChannel;
    readonly Dictionary<uint, AssertionSession> _sessions = new();
    int _pinBootFailures;
    volatile bool _userPresenceNeeded;

  
    bool _tokenValid;
    long _tokenProtocol;
    byte _tokenPermissions;
    string? _tokenRpId;
    DateTime _tokenExpiresUtc;


    List<(PublicKeyCredentialRPEntity Rp, byte[] Hash)>? _cmRps;
    int _cmRpIndex;
    List<CredentialSource>? _cmCredentials;
    int _cmCredIndex;

    public bool UserPresenceNeeded() => _userPresenceNeeded;
    public byte[] HandleMessage(byte[] data) => HandleMessageContext(CancellationToken.None, 0, data);

    public byte[] HandleMessageContext(CancellationToken ct, uint channelId, byte[] data)
    {
        lock (_mu)
        {
            _ct = ct;
            _currentChannel = channelId;
            try { return Dispatch(data); }
            finally { _ct = CancellationToken.None; _currentChannel = 0; }
        }
    }

    static byte[] Status(CtapStatus code) => [(byte)code];
    static byte[] Ok(object response) => Bytes.Concat([0], Cbor.Cbor.Encode(response));

    byte[] Dispatch(byte[] data)
    {
        if (data.Length == 0) return Status(CtapStatus.InvalidLength);
        var command = data[0];
        Logger.Printf($"CTAP COMMAND: 0x{command:x2}");
        if (command != CmdGetNextAssertion) _sessions.Remove(_currentChannel);
        if (command != CmdGetAssertion) _approvedAssertionRetry = null;
        if (command != CmdCredentialManagement) ClearCredentialManagementState();
        var body = data[1..];
        try
        {
            return command switch
            {
                CmdMakeCredential => HandleMakeCredential(body),
                CmdGetInfo => HandleGetInfo(),
                CmdGetAssertion => HandleGetAssertion(body),
                CmdGetNextAssertion => HandleGetNextAssertion(),
                CmdClientPIN => HandleClientPIN(body),
                CmdReset => HandleReset(),
                CmdCredentialManagement => HandleCredentialManagement(body),
                CmdSelection => Status(CtapStatus.Success),
                _ => Status(CtapStatus.InvalidCommand),
            };
        }
        catch (Exception e) when (e is CborException or InvalidCastException)
        {
            Logger.Printf($"ERROR: invalid CBOR: {e.Message}");
            return Status(CtapStatus.InvalidCBOR);
        }
    }

    static T? Get<T>(CborMap m, object key) where T : class
    {
        var v = m[key];
        if (v == null) return null;
        return v as T ?? throw new CborException($"Unexpected CBOR type for key {key}");
    }

    static long? GetInt(CborMap m, object key)
    {
        var v = m[key];
        return v switch { null => null, long l => l, _ => throw new CborException($"Unexpected CBOR type for key {key}") };
    }

    static bool? GetBool(CborMap? m, string key)
    {
        var v = m?[key];
        return v switch { null => null, bool b => b, _ => throw new CborException($"Unexpected CBOR type for option {key}") };
    }

    static List<T> MapList<T>(List<object?>? list, Func<CborMap, T> f) =>
        list?.Select(x => f(x as CborMap ?? throw new CborException("Expected map in list"))).ToList() ?? [];

    static HmacSecretInput? ParseKeyAgreement(CborMap? key) => key == null ? null :
        new HmacSecretInput { X = key.Bytes(-2) ?? [], Y = key.Bytes(-3) ?? [] };

    static byte[] AttestedCredentialData(CredentialSource s) =>
        Bytes.Concat(Aaguid, Bytes.BE16((ushort)s.ID.Length), s.ID, Cose.Cose.MarshalPublicKey(s.PrivateKey.Public()));

    static byte[] MakeAuthData(string rpId, CredentialSource s, byte[]? attested, byte flags, byte[]? extensions)
    {
        if (attested != null) flags |= FlagAT;
        if (extensions is { Length: > 0 }) flags |= FlagED;
        return Bytes.Concat(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(rpId)), [flags], Bytes.BE32(s.SignatureCounter), attested ?? [], extensions ?? []);
    }

 

  
    sealed class PinProtocol
    {
        public static readonly PinProtocol V1 = new(1), V2 = new(2);
        public int Version { get; }
        PinProtocol(int version) => Version = version;

        public static PinProtocol? For(long version) => version switch { 1 => V1, 2 => V2, _ => null };

      
        public byte[] DeriveSecret(byte[] z) => Version == 1 ? SHA256.HashData(z) :
            [.. HKDF.DeriveKey(HashAlgorithmName.SHA256, z, 32, new byte[32], "CTAP2 HMAC key"u8.ToArray()),
             .. HKDF.DeriveKey(HashAlgorithmName.SHA256, z, 32, new byte[32], "CTAP2 AES key"u8.ToArray())];

        public byte[] AuthKey(byte[] secret) => Version == 1 ? secret : secret[..32];
        byte[] EncKey(byte[] secret) => Version == 1 ? secret : secret[32..];

        public byte[] Authenticate(byte[] key, byte[] message)
        {
            var mac = HMACSHA256.HashData(key, message);
            return Version == 1 ? mac[..16] : mac;
        }

        public bool Verify(byte[] key, byte[] message, byte[] signature) =>
            CryptographicOperations.FixedTimeEquals(Authenticate(key, message), signature);

        public byte[] Encrypt(byte[] secret, byte[] plain)
        {
            if (Version == 1) return CryptoUtil.EncryptAESCBC(EncKey(secret), plain);
            var iv = CryptoUtil.RandomBytes(16);
            using var aes = Aes.Create();
            aes.Key = EncKey(secret);
            return [.. iv, .. aes.EncryptCbc(plain, iv, PaddingMode.None)];
        }

        public byte[]? Decrypt(byte[] secret, byte[] cipher)
        {
            if (Version == 1) return CryptoUtil.DecryptAESCBC(EncKey(secret), cipher);
            if (cipher.Length < 32 || (cipher.Length - 16) % 16 != 0) return null;
            using var aes = Aes.Create();
            aes.Key = EncKey(secret);
            return aes.DecryptCbc(cipher.AsSpan(16), cipher.AsSpan(0, 16), PaddingMode.None);
        }
    }

    byte[]? DeriveSharedSecret(PinProtocol protocol, byte[] x, byte[] y)
    {
        var z = client.PINKeyAgreement().SharedSecret(x, y);
        return z == null ? null : protocol.DeriveSecret(z);
    }

    static byte[]? DecryptPIN(PinProtocol protocol, byte[] shared, byte[] encoding)
    {
        var padded = protocol.Decrypt(shared, encoding);
        if (padded == null) return null;
        var i = Array.IndexOf(padded, (byte)0);
        return i < 0 ? null : padded[..i];
    }


    void ClearToken()
    {
        _tokenValid = false;
        _tokenRpId = null;
        _tokenPermissions = 0;
    }

   
    byte[] IssueToken(PinProtocol protocol, byte[] shared, byte permissions, string? rpId)
    {
        client.RotatePINToken();
        _tokenValid = true;
        _tokenProtocol = protocol.Version;
        _tokenPermissions = permissions;
        _tokenRpId = rpId;
        _tokenExpiresUtc = DateTime.UtcNow + TokenLifetime;
        return protocol.Encrypt(shared, client.PINToken());
    }


    CtapStatus CheckToken(long protocolId, byte[] pinAuth, byte[] message, byte permission, string? rpId)
    {
        var protocol = PinProtocol.For(protocolId);
        if (protocol == null) return CtapStatus.InvalidParameter;
        if (!_tokenValid || DateTime.UtcNow > _tokenExpiresUtc) { ClearToken(); return CtapStatus.PINAuthInvalid; }
        if (protocol.Version != _tokenProtocol) return CtapStatus.PINAuthInvalid;
        var token = client.PINToken();
        if (token.Length == 0 || !protocol.Verify(token, message, pinAuth)) return CtapStatus.PINAuthInvalid;
        if ((_tokenPermissions & permission) == 0) return CtapStatus.PINAuthInvalid;
        if (rpId != null)
        {
            if (_tokenRpId == null) _tokenRpId = rpId;
            else if (_tokenRpId != rpId) return CtapStatus.PINAuthInvalid;
        }
        return CtapStatus.Success;
    }

    static bool IsSupportedAlgorithm(long algorithm) => algorithm is (long)COSEAlgorithmID.ES256 or (long)COSEAlgorithmID.Ed25519;

 

    byte[] HandleMakeCredential(byte[] data)
    {
        var args = Cbor.Cbor.Decode(data) as CborMap ?? throw new CborException("MakeCredential args not a map");
        var clientDataHash = Get<byte[]>(args, 1);
        var rpMap = Get<CborMap>(args, 2);
        var userMap = Get<CborMap>(args, 3);
        var paramsList = Get<List<object?>>(args, 4);
        var excludeList = MapList(Get<List<object?>>(args, 5), PublicKeyCredentialDescriptor.FromCbor);
        var extensions = Get<CborMap>(args, 6);
        var options = Get<CborMap>(args, 7);
        var pinAuth = Get<byte[]>(args, 8);
        var pinProtocol = GetInt(args, 9) ?? 0;

        var rp = rpMap == null ? null : PublicKeyCredentialRPEntity.FromCbor(rpMap);
        var user = userMap == null ? null : PublicKeyCredentialUserEntity.FromCbor(userMap);
        Logger.Printf($"MAKE CREDENTIAL: {rp} {user}");
        if (clientDataHash == null || rp == null || rp.ID == "" || user == null || paramsList == null)
            return Status(CtapStatus.MissingParam);
        var pubKeyCredParams = MapList(paramsList, PublicKeyCredentialParams.FromCbor);
        if (!pubKeyCredParams.Any(p => p.Type == "public-key" && IsSupportedAlgorithm(p.Algorithm)))
            return Status(CtapStatus.UnsupportedAlgorithm);
        if (GetBool(options, "up") == false) return Status(CtapStatus.InvalidOption);
        if (PinProbeResponse(pinAuth) is { } probe) return Status(probe);

        long? credProtect = null;
        if (extensions?["credProtect"] is { } cp)
        {
            if (cp is not long level || level is < 1 or > 3) return Status(CtapStatus.InvalidOption);
            credProtect = level;
        }
        byte[]? credBlob = null;
        if (extensions?["credBlob"] is { } cb)
            credBlob = cb as byte[] ?? throw new CborException("credBlob must be a byte string");

        var residentKey = GetBool(options, "rk") == true;
        var wantsUV = GetBool(options, "uv") == true;
        var p = new ClientActionRequestParams(rp.ID, rp.Name, user.Name);
        var uvSatisfied = false;
        if (pinAuth != null)
        {
            var code = CheckToken(pinProtocol, pinAuth, clientDataHash, PermMakeCredential, rp.ID);
            if (code != CtapStatus.Success) return Status(code);
            uvSatisfied = true;
        }
        else if (wantsUV)
        {
            var (verified, code) = AttemptUserVerification(ClientAction.FIDOMakeCredential, p);
            if (!verified) return Status(code ?? CtapStatus.OperationDenied);
            uvSatisfied = true;
        }
        else if (client.SupportsPIN() && client.PINHash() != null)
            return Status(CtapStatus.PINRequired);

        if (excludeList.Count > 0 && client.GetAssertionSources(rp.ID, excludeList).Any(s => uvSatisfied || s.CredProtect != 3))
        {
            Logger.Printf($"MakeCredential: authenticator already registered with {rp.ID}");
            return Status(CtapStatus.CredentialExcluded);
        }

        var approval = RequestApproval(ct => client.ApproveAccountCreation(ct, rp, user));
        if (approval != CtapStatus.Success) return Status(approval);
        var flags = (byte)(FlagUP | (uvSatisfied ? FlagUV : 0));

        var source = client.NewCredentialSource(pubKeyCredParams, excludeList, rp, user);
        if (source == null) return Status(CtapStatus.UnsupportedAlgorithm);
        var extensionOutputs = new CborMap();
        client.UpdateCredential(() =>
        {
            source.Discoverable = residentKey;
            if (extensions?["hmac-secret"] is true)
            {
                source.CredRandom = CryptoUtil.RandomBytes(32);
                extensionOutputs["hmac-secret"] = true;
            }
            if (credProtect is { } level)
            {
                source.CredProtect = (int)level;
                extensionOutputs["credProtect"] = level;
            }
            if (credBlob != null)
            {
                var stored = credBlob.Length <= MaxCredBlobLength;
                if (stored) source.CredBlob = credBlob.Length == 0 ? null : credBlob;
                extensionOutputs["credBlob"] = stored;
            }
        });
        if (residentKey) ReplaceOlderDiscoverableCredentials(source);
        var extensionData = extensionOutputs.Count > 0 ? Cbor.Cbor.Encode(extensionOutputs) : null;
        var authData = MakeAuthData(rp.ID, source, AttestedCredentialData(source), flags, extensionData);
        var signature = source.PrivateKey.Sign(Bytes.Concat(authData, clientDataHash));
        CborMap attStmt;
        if (source.PrivateKey.ECDSA != null)
        {
            var cert = client.CreateAttestationCertificate(source.PrivateKey);
            attStmt = new CborMap { ["alg"] = (long)COSEAlgorithmID.ES256, ["sig"] = signature, ["x5c"] = new List<object> { cert } };
        }
        else
        {
            attStmt = new CborMap { ["alg"] = source.PrivateKey.Algorithm, ["sig"] = signature };
        }
        var response = new CborMap { [1] = "packed", [2] = authData, [3] = attStmt };
        return Ok(response);
    }

    CtapStatus RequestApproval(Func<CancellationToken, bool> ask)
    {
        var ct = _ct;
        _userPresenceNeeded = true;
        bool approved;
        try { approved = ask(ct); }
        finally { _userPresenceNeeded = false; }
        if (ct.IsCancellationRequested) return CtapStatus.KeepaliveCancel;
        return approved ? CtapStatus.Success : CtapStatus.OperationDenied;
    }

    void ReplaceOlderDiscoverableCredentials(CredentialSource newSource)
    {
        if (newSource.User == null || newSource.RelyingParty == null) return;
        foreach (var existing in client.GetAssertionSources(newSource.RelyingParty.ID, null))
        {
            if (ReferenceEquals(existing, newSource) || !existing.Discoverable || existing.User == null || Bytes.Equal(existing.ID, newSource.ID)) continue;
            if (Bytes.Equal(existing.User.ID, newSource.User.ID)) client.DeleteIdentity(existing.ID);
        }
    }

    CtapStatus? PinProbeResponse(byte[]? pinAuth)
    {
        if (pinAuth == null || pinAuth.Length != 0) return null;
        if (!client.SupportsPIN()) return CtapStatus.NoPINSet;
        return client.PINHash() == null ? CtapStatus.NoPINSet : CtapStatus.PINInvalid;
    }

    
    byte[] HandleGetInfo()
    {
        var canUv = client.SupportsUserVerification();
        var canToken = client.SupportsPIN() || canUv;
        var options = new CborMap { ["plat"] = false, ["rk"] = client.SupportsResidentKey(), ["up"] = true };
        if (client.SupportsPIN()) options["clientPin"] = client.PINHash() != null;
        if (canUv) options["uv"] = true;
        if (canToken)
        {
            options["pinUvAuthToken"] = true;
            options["credMgmt"] = true;
        }
        var response = new CborMap
        {
            [1] = new List<object> { "U2F_V2", "FIDO_2_0", "FIDO_2_1" },
            [2] = new List<object> { "credBlob", "credProtect", "hmac-secret" },
            [3] = Aaguid,
            [4] = options,
            [5] = 4096L,
            [6] = new List<object> { 2L, 1L },
            [7] = 20L,
            [8] = 128L,
            [9] = new List<object> { "usb" },
            [10] = new List<object>
            {
                new CborMap { ["alg"] = (long)COSEAlgorithmID.ES256, ["type"] = "public-key" },
                new CborMap { ["alg"] = (long)COSEAlgorithmID.Ed25519, ["type"] = "public-key" },
            },
            [13] = 4L,
            [15] = (long)MaxCredBlobLength,
        };
        return Ok(response);
    }

    static bool IsVisible(CredentialSource s, bool discoverableLookup, bool verified) => s.CredProtect switch
    {
        3 => verified,
        2 => !discoverableLookup || verified,
        _ => true,
    };

    byte[] HandleGetAssertion(byte[] data)
    {
        var args = Cbor.Cbor.Decode(data) as CborMap ?? throw new CborException("GetAssertion args not a map");
        var rpId = Get<string>(args, 1) ?? "";
        var clientDataHash = Get<byte[]>(args, 2);
        var allowList = MapList(Get<List<object?>>(args, 3), PublicKeyCredentialDescriptor.FromCbor);
        var extensions = Get<CborMap>(args, 4);
        var options = Get<CborMap>(args, 5);
        var pinAuth = Get<byte[]>(args, 6);
        var pinProtocol = GetInt(args, 7) ?? 0;
        Logger.Printf($"GET ASSERTION: rpId={rpId} allowList={allowList.Count}");
        if (rpId == "" || clientDataHash == null) return Status(CtapStatus.MissingParam);
        if (PinProbeResponse(pinAuth) is { } probe) return Status(probe);

        var uvSatisfied = false;
        if (pinAuth != null)
        {
            var code = CheckToken(pinProtocol, pinAuth, clientDataHash, PermGetAssertion, rpId);
            if (code != CtapStatus.Success) return Status(code);
            uvSatisfied = true;
        }

        var discoverable = allowList.Count == 0;
        var sources = client.GetAssertionSources(rpId, discoverable ? null : allowList);
        if (discoverable) sources = sources.Where(s => s.Discoverable).ToList();
        var verifiedOrWillBe = uvSatisfied || GetBool(options, "uv") == true;
        sources = sources.Where(s => IsVisible(s, discoverable, verifiedOrWillBe)).ToList();

        if (sources.Count == 0)
        {
            _approvedAssertionRetry = null;
            return Status(CtapStatus.NoCredentials);
        }

        CredentialSource? source;
        var multiCredentialChoice = sources.Count > 1;
        var approvalFingerprint = CreateAssertionApprovalFingerprint(rpId, clientDataHash, options, sources);
        Logger.Printf($"GET ASSERTION: matches={sources.Count} request={Convert.ToHexString(approvalFingerprint.AsSpan(0, 6))} channel=0x{_currentChannel:x8}");
        var hadRetryGrant = _approvedAssertionRetry != null;
        var approvalWasReused = TryConsumeApprovedAssertionRetry(approvalFingerprint, sources, out source, out var cachedUvSatisfied);
        if (hadRetryGrant && !approvalWasReused)
            Logger.Printf("GET ASSERTION: previous approval was not reused because the request context changed, expired, or its credential is no longer active.");
        if (approvalWasReused)
        {
            uvSatisfied |= cachedUvSatisfied;
            Logger.Printf($"GET ASSERTION: reused the recent approval for an identical retry (rpId={rpId}, channel=0x{_currentChannel:x8}).");
        }
        else if (multiCredentialChoice)
        {
            CtapStatus? userVerificationFailure = null;
            source = RequestCredentialSelection(ct => client.SelectAndApproveAccountLogin(ct, rpId, sources, selected =>
            {
                if (!uvSatisfied && GetBool(options, "uv") == true)
                {
                    var selectedParams = new ClientActionRequestParams(rpId,
                        selected.RelyingParty?.Name ?? "", selected.User?.Name ?? "");
                    var (verified, code) = AttemptUserVerification(ClientAction.FIDOGetAssertion, selectedParams);
                    if (!verified)
                    {
                        userVerificationFailure = code ?? CtapStatus.OperationDenied;
                        return false;
                    }
                    uvSatisfied = true;
                }
                return true;
            }));
            if (source == null)
                return Status(userVerificationFailure ?? (_ct.IsCancellationRequested ? CtapStatus.KeepaliveCancel : CtapStatus.OperationDenied));
        }
        else
        {
            var singleSource = sources[0];
            source = singleSource;
            if (!uvSatisfied && GetBool(options, "uv") == true)
            {
                var userParams = new ClientActionRequestParams(rpId, singleSource.RelyingParty?.Name ?? "", singleSource.User?.Name ?? "");
                var (verified, code) = AttemptUserVerification(ClientAction.FIDOGetAssertion, userParams);
                if (!verified) return Status(code ?? CtapStatus.OperationDenied);
                uvSatisfied = true;
            }

            var approval = RequestApproval(ct => client.ApproveAccountLogin(ct, singleSource));
            if (approval != CtapStatus.Success) return Status(approval);
        }

        if (source == null) return Status(CtapStatus.NoCredentials);

        byte flags = 0;
        if (GetBool(options, "up") != false) flags |= FlagUP;
        if (uvSatisfied) flags |= FlagUV;

        HmacSecretInput? hmacInput = null;
        if (extensions?["hmac-secret"] is CborMap hs)
        {
            var saltEnc = hs.Bytes(2); var saltAuth = hs.Bytes(3); var ka = ParseKeyAgreement(hs.Map(1));
            if (saltEnc != null && saltAuth != null && ka != null)
            {
                ka.SaltEnc = saltEnc; ka.SaltAuth = saltAuth; ka.Protocol = hs.Long(4) ?? 1;
                hmacInput = ka;
            }
        }
        var wantsCredBlob = extensions?["credBlob"] is true;
        var response = MakeAssertion(rpId, clientDataHash, source, flags, hmacInput, wantsCredBlob);
        if (response == null) return Status(CtapStatus.NoCredentials);

        if (multiCredentialChoice && !approvalWasReused)
        {
            _approvedAssertionRetry = new ApprovedAssertionRetry(
                approvalFingerprint,
                source.ID.ToArray(),
                uvSatisfied,
                DateTime.UtcNow + ApprovedAssertionRetryLifetime);
        }

        return Ok(response);
    }

    static byte[] CreateAssertionApprovalFingerprint(
        string rpId,
        byte[] clientDataHash,
        CborMap? options,
        IReadOnlyList<CredentialSource> sources)
    {
        using var stream = new MemoryStream();
        void Add(byte[] value)
        {
            Span<byte> length = stackalloc byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(length, value.Length);
            stream.Write(length);
            stream.Write(value);
        }

        Add(System.Text.Encoding.UTF8.GetBytes(rpId));
        Add(clientDataHash);
        Add([(byte)(GetBool(options, "up") == false ? 0 : 1), (byte)(GetBool(options, "uv") == true ? 1 : 0)]);

        foreach (var id in sources.Select(x => x.ID).OrderBy(id => Convert.ToHexString(id), StringComparer.Ordinal))
            Add(id);

        return SHA256.HashData(stream.ToArray());
    }

    bool TryConsumeApprovedAssertionRetry(
        byte[] fingerprint,
        IReadOnlyList<CredentialSource> sources,
        out CredentialSource? source,
        out bool uvSatisfied)
    {
        source = null;
        uvSatisfied = false;
        var cached = _approvedAssertionRetry;
        if (cached == null) return false;

        _approvedAssertionRetry = null;
        if (cached.ExpiresUtc < DateTime.UtcNow ||
            !CryptographicOperations.FixedTimeEquals(cached.Fingerprint, fingerprint))
            return false;

        source = sources.FirstOrDefault(candidate => Bytes.Equal(candidate.ID, cached.CredentialId));
        if (source == null) return false;
        uvSatisfied = cached.UvSatisfied;
        return true;
    }

    CredentialSource? RequestCredentialSelection(Func<CancellationToken, CredentialSource?> choose)
    {
        var ct = _ct;
        _userPresenceNeeded = true;
        try { return choose(ct); }
        finally { _userPresenceNeeded = false; }
    }

    CborMap? MakeAssertion(string rpId, byte[] clientDataHash, CredentialSource source, byte flags, HmacSecretInput? hmacInput, bool wantsCredBlob = false)
    {
        var extensionOutputs = new CborMap();
        if (hmacInput != null && ComputeHmacSecretOutput(source, hmacInput) is { } output) extensionOutputs["hmac-secret"] = output;
        if (wantsCredBlob) extensionOutputs["credBlob"] = source.CredBlob ?? [];
        byte[]? extensionData = extensionOutputs.Count > 0 ? Cbor.Cbor.Encode(extensionOutputs) : null;

        byte[] authData = [];
        byte[] signature = [];
        var used = client.UseCredentialIfActive(source, () =>
        {
            source.SignatureCounter++;
            authData = MakeAuthData(rpId, source, null, flags, extensionData);
            signature = source.PrivateKey.Sign(Bytes.Concat(authData, clientDataHash));
        });
        if (!used) return null;

        var response = new CborMap { [1] = source.CTAPDescriptor(), [2] = authData, [3] = signature };
        if (source.User != null) response[4] = source.User;
        return response;
    }

    byte[]? ComputeHmacSecretOutput(CredentialSource cred, HmacSecretInput input)
    {
        if (cred.CredRandom is not { Length: > 0 }) return null;
        var protocol = PinProtocol.For(input.Protocol);
        if (protocol == null) return null;
        var shared = DeriveSharedSecret(protocol, input.X, input.Y);
        if (shared == null) return null;
        if (!protocol.Verify(protocol.AuthKey(shared), input.SaltEnc, input.SaltAuth)) return null;
        var salts = protocol.Decrypt(shared, input.SaltEnc);
        if (salts == null || (salts.Length != 32 && salts.Length != 64)) return null;
        var out1 = HMACSHA256.HashData(cred.CredRandom, salts[..32]);
        if (salts.Length == 32) return protocol.Encrypt(shared, out1);
        return protocol.Encrypt(shared, Bytes.Concat(out1, HMACSHA256.HashData(cred.CredRandom, salts[32..])));
    }

    byte[] HandleGetNextAssertion()
    {
        if (!_sessions.TryGetValue(_currentChannel, out var sess) || sess.Remaining.Count == 0) return Status(CtapStatus.NotAllowed);
        var cred = sess.Remaining.Dequeue();
        if (sess.Remaining.Count == 0) _sessions.Remove(_currentChannel);
        var response = MakeAssertion(sess.RpId, sess.ClientDataHash, cred, sess.Flags, sess.HmacInput);
        return response == null ? Status(CtapStatus.NoCredentials) : Ok(response);
    }

    (bool, CtapStatus?) AttemptUserVerification(ClientAction action, ClientActionRequestParams p)
    {
        if (!client.SupportsUserVerification())
            return (false, client.SupportsPIN() && client.PINHash() != null ? CtapStatus.PINRequired : null);
        if (client.VerifyUser(action, p)) return (true, null);
        if (client.SupportsPIN()) return (false, client.PINHash() != null ? CtapStatus.PINRequired : CtapStatus.NoPINSet);
        return (false, CtapStatus.OperationDenied);
    }

    sealed record PinArgs(long Protocol, long SubCommand, HmacSecretInput? KeyAgreement, byte[]? PinAuth, byte[]? NewPinEnc, byte[]? PinHashEnc,
        long Permissions, string? RpId);

    byte[] HandleClientPIN(byte[] data)
    {
        var m = Cbor.Cbor.Decode(data) as CborMap ?? throw new CborException("ClientPIN args not a map");
        var args = new PinArgs(GetInt(m, 1) ?? 0, GetInt(m, 2) ?? 0, ParseKeyAgreement(Get<CborMap>(m, 3)),
            Get<byte[]>(m, 4), Get<byte[]>(m, 5), Get<byte[]>(m, 6), GetInt(m, 9) ?? 0, Get<string>(m, 10));
        Logger.Printf($"CLIENT_PIN: protocol={args.Protocol} sub={args.SubCommand}");
        if (args.SubCommand == 1 && client.SupportsPIN()) return Ok(new CborMap { [3] = (long)(byte)client.PINRetries() });
        if (args.SubCommand == 7) return client.SupportsUserVerification() ? Ok(new CborMap { [5] = 8L }) : Status(CtapStatus.InvalidSubcommand);
        var protocol = PinProtocol.For(args.Protocol);
        if (protocol == null) return Status(CtapStatus.InvalidParameter);
        if (args.SubCommand == 2) return HandleGetKeyAgreement();
        if (args.SubCommand == 6) return HandleGetTokenUsingUv(protocol, args);
        if (!client.SupportsPIN()) return Status(CtapStatus.InvalidCommand);
        return args.SubCommand switch
        {
            3 => HandleSetPIN(protocol, args),
            4 => HandleChangePIN(protocol, args),
            5 => HandleGetPINToken(protocol, args, withPermissions: false),
            9 => HandleGetPINToken(protocol, args, withPermissions: true),
            _ => Status(CtapStatus.InvalidSubcommand),
        };
    }

    byte[] HandleGetKeyAgreement()
    {
        var key = client.PINKeyAgreement();
        var cose = new CborMap { [1] = 2L, [3] = (long)COSEAlgorithmID.ECDH_HKDF_256, [-1] = 1L, [-2] = key.X, [-3] = key.Y };
        return Ok(new CborMap { [1] = cose });
    }

    byte[] HandleSetPIN(PinProtocol protocol, PinArgs a)
    {
        if (client.PINHash() != null) return Status(CtapStatus.PINAuthInvalid);
        if (a.KeyAgreement == null || a.PinAuth == null || a.NewPinEnc == null) return Status(CtapStatus.MissingParam);
        var shared = DeriveSharedSecret(protocol, a.KeyAgreement.X, a.KeyAgreement.Y);
        if (shared == null) return Status(CtapStatus.InvalidParameter);
        if (!protocol.Verify(protocol.AuthKey(shared), a.NewPinEnc, a.PinAuth)) return Status(CtapStatus.PINAuthInvalid);
        var pin = DecryptPIN(protocol, shared, a.NewPinEnc);
        if (pin == null || pin.Length < 4) return Status(CtapStatus.PINPolicyViolation);
        client.SetPINHash(SHA256.HashData(pin)[..16]);
        client.SetPINRetries(PinMaxRetries);
        _pinBootFailures = 0;
        client.RotatePINToken();
        ClearToken();
        return Status(CtapStatus.Success);
    }

    bool PinBootBlocked => _pinBootFailures >= PinMaxBootFailures;

    byte[] PinFailureResponse()
    {
        client.RotatePINKeyAgreement();
        _pinBootFailures++;
        if (client.PINRetries() <= 0) return Status(CtapStatus.PINBlocked);
        return Status(PinBootBlocked ? CtapStatus.PINAuthBlocked : CtapStatus.PINInvalid);
    }

    byte[] HandleChangePIN(PinProtocol protocol, PinArgs a)
    {
        if (client.PINHash() == null) return Status(CtapStatus.NoPINSet);
        if (a.KeyAgreement == null || a.PinAuth == null || a.NewPinEnc == null || a.PinHashEnc == null) return Status(CtapStatus.MissingParam);
        if (client.PINRetries() <= 0) return Status(CtapStatus.PINBlocked);
        if (PinBootBlocked) return Status(CtapStatus.PINAuthBlocked);
        var shared = DeriveSharedSecret(protocol, a.KeyAgreement.X, a.KeyAgreement.Y);
        if (shared == null) return Status(CtapStatus.InvalidParameter);
        if (!protocol.Verify(protocol.AuthKey(shared), Bytes.Concat(a.NewPinEnc, a.PinHashEnc), a.PinAuth))
            return Status(CtapStatus.PINAuthInvalid);
        client.SetPINRetries(client.PINRetries() - 1);
        var hash = protocol.Decrypt(shared, a.PinHashEnc);
        if (hash == null || !CryptographicOperations.FixedTimeEquals(client.PINHash()!, hash)) return PinFailureResponse();
        client.SetPINRetries(PinMaxRetries);
        _pinBootFailures = 0;
        var newPin = DecryptPIN(protocol, shared, a.NewPinEnc);
        if (newPin == null || newPin.Length < 4) return Status(CtapStatus.PINPolicyViolation);
        client.SetPINHash(SHA256.HashData(newPin)[..16]);
        client.RotatePINToken();
        ClearToken();
        return Status(CtapStatus.Success);
    }

    static CtapStatus? ValidatePermissions(PinArgs a)
    {
        if (a.Permissions == 0) return CtapStatus.InvalidParameter;
        if ((a.Permissions & ~(long)SupportedPermissions) != 0) return CtapStatus.UnauthorizedPermission;
        var needsRp = (a.Permissions & (PermMakeCredential | PermGetAssertion)) != 0;
        if (needsRp && string.IsNullOrEmpty(a.RpId)) return CtapStatus.MissingParam;
        return null;
    }

    byte[] HandleGetPINToken(PinProtocol protocol, PinArgs a, bool withPermissions)
    {
        if (client.PINHash() == null) return Status(CtapStatus.NoPINSet);
        if (a.PinHashEnc == null || a.KeyAgreement == null) return Status(CtapStatus.MissingParam);
        if (withPermissions && ValidatePermissions(a) is { } invalid) return Status(invalid);
        if (client.PINRetries() <= 0) return Status(CtapStatus.PINBlocked);
        if (PinBootBlocked) return Status(CtapStatus.PINAuthBlocked);
        var shared = DeriveSharedSecret(protocol, a.KeyAgreement.X, a.KeyAgreement.Y);
        if (shared == null) return Status(CtapStatus.InvalidParameter);
        client.SetPINRetries(client.PINRetries() - 1);
        var hash = protocol.Decrypt(shared, a.PinHashEnc);
        if (hash == null || !CryptographicOperations.FixedTimeEquals(hash, client.PINHash()!)) return PinFailureResponse();
        client.SetPINRetries(PinMaxRetries);
        _pinBootFailures = 0;
        var permissions = withPermissions ? (byte)a.Permissions : (byte)(PermMakeCredential | PermGetAssertion);
        var rpId = withPermissions && !string.IsNullOrEmpty(a.RpId) ? a.RpId : null;
        return Ok(new CborMap { [2] = IssueToken(protocol, shared, permissions, rpId) });
    }

    byte[] HandleGetTokenUsingUv(PinProtocol protocol, PinArgs a)
    {
        if (!client.SupportsUserVerification()) return Status(CtapStatus.InvalidParameter);
        if (a.KeyAgreement == null) return Status(CtapStatus.MissingParam);
        if (ValidatePermissions(a) is { } invalid) return Status(invalid);
        var shared = DeriveSharedSecret(protocol, a.KeyAgreement.X, a.KeyAgreement.Y);
        if (shared == null) return Status(CtapStatus.InvalidParameter);

        if ((a.Permissions & PermCredentialManagement) != 0)
        {
            var approval = RequestApproval(ct => client.ApproveManagement(ct,
                "A program wants to list, rename and remove the passkeys on this security key."));
            if (approval != CtapStatus.Success) return Status(approval);
        }
        else if (!client.VerifyUser(ClientAction.ManageAuthenticator, new ClientActionRequestParams(a.RpId ?? "")))
            return Status(CtapStatus.OperationDenied);

        var rpId = string.IsNullOrEmpty(a.RpId) ? null : a.RpId;
        return Ok(new CborMap { [2] = IssueToken(protocol, shared, (byte)a.Permissions, rpId) });
    }

    byte[] HandleReset()
    {
        var approval = RequestApproval(ct => client.ApproveManagement(ct,
            "Reset this security key. The PIN is cleared and ALL passkeys are moved to the Recycle Bin (you can restore them from the app)."));
        if (approval != CtapStatus.Success) return Status(approval);
        client.ResetAuthenticator();
        client.RotatePINToken();
        client.RotatePINKeyAgreement();
        ClearToken();
        _pinBootFailures = 0;
        return Status(CtapStatus.Success);
    }

    void ClearCredentialManagementState()
    {
        _cmRps = null; _cmRpIndex = 0;
        _cmCredentials = null; _cmCredIndex = 0;
    }

    static byte[] RpIdHash(string rpId) => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(rpId));

    CborMap RpResponse(int index, bool withTotal)
    {
        var (rp, hash) = _cmRps![index];
        var response = new CborMap { [3] = rp, [4] = hash };
        if (withTotal) response[5] = (long)_cmRps.Count;
        return response;
    }

    CborMap CredentialResponse(int index, bool withTotal)
    {
        var c = _cmCredentials![index];
        var response = new CborMap
        {
            [6] = c.User ?? new PublicKeyCredentialUserEntity(),
            [7] = c.CTAPDescriptor(),
            [8] = Cbor.Cbor.Decode(Cose.Cose.MarshalPublicKey(c.PrivateKey.Public())),
        };
        if (withTotal) response[9] = (long)_cmCredentials.Count;
        if (c.CredProtect is >= 1 and <= 3) response[10] = (long)c.CredProtect;
        return response;
    }

    CredentialSource? FindActiveCredential(CborMap? descriptor)
    {
        var id = descriptor?.Bytes("id");
        if (id == null) return null;
        return client.ListActiveCredentials().FirstOrDefault(c => Bytes.Equal(c.ID, id));
    }

    byte[] HandleCredentialManagement(byte[] data)
    {
        var m = Cbor.Cbor.Decode(data) as CborMap ?? throw new CborException("CredentialManagement args not a map");
        var sub = GetInt(m, 1);
        var subParams = Get<CborMap>(m, 2);
        var pinProtocol = GetInt(m, 3) ?? 0;
        var pinAuth = Get<byte[]>(m, 4);
        if (sub == null) return Status(CtapStatus.MissingParam);
        Logger.Printf($"CREDENTIAL_MANAGEMENT: sub={sub}");

        if (sub is 1 or 2 or 4 or 6 or 7)
        {
            if (pinAuth == null) return Status(CtapStatus.PINRequired);
            var message = subParams == null ? new[] { (byte)sub } : Bytes.Concat([(byte)sub], Cbor.Cbor.Encode(subParams));
            var code = CheckToken(pinProtocol, pinAuth, message, PermCredentialManagement, null);
            if (code != CtapStatus.Success) return Status(code);
        }

        switch (sub)
        {
            case 1:
            {
                if (_tokenRpId != null) return Status(CtapStatus.PINAuthInvalid);
                var count = client.ListActiveCredentials().Count;
                return Ok(new CborMap { [1] = (long)count, [2] = (long)Math.Max(0, MaxStoredCredentialsReported - count) });
            }
            case 2:
            {
                if (_tokenRpId != null) return Status(CtapStatus.PINAuthInvalid);
                _cmRps = client.ListActiveCredentials()
                    .Where(c => c.RelyingParty != null)
                    .GroupBy(c => c.RelyingParty!.ID, StringComparer.Ordinal)
                    .Select(g => (Rp: g.First().RelyingParty!, Hash: RpIdHash(g.Key)))
                    .ToList();
                _cmRpIndex = 0;
                if (_cmRps.Count == 0) { _cmRps = null; return Status(CtapStatus.NoCredentials); }
                return Ok(RpResponse(0, true));
            }
            case 3:
            {
                if (_cmRps == null || ++_cmRpIndex >= _cmRps.Count) { ClearCredentialManagementState(); return Status(CtapStatus.NotAllowed); }
                return Ok(RpResponse(_cmRpIndex, false));
            }
            case 4:
            {
                var rpHash = subParams?.Bytes(1);
                if (rpHash == null) return Status(CtapStatus.MissingParam);
                if (_tokenRpId != null && !CryptographicOperations.FixedTimeEquals(RpIdHash(_tokenRpId), rpHash)) return Status(CtapStatus.PINAuthInvalid);
                _cmCredentials = client.ListActiveCredentials()
                    .Where(c => c.RelyingParty != null && CryptographicOperations.FixedTimeEquals(RpIdHash(c.RelyingParty.ID), rpHash))
                    .ToList();
                _cmCredIndex = 0;
                if (_cmCredentials.Count == 0) { _cmCredentials = null; return Status(CtapStatus.NoCredentials); }
                return Ok(CredentialResponse(0, true));
            }
            case 5:
            {
                if (_cmCredentials == null || ++_cmCredIndex >= _cmCredentials.Count) { ClearCredentialManagementState(); return Status(CtapStatus.NotAllowed); }
                return Ok(CredentialResponse(_cmCredIndex, false));
            }
            case 6:
            {
                var cred = FindActiveCredential(subParams?.Map(2));
                if (cred == null) return Status(subParams?.Map(2) == null ? CtapStatus.MissingParam : CtapStatus.NoCredentials);
                if (_tokenRpId != null && cred.RelyingParty?.ID != _tokenRpId) return Status(CtapStatus.PINAuthInvalid);
                return Status(client.RemoveCredential(cred.ID) ? CtapStatus.Success : CtapStatus.NoCredentials);
            }
            case 7:
            {
                var userMap = subParams?.Map(3);
                if (subParams?.Map(2) == null || userMap == null) return Status(CtapStatus.MissingParam);
                var cred = FindActiveCredential(subParams.Map(2));
                if (cred == null) return Status(CtapStatus.NoCredentials);
                if (_tokenRpId != null && cred.RelyingParty?.ID != _tokenRpId) return Status(CtapStatus.PINAuthInvalid);
                var newUser = PublicKeyCredentialUserEntity.FromCbor(userMap);
                if (cred.User == null || !Bytes.Equal(cred.User.ID, newUser.ID)) return Status(CtapStatus.InvalidParameter);
                client.UpdateCredential(() => { cred.User.Name = newUser.Name; cred.User.DisplayName = newUser.DisplayName; });
                return Status(CtapStatus.Success);
            }
            default:
                return Status(CtapStatus.InvalidSubcommand);
        }
    }
}
