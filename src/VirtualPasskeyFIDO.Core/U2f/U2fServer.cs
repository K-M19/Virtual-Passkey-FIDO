using System.Security.Cryptography;
using VirtualPasskeyFIDO.Cbor;
using VirtualPasskeyFIDO.Cose;
using VirtualPasskeyFIDO.Crypto;
using VirtualPasskeyFIDO.CtapHid;
using VirtualPasskeyFIDO.Util;
using VirtualPasskeyFIDO.WebAuthn;

namespace VirtualPasskeyFIDO.U2f;

public interface IU2fClient
{
    byte[] SealingEncryptionKey();
    ECDsa NewPrivateKey();
    uint NewAuthenticationCounterId();
    byte[] CreateAttestationCertificate(SupportedCOSEPrivateKey privateKey);
    bool ApproveU2FRegistration(KeyHandle keyHandle);
    bool ApproveU2FAuthentication(KeyHandle keyHandle);
}

public sealed class U2fServer(IU2fClient client) : ICtapHidClient
{
    static readonly Logger Logger = new("[U2F] ", LogLevel.Debug);
    const byte CmdRegister = 0x01, CmdAuthenticate = 0x02, CmdVersion = 0x03;
    const ushort SwNoError = 0x9000, SwConditionsNotSatisfied = 0x6985, SwWrongData = 0x6A80, SwWrongLength = 0x6700, SwInsNotSupported = 0x6D00;
    const byte AuthCheckOnly = 0x07, AuthEnforceUserPresenceAndSign = 0x03, AuthSign = 0x08;

    static (byte Cla, byte Ins, byte P1, byte P2, byte[] Request) Decode(byte[] message)
    {
        var r = new ByteReader(message);
        var header = (r.U8(), r.U8(), r.U8(), r.U8());
        if (r.Remaining == 0) return (header.Item1, header.Item2, header.Item3, header.Item4, []);
        if (r.U8() != 0) throw new InvalidDataException("Invalid U2F Payload length");
        var length = r.U16BE();
        if (r.Remaining == 0) return (header.Item1, header.Item2, header.Item3, header.Item4, []);
        return (header.Item1, header.Item2, header.Item3, header.Item4, r.Take(length));
    }

    public byte[] HandleMessage(byte[] message)
    {
        var (_, ins, p1, _, request) = Decode(message);
        Logger.Printf($"MESSAGE: INS=0x{ins:x} P1={p1} RequestLen={request.Length}");
        return ins switch
        {
            CmdVersion => Bytes.Concat("U2F_V2"u8.ToArray(), Bytes.BE16(SwNoError)),
            CmdRegister => HandleRegister(request),
            CmdAuthenticate => HandleAuthenticate(p1, request),
            _ => Bytes.BE16(SwInsNotSupported),
        };
    }

    byte[] SealKeyHandle(KeyHandle kh) => Cbor.Cbor.Encode(EncryptedBox.Seal(client.SealingEncryptionKey(), Cbor.Cbor.Encode(kh)));

    KeyHandle? OpenKeyHandle(byte[] boxBytes)
    {
        try
        {
            var box = EncryptedBox.FromCbor(Cbor.Cbor.DecodeMap(boxBytes));
            return KeyHandle.FromCbor(Cbor.Cbor.DecodeMap(box.Open(client.SealingEncryptionKey())));
        }
        catch (Exception e) when (e is CborException or CryptographicException or ArgumentException) { return null; }
    }

    byte[] HandleRegister(byte[] request)
    {
        if (request.Length != 64) return Bytes.BE16(SwWrongLength);
        var challenge = request[..32];
        var application = request[32..];
        var privateKey = client.NewPrivateKey();
        var encodedPublicKey = CryptoUtil.EncodePublicKey(privateKey);
        var unsealed = new KeyHandle { PrivateKey = privateKey.ExportECPrivateKey(), ApplicationID = application };
        var keyHandle = SealKeyHandle(unsealed);
        if (!client.ApproveU2FRegistration(unsealed)) return Bytes.BE16(SwConditionsNotSatisfied);
        var coseKey = new SupportedCOSEPrivateKey { ECDSA = privateKey };
        var cert = client.CreateAttestationCertificate(coseKey);
        var signature = coseKey.Sign(Bytes.Concat([0], application, challenge, keyHandle, encodedPublicKey));
        return Bytes.Concat([0x05], encodedPublicKey, [(byte)keyHandle.Length], keyHandle, cert, signature, Bytes.BE16(SwNoError));
    }

    byte[] HandleAuthenticate(byte control, byte[] request)
    {
        var r = new ByteReader(request);
        byte[] challenge, application, encrypted;
        try { challenge = r.Take(32); application = r.Take(32); encrypted = r.Take(r.U8()); }
        catch (EOFException) { return Bytes.BE16(SwWrongLength); }
        var keyHandle = OpenKeyHandle(encrypted);
        if (keyHandle == null || keyHandle.PrivateKey.Length == 0 || !Bytes.Equal(keyHandle.ApplicationID, application))
        {
            Logger.Printf("U2F AUTHENTICATE: Invalid key handle given");
            return Bytes.BE16(SwWrongData);
        }
        var ec = ECDsa.Create();
        ec.ImportECPrivateKey(keyHandle.PrivateKey, out _);
        var coseKey = new SupportedCOSEPrivateKey { ECDSA = ec };

        if (control == AuthCheckOnly) return Bytes.BE16(SwConditionsNotSatisfied);
        if (control is AuthEnforceUserPresenceAndSign or AuthSign)
        {
            if (control == AuthEnforceUserPresenceAndSign && !client.ApproveU2FAuthentication(keyHandle))
                return Bytes.BE16(SwConditionsNotSatisfied);
            var counter = client.NewAuthenticationCounterId();
            var signature = coseKey.Sign(Bytes.Concat(application, [1], Bytes.BE32(counter), challenge));
            return Bytes.Concat([1], Bytes.BE32(counter), signature, Bytes.BE16(SwNoError));
        }
        return Bytes.BE16(SwWrongLength);
    }
}
