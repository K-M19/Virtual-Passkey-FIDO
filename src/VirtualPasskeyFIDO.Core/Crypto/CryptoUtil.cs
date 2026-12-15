using System.Security.Cryptography;
using VirtualPasskeyFIDO.Cbor;

namespace VirtualPasskeyFIDO.Crypto;

public static class CryptoUtil
{
    public static byte[] RandomBytes(int length) => RandomNumberGenerator.GetBytes(length);
    public static byte[] GenerateSymmetricKey() => RandomBytes(32);
    public static ECDsa GenerateECDSAKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public static byte[] HashSHA256(byte[] data) => SHA256.HashData(data);

    public static byte[] EncodePublicKey(ECDsa key)
    {
        var p = key.ExportParameters(false);
        return Util.Bytes.Concat([0x04], Pad32(p.Q.X!), Pad32(p.Q.Y!));
    }

    public static byte[] Pad32(byte[] v)
    {
        if (v.Length == 32) return v;
        if (v.Length > 32) return v[^32..];
        var r = new byte[32];
        Buffer.BlockCopy(v, 0, r, 32 - v.Length, v.Length);
        return r;
    }

    public static byte[] TrimLeadingZeros(byte[] v)
    {
        var i = 0;
        while (i < v.Length - 1 && v[i] == 0) i++;
        if (v.Length == 1 && v[0] == 0) return [];
        return i == 0 ? v : v[i..];
    }

    public static (byte[] Data, byte[] Nonce) Encrypt(byte[] key, byte[] data)
    {
        var nonce = RandomBytes(12);
        var cipher = new byte[data.Length];
        var tag = new byte[16];
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, data, cipher, tag);
        return (Util.Bytes.Concat(cipher, tag), nonce);
    }

    public static byte[] Decrypt(byte[] key, byte[] data, byte[] nonce)
    {
        if (data.Length < 16) throw new CryptographicException("Could not decrypt data: ciphertext too short");
        var plain = new byte[data.Length - 16];
        using var gcm = new AesGcm(key, 16);
        gcm.Decrypt(nonce, data.AsSpan(0, data.Length - 16), data.AsSpan(data.Length - 16), plain);
        return plain;
    }

    public static byte[] SignECDSA(ECDsa key, byte[] data) =>
        key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    public static bool VerifyECDSA(ECDsa key, byte[] data, byte[] signature)
    {
        try { return key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence); }
        catch (CryptographicException) { return false; }
    }

    public static byte[] SignRSA(RSA key, byte[] data) => key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    public static bool VerifyRSA(RSA key, byte[] data, byte[] sig) => key.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public static byte[] EncryptAESCBC(byte[] key, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCbc(data, new byte[16], PaddingMode.None);
    }

    public static byte[]? DecryptAESCBC(byte[] key, byte[] data)
    {
        if (data.Length == 0 || data.Length % 16 != 0) return null;
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.DecryptCbc(data, new byte[16], PaddingMode.None);
    }
}

public sealed class EncryptedBox : ICborEncodable
{
    public byte[] Data { get; init; } = [];
    public byte[] IV { get; init; } = [];
    public object ToCbor() => new CborMap { [1] = Data, [2] = IV };
    public static EncryptedBox FromCbor(CborMap m) => new() { Data = m.Bytes(1) ?? [], IV = m.Bytes(2) ?? [] };

    public static EncryptedBox Seal(byte[] key, byte[] data) { var (d, iv) = CryptoUtil.Encrypt(key, data); return new() { Data = d, IV = iv }; }
    public byte[] Open(byte[] key) => CryptoUtil.Decrypt(key, Data, IV);
}

public sealed class ECDHKey : IDisposable
{
    readonly ECDiffieHellman _key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    public byte[] X { get; }
    public byte[] Y { get; }

    public ECDHKey()
    {
        var p = _key.ExportParameters(false);
        X = CryptoUtil.Pad32(p.Q.X!);
        Y = CryptoUtil.Pad32(p.Q.Y!);
    }

    public byte[] PublicKeyBytes() => Util.Bytes.Concat([0x04], X, Y);

    public byte[]? SharedSecret(byte[]? remoteX, byte[]? remoteY)
    {
        if (remoteX == null || remoteY == null || remoteX.Length == 0 || remoteY.Length == 0 || remoteX.Length > 32 || remoteY.Length > 32)
            return null;
        try
        {
            using var peer = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = CryptoUtil.Pad32(remoteX), Y = CryptoUtil.Pad32(remoteY) },
            });
            return _key.DeriveRawSecretAgreement(peer.PublicKey);
        }
        catch (CryptographicException) { return null; }
    }

    public void Dispose() => _key.Dispose();
}
