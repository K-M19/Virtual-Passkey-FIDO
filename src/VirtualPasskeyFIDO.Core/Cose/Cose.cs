using System.Security.Cryptography;
using VirtualPasskeyFIDO.Cbor;
using VirtualPasskeyFIDO.Crypto;

namespace VirtualPasskeyFIDO.Cose;

public enum COSEAlgorithmID : int { ES256 = -7, ECDH_HKDF_256 = -25, ES512 = -36, Ed25519 = -8, PS256 = -37 }

static class CoseConst
{
    public const int CurveP256 = 1, CurveEd25519 = 6;
    public const int KeyTypeOKP = 1, KeyTypeEC2 = 2, KeyTypeRSA = 3;
}

public sealed class SupportedCOSEPrivateKey
{
    public ECDsa? ECDSA { get; init; }
    public RSA? RSA { get; init; }
   
    public byte[]? Ed25519Seed { get; init; }

    public long Algorithm => Ed25519Seed != null ? (long)COSEAlgorithmID.Ed25519 : RSA != null ? (long)COSEAlgorithmID.PS256 : (long)COSEAlgorithmID.ES256;

    public SupportedCOSEPublicKey Public()
    {
        if (Ed25519Seed != null) return new() { Ed25519 = Crypto.Ed25519.PublicKey(Ed25519Seed) };
        if (ECDSA != null) { var k = ECDsa.Create(ECDSA.ExportParameters(false)); return new() { ECDSA = k }; }
        if (RSA != null) { var k = System.Security.Cryptography.RSA.Create(RSA.ExportParameters(false)); return new() { RSA = k }; }
        throw new InvalidOperationException("No key provided in private key struct!");
    }

    public byte[] Sign(byte[] data)
    {
        if (Ed25519Seed != null) return Crypto.Ed25519.Sign(Ed25519Seed, data);
        if (ECDSA != null) return CryptoUtil.SignECDSA(ECDSA, data);
        if (RSA != null) return CryptoUtil.SignRSA(RSA, data);
        throw new InvalidOperationException("No supported private key data!");
    }

    public bool Equal(SupportedCOSEPrivateKey other) =>
        Util.Bytes.Equal(Cose.MarshalPrivateKey(this), Cose.MarshalPrivateKey(other));
}

public sealed class SupportedCOSEPublicKey
{
    public ECDsa? ECDSA { get; init; }
    public RSA? RSA { get; init; }

    public byte[]? Ed25519 { get; init; }

    public bool Verify(byte[] data, byte[] signature)
    {
        if (Ed25519 != null) return Crypto.Ed25519.Verify(Ed25519, data, signature);
        if (ECDSA != null) return CryptoUtil.VerifyECDSA(ECDSA, data, signature);
        if (RSA != null) return CryptoUtil.VerifyRSA(RSA, data, signature);
        throw new InvalidOperationException("No supported public key data!");
    }
}

public static class Cose
{
    static byte[] EncodeEcdsa(ECDsa key, bool includePrivate)
    {
        var p = key.ExportParameters(includePrivate);
        var m = new CborMap
        {
            [1] = (long)CoseConst.KeyTypeEC2, [3] = (long)COSEAlgorithmID.ES256, [-1] = (long)CoseConst.CurveP256,
            [-2] = CryptoUtil.TrimLeadingZeros(p.Q.X!), [-3] = CryptoUtil.TrimLeadingZeros(p.Q.Y!),
        };
        if (includePrivate) m[-4] = CryptoUtil.TrimLeadingZeros(p.D!);
        return Cbor.Cbor.Encode(m);
    }

    static ECDsa DecodeEcdsa(CborMap m, bool includePrivate)
    {
        if (m.Long(-1) != CoseConst.CurveP256) throw new CryptographicException("Curve is not P256");
        var p = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = CryptoUtil.Pad32(m.Bytes(-2) ?? []), Y = CryptoUtil.Pad32(m.Bytes(-3) ?? []) },
        };
        if (includePrivate) p.D = CryptoUtil.Pad32(m.Bytes(-4) ?? []);
        var key = ECDsa.Create();
        key.ImportParameters(p);
        return key;
    }

    static byte[] EncodeEd25519(byte[] publicKey, byte[]? seed)
    {
        var m = new CborMap
        {
            [1] = (long)CoseConst.KeyTypeOKP, [3] = (long)COSEAlgorithmID.Ed25519, [-1] = (long)CoseConst.CurveEd25519, [-2] = publicKey,
        };
        if (seed != null) m[-4] = seed;
        return Cbor.Cbor.Encode(m);
    }

    static byte[] DecodeEd25519Public(CborMap m)
    {
        if (m.Long(-1) != CoseConst.CurveEd25519) throw new CryptographicException("Curve is not Ed25519");
        var x = m.Bytes(-2) ?? [];
        if (x.Length != Crypto.Ed25519.PublicKeyLength) throw new CryptographicException("Ed25519 public key must be 32 bytes");
        return x;
    }

    static byte[] DecodeEd25519Seed(CborMap m)
    {
        DecodeEd25519Public(m);
        var d = m.Bytes(-4) ?? [];
        if (d.Length != Crypto.Ed25519.SeedLength) throw new CryptographicException("Ed25519 seed must be 32 bytes");
        return d;
    }

    static byte[] EncodeRsa(RSA key, bool includePrivate)
    {
        var p = key.ExportParameters(includePrivate);
        var m = new CborMap
        {
            [1] = (long)CoseConst.KeyTypeRSA, [3] = (long)COSEAlgorithmID.PS256,
            [-1] = CryptoUtil.TrimLeadingZeros(p.Modulus!),
            [-2] = includePrivate ? Util.Bytes.Pad(new byte[4 - p.Exponent!.Length].Concat(p.Exponent).ToArray(), 4) : Util.Bytes.Pad(new byte[8 - p.Exponent!.Length].Concat(p.Exponent).ToArray(), 8),
        };
        if (includePrivate)
        {
            m[-3] = CryptoUtil.TrimLeadingZeros(p.D!); m[-4] = CryptoUtil.TrimLeadingZeros(p.P!); m[-5] = CryptoUtil.TrimLeadingZeros(p.Q!);
            m[-6] = CryptoUtil.TrimLeadingZeros(p.DP!); m[-7] = CryptoUtil.TrimLeadingZeros(p.DQ!); m[-8] = CryptoUtil.TrimLeadingZeros(p.InverseQ!);
        }
        return Cbor.Cbor.Encode(m);
    }

    static RSA DecodeRsa(CborMap m, bool includePrivate)
    {
        var n = m.Bytes(-1) ?? [];
        var e = CryptoUtil.TrimLeadingZeros(m.Bytes(-2) ?? [0, 1, 0, 1]);
        var p = new RSAParameters { Modulus = CryptoUtil.TrimLeadingZeros(n), Exponent = e };
        if (includePrivate)
        {
            var half = (p.Modulus.Length + 1) / 2;
            byte[] Fix(byte[]? v, int len) { var t = CryptoUtil.TrimLeadingZeros(v ?? []); var r = new byte[len]; Buffer.BlockCopy(t, 0, r, len - t.Length, t.Length); return r; }
            p.D = Fix(m.Bytes(-3), p.Modulus.Length); p.P = Fix(m.Bytes(-4), half); p.Q = Fix(m.Bytes(-5), half);
            p.DP = Fix(m.Bytes(-6), half); p.DQ = Fix(m.Bytes(-7), half); p.InverseQ = Fix(m.Bytes(-8), half);
        }
        var key = RSA.Create();
        key.ImportParameters(p);
        return key;
    }

    public static byte[] MarshalPublicKey(SupportedCOSEPublicKey key)
    {
        if (key.Ed25519 != null) return EncodeEd25519(key.Ed25519, null);
        if (key.ECDSA != null) return EncodeEcdsa(key.ECDSA, false);
        if (key.RSA != null) return EncodeRsa(key.RSA, false);
        throw new InvalidOperationException("No key provided in public key struct!");
    }

    public static byte[] MarshalPrivateKey(SupportedCOSEPrivateKey key)
    {
        if (key.Ed25519Seed != null) return EncodeEd25519(Crypto.Ed25519.PublicKey(key.Ed25519Seed), key.Ed25519Seed);
        if (key.ECDSA != null) return EncodeEcdsa(key.ECDSA, true);
        if (key.RSA != null) return EncodeRsa(key.RSA, true);
        throw new InvalidOperationException("No key provided in private key struct!");
    }

    static CborMap Header(byte[] bytes) =>
        (Cbor.Cbor.Decode(bytes) as CborMap) ?? throw new CryptographicException("Could not decode CBOR for COSE key");

    public static SupportedCOSEPublicKey UnmarshalPublicKey(byte[] bytes)
    {
        var m = Header(bytes);
        return m.Long(3) switch
        {
            (long)COSEAlgorithmID.ES256 => new() { ECDSA = DecodeEcdsa(m, false) },
            (long)COSEAlgorithmID.PS256 => new() { RSA = DecodeRsa(m, false) },
            (long)COSEAlgorithmID.Ed25519 => new() { Ed25519 = DecodeEd25519Public(m) },
            var alg => throw new CryptographicException($"Unsupported COSE public key algorithm: {alg}"),
        };
    }

    public static SupportedCOSEPrivateKey UnmarshalPrivateKey(byte[] bytes)
    {
        var m = Header(bytes);
        return m.Long(3) switch
        {
            (long)COSEAlgorithmID.ES256 => new() { ECDSA = DecodeEcdsa(m, true) },
            (long)COSEAlgorithmID.PS256 => new() { RSA = DecodeRsa(m, true) },
            (long)COSEAlgorithmID.Ed25519 => new() { Ed25519Seed = DecodeEd25519Seed(m) },
            var alg => throw new CryptographicException($"Unsupported COSE private key algorithm: {alg}"),
        };
    }
}
