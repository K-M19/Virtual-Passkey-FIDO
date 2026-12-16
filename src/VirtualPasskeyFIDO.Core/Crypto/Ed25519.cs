using System.Numerics;
using System.Security.Cryptography;

namespace VirtualPasskeyFIDO.Crypto;

public static class Ed25519
{
    static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    static readonly BigInteger Q = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    static readonly BigInteger D = Mod(-121665 * Inv(121666));
    static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    static readonly (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) G = MakeBase();

    public const int SeedLength = 32, PublicKeyLength = 32, SignatureLength = 64;

    static BigInteger Mod(BigInteger v) { var r = v % P; return r.Sign < 0 ? r + P : r; }
    static BigInteger Inv(BigInteger v) => BigInteger.ModPow(Mod(v), P - 2, P);
    static BigInteger FromLe(ReadOnlySpan<byte> b) => new(b, isUnsigned: true, isBigEndian: false);

    static byte[] ToLe32(BigInteger v)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: false);
        var r = new byte[32];
        Buffer.BlockCopy(raw, 0, r, 0, Math.Min(raw.Length, 32));
        return r;
    }

    static BigInteger? RecoverX(BigInteger y, int sign)
    {
        if (y >= P) return null;
        var x2 = Mod((y * y - 1) * Inv(D * y * y + 1));
        if (x2.IsZero) return sign != 0 ? null : BigInteger.Zero;
        var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (!Mod(x * x - x2).IsZero) x = Mod(x * SqrtM1);
        if (!Mod(x * x - x2).IsZero) return null;
        if ((int)(x & 1) != sign) x = P - x;
        return x;
    }

    static (BigInteger, BigInteger, BigInteger, BigInteger) MakeBase()
    {
        var gy = Mod(4 * Inv(5));
        var gx = RecoverX(gy, 0)!.Value;
        return (gx, gy, 1, Mod(gx * gy));
    }

    static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) Add(
        (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p, (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) q)
    {
        var a = Mod((p.Y - p.X) * (q.Y - q.X));
        var b = Mod((p.Y + p.X) * (q.Y + q.X));
        var c = Mod(p.T * 2 * D * q.T);
        var d = Mod(p.Z * 2 * q.Z);
        var e = b - a; var f = d - c; var g = d + c; var h = b + a;
        return (Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) Mul(BigInteger s, (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p)
    {
        var r = (X: BigInteger.Zero, Y: BigInteger.One, Z: BigInteger.One, T: BigInteger.Zero);
        while (s > 0)
        {
            if (!(s & 1).IsZero) r = Add(r, p);
            p = Add(p, p);
            s >>= 1;
        }
        return r;
    }

    static byte[] Compress((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) p)
    {
        var zinv = Inv(p.Z);
        var x = Mod(p.X * zinv);
        var y = Mod(p.Y * zinv);
        var r = ToLe32(y);
        if (!(x & 1).IsZero) r[31] |= 0x80;
        return r;
    }

    static (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T)? Decompress(ReadOnlySpan<byte> s)
    {
        if (s.Length != 32) return null;
        var y = FromLe(s) & ((BigInteger.One << 255) - 1);
        var sign = s[31] >> 7;
        var x = RecoverX(y, sign);
        return x is null ? null : (x.Value, y, BigInteger.One, Mod(x.Value * y));
    }

    static bool PointEqual((BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) a, (BigInteger X, BigInteger Y, BigInteger Z, BigInteger T) b) =>
        Mod(a.X * b.Z - b.X * a.Z).IsZero && Mod(a.Y * b.Z - b.Y * a.Z).IsZero;

    static (BigInteger A, byte[] Prefix) Expand(byte[] seed)
    {
        var h = SHA512.HashData(seed);
        var a = FromLe(h.AsSpan(0, 32));
        a &= (BigInteger.One << 254) - 8;
        a |= BigInteger.One << 254;
        return (a, h[32..]);
    }

    static BigInteger HashModQ(params byte[][] parts)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        foreach (var p in parts) sha.AppendData(p);
        return FromLe(sha.GetHashAndReset()) % Q;
    }

    public static byte[] GenerateSeed() => RandomNumberGenerator.GetBytes(SeedLength);

    public static byte[] PublicKey(byte[] seed)
    {
        if (seed.Length != SeedLength) throw new CryptographicException("An Ed25519 seed must be 32 bytes");
        return Compress(Mul(Expand(seed).A, G));
    }

    public static byte[] Sign(byte[] seed, byte[] message)
    {
        if (seed.Length != SeedLength) throw new CryptographicException("An Ed25519 seed must be 32 bytes");
        var (a, prefix) = Expand(seed);
        var pub = Compress(Mul(a, G));
        var r = HashModQ(prefix, message);
        var rs = Compress(Mul(r, G));
        var h = HashModQ(rs, pub, message);
        var s = (r + h * a) % Q;
        return [.. rs, .. ToLe32(s)];
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != PublicKeyLength || signature.Length != SignatureLength) return false;
        var a = Decompress(publicKey);
        var rPoint = Decompress(signature.AsSpan(0, 32));
        if (a is null || rPoint is null) return false;
        var s = FromLe(signature.AsSpan(32, 32));
        if (s >= Q) return false;
        var h = HashModQ(signature[..32], publicKey, message);
        return PointEqual(Mul(s, G), Add(rPoint.Value, Mul(h, a.Value)));
    }
}
