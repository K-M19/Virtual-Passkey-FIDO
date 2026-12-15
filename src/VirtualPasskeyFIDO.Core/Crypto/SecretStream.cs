using System.Buffers.Binary;
using System.Security.Cryptography;

namespace VirtualPasskeyFIDO.Crypto;

internal sealed class SecretStream
{
    public const int KeyBytes = 32;
    public const int HeaderBytes = 24;
    public const int ABytes = 17;

    public const byte TagMessage = 0, TagPush = 1, TagRekey = 2, TagFinal = TagPush | TagRekey;

    readonly byte[] _k = new byte[32];
    readonly byte[] _nonce = new byte[12];

    SecretStream(ReadOnlySpan<byte> key, ReadOnlySpan<byte> header)
    {
        if (key.Length != KeyBytes) throw new ArgumentException("the stream key must be 32 bytes");
        if (header.Length != HeaderBytes) throw new ArgumentException("the stream header must be 24 bytes");
        ChaChaCore.HChaCha20(key, header[..16]).CopyTo(_k, 0);
        header[16..].CopyTo(_nonce.AsSpan(4));
        CounterReset();
    }

    public static SecretStream InitPush(ReadOnlySpan<byte> key, Span<byte> header)
    {
        if (header.Length != HeaderBytes) throw new ArgumentException("the stream header must be 24 bytes");
        RandomNumberGenerator.Fill(header);
        return new SecretStream(key, header);
    }

    public static SecretStream InitPull(ReadOnlySpan<byte> key, ReadOnlySpan<byte> header) => new(key, header);

    void CounterReset() { _nonce[0] = 1; _nonce[1] = _nonce[2] = _nonce[3] = 0; }

    static int Pad(int len) => (0x10 - len) & 0xf;

    static byte[] Mac(ReadOnlySpan<byte> polyKey, ReadOnlySpan<byte> ad, ReadOnlySpan<byte> block64, ReadOnlySpan<byte> cipher)
    {
        var poly = new Poly1305(polyKey);
        Span<byte> zeros = stackalloc byte[16];
        poly.Update(ad);
        poly.Update(zeros[..Pad(ad.Length)]);
        poly.Update(block64);
        poly.Update(cipher);
        poly.Update(zeros[..((0x10 - 64 + cipher.Length) & 0xf)]);
        Span<byte> len = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(len, (ulong)ad.Length);
        poly.Update(len);
        BinaryPrimitives.WriteUInt64LittleEndian(len, (ulong)(64 + cipher.Length));
        poly.Update(len);
        return poly.Finish();
    }

    public byte[] Push(ReadOnlySpan<byte> message, ReadOnlySpan<byte> ad, byte tag)
    {
        Span<byte> polyKey = stackalloc byte[32];
        ChaChaCore.Block0Key(_k, _nonce, polyKey);
        Span<byte> block = stackalloc byte[64];
        block.Clear();
        block[0] = tag;
        ChaChaCore.Xor(_k, _nonce, 1, block, block);

        var output = new byte[ABytes + message.Length];
        output[0] = block[0];
        var cipher = output.AsSpan(1, message.Length);
        ChaChaCore.Xor(_k, _nonce, 2, message, cipher);
        var mac = Mac(polyKey, ad, block, cipher);
        mac.CopyTo(output.AsSpan(1 + message.Length));
        Advance(mac, tag);
        CryptographicOperations.ZeroMemory(polyKey);
        return output;
    }

    public byte[]? Pull(ReadOnlySpan<byte> input, ReadOnlySpan<byte> ad, out byte tag)
    {
        tag = 0;
        if (input.Length < ABytes) return null;
        var mlen = input.Length - ABytes;
        Span<byte> polyKey = stackalloc byte[32];
        ChaChaCore.Block0Key(_k, _nonce, polyKey);
        Span<byte> block = stackalloc byte[64];
        block.Clear();
        block[0] = input[0];
        ChaChaCore.Xor(_k, _nonce, 1, block, block);
        var t = block[0];
        block[0] = input[0];
        var cipher = input.Slice(1, mlen);
        var mac = Mac(polyKey, ad, block, cipher);
        CryptographicOperations.ZeroMemory(polyKey);
        if (!CryptographicOperations.FixedTimeEquals(mac, input[(1 + mlen)..])) return null;

        var plain = new byte[mlen];
        ChaChaCore.Xor(_k, _nonce, 2, cipher, plain);
        Advance(mac, t);
        tag = t;
        return plain;
    }

    void Advance(byte[] mac, byte tag)
    {
        for (var i = 0; i < 8; i++) _nonce[4 + i] ^= mac[i];
        var wrapped = true;
        for (var i = 0; i < 4; i++) { if (++_nonce[i] != 0) { wrapped = false; break; } }
        if ((tag & TagRekey) != 0 || wrapped) Rekey();
    }

    void Rekey()
    {
        var buf = new byte[40];
        _k.CopyTo(buf, 0);
        _nonce.AsSpan(4).CopyTo(buf.AsSpan(32));
        ChaChaCore.Xor(_k, _nonce, 0, buf, buf);
        Array.Copy(buf, _k, 32);
        Array.Copy(buf, 32, _nonce, 4, 8);
        CounterReset();
        CryptographicOperations.ZeroMemory(buf);
    }
}
