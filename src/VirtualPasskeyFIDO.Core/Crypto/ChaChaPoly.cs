using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace VirtualPasskeyFIDO.Crypto;

internal static class ChaChaCore
{
    static void Rounds(Span<uint> x)
    {
        for (var i = 0; i < 10; i++)
        {
            QR(x, 0, 4, 8, 12); QR(x, 1, 5, 9, 13); QR(x, 2, 6, 10, 14); QR(x, 3, 7, 11, 15);
            QR(x, 0, 5, 10, 15); QR(x, 1, 6, 11, 12); QR(x, 2, 7, 8, 13); QR(x, 3, 4, 9, 14);
        }
    }

    static void QR(Span<uint> x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
    }

    static void Constants(Span<uint> s) { s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574; }

    public static void Xor(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (key.Length != 32 || nonce.Length != 12) throw new ArgumentException("ChaCha20 needs a 32-byte key and a 12-byte nonce");
        if (output.Length < input.Length) throw new ArgumentException("output is too short");
        Span<uint> state = stackalloc uint[16];
        Span<uint> x = stackalloc uint[16];
        Span<byte> block = stackalloc byte[64];
        Constants(state);
        for (var i = 0; i < 8; i++) state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        for (var i = 0; i < 3; i++) state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[(i * 4)..]);
        for (var off = 0; off < input.Length; off += 64, counter++)
        {
            state[12] = counter;
            state.CopyTo(x);
            Rounds(x);
            for (var i = 0; i < 16; i++) BinaryPrimitives.WriteUInt32LittleEndian(block[(i * 4)..], x[i] + state[i]);
            var n = Math.Min(64, input.Length - off);
            for (var i = 0; i < n; i++) output[off + i] = (byte)(input[off + i] ^ block[i]);
        }
        CryptographicOperations.ZeroMemory(MemoryMarshalAsBytes(state));
        CryptographicOperations.ZeroMemory(MemoryMarshalAsBytes(x));
        CryptographicOperations.ZeroMemory(block);
    }

    static Span<byte> MemoryMarshalAsBytes(Span<uint> s) => System.Runtime.InteropServices.MemoryMarshal.AsBytes(s);

    public static void Block0Key(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, Span<byte> polyKey)
    {
        Span<byte> zeros = stackalloc byte[32];
        Xor(key, nonce, 0, zeros, polyKey);
    }

    public static byte[] HChaCha20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input16)
    {
        if (key.Length != 32 || input16.Length != 16) throw new ArgumentException("HChaCha20 needs a 32-byte key and 16 bytes of input");
        Span<uint> x = stackalloc uint[16];
        Constants(x);
        for (var i = 0; i < 8; i++) x[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        for (var i = 0; i < 4; i++) x[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(input16[(i * 4)..]);
        Rounds(x);
        var o = new byte[32];
        for (var i = 0; i < 4; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(o.AsSpan(i * 4), x[i]);
            BinaryPrimitives.WriteUInt32LittleEndian(o.AsSpan(16 + i * 4), x[12 + i]);
        }
        CryptographicOperations.ZeroMemory(MemoryMarshalAsBytes(x));
        return o;
    }
}

internal sealed class Poly1305
{
    const uint Mask = 0x3ffffff;
    uint _r0, _r1, _r2, _r3, _r4;
    uint _h0, _h1, _h2, _h3, _h4;
    uint _pad0, _pad1, _pad2, _pad3;
    readonly byte[] _buf = new byte[16];
    int _buffered;

    public Poly1305(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("Poly1305 needs a 32-byte key");
        _r0 = BinaryPrimitives.ReadUInt32LittleEndian(key) & 0x3ffffff;
        _r1 = (BinaryPrimitives.ReadUInt32LittleEndian(key[3..]) >> 2) & 0x3ffff03;
        _r2 = (BinaryPrimitives.ReadUInt32LittleEndian(key[6..]) >> 4) & 0x3ffc0ff;
        _r3 = (BinaryPrimitives.ReadUInt32LittleEndian(key[9..]) >> 6) & 0x3f03fff;
        _r4 = (BinaryPrimitives.ReadUInt32LittleEndian(key[12..]) >> 8) & 0x00fffff;
        _pad0 = BinaryPrimitives.ReadUInt32LittleEndian(key[16..]);
        _pad1 = BinaryPrimitives.ReadUInt32LittleEndian(key[20..]);
        _pad2 = BinaryPrimitives.ReadUInt32LittleEndian(key[24..]);
        _pad3 = BinaryPrimitives.ReadUInt32LittleEndian(key[28..]);
    }

    void Blocks(ReadOnlySpan<byte> m, uint hibit)
    {
        uint r0 = _r0, r1 = _r1, r2 = _r2, r3 = _r3, r4 = _r4;
        uint s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint h0 = _h0, h1 = _h1, h2 = _h2, h3 = _h3, h4 = _h4;
        while (m.Length >= 16)
        {
            h0 += BinaryPrimitives.ReadUInt32LittleEndian(m) & Mask;
            h1 += (BinaryPrimitives.ReadUInt32LittleEndian(m[3..]) >> 2) & Mask;
            h2 += (BinaryPrimitives.ReadUInt32LittleEndian(m[6..]) >> 4) & Mask;
            h3 += (BinaryPrimitives.ReadUInt32LittleEndian(m[9..]) >> 6) & Mask;
            h4 += (BinaryPrimitives.ReadUInt32LittleEndian(m[12..]) >> 8) | hibit;

            var d0 = (ulong)h0 * r0 + (ulong)h1 * s4 + (ulong)h2 * s3 + (ulong)h3 * s2 + (ulong)h4 * s1;
            var d1 = (ulong)h0 * r1 + (ulong)h1 * r0 + (ulong)h2 * s4 + (ulong)h3 * s3 + (ulong)h4 * s2;
            var d2 = (ulong)h0 * r2 + (ulong)h1 * r1 + (ulong)h2 * r0 + (ulong)h3 * s4 + (ulong)h4 * s3;
            var d3 = (ulong)h0 * r3 + (ulong)h1 * r2 + (ulong)h2 * r1 + (ulong)h3 * r0 + (ulong)h4 * s4;
            var d4 = (ulong)h0 * r4 + (ulong)h1 * r3 + (ulong)h2 * r2 + (ulong)h3 * r1 + (ulong)h4 * r0;

            var c = (uint)(d0 >> 26); h0 = (uint)d0 & Mask;
            d1 += c; c = (uint)(d1 >> 26); h1 = (uint)d1 & Mask;
            d2 += c; c = (uint)(d2 >> 26); h2 = (uint)d2 & Mask;
            d3 += c; c = (uint)(d3 >> 26); h3 = (uint)d3 & Mask;
            d4 += c; c = (uint)(d4 >> 26); h4 = (uint)d4 & Mask;
            h0 += c * 5; c = h0 >> 26; h0 &= Mask;
            h1 += c;
            m = m[16..];
        }
        _h0 = h0; _h1 = h1; _h2 = h2; _h3 = h3; _h4 = h4;
    }

    public void Update(ReadOnlySpan<byte> m)
    {
        if (_buffered > 0)
        {
            var take = Math.Min(16 - _buffered, m.Length);
            m[..take].CopyTo(_buf.AsSpan(_buffered));
            _buffered += take; m = m[take..];
            if (_buffered < 16) return;
            Blocks(_buf, 1u << 24);
            _buffered = 0;
        }
        var full = m.Length & ~15;
        if (full > 0) { Blocks(m[..full], 1u << 24); m = m[full..]; }
        if (m.Length > 0) { m.CopyTo(_buf); _buffered = m.Length; }
    }

    public byte[] Finish()
    {
        if (_buffered > 0)
        {
            _buf[_buffered] = 1;
            Array.Clear(_buf, _buffered + 1, 15 - _buffered);
            Blocks(_buf, 0);
        }
        uint h0 = _h0, h1 = _h1, h2 = _h2, h3 = _h3, h4 = _h4;
        uint c = h1 >> 26; h1 &= Mask; h2 += c;
        c = h2 >> 26; h2 &= Mask; h3 += c;
        c = h3 >> 26; h3 &= Mask; h4 += c;
        c = h4 >> 26; h4 &= Mask; h0 += c * 5;
        c = h0 >> 26; h0 &= Mask; h1 += c;

        var g0 = h0 + 5; c = g0 >> 26; g0 &= Mask;
        var g1 = h1 + c; c = g1 >> 26; g1 &= Mask;
        var g2 = h2 + c; c = g2 >> 26; g2 &= Mask;
        var g3 = h3 + c; c = g3 >> 26; g3 &= Mask;
        var g4 = h4 + c - (1u << 26);
        var mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

        var w0 = h0 | (h1 << 26);
        var w1 = (h1 >> 6) | (h2 << 20);
        var w2 = (h2 >> 12) | (h3 << 14);
        var w3 = (h3 >> 18) | (h4 << 8);
        var f = (ulong)w0 + _pad0; w0 = (uint)f;
        f = (ulong)w1 + _pad1 + (f >> 32); w1 = (uint)f;
        f = (ulong)w2 + _pad2 + (f >> 32); w2 = (uint)f;
        f = (ulong)w3 + _pad3 + (f >> 32); w3 = (uint)f;

        var tag = new byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(tag, w0);
        BinaryPrimitives.WriteUInt32LittleEndian(tag.AsSpan(4), w1);
        BinaryPrimitives.WriteUInt32LittleEndian(tag.AsSpan(8), w2);
        BinaryPrimitives.WriteUInt32LittleEndian(tag.AsSpan(12), w3);
        _r0 = _r1 = _r2 = _r3 = _r4 = _h0 = _h1 = _h2 = _h3 = _h4 = _pad0 = _pad1 = _pad2 = _pad3 = 0;
        Array.Clear(_buf);
        return tag;
    }
}
