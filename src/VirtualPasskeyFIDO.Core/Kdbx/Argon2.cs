using System.Buffers.Binary;
using System.Numerics;

namespace VirtualPasskeyFIDO.Kdbx;

internal static class Argon2
{
    const int BlockWords = 128;
    const int SyncPoints = 4;

    public static byte[] IDKey(byte[] password, byte[] salt, uint time, uint memoryKiB, int lanes, int keyLen) =>
        Hash(false, password, salt, time, memoryKiB, lanes, keyLen);

    public static byte[] DKey(byte[] password, byte[] salt, uint time, uint memoryKiB, int lanes, int keyLen) =>
        Hash(true, password, salt, time, memoryKiB, lanes, keyLen);

    static byte[] Hash(bool argon2d, byte[] password, byte[] salt, uint time, uint memoryKiB, int lanes, int keyLen)
    {
        var mem = (int)memoryKiB;
        if (mem < 2 * SyncPoints * lanes) mem = 2 * SyncPoints * lanes;
        var segment = mem / (SyncPoints * lanes);
        mem = segment * SyncPoints * lanes;
        var laneLen = segment * SyncPoints;

        var h0 = Blake2b.Hash(64,
            LE((uint)lanes), LE((uint)keyLen), LE(memoryKiB), LE(time), LE(0x13u), LE(argon2d ? 0u : 2u),
            LE((uint)password.Length), password, LE((uint)salt.Length), salt, LE(0u), LE(0u));

        var b = new ulong[mem * BlockWords];
        for (var l = 0; l < lanes; l++)
        {
            for (uint j = 0; j < 2; j++)
            {
                var block = HPrime(Concat(h0, LE(j), LE((uint)l)), 1024);
                var off = (l * laneLen + (int)j) * BlockWords;
                for (var w = 0; w < BlockWords; w++) b[off + w] = BinaryPrimitives.ReadUInt64LittleEndian(block.AsSpan(w * 8));
            }
        }

        for (uint pass = 0; pass < time; pass++)
            for (var slice = 0; slice < SyncPoints; slice++)
                Parallel.For(0, lanes, lane => FillSegment(argon2d, b, pass, lane, slice, lanes, laneLen, segment, mem, time));

        var final = new ulong[BlockWords];
        for (var l = 0; l < lanes; l++)
        {
            var off = (l * laneLen + laneLen - 1) * BlockWords;
            for (var w = 0; w < BlockWords; w++) final[w] ^= b[off + w];
        }
        var bytes = new byte[1024];
        for (var w = 0; w < BlockWords; w++) BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(w * 8), final[w]);
        Array.Clear(b);
        return HPrime(bytes, keyLen);
    }

    static void FillSegment(bool argon2d, ulong[] b, uint pass, int lane, int slice, int lanes, int laneLen, int segment, int mem, uint time)
    {
        var dataIndependent = !argon2d && pass == 0 && slice < SyncPoints / 2;
        var addresses = new ulong[BlockWords];
        var input = new ulong[BlockWords];
        var zero = new ulong[BlockWords];
        var tmp = new ulong[BlockWords];
        var scratch = new ulong[BlockWords];
        if (dataIndependent)
        {
            input[0] = pass; input[1] = (ulong)lane; input[2] = (ulong)slice; input[3] = (ulong)mem; input[4] = time; input[5] = 2;
        }
        var start = 0;
        if (pass == 0 && slice == 0)
        {
            start = 2;
            if (dataIndependent) NextAddresses(addresses, input, zero, tmp);
        }
        var cur = lane * laneLen + slice * segment + start;
        var prev = cur % laneLen == 0 ? cur + laneLen - 1 : cur - 1;
        for (var i = start; i < segment; i++, cur++, prev++)
        {
            if (cur % laneLen == 1) prev = cur - 1;
            ulong rand;
            if (dataIndependent)
            {
                if (i % BlockWords == 0) NextAddresses(addresses, input, zero, tmp);
                rand = addresses[i % BlockWords];
            }
            else rand = b[prev * BlockWords];

            var refLane = (int)((rand >> 32) % (ulong)lanes);
            if (pass == 0 && slice == 0) refLane = lane;
            var refIndex = IndexAlpha(pass, slice, i, (uint)rand, refLane == lane, laneLen, segment);
            var refBlock = refLane * laneLen + refIndex;
            Compress(b, cur * BlockWords, prev * BlockWords, refBlock * BlockWords, pass > 0, tmp, scratch);
        }
    }

    static void NextAddresses(ulong[] addresses, ulong[] input, ulong[] zero, ulong[] tmp)
    {
        input[6]++;
        var z1 = new ulong[BlockWords];
        G(z1, zero, input, false, tmp);
        G(addresses, zero, z1, false, tmp);
    }

    static int IndexAlpha(uint pass, int slice, int index, uint pseudoRand, bool sameLane, int laneLen, int segment)
    {
        long refAreaSize;
        if (pass == 0)
        {
            if (slice == 0) refAreaSize = index - 1;
            else if (sameLane) refAreaSize = slice * segment + index - 1;
            else refAreaSize = slice * segment + (index == 0 ? -1 : 0);
        }
        else
        {
            if (sameLane) refAreaSize = laneLen - segment + index - 1;
            else refAreaSize = laneLen - segment + (index == 0 ? -1 : 0);
        }
        ulong rel = pseudoRand;
        rel = (rel * rel) >> 32;
        rel = (ulong)refAreaSize - 1 - (((ulong)refAreaSize * rel) >> 32);
        long startPos = 0;
        if (pass != 0 && slice != SyncPoints - 1) startPos = (slice + 1) * segment;
        return (int)((startPos + (long)rel) % laneLen);
    }

    static void Compress(ulong[] mem, int dst, int x, int y, bool xorExisting, ulong[] tmp, ulong[] r)
    {
        for (var i = 0; i < BlockWords; i++) r[i] = mem[x + i] ^ mem[y + i];
        Array.Copy(r, tmp, BlockWords);
        Permute(r);
        for (var i = 0; i < BlockWords; i++)
            mem[dst + i] = xorExisting ? mem[dst + i] ^ r[i] ^ tmp[i] : r[i] ^ tmp[i];
    }

    static void G(ulong[] dst, ulong[] x, ulong[] y, bool xor, ulong[] tmp)
    {
        var r = new ulong[BlockWords];
        for (var i = 0; i < BlockWords; i++) r[i] = x[i] ^ y[i];
        Array.Copy(r, tmp, BlockWords);
        Permute(r);
        for (var i = 0; i < BlockWords; i++) dst[i] = xor ? dst[i] ^ r[i] ^ tmp[i] : r[i] ^ tmp[i];
    }

    static void Permute(ulong[] r)
    {
        for (var i = 0; i < 8; i++)
        {
            var o = i * 16;
            P(r, o, o + 1, o + 2, o + 3, o + 4, o + 5, o + 6, o + 7, o + 8, o + 9, o + 10, o + 11, o + 12, o + 13, o + 14, o + 15);
        }
        for (var i = 0; i < 8; i++)
        {
            var o = i * 2;
            P(r, o, o + 1, o + 16, o + 17, o + 32, o + 33, o + 48, o + 49, o + 64, o + 65, o + 80, o + 81, o + 96, o + 97, o + 112, o + 113);
        }
    }

    static void P(ulong[] v, int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7, int a8, int a9, int a10, int a11, int a12, int a13, int a14, int a15)
    {
        GB(v, a0, a4, a8, a12); GB(v, a1, a5, a9, a13); GB(v, a2, a6, a10, a14); GB(v, a3, a7, a11, a15);
        GB(v, a0, a5, a10, a15); GB(v, a1, a6, a11, a12); GB(v, a2, a7, a8, a13); GB(v, a3, a4, a9, a14);
    }

    static ulong FBlaMka(ulong x, ulong y) => x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF);

    static void GB(ulong[] v, int a, int b, int c, int d)
    {
        v[a] = FBlaMka(v[a], v[b]); v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
        v[c] = FBlaMka(v[c], v[d]); v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);
        v[a] = FBlaMka(v[a], v[b]); v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
        v[c] = FBlaMka(v[c], v[d]); v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
    }

    static byte[] HPrime(byte[] input, int outLen)
    {
        if (outLen <= 64) return Blake2b.Hash(outLen, LE((uint)outLen), input);
        var output = new byte[outLen];
        var v = Blake2b.Hash(64, LE((uint)outLen), input);
        var pos = 0;
        while (outLen - pos > 64)
        {
            Array.Copy(v, 0, output, pos, 32);
            pos += 32;
            if (outLen - pos > 64) v = Blake2b.Hash(64, v);
        }
        var last = Blake2b.Hash(outLen - pos, v);
        Array.Copy(last, 0, output, pos, last.Length);
        return output;
    }

    static byte[] LE(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, v); return b; }
    static byte[] Concat(params byte[][] parts) => Util.Bytes.Concat(parts);
}
