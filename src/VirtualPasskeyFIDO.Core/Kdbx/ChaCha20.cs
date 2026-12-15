using System.Buffers.Binary;
using System.Numerics;

namespace VirtualPasskeyFIDO.Kdbx;

internal sealed class ChaCha20
{
    readonly uint[] _state = new uint[16];
    readonly byte[] _keystream = new byte[64];
    int _ksPos = 64;

    public ChaCha20(byte[] key, byte[] nonce)
    {
        if (key.Length != 32 || nonce.Length != 12) throw new ArgumentException("ChaCha20 needs a 32-byte key and 12-byte nonce");
        _state[0] = 0x61707865; _state[1] = 0x3320646e; _state[2] = 0x79622d32; _state[3] = 0x6b206574;
        for (var i = 0; i < 8; i++) _state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4));
        _state[12] = 0;
        for (var i = 0; i < 3; i++) _state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce.AsSpan(i * 4));
    }

    public void XorKeyStream(Span<byte> data)
    {
        for (var i = 0; i < data.Length; i++)
        {
            if (_ksPos == 64) { NextBlock(); _ksPos = 0; }
            data[i] ^= _keystream[_ksPos++];
        }
    }

    void NextBlock()
    {
        var x = (uint[])_state.Clone();
        for (var i = 0; i < 10; i++)
        {
            QR(x, 0, 4, 8, 12); QR(x, 1, 5, 9, 13); QR(x, 2, 6, 10, 14); QR(x, 3, 7, 11, 15);
            QR(x, 0, 5, 10, 15); QR(x, 1, 6, 11, 12); QR(x, 2, 7, 8, 13); QR(x, 3, 4, 9, 14);
        }
        for (var i = 0; i < 16; i++) BinaryPrimitives.WriteUInt32LittleEndian(_keystream.AsSpan(i * 4), x[i] + _state[i]);
        _state[12]++;
    }

    static void QR(uint[] x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
    }
}
