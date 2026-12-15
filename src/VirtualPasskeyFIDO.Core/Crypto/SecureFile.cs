using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using VirtualPasskeyFIDO.Kdbx;

namespace VirtualPasskeyFIDO.Crypto;

public static class SecureFile
{
    public static readonly byte[] Magic = "VFIDOSEC"u8.ToArray();
    public const uint FormatVersion = 1;
    public const byte KdfArgon2id = 1;
    public const byte CipherXChaCha20Poly1305Stream = 1;
    public const int HeaderSize = 8 + 4 + 1 + 12 + 32 + 1 + 24;
    public const int ChunkSize = 64 * 1024;

    internal const uint DefaultMemoryKiB = 1 << 16;
    internal const uint DefaultIterations = 10;
    internal const uint MaxMemoryKiB = 1 << 20;
    internal const uint MaxIterations = 256;
    internal const uint MaxParallelism = 64;

    public sealed class WrongPasswordException() : CryptographicException("wrong password (or the file is damaged)");

    internal readonly record struct Argon2Params(uint MemoryKiB, uint Iterations, uint Parallelism);

    public static bool IsSecureFile(byte[] data) => data.Length >= Magic.Length && data.AsSpan(0, Magic.Length).SequenceEqual(Magic);

    static readonly object CacheLock = new();
    static string? _cachePassword;
    static byte[]? _cacheKdfBlock, _cacheKey;

    static byte[] DeriveKey(string password, ReadOnlySpan<byte> kdfBlock, Argon2Params p, ReadOnlySpan<byte> salt)
    {
        lock (CacheLock)
        {
            if (_cacheKey != null && _cachePassword == password && _cacheKdfBlock!.AsSpan().SequenceEqual(kdfBlock)) return _cacheKey.ToArray();
        }
        var pw = Encoding.UTF8.GetBytes(password);
        byte[] key;
        try { key = Argon2.IDKey(pw, salt.ToArray(), p.Iterations, p.MemoryKiB, (int)p.Parallelism, 32); }
        finally { CryptographicOperations.ZeroMemory(pw); }
        lock (CacheLock)
        {
            ClearCacheLocked();
            _cachePassword = password; _cacheKdfBlock = kdfBlock.ToArray(); _cacheKey = key.ToArray();
        }
        return key;
    }

    static void ClearCacheLocked()
    {
        if (_cacheKey != null) CryptographicOperations.ZeroMemory(_cacheKey);
        _cachePassword = null; _cacheKdfBlock = null; _cacheKey = null;
    }

    public static void ForgetKeys() { lock (CacheLock) ClearCacheLocked(); }

    static byte[]? CachedKdfBlockFor(string password)
    {
        lock (CacheLock) return _cacheKey != null && _cachePassword == password ? _cacheKdfBlock!.ToArray() : null;
    }

    static (Argon2Params P, byte[] Salt) ParseKdfBlock(ReadOnlySpan<byte> kdfBlock)
    {
        if (kdfBlock[0] != KdfArgon2id) throw new InvalidDataException("unsupported key derivation function");
        var p = new Argon2Params(
            BinaryPrimitives.ReadUInt32LittleEndian(kdfBlock[1..]),
            BinaryPrimitives.ReadUInt32LittleEndian(kdfBlock[5..]),
            BinaryPrimitives.ReadUInt32LittleEndian(kdfBlock[9..]));
        if (p.Parallelism < 1 || p.Parallelism > MaxParallelism || p.Iterations < 1 || p.Iterations > MaxIterations
            || p.MemoryKiB < 8 * p.Parallelism || p.MemoryKiB > MaxMemoryKiB)
            throw new InvalidDataException("invalid Argon2id parameters");
        return (p, kdfBlock[13..].ToArray());
    }

    public static byte[] Seal(string password, byte[] payload) => Seal(password, payload, null);

    internal static byte[] Seal(string password, byte[] payload, Argon2Params? newParams)
    {
        var kdfBlock = CachedKdfBlockFor(password);
        if (kdfBlock == null)
        {
            var p = newParams ?? new Argon2Params(DefaultMemoryKiB, DefaultIterations, (uint)Math.Clamp(Environment.ProcessorCount, 1, 4));
            kdfBlock = new byte[45];
            kdfBlock[0] = KdfArgon2id;
            BinaryPrimitives.WriteUInt32LittleEndian(kdfBlock.AsSpan(1), p.MemoryKiB);
            BinaryPrimitives.WriteUInt32LittleEndian(kdfBlock.AsSpan(5), p.Iterations);
            BinaryPrimitives.WriteUInt32LittleEndian(kdfBlock.AsSpan(9), p.Parallelism);
            RandomNumberGenerator.Fill(kdfBlock.AsSpan(13, 32));
        }
        var (parms, salt) = ParseKdfBlock(kdfBlock);
        var key = DeriveKey(password, kdfBlock, parms, salt);

        var header = new byte[HeaderSize];
        Magic.CopyTo(header, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), FormatVersion);
        kdfBlock.CopyTo(header, 12);
        header[57] = CipherXChaCha20Poly1305Stream;
        var stream = SecretStream.InitPush(key, header.AsSpan(58, SecretStream.HeaderBytes));
        CryptographicOperations.ZeroMemory(key);

        var output = new MemoryStream(HeaderSize + payload.Length + (payload.Length / ChunkSize + 1) * SecretStream.ABytes);
        output.Write(header);
        var off = 0;
        var first = true;
        do
        {
            var n = Math.Min(ChunkSize, payload.Length - off);
            var last = off + n >= payload.Length;
            output.Write(stream.Push(payload.AsSpan(off, n), first ? header : [], last ? SecretStream.TagFinal : SecretStream.TagMessage));
            off += n;
            first = false;
        } while (off < payload.Length);
        return output.ToArray();
    }

    public static byte[] Open(string password, byte[] data)
    {
        if (!IsSecureFile(data)) throw new InvalidDataException("not a Virtual Passkey FIDO secure file");
        if (data.Length < HeaderSize + SecretStream.ABytes) throw new InvalidDataException("the file is too short");
        if (data.Length > 512 << 20) throw new InvalidDataException("the file is too large");
        var version = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(8));
        if (version != FormatVersion) throw new InvalidDataException($"unsupported secure file version {version}");
        if (data[57] != CipherXChaCha20Poly1305Stream) throw new InvalidDataException("unsupported cipher");

        var kdfBlock = data.AsSpan(12, 45);
        var (parms, salt) = ParseKdfBlock(kdfBlock);
        var header = data.AsSpan(0, HeaderSize).ToArray();
        var key = DeriveKey(password, kdfBlock, parms, salt);
        SecretStream stream;
        try { stream = SecretStream.InitPull(key, header.AsSpan(58, SecretStream.HeaderBytes)); }
        finally { CryptographicOperations.ZeroMemory(key); }

        var plain = new MemoryStream();
        var pos = HeaderSize;
        var first = true;
        var done = false;
        while (pos < data.Length)
        {
            if (done) throw new InvalidDataException("unexpected data after the end of the encrypted stream");
            var n = Math.Min(data.Length - pos, ChunkSize + SecretStream.ABytes);
            var chunk = stream.Pull(data.AsSpan(pos, n), first ? header : [], out var tag);
            if (chunk == null)
            {
                if (!first) throw new InvalidDataException("the file is damaged (authentication failed)");
                ForgetKeys();
                throw new WrongPasswordException();
            }
            plain.Write(chunk);
            pos += n;
            first = false;
            if (tag == SecretStream.TagFinal) done = true;
        }
        if (!done) throw new InvalidDataException("the file is truncated");
        return plain.ToArray();
    }
}
