using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace VirtualPasskeyFIDO.Kdbx;

public static class KdbxFile
{
    public const string EntryTitle = "Virtual Passkey FIDO state";

    const ulong DefaultMemoryKiB = 1 << 16;
    const ulong DefaultIterations = 10;
    const int DefaultParallelism = 4;
    const uint Argon2Version = 0x13;
    const int BlockSize = 1 << 20;
    const ulong MaxMemoryKiB = 1 << 21;
    const int MaxHeaderField = 1 << 20;
    const uint Sig1 = 0x9AA2D903, Sig2 = 0xB54BFB67;

  
    public const ushort VersionMajor = 4, VersionMinor = 1;

    static readonly byte[] UuidAES256 = Convert.FromHexString("31c1f2e6bf714350be5805216afc5aff");
    static readonly byte[] UuidChaCha20 = Convert.FromHexString("d6038a2b8b6f4cb5a524339a31dbb59a");
    static readonly byte[] UuidArgon2d = Convert.FromHexString("ef636ddf8c29444b91f7a9a403e30a0c");
    static readonly byte[] UuidArgon2id = Convert.FromHexString("9e298b1956db4773b23dfc3ec6f0a1e6");
    static readonly byte[] UuidAESKDF = Convert.FromHexString("c9d9f39a628a4460bf740d08c18a4fea");

    public sealed class WrongPasswordException() : CryptographicException("wrong password (or the file is damaged)");

    public static bool IsKDBX(byte[] data) =>
        data.Length >= 8 && BinaryPrimitives.ReadUInt32LittleEndian(data) == Sig1 && BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4)) == Sig2;

    sealed class KdfParams
    {
        public byte[] Uuid = [];
        public byte[] Salt = [];
        public ulong Memory, Iterations, Rounds;
        public uint Parallelism, Version = Argon2Version;

        public byte[] Marshal()
        {
            var b = new MemoryStream();
            b.Write([0x00, 0x01]);
            void Put(byte type, string name, byte[] value)
            {
                b.WriteByte(type);
                var n = Encoding.UTF8.GetBytes(name);
                b.Write(Util.Bytes.LE32((uint)n.Length)); b.Write(n);
                b.Write(Util.Bytes.LE32((uint)value.Length)); b.Write(value);
            }
            byte[] U64(ulong v) { var x = new byte[8]; BinaryPrimitives.WriteUInt64LittleEndian(x, v); return x; }
            Put(0x42, "$UUID", Uuid);
            if (Uuid.AsSpan().SequenceEqual(UuidAESKDF)) { Put(0x42, "S", Salt); Put(0x05, "R", U64(Rounds)); }
            else
            {
                Put(0x42, "S", Salt); Put(0x04, "P", Util.Bytes.LE32(Parallelism)); Put(0x05, "M", U64(Memory));
                Put(0x05, "I", U64(Iterations)); Put(0x04, "V", Util.Bytes.LE32(Version));
            }
            b.WriteByte(0);
            return b.ToArray();
        }

        public static KdfParams Parse(byte[] data)
        {
            if (data.Length < 3 || data[1] != 0x01) throw new InvalidDataException("unsupported KDF parameter block");
            var k = new KdfParams();
            var haveUuid = false;
            var pos = 2;
            while (true)
            {
                if (pos >= data.Length) throw new InvalidDataException("truncated KDF parameters");
                var type = data[pos++];
                if (type == 0) break;
                int ReadLen(int max)
                {
                    if (pos + 4 > data.Length) throw new InvalidDataException("bad KDF parameters");
                    var l = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(pos)); pos += 4;
                    if (l < 0 || l > max || pos + l > data.Length) throw new InvalidDataException("bad KDF parameters");
                    return l;
                }
                var nl = ReadLen(1024); var name = Encoding.UTF8.GetString(data, pos, nl); pos += nl;
                var vl = ReadLen(MaxHeaderField); var val = data.AsSpan(pos, vl).ToArray(); pos += vl;
                ulong Num() { var x = new byte[8]; Array.Copy(val, x, Math.Min(8, val.Length)); return BinaryPrimitives.ReadUInt64LittleEndian(x); }
                switch (name)
                {
                    case "$UUID": if (val.Length != 16) throw new InvalidDataException("bad KDF id"); k.Uuid = val; haveUuid = true; break;
                    case "S": k.Salt = val; break;
                    case "P": k.Parallelism = (uint)Num(); break;
                    case "M": k.Memory = Num(); break;
                    case "I": k.Iterations = Num(); break;
                    case "V": k.Version = (uint)Num(); break;
                    case "R": k.Rounds = Num(); break;
                    case "K" or "A": if (val.Length > 0) throw new InvalidDataException("Argon2 secret key / associated data are not supported"); break;
                }
            }
            if (!haveUuid) throw new InvalidDataException("missing KDF id");
            return k;
        }

        public byte[] Transform(string password)
        {
            var composite = SHA256.HashData(SHA256.HashData(Encoding.UTF8.GetBytes(password)));
            var isId = Uuid.AsSpan().SequenceEqual(UuidArgon2id);
            if (isId || Uuid.AsSpan().SequenceEqual(UuidArgon2d))
            {
                if (Version != Argon2Version) throw new InvalidDataException($"unsupported Argon2 version 0x{Version:x}");
                var kib = Memory / 1024;
                if (kib < 8 || kib > MaxMemoryKiB || Iterations < 1 || Iterations > 1 << 20 || Parallelism < 1 || Parallelism > 255 || Salt.Length < 8)
                    throw new InvalidDataException("invalid Argon2 parameters");
                return isId
                    ? Argon2.IDKey(composite, Salt, (uint)Iterations, (uint)kib, (int)Parallelism, 32)
                    : Argon2.DKey(composite, Salt, (uint)Iterations, (uint)kib, (int)Parallelism, 32);
            }
            if (Uuid.AsSpan().SequenceEqual(UuidAESKDF))
            {
                if (Salt.Length != 32 || Rounds < 1 || Rounds > 1UL << 32) throw new InvalidDataException("invalid AES-KDF parameters");
                using var aes = Aes.Create();
                aes.Key = Salt;
                var key = composite;
                for (ulong i = 0; i < Rounds; i++) key = aes.EncryptEcb(key, PaddingMode.None);
                return SHA256.HashData(key);
            }
            throw new InvalidDataException("unknown key derivation function");
        }
    }

    static readonly object CacheLock = new();
    static string? _cachePassword;
    static byte[]? _cacheParams, _cacheTransformed;

    static byte[] CachedTransform(string password, KdfParams k)
    {
        var marshaled = k.Marshal();
        lock (CacheLock)
        {
            if (_cacheTransformed != null && _cachePassword == password && _cacheParams!.AsSpan().SequenceEqual(marshaled))
                return _cacheTransformed;
        }
        var t = k.Transform(password);
        lock (CacheLock) { _cachePassword = password; _cacheParams = marshaled; _cacheTransformed = t; }
        return t;
    }

    static KdfParams? CachedKdfFor(string password)
    {
        lock (CacheLock)
        {
            if (_cacheTransformed == null || _cachePassword != password) return null;
            try { return KdfParams.Parse(_cacheParams!); } catch { return null; }
        }
    }

    public static void ForgetKeys()
    {
        lock (CacheLock)
        {
            if (_cacheTransformed != null) CryptographicOperations.ZeroMemory(_cacheTransformed);
            _cachePassword = null; _cacheParams = null; _cacheTransformed = null;
        }
    }

    static KdfParams NewKdf() => new()
    {
        Uuid = UuidArgon2id, Salt = RandomNumberGenerator.GetBytes(32), Memory = DefaultMemoryKiB * 1024,
        Iterations = DefaultIterations, Parallelism = (uint)Math.Clamp(Environment.ProcessorCount, 1, DefaultParallelism), Version = Argon2Version,
    };

    static (byte[] CipherKey, byte[] HmacBase) DeriveKeys(byte[] masterSeed, byte[] transformed) =>
        (SHA256.HashData(Util.Bytes.Concat(masterSeed, transformed)), SHA512.HashData(Util.Bytes.Concat(masterSeed, transformed, [0x01])));

    static byte[] BlockHmacKey(byte[] hmacBase, ulong index)
    {
        var idx = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(idx, index);
        return SHA512.HashData(Util.Bytes.Concat(idx, hmacBase));
    }

    public static byte[] Encrypt(string password, KdbxDocument doc)
    {
        var kdf = CachedKdfFor(password) ?? NewKdf();
        var transformed = CachedTransform(password, kdf);

        var streamKey = RandomNumberGenerator.GetBytes(64);
        var inner = new MemoryStream();
        WriteField(inner, 0x01, [3, 0, 0, 0]);
        WriteField(inner, 0x02, streamKey);
        foreach (var binary in doc.Binaries) WriteField(inner, 0x03, Util.Bytes.Concat([binary.Flags], binary.Data));
        WriteField(inner, 0x00, []);
        inner.Write(doc.Serialize(NewStream(streamKey)));
        var gz = new MemoryStream();
        using (var z = new GZipStream(gz, CompressionLevel.Optimal, leaveOpen: true)) z.Write(inner.ToArray());

        var masterSeed = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(16);
        var (cipherKey, hmacBase) = DeriveKeys(masterSeed, transformed);
        byte[] encrypted;
        using (var aes = Aes.Create()) { aes.Key = cipherKey; encrypted = aes.EncryptCbc(gz.ToArray(), iv, PaddingMode.PKCS7); }

        var header = new MemoryStream();
        header.Write(Util.Bytes.LE32(Sig1)); header.Write(Util.Bytes.LE32(Sig2));
        header.Write(Util.Bytes.LE16(VersionMinor)); header.Write(Util.Bytes.LE16(VersionMajor));
        WriteField(header, 2, UuidAES256);
        WriteField(header, 3, [1, 0, 0, 0]);
        WriteField(header, 4, masterSeed);
        WriteField(header, 7, iv);
        WriteField(header, 11, kdf.Marshal());
        WriteField(header, 0, "\r\n\r\n"u8.ToArray());
        var headerBytes = header.ToArray();

        var output = new MemoryStream();
        output.Write(headerBytes);
        output.Write(SHA256.HashData(headerBytes));
        output.Write(HMACSHA256.HashData(BlockHmacKey(hmacBase, ulong.MaxValue), headerBytes));

        ulong index = 0;
        for (var off = 0; ; index++)
        {
            var end = Math.Min(off + BlockSize, encrypted.Length);
            var chunk = encrypted.AsSpan(off, end - off).ToArray();
            WriteBlock(output, hmacBase, index, chunk);
            off = end;
            if (chunk.Length == 0) break;
            if (off >= encrypted.Length) { WriteBlock(output, hmacBase, index + 1, []); break; }
        }
        return output.ToArray();
    }

    static void WriteBlock(Stream output, byte[] hmacBase, ulong index, byte[] data)
    {
        var idx = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(idx, index);
        var ln = Util.Bytes.LE32((uint)data.Length);
        output.Write(HMACSHA256.HashData(BlockHmacKey(hmacBase, index), Util.Bytes.Concat(idx, ln, data)));
        output.Write(ln);
        output.Write(data);
    }

    static void WriteField(Stream s, byte id, byte[] data) { s.WriteByte(id); s.Write(Util.Bytes.LE32((uint)data.Length)); s.Write(data); }

    static ChaCha20 NewStream(byte[] streamKey)
    {
        var h = SHA512.HashData(streamKey);
        return new ChaCha20(h[..32], h[32..44]);
    }

    public static KdbxDocument Decrypt(string password, byte[] data)
    {
        if (!IsKDBX(data) || data.Length < 12) throw new InvalidDataException("not a KDBX 4.x file");
        var major = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(10));
        if (major != VersionMajor) throw new InvalidDataException($"unsupported KDBX version {major} (only KDBX 4.x is supported)");

        byte[] cipherId = [], masterSeed = [], iv = [];
        uint compression = 0;
        KdfParams? kdf = null;
        var pos = 12;
        for (var done = false; !done;)
        {
            if (pos + 5 > data.Length) throw new InvalidDataException("truncated header");
            var id = data[pos];
            var size = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 1));
            if (size > MaxHeaderField || pos + 5 + (long)size > data.Length) throw new InvalidDataException("bad header");
            var val = data.AsSpan(pos + 5, (int)size).ToArray();
            pos += 5 + (int)size;
            switch (id)
            {
                case 0: done = true; break;
                case 2: if (val.Length != 16) throw new InvalidDataException("bad cipher id"); cipherId = val; break;
                case 3: if (val.Length != 4) throw new InvalidDataException("bad compression flag"); compression = BinaryPrimitives.ReadUInt32LittleEndian(val); break;
                case 4: masterSeed = val; break;
                case 7: iv = val; break;
                case 11: kdf = KdfParams.Parse(val); break;
            }
        }
        if (kdf == null || masterSeed.Length != 32) throw new InvalidDataException("incomplete header");
        if (data.Length < pos + 64) throw new InvalidDataException("truncated file");
        var headerBytes = data[..pos];
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(headerBytes), data.AsSpan(pos, 32)))
            throw new InvalidDataException("the file header is damaged");

        var transformed = CachedTransform(password, kdf);
        var (cipherKey, hmacBase) = DeriveKeys(masterSeed, transformed);
        if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(BlockHmacKey(hmacBase, ulong.MaxValue), headerBytes), data.AsSpan(pos + 32, 32)))
        {
            ForgetKeys();
            throw new WrongPasswordException();
        }

        var encrypted = new MemoryStream();
        var p = pos + 64;
        for (ulong index = 0; ; index++)
        {
            if (p + 36 > data.Length) throw new InvalidDataException("truncated data");
            var blockMac = data.AsSpan(p, 32); var ln = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(p + 32));
            p += 36;
            if (ln > data.Length - p) throw new InvalidDataException("truncated data");
            var chunk = data.AsSpan(p, (int)ln).ToArray();
            p += (int)ln;
            var idx = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(idx, index);
            var mac = HMACSHA256.HashData(BlockHmacKey(hmacBase, index), Util.Bytes.Concat(idx, Util.Bytes.LE32(ln), chunk));
            if (!CryptographicOperations.FixedTimeEquals(mac, blockMac)) throw new InvalidDataException("the file is damaged (block authentication failed)");
            if (ln == 0) break;
            encrypted.Write(chunk);
        }

        byte[] plain;
        var enc = encrypted.ToArray();
        if (cipherId.AsSpan().SequenceEqual(UuidAES256))
        {
            if (iv.Length != 16) throw new InvalidDataException("bad IV");
            if (enc.Length % 16 != 0) throw new InvalidDataException("bad ciphertext length");
            using var aes = Aes.Create();
            aes.Key = cipherKey;
            try { plain = aes.DecryptCbc(enc, iv, PaddingMode.PKCS7); }
            catch (CryptographicException) { throw new InvalidDataException("bad padding"); }
        }
        else if (cipherId.AsSpan().SequenceEqual(UuidChaCha20))
        {
            if (iv.Length != 12) throw new InvalidDataException("bad IV");
            plain = enc;
            new ChaCha20(cipherKey, iv).XorKeyStream(plain);
        }
        else throw new InvalidDataException("unsupported cipher (use AES-256 or ChaCha20)");

        if (compression == 1)
        {
            try
            {
                using var z = new GZipStream(new MemoryStream(plain), CompressionMode.Decompress);
                var outMs = new MemoryStream();
                var buf = new byte[81920];
                int n;
                while ((n = z.Read(buf)) > 0) { outMs.Write(buf, 0, n); if (outMs.Length > 256 << 20) throw new InvalidDataException("bad compressed data"); }
                plain = outMs.ToArray();
            }
            catch (InvalidDataException) { throw new InvalidDataException("bad compressed data"); }
        }
        else if (compression != 0) throw new InvalidDataException("unknown compression");

        uint streamId = 0;
        byte[] streamKey = [];
        var binaries = new List<KdbxBinary>();
        var ip = 0;
        for (var done = false; !done;)
        {
            if (ip + 5 > plain.Length) throw new InvalidDataException("truncated inner header");
            var id = plain[ip];
            var size = BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(ip + 1));
            if (size > plain.Length - ip - 5) throw new InvalidDataException("bad inner header");
            var val = plain.AsSpan(ip + 5, (int)size).ToArray();
            ip += 5 + (int)size;
            switch (id)
            {
                case 0: done = true; break;
                case 1: if (val.Length == 4) streamId = BinaryPrimitives.ReadUInt32LittleEndian(val); break;
                case 2: streamKey = val; break;
                case 3: if (val.Length >= 1) binaries.Add(new KdbxBinary(val[0], val[1..])); break;
            }
        }
        if (streamId != 3) throw new InvalidDataException("unsupported inner stream (only ChaCha20 is supported)");
        var doc = KdbxDocument.Parse(plain[ip..], NewStream(streamKey), binaries);
        doc.UpgradeTo41();
        return doc;
    }
}
