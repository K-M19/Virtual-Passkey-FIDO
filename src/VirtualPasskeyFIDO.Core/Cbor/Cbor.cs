using System.Buffers.Binary;
using System.Text;

namespace VirtualPasskeyFIDO.Cbor;

public interface ICborEncodable { object? ToCbor(); }

public sealed class CborMap : Dictionary<object, object?>
{
    public CborMap() { }

    public static object NormalizeKey(object key) => key switch
    {
        int i => (long)i, short s => (long)s, sbyte sb => (long)sb, byte b => (long)b,
        ushort us => (long)us, uint ui => (long)ui, Enum e => Convert.ToInt64(e), _ => key,
    };

    public new object? this[object key]
    {
        get => TryGetValue(NormalizeKey(key), out var v) ? v : null;
        set => base[NormalizeKey(key)] = value;
    }

    public CborMap Put(object key, object? value, bool omitEmpty = false)
    {
        if (value == null) return this;
        if (omitEmpty && Cbor.IsEmpty(value)) return this;
        base[NormalizeKey(key)] = value;
        return this;
    }

    public bool Has(object key) => ContainsKey(NormalizeKey(key));
    public byte[]? Bytes(object key) => this[key] as byte[];
    public string? Str(object key) => this[key] as string;
    public CborMap? Map(object key) => this[key] as CborMap;
    public List<object?>? List(object key) => this[key] as List<object?>;
    public bool? Bool(object key) => this[key] is bool b ? b : null;
    public long? Long(object key) => this[key] switch { long l => l, ulong u when u <= long.MaxValue => (long)u, _ => null };
}

public sealed record CborTag(ulong Tag, object? Value);

public sealed class CborException(string message) : Exception(message);

public static class Cbor
{
    public const int MaxDepth = 32;

    internal static bool IsEmpty(object v) => v switch
    {
        byte[] b => b.Length == 0, string s => s.Length == 0,
        System.Collections.ICollection c => c.Count == 0, _ => false,
    };

    public static byte[] Encode(object? value)
    {
        var ms = new MemoryStream();
        Write(ms, value, 0);
        return ms.ToArray();
    }

    static void WriteHead(Stream s, int major, ulong value)
    {
        var mt = (byte)(major << 5);
        if (value < 24) s.WriteByte((byte)(mt | (byte)value));
        else if (value <= byte.MaxValue) { s.WriteByte((byte)(mt | 24)); s.WriteByte((byte)value); }
        else if (value <= ushort.MaxValue) { s.WriteByte((byte)(mt | 25)); Span<byte> b = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)value); s.Write(b); }
        else if (value <= uint.MaxValue) { s.WriteByte((byte)(mt | 26)); Span<byte> b = stackalloc byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, (uint)value); s.Write(b); }
        else { s.WriteByte((byte)(mt | 27)); Span<byte> b = stackalloc byte[8]; BinaryPrimitives.WriteUInt64BigEndian(b, value); s.Write(b); }
    }

    static void WriteInt(Stream s, long v)
    {
        if (v >= 0) WriteHead(s, 0, (ulong)v);
        else WriteHead(s, 1, (ulong)(-1 - v));
    }

    static void Write(Stream s, object? value, int depth)
    {
        if (depth > MaxDepth) throw new CborException("CBOR nesting too deep");
        switch (value)
        {
            case null: s.WriteByte(0xF6); return;
            case bool b: s.WriteByte(b ? (byte)0xF5 : (byte)0xF4); return;
            case ICborEncodable enc: Write(s, enc.ToCbor(), depth); return;
            case byte[] bytes: WriteHead(s, 2, (ulong)bytes.Length); s.Write(bytes); return;
            case string str: { var u = Encoding.UTF8.GetBytes(str); WriteHead(s, 3, (ulong)u.Length); s.Write(u); return; }
            case sbyte or short or int or long: WriteInt(s, Convert.ToInt64(value)); return;
            case byte or ushort or uint: WriteHead(s, 0, Convert.ToUInt64(value)); return;
            case ulong ul: WriteHead(s, 0, ul); return;
            case Enum e: WriteInt(s, Convert.ToInt64(e)); return;
            case float f: { s.WriteByte(0xFA); Span<byte> b = stackalloc byte[4]; BinaryPrimitives.WriteSingleBigEndian(b, f); s.Write(b); return; }
            case double d: { s.WriteByte(0xFB); Span<byte> b = stackalloc byte[8]; BinaryPrimitives.WriteDoubleBigEndian(b, d); s.Write(b); return; }
            case CborTag tag: WriteHead(s, 6, tag.Tag); Write(s, tag.Value, depth + 1); return;
            case System.Collections.IDictionary dict:
            {
                var entries = new List<(byte[] Key, object? Value)>();
                foreach (System.Collections.DictionaryEntry kv in dict)
                {
                    if (kv.Value == null && dict is not CborMap) continue;
                    entries.Add((Encode(CborMap.NormalizeKey(kv.Key)), kv.Value));
                }
                entries.Sort((a, b) => a.Key.Length != b.Key.Length ? a.Key.Length.CompareTo(b.Key.Length) : a.Key.AsSpan().SequenceCompareTo(b.Key));
                WriteHead(s, 5, (ulong)entries.Count);
                foreach (var (k, v) in entries) { s.Write(k); Write(s, v, depth + 1); }
                return;
            }
            case System.Collections.IEnumerable list:
            {
                var items = list.Cast<object?>().ToList();
                WriteHead(s, 4, (ulong)items.Count);
                foreach (var item in items) Write(s, item, depth + 1);
                return;
            }
            default: throw new CborException($"Cannot CBOR-encode {value.GetType().Name}");
        }
    }

    public static object? Decode(byte[] data)
    {
        var pos = 0;
        var value = Read(data, ref pos, 0);
        if (pos != data.Length) throw new CborException("Extraneous data after CBOR item");
        return value;
    }

    public static object? DecodeFirst(byte[] data, out int consumed)
    {
        var pos = 0;
        var value = Read(data, ref pos, 0);
        consumed = pos;
        return value;
    }

    public static CborMap DecodeMap(byte[] data) =>
        Decode(data) as CborMap ?? throw new CborException("CBOR item is not a map");

    static ulong ReadArg(byte[] d, ref int pos, int info)
    {
        var at = pos;
        void Need(int n) { if (at + n > d.Length) throw new CborException("Unexpected end of CBOR data"); }
        switch (info)
        {
            case < 24: return (ulong)info;
            case 24: Need(1); return d[pos++];
            case 25: { Need(2); var v = BinaryPrimitives.ReadUInt16BigEndian(d.AsSpan(pos)); pos += 2; return v; }
            case 26: { Need(4); var v = BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(pos)); pos += 4; return v; }
            case 27: { Need(8); var v = BinaryPrimitives.ReadUInt64BigEndian(d.AsSpan(pos)); pos += 8; return v; }
            default: throw new CborException("Indefinite-length or reserved CBOR item not supported");
        }
    }

    static object? Read(byte[] d, ref int pos, int depth)
    {
        if (depth > MaxDepth) throw new CborException("CBOR nesting too deep");
        if (pos >= d.Length) throw new CborException("Unexpected end of CBOR data");
        var initial = d[pos++];
        var major = initial >> 5;
        var info = initial & 0x1F;
        switch (major)
        {
            case 0: { var v = ReadArg(d, ref pos, info); return v <= long.MaxValue ? (object)(long)v : v; }
            case 1: { var v = ReadArg(d, ref pos, info); if (v > long.MaxValue) throw new CborException("CBOR negative integer overflow"); return -1 - (long)v; }
            case 2:
            case 3:
            {
                var len = ReadArg(d, ref pos, info);
                if (len > (ulong)(d.Length - pos)) throw new CborException("Unexpected end of CBOR data");
                var bytes = d.AsSpan(pos, (int)len).ToArray();
                pos += (int)len;
                if (major == 2) return bytes;
                try { return new UTF8Encoding(false, true).GetString(bytes); }
                catch (DecoderFallbackException) { throw new CborException("Invalid UTF-8 in CBOR text string"); }
            }
            case 4:
            {
                var len = ReadArg(d, ref pos, info);
                if (len > (ulong)(d.Length - pos)) throw new CborException("CBOR array too long");
                var list = new List<object?>((int)len);
                for (ulong i = 0; i < len; i++) list.Add(Read(d, ref pos, depth + 1));
                return list;
            }
            case 5:
            {
                var len = ReadArg(d, ref pos, info);
                if (len > (ulong)(d.Length - pos)) throw new CborException("CBOR map too long");
                var map = new CborMap();
                for (ulong i = 0; i < len; i++)
                {
                    var key = Read(d, ref pos, depth + 1) ?? throw new CborException("Null CBOR map key");
                    if (key is byte[] kb) key = Convert.ToBase64String(kb);
                    var value = Read(d, ref pos, depth + 1);
                    if (map.ContainsKey(key)) throw new CborException("Duplicate CBOR map key");
                    map[key] = value;
                }
                return map;
            }
            case 6: { var tag = ReadArg(d, ref pos, info); return new CborTag(tag, Read(d, ref pos, depth + 1)); }
            default:
                switch (info)
                {
                    case 20: return false;
                    case 21: return true;
                    case 22: case 23: return null;
                    case 25: { if (pos + 2 > d.Length) throw new CborException("eof"); var h = BinaryPrimitives.ReadHalfBigEndian(d.AsSpan(pos)); pos += 2; return (double)h; }
                    case 26: { if (pos + 4 > d.Length) throw new CborException("eof"); var f = BinaryPrimitives.ReadSingleBigEndian(d.AsSpan(pos)); pos += 4; return (double)f; }
                    case 27: { if (pos + 8 > d.Length) throw new CborException("eof"); var f = BinaryPrimitives.ReadDoubleBigEndian(d.AsSpan(pos)); pos += 8; return f; }
                    case < 24: return new CborTag(ulong.MaxValue, (long)info);
                    case 24: return new CborTag(ulong.MaxValue, (long)d[pos++]);
                    default: throw new CborException("Unsupported CBOR simple value");
                }
        }
    }
}
