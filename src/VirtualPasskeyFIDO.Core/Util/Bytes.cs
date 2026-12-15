using System.Buffers.Binary;
using System.Text;

namespace VirtualPasskeyFIDO.Util;

public sealed class EOFException(string message, Exception? inner = null) : IOException(message, inner);

public static class Bytes
{
    public static byte[] Concat(params byte[][] arrays)
    {
        var total = 0;
        foreach (var a in arrays) total += a.Length;
        var output = new byte[total];
        var offset = 0;
        foreach (var a in arrays) { Buffer.BlockCopy(a, 0, output, offset, a.Length); offset += a.Length; }
        return output;
    }

    public static byte[] Pad(byte[] src, int size)
    {
        var dst = new byte[size];
        Array.Copy(src, dst, Math.Min(src.Length, size));
        return dst;
    }

    public static byte[] Slice(byte[] src, int start, int length)
    {
        var dst = new byte[length];
        Array.Copy(src, start, dst, 0, length);
        return dst;
    }

    public static byte[] BE16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, v); return b; }
    public static byte[] BE32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }
    public static byte[] BE32(int v) { var b = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(b, v); return b; }
    public static byte[] BE64(ulong v) { var b = new byte[8]; BinaryPrimitives.WriteUInt64BigEndian(b, v); return b; }
    public static byte[] LE16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16LittleEndian(b, v); return b; }
    public static byte[] LE32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, v); return b; }

    public static byte[] Utf16Encode(string message) => Encoding.Unicode.GetBytes(message);

    public static string CStringToString(byte[] data)
    {
        var i = Array.IndexOf(data, (byte)0);
        if (i < 0) throw new InvalidDataException("No null termination in CString");
        return Encoding.UTF8.GetString(data, 0, i);
    }

    public static bool Equal(byte[]? a, byte[]? b)
    {
        if (a == null || b == null) return a == b;
        return a.AsSpan().SequenceEqual(b);
    }

    public static string Hex(byte[]? data) => data == null ? "" : Convert.ToHexStringLower(data);

    public static byte[] ReadExactly(Stream stream, int length, string what = "Could not read data")
    {
        var buffer = new byte[length];
        try { stream.ReadExactly(buffer, 0, length); }
        catch (EndOfStreamException e) { throw new EOFException(what, e); }
        catch (IOException e) { throw new EOFException(what, e); }
        catch (ObjectDisposedException e) { throw new EOFException(what, e); }
        return buffer;
    }
}

public sealed class ByteReader(byte[] data, int offset = 0)
{
    int _pos = offset;
    public int Remaining => data.Length - _pos;
    public int Position => _pos;

    void Need(int n) { if (Remaining < n) throw new EOFException("Could not read data"); }
    public byte U8() { Need(1); return data[_pos++]; }
    public ushort U16BE() { Need(2); var v = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(_pos)); _pos += 2; return v; }
    public uint U32BE() { Need(4); var v = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(_pos)); _pos += 4; return v; }
    public int I32BE() { Need(4); var v = BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(_pos)); _pos += 4; return v; }
    public ushort U16LE() { Need(2); var v = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(_pos)); _pos += 2; return v; }
    public uint U32LE() { Need(4); var v = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(_pos)); _pos += 4; return v; }
    public ulong U64LE() { Need(8); var v = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(_pos)); _pos += 8; return v; }
    public byte[] Take(int n) { Need(n); var r = Bytes.Slice(data, _pos, n); _pos += n; return r; }
    public byte[] Rest() { var r = Bytes.Slice(data, _pos, Remaining); _pos = data.Length; return r; }
}
