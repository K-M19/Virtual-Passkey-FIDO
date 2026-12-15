using System.Buffers.Binary;
using System.IO.Compression;

namespace VirtualPasskeyFIDO.UI;

public static class PngDecoder
{
    public static (int Width, int Height, byte[] Rgba) Decode(byte[] png)
    {
        byte[] signature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        if (png.Length < 8 || !png.AsSpan(0, 8).SequenceEqual(signature)) throw new InvalidDataException("not a PNG file");
        int width = 0, height = 0, depth = 8, colorType = 0;
        byte[] palette = [], trns = [];
        var idat = new MemoryStream();
        var pos = 8;
        while (pos + 8 <= png.Length)
        {
            var length = (int)BinaryPrimitives.ReadUInt32BigEndian(png.AsSpan(pos));
            if (length < 0 || pos + 12 + length > png.Length) throw new InvalidDataException("damaged PNG");
            var type = System.Text.Encoding.ASCII.GetString(png, pos + 4, 4);
            var data = png.AsSpan(pos + 8, length);
            switch (type)
            {
                case "IHDR":
                    width = (int)BinaryPrimitives.ReadUInt32BigEndian(data);
                    height = (int)BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
                    depth = data[8]; colorType = data[9];
                    if (data[12] != 0) throw new InvalidDataException("interlaced PNG is not supported: save the image without interlacing");
                    if (width <= 0 || height <= 0 || (long)width * height > 64_000_000) throw new InvalidDataException("the image is too large");
                    break;
                case "PLTE": palette = data.ToArray(); break;
                case "tRNS": trns = data.ToArray(); break;
                case "IDAT": idat.Write(data); break;
            }
            if (type == "IEND") break;
            pos += 12 + length;
        }
        if (width == 0) throw new InvalidDataException("not a PNG file");

        var channels = colorType switch { 0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4, _ => throw new InvalidDataException("unknown PNG colour type") };
        if (depth is not (1 or 2 or 4 or 8 or 16)) throw new InvalidDataException("bad PNG bit depth");
        var bitsPerPixel = channels * depth;
        var bpp = Math.Max(1, bitsPerPixel / 8);
        var stride = (width * bitsPerPixel + 7) / 8;
        var raw = new byte[(stride + 1) * height];
        idat.Position = 0;
        using (var z = new ZLibStream(idat, CompressionMode.Decompress)) z.ReadExactly(raw);

        var pixels = new byte[stride * height];
        for (var y = 0; y < height; y++)
        {
            var filter = raw[y * (stride + 1)];
            var src = raw.AsSpan(y * (stride + 1) + 1, stride);
            var cur = pixels.AsSpan(y * stride, stride);
            var prev = y > 0 ? pixels.AsSpan((y - 1) * stride, stride) : new byte[stride];
            for (var i = 0; i < stride; i++)
            {
                int a = i >= bpp ? cur[i - bpp] : 0, b = prev[i], c = i >= bpp ? prev[i - bpp] : 0;
                cur[i] = (byte)(src[i] + filter switch
                {
                    0 => 0, 1 => a, 2 => b, 3 => (a + b) / 2, 4 => Paeth(a, b, c),
                    _ => throw new InvalidDataException("bad PNG filter"),
                });
            }
        }

        int Sample(int y, int x, int ch)
        {
            var row = y * stride;
            switch (depth)
            {
                case 8: return pixels[row + x * channels + ch];
                case 16: return pixels[row + (x * channels + ch) * 2] << 8 | pixels[row + (x * channels + ch) * 2 + 1];
                default:
                {
                    var bit = (x * channels + ch) * depth;
                    return (pixels[row + bit / 8] >> (8 - depth - bit % 8)) & ((1 << depth) - 1);
                }
            }
        }
        var max = (1 << depth) - 1;
        int To8(int v) => depth == 8 ? v : depth == 16 ? v >> 8 : v * 255 / max;

        var rgba = new byte[width * height * 4];
        for (var y = 0; y < height; y++)
            for (var x = 0; x < width; x++)
            {
                int r, g, b, a = 255;
                switch (colorType)
                {
                    case 0:
                    {
                        var v = Sample(y, x, 0);
                        r = g = b = To8(v);
                        if (trns.Length >= 2 && v == (trns[0] << 8 | trns[1])) a = 0;
                        break;
                    }
                    case 2:
                    {
                        int sr = Sample(y, x, 0), sg = Sample(y, x, 1), sb = Sample(y, x, 2);
                        r = To8(sr); g = To8(sg); b = To8(sb);
                        if (trns.Length >= 6 && sr == (trns[0] << 8 | trns[1]) && sg == (trns[2] << 8 | trns[3]) && sb == (trns[4] << 8 | trns[5])) a = 0;
                        break;
                    }
                    case 3:
                    {
                        var idx = Sample(y, x, 0);
                        if (idx * 3 + 2 >= palette.Length) throw new InvalidDataException("bad PNG palette index");
                        r = palette[idx * 3]; g = palette[idx * 3 + 1]; b = palette[idx * 3 + 2];
                        if (idx < trns.Length) a = trns[idx];
                        break;
                    }
                    case 4: r = g = b = To8(Sample(y, x, 0)); a = To8(Sample(y, x, 1)); break;
                    default: r = To8(Sample(y, x, 0)); g = To8(Sample(y, x, 1)); b = To8(Sample(y, x, 2)); a = To8(Sample(y, x, 3)); break;
                }
                var o = (y * width + x) * 4;
                rgba[o] = (byte)r; rgba[o + 1] = (byte)g; rgba[o + 2] = (byte)b; rgba[o + 3] = (byte)a;
            }
        return (width, height, rgba);
    }

    static int Paeth(int a, int b, int c)
    {
        var p = a + b - c;
        int pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c);
        return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
    }
}

public static class PngEncoder
{
    static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        var c = (uint)n;
        for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        return c;
    }).ToArray();

    static uint Crc(ReadOnlySpan<byte> data, uint crc = 0xFFFFFFFF)
    {
        foreach (var b in data) crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
        return crc;
    }

    static void Chunk(Stream s, string type, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        s.Write(len);
        var typeBytes = System.Text.Encoding.ASCII.GetBytes(type);
        s.Write(typeBytes);
        s.Write(data);
        var crc = ~Crc(data, Crc(typeBytes));
        Span<byte> c = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(c, crc);
        s.Write(c);
    }

    public static byte[] Encode(int width, int height, byte[] rgba)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        var ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr, (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4), (uint)height);
        ihdr[8] = 8; ihdr[9] = 6;
        Chunk(ms, "IHDR", ihdr);

        var raw = new byte[(width * 4 + 1) * height];
        for (var y = 0; y < height; y++) Buffer.BlockCopy(rgba, y * width * 4, raw, y * (width * 4 + 1) + 1, width * 4);
        using var z = new MemoryStream();
        using (var zs = new ZLibStream(z, CompressionLevel.Optimal, leaveOpen: true)) zs.Write(raw);
        Chunk(ms, "IDAT", z.ToArray());
        Chunk(ms, "IEND", []);
        return ms.ToArray();
    }
}
