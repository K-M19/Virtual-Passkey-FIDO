using System.Text.Json.Serialization;
using VirtualPasskeyFIDO.Cbor;

namespace VirtualPasskeyFIDO.WebAuthn;

public sealed class PublicKeyCredentialRPEntity : ICborEncodable
{
    [JsonPropertyName("id")] public string ID { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    public object ToCbor() => new CborMap { ["id"] = ID, ["name"] = Name };
    public static PublicKeyCredentialRPEntity FromCbor(CborMap m) => new() { ID = m.Str("id") ?? "", Name = m.Str("name") ?? "" };
    public PublicKeyCredentialRPEntity Clone() => new() { ID = ID, Name = Name };
    public override string ToString() => $"RPEntity{{ ID: {ID}, Name: {Name} }}";
}

public sealed class PublicKeyCredentialUserEntity : ICborEncodable
{
    [JsonPropertyName("id")] public byte[] ID { get; set; } = [];
    [JsonPropertyName("display_name")] public string DisplayName { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    public object ToCbor() => new CborMap { ["id"] = ID, ["displayName"] = DisplayName, ["name"] = Name };
    public static PublicKeyCredentialUserEntity FromCbor(CborMap m) =>
        new() { ID = m.Bytes("id") ?? [], DisplayName = m.Str("displayName") ?? "", Name = m.Str("name") ?? "" };
    public PublicKeyCredentialUserEntity Clone() => new() { ID = (byte[])ID.Clone(), DisplayName = DisplayName, Name = Name };
    public override string ToString() => $"User{{ ID: {Util.Bytes.Hex(ID)}, DisplayName: {DisplayName}, Name: {Name} }}";
}

public sealed class PublicKeyCredentialDescriptor : ICborEncodable
{
    public string Type { get; set; } = "public-key";
    public byte[] ID { get; set; } = [];
    public List<string>? Transports { get; set; }
    public object ToCbor()
    {
        var m = new CborMap { ["type"] = Type, ["id"] = ID };
        if (Transports is { Count: > 0 }) m["transports"] = Transports;
        return m;
    }
    public static PublicKeyCredentialDescriptor FromCbor(CborMap m) => new()
    {
        Type = m.Str("type") ?? "", ID = m.Bytes("id") ?? [],
        Transports = m.List("transports")?.OfType<string>().ToList(),
    };
}

public sealed class PublicKeyCredentialParams
{
    public string Type { get; set; } = "";
    public long Algorithm { get; set; }
    public static PublicKeyCredentialParams FromCbor(CborMap m) => new() { Type = m.Str("type") ?? "", Algorithm = m.Long("alg") ?? 0 };
}

public sealed class KeyHandle : ICborEncodable
{
    public byte[] PrivateKey { get; set; } = [];
    public byte[] ApplicationID { get; set; } = [];
    public object ToCbor() => new CborMap { [1] = PrivateKey, [2] = ApplicationID };
    public static KeyHandle FromCbor(CborMap m) => new() { PrivateKey = m.Bytes(1) ?? [], ApplicationID = m.Bytes(2) ?? [] };
}
