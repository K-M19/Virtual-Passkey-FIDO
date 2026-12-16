using System.Buffers.Binary;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace VirtualPasskeyFIDO.Kdbx;

public static class KdbxText
{
    public static string NormalizeXml10(string? value)
    {
        if (string.IsNullOrEmpty(value)) return value ?? string.Empty;

        StringBuilder? output = null;
        void StartOutput(int prefixLength)
        {
            if (output != null) return;
            output = new StringBuilder(value.Length);
            output.Append(value.AsSpan(0, prefixLength));
        }

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                {
                    if (output != null) output.Append(c).Append(value[i + 1]);
                    i++;
                }
                else
                {
                    StartOutput(i);
                    output!.Append('\uFFFD');
                }
                continue;
            }

            if (char.IsLowSurrogate(c) || !IsXml10Char(c))
            {
                StartOutput(i);
                output!.Append('\uFFFD');
            }
            else
            {
                output?.Append(c);
            }
        }

        return output?.ToString() ?? value;
    }

    static bool IsXml10Char(char c) =>
        c is '\u0009' or '\u000A' or '\u000D' ||
        c is >= '\u0020' and <= '\uD7FF' ||
        c is >= '\uE000' and <= '\uFFFD';
}


internal static class KdbxXml
{
  
    public static void SetBeforeTimes(XElement parent, string name, string value)
    {
        var el = parent.Element(name);
        if (el != null) { el.Value = value; return; }
        el = new XElement(name, value);
        var times = parent.Element("Times");
        if (times != null) times.AddBeforeSelf(el); else parent.Add(el);
    }

    public static void SetTime(XElement times, string name)
    {
        var el = times.Element(name);
        if (el == null) { el = new XElement(name, ""); times.Add(el); }
        el.Value = KdbxTime.Now();
    }

    public static void NoteMove(XElement node, XElement? oldParent, XElement newParent)
    {
        if (oldParent is not { Name.LocalName: "Group" }) return;
        var oldId = oldParent.Element("UUID")?.Value;
        if (string.IsNullOrEmpty(oldId) || oldId == newParent.Element("UUID")?.Value) return;
        SetBeforeTimes(node, "PreviousParentGroup", oldId);
        if (node.Element("Times") is { } t) SetTime(t, "LocationChanged");
    }
}

public sealed class KdbxBinary(byte flags, byte[] data)
{
    public byte Flags { get; } = flags;
    public byte[] Data { get; } = data;
}

public sealed class KdbxDocument
{
    internal XDocument Xml { get; private set; }
    public List<KdbxBinary> Binaries { get; } = new();

    KdbxDocument(XDocument xml) => Xml = xml;

    public static KdbxDocument CreateNew(string databaseName, string rootGroupName)
    {
        var now = KdbxTime.Now();
        var root = new XElement("Group",
            new XElement("UUID", KdbxIds.ToXml(Guid.NewGuid())), new XElement("Name", rootGroupName), new XElement("Notes", ""),
            new XElement("IconID", 48), Times(now), new XElement("IsExpanded", "True"),
            new XElement("DefaultAutoTypeSequence", ""), new XElement("EnableAutoType", "null"), new XElement("EnableSearching", "null"),
            new XElement("LastTopVisibleEntry", KdbxIds.ToXml(Guid.Empty)));
        var file = new XElement("KeePassFile",
            new XElement("Meta",
                new XElement("Generator", "Virtual Passkey FIDO"),
                new XElement("DatabaseName", databaseName), new XElement("DatabaseNameChanged", now),
                new XElement("DatabaseDescription", ""), new XElement("DatabaseDescriptionChanged", now),
                new XElement("DefaultUserName", ""), new XElement("DefaultUserNameChanged", now),
                new XElement("MaintenanceHistoryDays", "365"), new XElement("Color", ""), new XElement("MasterKeyChanged", now),
                new XElement("MasterKeyChangeRec", "-1"), new XElement("MasterKeyChangeForce", "-1"),
                new XElement("MemoryProtection",
                    new XElement("ProtectTitle", "False"), new XElement("ProtectUserName", "False"), new XElement("ProtectPassword", "True"),
                    new XElement("ProtectURL", "False"), new XElement("ProtectNotes", "False")),
                new XElement("CustomIcons"),
                new XElement("RecycleBinEnabled", "False"), new XElement("RecycleBinUUID", KdbxIds.ToXml(Guid.Empty)),
                new XElement("RecycleBinChanged", now), new XElement("EntryTemplatesGroup", KdbxIds.ToXml(Guid.Empty)),
                new XElement("EntryTemplatesGroupChanged", now), new XElement("LastSelectedGroup", KdbxIds.ToXml(Guid.Empty)),
                new XElement("LastTopVisibleGroup", KdbxIds.ToXml(Guid.Empty)), new XElement("HistoryMaxItems", "10"),
                new XElement("HistoryMaxSize", "6291456"), new XElement("SettingsChanged", now), new XElement("CustomData")),
            new XElement("Root", root, new XElement("DeletedObjects")));
        return new KdbxDocument(new XDocument(new XDeclaration("1.0", "utf-8", "yes"), file));
    }

    internal static XElement Times(string now) => new("Times",
        new XElement("CreationTime", now), new XElement("LastModificationTime", now), new XElement("LastAccessTime", now),
        new XElement("ExpiryTime", now), new XElement("Expires", "False"), new XElement("UsageCount", "0"), new XElement("LocationChanged", now));

    internal static KdbxDocument Parse(byte[] xmlBytes, ChaCha20 stream, List<KdbxBinary> binaries)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreWhitespace = false };
        XDocument xml;
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(xmlBytes), settings);
            xml = XDocument.Load(reader, LoadOptions.PreserveWhitespace);
        }
        catch (XmlException e) { throw new InvalidDataException($"bad XML: {e.Message}", e); }
        if (xml.Root?.Name != "KeePassFile" || xml.Root.Element("Root")?.Element("Group") == null) throw new InvalidDataException("not a KeePass database");

        foreach (var value in ProtectedValues(xml))
        {
            byte[] raw;
            try { raw = Convert.FromBase64String(value.Value.Trim()); }
            catch (FormatException) { throw new InvalidDataException("bad protected value"); }
            stream.XorKeyStream(raw);
            value.Value = Encoding.UTF8.GetString(raw);
        }
        var doc = new KdbxDocument(xml);
        doc.Binaries.AddRange(binaries);
        return doc;
    }

    static IEnumerable<XElement> ProtectedValues(XDocument xml) =>
        xml.Descendants("Value").Where(v => string.Equals((string?)v.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase)).ToList();

    internal byte[] Serialize(ChaCha20 stream)
    {
        var copy = new XDocument(Xml);
        copy.Declaration = new XDeclaration("1.0", "utf-8", "yes");
        foreach (var value in ProtectedValues(copy))
        {
            var raw = Encoding.UTF8.GetBytes(value.Value);
            stream.XorKeyStream(raw);
            value.Value = Convert.ToBase64String(raw);
        }
        using var ms = new MemoryStream();
        using (var writer = XmlWriter.Create(ms, new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = false, OmitXmlDeclaration = false }))
            copy.Save(writer);
        return ms.ToArray();
    }


    internal void UpgradeTo41()
    {
        foreach (var entry in Xml.Descendants("Entry").Where(e => e.Parent is { Name.LocalName: "Group" }))
        {
            if (entry.Element("QualityCheck") != null) continue;
            var password = entry.Elements("String").FirstOrDefault(s => s.Element("Key")?.Value == "Password")?.Element("Value")?.Value;
            if (string.IsNullOrEmpty(password)) KdbxXml.SetBeforeTimes(entry, "QualityCheck", "False");
        }
    }

    void RecordDeleted(Guid id)
    {
        var list = RootElement.Element("DeletedObjects");
        if (list == null) { list = new XElement("DeletedObjects"); RootElement.Add(list); }
        list.Add(new XElement("DeletedObject", new XElement("UUID", KdbxIds.ToXml(id)), new XElement("DeletionTime", KdbxTime.Now())));
    }

    XElement RootElement => Xml.Root!.Element("Root")!;
    XElement MetaElement => Xml.Root!.Element("Meta")!;
    public KdbGroup RootGroup => new(RootElement.Element("Group")!);

    public string DatabaseName => MetaElement.Element("DatabaseName")?.Value ?? "";

    public IEnumerable<KdbGroup> AllGroups()
    {
        var stack = new Stack<KdbGroup>();
        stack.Push(RootGroup);
        while (stack.Count > 0)
        {
            var g = stack.Pop();
            yield return g;
            foreach (var child in g.Groups.Reverse()) stack.Push(child);
        }
    }

    public IEnumerable<KdbEntry> AllEntries() => AllGroups().SelectMany(g => g.Entries);

    public KdbGroup? FindGroup(Guid id) => AllGroups().FirstOrDefault(g => g.Uuid == id);
    public KdbEntry? FindEntry(Guid id) => AllEntries().FirstOrDefault(e => e.Uuid == id);

    XElement IconsElement
    {
        get
        {
            var el = MetaElement.Element("CustomIcons");
            if (el == null)
            {
                el = new XElement("CustomIcons");
                var anchor = MetaElement.Element("MemoryProtection");
                if (anchor != null) anchor.AddAfterSelf(el); else MetaElement.Add(el);
            }
            return el;
        }
    }

    public IEnumerable<(Guid Id, byte[] Png)> CustomIcons()
    {
        foreach (var icon in IconsElement.Elements("Icon"))
        {
            if (!KdbxIds.TryFromXml(icon.Element("UUID")?.Value, out var id)) continue;
            byte[] png;
            try { png = Convert.FromBase64String(icon.Element("Data")?.Value.Trim() ?? ""); } catch (FormatException) { continue; }
            yield return (id, png);
        }
    }

    public byte[]? GetCustomIcon(Guid id) => CustomIcons().Where(i => i.Id == id).Select(i => i.Png).FirstOrDefault();

    public Guid AddCustomIcon(byte[] png, string? name = null)
    {
        foreach (var (id, existing) in CustomIcons()) if (existing.AsSpan().SequenceEqual(png)) return id;
        var newId = Guid.NewGuid();
        var icon = new XElement("Icon", new XElement("UUID", KdbxIds.ToXml(newId)), new XElement("Data", Convert.ToBase64String(png)));
        if (!string.IsNullOrEmpty(name)) icon.Add(new XElement("Name", KdbxText.NormalizeXml10(name)));  
        icon.Add(new XElement("LastModificationTime", KdbxTime.Now()));                                  
        IconsElement.Add(icon);
        return newId;
    }

    public void PruneUnusedIcons()
    {
        var used = new HashSet<Guid>();
        foreach (var el in Xml.Descendants("CustomIconUUID"))
            if (KdbxIds.TryFromXml(el.Value, out var id)) used.Add(id);
        foreach (var icon in IconsElement.Elements("Icon").ToList())
        {
            var hasId = KdbxIds.TryFromXml(icon.Element("UUID")?.Value, out var id);
            if (hasId && used.Contains(id)) continue;
            icon.Remove();
            if (hasId) RecordDeleted(id);
        }
    }
}

public static class KdbxIds
{
    public static string ToXml(Guid id) => Convert.ToBase64String(id.ToByteArray(bigEndian: true));

    public static bool TryFromXml(string? text, out Guid id)
    {
        id = Guid.Empty;
        if (string.IsNullOrWhiteSpace(text)) return false;
        try
        {
            var bytes = Convert.FromBase64String(text.Trim());
            if (bytes.Length != 16) return false;
            id = new Guid(bytes, bigEndian: true);
            return true;
        }
        catch (FormatException) { return false; }
    }
}

public static class KdbxTime
{
    public static string Format(DateTime utc)
    {
        var secs = new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToUnixTimeSeconds() + 62135596800;
        var b = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(b, secs);
        return Convert.ToBase64String(b);
    }

    public static string Now() => Format(DateTime.UtcNow);

    public static DateTime? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        try
        {
            var b = Convert.FromBase64String(text.Trim());
            if (b.Length == 8) return DateTime.UnixEpoch.AddSeconds(BinaryPrimitives.ReadInt64LittleEndian(b) - 62135596800);
        }
        catch (FormatException) { }
        return DateTime.TryParse(text, null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
    }
}

public sealed class KdbGroup
{
    internal XElement El { get; }
    internal KdbGroup(XElement el) => El = el;

    public Guid Uuid { get { KdbxIds.TryFromXml(El.Element("UUID")?.Value, out var id); return id; } }
    public string Name { get => El.Element("Name")?.Value ?? ""; set { Child("Name", after: "UUID").Value = value; Touch(); } }
    public string Notes { get => El.Element("Notes")?.Value ?? ""; set { Child("Notes", after: "Name").Value = value; Touch(); } }
    public int IconId { get => int.TryParse(El.Element("IconID")?.Value, out var i) ? i : 0; set => Child("IconID", after: "Notes").Value = value.ToString(); }

    public List<string> Tags
    {
        get => (El.Element("Tags")?.Value ?? "").Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToList();
        set
        {
            var joined = string.Join(";", value.Select(t => t.Trim()).Where(t => t.Length > 0).Distinct());
            if (joined.Length == 0) El.Element("Tags")?.Remove(); else Child("Tags", after: "Notes").Value = joined;
            Touch();
        }
    }

   
    public Guid? PreviousParentGroup => KdbxIds.TryFromXml(El.Element("PreviousParentGroup")?.Value, out var id) ? id : null;

    public Guid? CustomIconUuid
    {
        get => KdbxIds.TryFromXml(El.Element("CustomIconUUID")?.Value, out var id) ? id : null;
        set
        {
            El.Element("CustomIconUUID")?.Remove();
            if (value is { } id) Child("IconID", after: "Notes").AddAfterSelf(new XElement("CustomIconUUID", KdbxIds.ToXml(id)));
        }
    }

    public KdbGroup? Parent => El.Parent is { Name.LocalName: "Group" } p ? new KdbGroup(p) : null;
    public IEnumerable<KdbGroup> Groups => El.Elements("Group").Select(e => new KdbGroup(e)).ToList();
    public IEnumerable<KdbEntry> Entries => El.Elements("Entry").Select(e => new KdbEntry(e)).ToList();

    XElement Child(string name, string after)
    {
        var el = El.Element(name);
        if (el != null) return el;
        el = new XElement(name, "");
        var anchor = El.Element(after);
        if (anchor != null) anchor.AddAfterSelf(el); else El.AddFirst(el);
        return el;
    }

    void Touch()
    {
        var t = El.Element("Times");
        if (t == null) return;
        var now = KdbxTime.Now();
        (t.Element("LastModificationTime") ?? AddTime(t, "LastModificationTime")).Value = now;
    }

    static XElement AddTime(XElement times, string name) { var e = new XElement(name, ""); times.Add(e); return e; }

    public KdbGroup AddGroup(string name)
    {
        var now = KdbxTime.Now();
        var el = new XElement("Group",
            new XElement("UUID", KdbxIds.ToXml(Guid.NewGuid())), new XElement("Name", name), new XElement("Notes", ""), new XElement("IconID", 48),
            KdbxDocument.Times(now), new XElement("IsExpanded", "True"), new XElement("DefaultAutoTypeSequence", ""),
            new XElement("EnableAutoType", "null"), new XElement("EnableSearching", "null"), new XElement("LastTopVisibleEntry", KdbxIds.ToXml(Guid.Empty)));
        var lastEntry = El.Elements("Entry").LastOrDefault();
        var lastGroup = El.Elements("Group").LastOrDefault();
        if (lastGroup != null) lastGroup.AddAfterSelf(el);
        else if (lastEntry != null) lastEntry.AddAfterSelf(el);
        else El.Add(el);
        return new KdbGroup(el);
    }

    public KdbEntry AddEntry(KdbEntry entry)
    {
        var oldParent = entry.El.Parent;
        if (oldParent != null) entry.El.Remove();
        var lastEntry = El.Elements("Entry").LastOrDefault();
        var firstGroup = El.Elements("Group").FirstOrDefault();
        if (lastEntry != null) lastEntry.AddAfterSelf(entry.El);
        else if (firstGroup != null) firstGroup.AddBeforeSelf(entry.El);
        else El.Add(entry.El);
        KdbxXml.NoteMove(entry.El, oldParent, El);
        return entry;
    }

    public void Remove() { if (El.Parent != null) El.Remove(); }

    public bool Contains(KdbGroup other)
    {
        for (var e = other.El; e != null; e = e.Parent)
            if (ReferenceEquals(e, El)) return true;
        return false;
    }

    public void MoveTo(KdbGroup newParent)
    {
        var oldParent = El.Parent;
        if (oldParent != null) El.Remove();
        var lastGroup = newParent.El.Elements("Group").LastOrDefault();
        var lastEntry = newParent.El.Elements("Entry").LastOrDefault();
        if (lastGroup != null) lastGroup.AddAfterSelf(El);
        else if (lastEntry != null) lastEntry.AddAfterSelf(El);
        else newParent.El.Add(El);
        KdbxXml.NoteMove(El, oldParent, newParent.El);
    }
}

public sealed class KdbEntry
{
    internal XElement El { get; }
    internal KdbEntry(XElement el) => El = el;

    public static KdbEntry Create(string title)
    {
        var now = KdbxTime.Now();
        var el = new XElement("Entry",
            new XElement("UUID", KdbxIds.ToXml(Guid.NewGuid())), new XElement("IconID", 0), new XElement("ForegroundColor", ""),
            new XElement("BackgroundColor", ""), new XElement("OverrideURL", ""), new XElement("Tags", ""),
            new XElement("QualityCheck", "False"), 
            KdbxDocument.Times(now));
        var entry = new KdbEntry(el);
        entry.Set("Title", title);
        entry.Set("UserName", "");
        entry.Set("Password", "", protect: true);
        entry.Set("URL", "");
        entry.Set("Notes", "");
        return entry;
    }

   
    public bool QualityCheck
    {
        get => !string.Equals(El.Element("QualityCheck")?.Value, "False", StringComparison.OrdinalIgnoreCase);
        set => KdbxXml.SetBeforeTimes(El, "QualityCheck", value ? "True" : "False");
    }

   
    public Guid? PreviousParentGroup => KdbxIds.TryFromXml(El.Element("PreviousParentGroup")?.Value, out var id) ? id : null;

    public Guid Uuid
    {
        get { KdbxIds.TryFromXml(El.Element("UUID")?.Value, out var id); return id; }
        set { (El.Element("UUID") ?? AddChild("UUID")).Value = KdbxIds.ToXml(value); }
    }
    public KdbGroup? Group => El.Parent is { Name.LocalName: "Group" } p ? new KdbGroup(p) : null;

    XElement? StringEl(string key) => El.Elements("String").FirstOrDefault(s => s.Element("Key")?.Value == key);

    public string? Get(string key) => StringEl(key)?.Element("Value")?.Value;
    public bool Has(string key) => StringEl(key) != null;
    public bool IsProtected(string key) => string.Equals((string?)StringEl(key)?.Element("Value")?.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<string> Keys => El.Elements("String").Select(s => s.Element("Key")?.Value ?? "").ToList();

    public void Set(string key, string value, bool protect = false)
    {
        if (string.Equals(key, "Notes", StringComparison.Ordinal))
            value = KdbxText.NormalizeXml10(value);

        var s = StringEl(key);
        if (s == null)
        {
            s = new XElement("String", new XElement("Key", key), new XElement("Value", ""));
            var last = El.Elements("String").LastOrDefault();
            if (last != null) last.AddAfterSelf(s);
            else El.Element("Times")?.AddAfterSelf(s);
            if (s.Parent == null) El.Add(s);
        }
        var v = s.Element("Value")!;
        v.Value = value;
        v.SetAttributeValue("Protected", protect ? "True" : null);
    }

    public void Remove(string key) => StringEl(key)?.Remove();

    public string Title { get => Get("Title") ?? ""; set { Set("Title", value); Touch(); } }
    public string UserName { get => Get("UserName") ?? ""; set { Set("UserName", value); Touch(); } }
    public string Url { get => Get("URL") ?? ""; set { Set("URL", value); Touch(); } }
    public string Notes { get => Get("Notes") ?? ""; set { Set("Notes", value); Touch(); } }

    public List<string> Tags
    {
        get => (El.Element("Tags")?.Value ?? "").Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToList();
        set
        {
            var el = El.Element("Tags");
            if (el == null) { el = new XElement("Tags", ""); (El.Element("OverrideURL") ?? El.Element("IconID"))?.AddAfterSelf(el); if (el.Parent == null) El.AddFirst(el); }
            el.Value = string.Join(";", value.Select(t => t.Trim()).Where(t => t.Length > 0).Distinct());
            Touch();
        }
    }

    public int IconId
    {
        get => int.TryParse(El.Element("IconID")?.Value, out var i) ? i : 0;
        set { (El.Element("IconID") ?? AddChild("IconID")).Value = value.ToString(); }
    }

    public Guid? CustomIconUuid
    {
        get => KdbxIds.TryFromXml(El.Element("CustomIconUUID")?.Value, out var id) ? id : null;
        set
        {
            El.Element("CustomIconUUID")?.Remove();
            if (value is { } id) (El.Element("IconID") ?? AddChild("IconID")).AddAfterSelf(new XElement("CustomIconUUID", KdbxIds.ToXml(id)));
            Touch();
        }
    }

    XElement AddChild(string name) { var e = new XElement(name, ""); El.Element("UUID")?.AddAfterSelf(e); if (e.Parent == null) El.AddFirst(e); return e; }

    public DateTime? Created => KdbxTime.Parse(El.Element("Times")?.Element("CreationTime")?.Value);
    public DateTime? Modified => KdbxTime.Parse(El.Element("Times")?.Element("LastModificationTime")?.Value);

    public void Touch()
    {
        var t = El.Element("Times");
        if (t == null) return;
        var e = t.Element("LastModificationTime");
        if (e == null) { e = new XElement("LastModificationTime", ""); t.Add(e); }
        e.Value = KdbxTime.Now();
    }

    public void Remove() { if (El.Parent != null) El.Remove(); }
}
