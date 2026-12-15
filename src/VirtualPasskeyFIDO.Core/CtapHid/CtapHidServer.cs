using System.Buffers.Binary;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.CtapHid;

public interface ICtapHidClient { byte[] HandleMessage(byte[] data); }

public interface ICtapContextHandler { byte[] HandleMessageContext(CancellationToken ct, uint channelId, byte[] data); }

public interface IPresenceReporter { bool UserPresenceNeeded(); }

internal enum CtapHidCommand : byte
{
    Msg = 0x83, Cbor = 0x90, Init = 0x86, Ping = 0x81, Cancel = 0x91, Error = 0xBF, Keepalive = 0xBB, Wink = 0x88, Lock = 0x84,
}

internal enum CtapHidError : byte
{
    None = 0, InvalidCommand = 0x01, InvalidParameter = 0x02, InvalidLength = 0x03, InvalidSequence = 0x04,
    MessageTimeout = 0x05, ChannelBusy = 0x06, LockRequired = 0x0A, InvalidChannel = 0x0B, Other = 0x7F,
}

internal sealed class CtapHidTransaction
{
    static readonly Logger Logger = new("[CTAPHID] ", LogLevel.Debug);
    public bool Done, Cancelled;
    public CtapHidError ErrorCode;
    public uint ChannelId;
    public CtapHidCommand Command;
    public ushort PayloadLength;
    byte _sequence;
    readonly List<byte> _payload = new();
    public byte[] Payload => _payload.ToArray();

    public CtapHidTransaction(byte[] message)
    {
        var r = new ByteReader(message);
        ChannelId = r.U32BE();
        var command = r.U8();
        if ((command & 0x80) == 0) { Logger.Printf($"INVALID COMMAND: {command:x}"); Error(CtapHidError.InvalidCommand); return; }
        Command = (CtapHidCommand)command;
        if (Command == CtapHidCommand.Cancel) { Cancel(); return; }
        PayloadLength = r.U16BE();
        _payload.AddRange(r.Rest());
        CheckComplete();
    }

    void CheckComplete()
    {
        if (_payload.Count >= PayloadLength)
        {
            _payload.RemoveRange(PayloadLength, _payload.Count - PayloadLength);
            Done = true;
        }
    }

    public void AddMessage(byte[] message)
    {
        if (Done) { Error(CtapHidError.Other); return; }
        var r = new ByteReader(message);
        if (r.U32BE() != ChannelId) { Error(CtapHidError.InvalidChannel); return; }
        var seq = r.U8();
        if (seq == (byte)CtapHidCommand.Cancel) { Cancel(); return; }
        if ((seq & 0x80) != 0 || seq != _sequence) { Error(CtapHidError.InvalidSequence); return; }
        _payload.AddRange(r.Rest());
        CheckComplete();
        if (!Done) _sequence++;
    }

    void Error(CtapHidError code) { Logger.Printf($"CTAPHID TRANSACTION ERROR: {code}"); Done = true; ErrorCode = code; _payload.Clear(); }
    void Cancel() { Done = true; Cancelled = true; _payload.Clear(); }
}

public sealed class CtapHidServer : Usb.IUsbDeviceDelegate, Usb.IHostAwareDelegate
{
    static readonly Logger Logger = new("[CTAPHID] ", LogLevel.Debug);
    static readonly Logger TraceLogger = new("[CTAPHID] ", LogLevel.Trace);
    static readonly Logger ErrLogger = new("[CTAPHID] ", LogLevel.Enabled);

    public const int MaxPacketSize = 64;
    const uint BroadcastChannel = 0xFFFFFFFF;
    const byte StatusProcessing = 1, StatusUpNeeded = 2;
    const byte CapabilityCBOR = 0x4;
    static readonly TimeSpan KeepaliveInterval = TimeSpan.FromMilliseconds(80);
    const int MaxChannels = 32;

    sealed class ActiveRequest(uint channelId, CancellationTokenSource cts)
    {
        public uint ChannelId { get; } = channelId;
        public CancellationTokenSource Cts { get; } = cts;
        public bool Abandoned;
    }

    readonly ICtapHidClient _ctapServer, _u2fServer;
    readonly object _mu = new();
    uint _maxChannelId;
    readonly Dictionary<uint, CtapHidTransaction?> _channels = new();
    readonly List<uint> _channelOrder = new();
    ActiveRequest? _active;
    readonly object _responsesLock = new();
    Action<byte[]>? _responseHandler;

    public CtapHidServer(ICtapHidClient ctapServer, ICtapHidClient u2fServer) { _ctapServer = ctapServer; _u2fServer = u2fServer; }

    public void SetResponseHandler(Action<byte[]> handler) { lock (_responsesLock) _responseHandler = handler; }

    void SendPackets(List<byte[]> packets)
    {
        lock (_responsesLock) { if (_responseHandler != null) foreach (var p in packets) _responseHandler(p); }
    }

    public void HandleMessage(byte[] message)
    {
        if (message.Length < 5) return;
        var channelId = BinaryPrimitives.ReadUInt32BigEndian(message);
        var isInit = (message[4] & 0x80) != 0;
        var command = (CtapHidCommand)message[4];

        if (channelId == BroadcastChannel) { if (isInit) HandleBroadcast(message); return; }

        bool exists;
        lock (_mu) exists = _channels.ContainsKey(channelId);
        if (!exists) { SendError(channelId, CtapHidError.InvalidChannel); return; }

        CtapHidTransaction? transaction;
        if (isInit)
        {
            switch (command)
            {
                case CtapHidCommand.Cancel:
                    SetTransaction(channelId, null);
                    CancelRequest(channelId);
                    return;
                case CtapHidCommand.Init:
                    SetTransaction(channelId, null);
                    CancelRequest(channelId);
                    var t = new CtapHidTransaction(message);
                    if (t.Done && t.ErrorCode == 0 && t.Payload.Length >= 8) SendInitResponse(channelId, t.Payload[..8], channelId);
                    return;
            }
            if (BusyWith() != null) { SendError(channelId, CtapHidError.ChannelBusy); return; }
            transaction = new CtapHidTransaction(message);
            SetTransaction(channelId, transaction);
        }
        else
        {
            lock (_mu) transaction = _channels.GetValueOrDefault(channelId);
            if (transaction == null) return;
            transaction.AddMessage(message);
        }

        if (!transaction.Done) return;
        SetTransaction(channelId, null);
        if (transaction.ErrorCode != 0) { SendError(channelId, transaction.ErrorCode); return; }
        if (transaction.Cancelled) { CancelRequest(channelId); return; }
        HandleFinalized(channelId, transaction.Command, transaction.Payload);
    }

    void SetTransaction(uint channelId, CtapHidTransaction? t) { lock (_mu) if (_channels.ContainsKey(channelId)) _channels[channelId] = t; }

    void HandleBroadcast(byte[] message)
    {
        var t = new CtapHidTransaction(message);
        if (!t.Done || t.ErrorCode != 0 || t.Cancelled) return;
        if (t.Command != CtapHidCommand.Init) { SendError(BroadcastChannel, CtapHidError.InvalidCommand); return; }
        if (t.Payload.Length < 8) { SendError(BroadcastChannel, CtapHidError.InvalidLength); return; }
        SendInitResponse(BroadcastChannel, t.Payload[..8], NewChannel());
    }

    void SendInitResponse(uint onChannel, byte[] nonce, uint newChannel) =>
        SendResponse(onChannel, CtapHidCommand.Init, Bytes.Concat(nonce, Bytes.BE32(newChannel), [2, 0, 0, 1, CapabilityCBOR]));

    void HandleFinalized(uint channelId, CtapHidCommand command, byte[] payload)
    {
        TraceLogger.Printf($"CTAPHID FINALIZED MESSAGE: {command} channel=0x{channelId:x} len={payload.Length}");
        switch (command)
        {
            case CtapHidCommand.Ping: SendResponse(channelId, CtapHidCommand.Ping, payload); break;
            case CtapHidCommand.Msg or CtapHidCommand.Cbor: StartRequest(channelId, command, payload); break;
            default: SendError(channelId, CtapHidError.InvalidCommand); break;
        }
    }

    ActiveRequest? BusyWith() { lock (_mu) return _active; }

    void StartRequest(uint channelId, CtapHidCommand command, byte[] payload)
    {
        var request = new ActiveRequest(channelId, new CancellationTokenSource());
        lock (_mu)
        {
            if (_active != null) { request.Cts.Dispose(); SendError(channelId, CtapHidError.ChannelBusy); return; }
            _active = request;
        }
        _ = Task.Run(() => RunRequest(request, command, payload));
    }

    void RunRequest(ActiveRequest request, CtapHidCommand command, byte[] payload)
    {
        Action? stopKeepalive = command == CtapHidCommand.Cbor ? StartKeepalive(request.ChannelId) : null;
        var response = CallHandler(request.Cts.Token, request.ChannelId, command, payload);
        stopKeepalive?.Invoke();
        bool abandoned;
        lock (_mu)
        {
            abandoned = request.Abandoned;
            if (_active == request) _active = null;
        }
        request.Cts.Dispose();
        if (abandoned) return;
        SendResponse(request.ChannelId, command, response);
    }

    byte[] CallHandler(CancellationToken ct, uint channelId, CtapHidCommand command, byte[] payload)
    {
        try
        {
            if (command == CtapHidCommand.Msg) return _u2fServer.HandleMessage(payload);
            if (_ctapServer is ICtapContextHandler h) return h.HandleMessageContext(ct, channelId, payload);
            return _ctapServer.HandleMessage(payload);
        }
        catch (Exception e)
        {
            ErrLogger.Printf($"{command} request failed: {e}");
            return command == CtapHidCommand.Cbor ? [0x7F]  : [0x6F, 0x00] ;
        }
    }

    Action StartKeepalive(uint channelId)
    {
        var gate = new object();
        var stopped = false;
        var timer = new Timer(_ =>
        {
            var status = _ctapServer is IPresenceReporter r && r.UserPresenceNeeded() ? StatusUpNeeded : StatusProcessing;
            lock (gate) { if (!stopped) SendResponse(channelId, CtapHidCommand.Keepalive, [status]); }
        }, null, KeepaliveInterval, KeepaliveInterval);
        return () =>
        {
            lock (gate) stopped = true;
            timer.Dispose();
        };
    }

    void CancelRequest(uint channelId)
    {
        ActiveRequest? active;
        lock (_mu) active = _active;
        if (active != null && active.ChannelId == channelId)
        {
            Logger.Printf($"CTAPHID_CANCEL: aborting request on channel 0x{channelId:x}");
            try { active.Cts.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    public void HostDisconnected()
    {
        ActiveRequest? active;
        lock (_mu)
        {
            active = _active;
            _active = null;
            if (active != null) active.Abandoned = true;
            _channels.Clear();
            _channelOrder.Clear();
        }
        if (active != null)
        {
            Logger.Printf($"Host disconnected: abandoning request on channel 0x{active.ChannelId:x}");
            try { active.Cts.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    uint NewChannel()
    {
        lock (_mu)
        {
            _maxChannelId++;
            if (_maxChannelId == 0 || _maxChannelId == BroadcastChannel) _maxChannelId = 1;
            var id = _maxChannelId;
            _channels[id] = null;
            _channelOrder.Add(id);
            var guard = _channelOrder.Count;
            while (_channelOrder.Count > MaxChannels && guard-- > 0)
            {
                var oldest = _channelOrder[0];
                _channelOrder.RemoveAt(0);
                if (_active != null && _active.ChannelId == oldest) { _channelOrder.Add(oldest); continue; }
                _channels.Remove(oldest);
            }
            return id;
        }
    }

    void SendResponse(uint channelId, CtapHidCommand command, byte[] payload) => SendPackets(CreateResponsePackets(channelId, command, payload));

    void SendError(uint channelId, CtapHidError error)
    {
        Logger.Printf($"CTAPHID ERROR: {error}");
        SendPackets(CreateResponsePackets(channelId, CtapHidCommand.Error, [(byte)error]));
    }

    internal static List<byte[]> CreateResponsePackets(uint channelId, CtapHidCommand command, byte[] payload)
    {
        var packets = new List<byte[]>();
        var sequence = -1;
        var offset = 0;
        var remaining = payload.Length;
        while (remaining > 0 || sequence < 0)
        {
            var packet = new byte[MaxPacketSize];
            BinaryPrimitives.WriteUInt32BigEndian(packet, channelId);
            int headerLen;
            if (sequence < 0) { packet[4] = (byte)command; BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(5), (ushort)remaining); headerLen = 7; }
            else { packet[4] = (byte)sequence; headerLen = 5; }
            var chunk = Math.Min(MaxPacketSize - headerLen, remaining);
            Array.Copy(payload, offset, packet, headerLen, chunk);
            offset += chunk; remaining -= chunk; sequence++;
            packets.Add(packet);
        }
        return packets;
    }
}
