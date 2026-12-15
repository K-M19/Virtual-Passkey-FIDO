using System.Net;
using System.Net.Sockets;
using System.Text;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.UsbIp;

public static class UsbIpStatus
{
    public const int OK = 0;
    public const int Stall = -32;
    internal const int ConnectionReset = -104;
}

public sealed class UsbIpDeviceSummary
{
    public string Path = "", BusID = "";
    public uint Busnum, Devnum, Speed;
    public ushort IdVendor, IdProduct, BcdDevice;
    public byte BDeviceClass, BDeviceSubclass, BDeviceProtocol, BConfigurationValue, BNumConfigurations, BNumInterfaces;
    public byte BInterfaceClass, BInterfaceSubclass, BInterfaceProtocol;

    public byte[] HeaderBytes()
    {
        var ms = new MemoryStream();
        ms.Write(Bytes.Pad(Encoding.ASCII.GetBytes(Path), 256));
        ms.Write(Bytes.Pad(Encoding.ASCII.GetBytes(BusID), 32));
        ms.Write(Bytes.BE32(Busnum)); ms.Write(Bytes.BE32(Devnum)); ms.Write(Bytes.BE32(Speed));
        ms.Write(Bytes.BE16(IdVendor)); ms.Write(Bytes.BE16(IdProduct)); ms.Write(Bytes.BE16(BcdDevice));
        ms.Write([BDeviceClass, BDeviceSubclass, BDeviceProtocol, BConfigurationValue, BNumConfigurations, BNumInterfaces]);
        return ms.ToArray();
    }

    public byte[] ToBytes() => Bytes.Concat(HeaderBytes(), [BInterfaceClass, BInterfaceSubclass, BInterfaceProtocol, 0]);
}

public interface IUsbIpDevice
{
    void HandleMessage(uint id, Action<byte[]?, int> onFinish, uint endpoint, byte[] setupBytes, byte[] transferBuffer);
    bool RemoveWaitingRequest(uint id);
    string BusID { get; }
    UsbIpDeviceSummary DeviceSummary();
    void Attached();
    void Detached();
}

public sealed class UsbIpServer
{
    static readonly Logger Logger = new("[USBIP] ", LogLevel.Trace);
    static readonly Logger ErrLogger = new("[ERR] ", LogLevel.Enabled);

    public static readonly IPEndPoint DefaultAddress = new(IPAddress.Loopback, 3240);
    const int MaxTransferLength = 64 * 1024;
    const ushort Version = 0x0111;
    const ushort OpReqDevlist = 0x8005, OpRepDevlist = 0x0005, OpReqImport = 0x8003, OpRepImport = 0x0003;
    const uint OpStatusOK = 0, OpStatusDeviceBusy = 2, OpStatusNoDevice = 4;
    const uint CmdSubmit = 1, CmdUnlink = 2, RetSubmit = 3, RetUnlink = 4;
    const uint DirOut = 0, DirIn = 1;

    readonly List<IUsbIpDevice> _devices;
    readonly object _mu = new();
    TcpListener? _listener;
    readonly HashSet<TcpClient> _conns = new();
    readonly HashSet<string> _imported = new();
    bool _closed;

    public Action<string, bool>? OnImportChanged { get; set; }

    public UsbIpServer(IEnumerable<IUsbIpDevice> devices) => _devices = devices.ToList();

    public bool Imported(string busId) { lock (_mu) return _imported.Contains(busId); }
    bool IsClosed { get { lock (_mu) return _closed; } }

    public async Task ListenAndServeAsync(IPEndPoint? address = null)
    {
        var listener = new TcpListener(address ?? DefaultAddress);
        listener.Start();
        lock (_mu)
        {
            if (_closed) { listener.Stop(); return; }
            _listener = listener;
        }
        Logger.Printf($"USB/IP server listening on {listener.LocalEndpoint}");
        while (true)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(); }
            catch (Exception e)
            {
                if (IsClosed) return;
                ErrLogger.Printf($"USB/IP accept failed: {e.Message}");
                await Task.Delay(100);
                continue;
            }
            if (client.Client.RemoteEndPoint is not IPEndPoint ep || !IPAddress.IsLoopback(ep.Address))
            {
                ErrLogger.Printf($"Rejected USB/IP connection from non-local address {client.Client.RemoteEndPoint}");
                client.Dispose();
                continue;
            }
            lock (_mu)
            {
                if (_closed) { client.Dispose(); return; }
                _conns.Add(client);
            }
            client.NoDelay = true;
            _ = Task.Run(() => ServeConn(client));
        }
    }

    public void Close()
    {
        TcpListener? listener;
        List<TcpClient> conns;
        lock (_mu) { _closed = true; listener = _listener; conns = _conns.ToList(); }
        try { listener?.Stop(); } catch { }
        foreach (var c in conns) try { c.Close(); } catch { }
    }

    void ServeConn(TcpClient client)
    {
        var conn = new Connection(this, client);
        try { conn.Handle(); }
        catch (Exception e) when (IsDisconnect(e) || IsClosed) { }
        catch (Exception e) { ErrLogger.Printf($"USB/IP connection {client.Client.RemoteEndPoint} failed: {e.Message}"); }
        finally
        {
            conn.Close();
            lock (_mu) _conns.Remove(client);
            Logger.Printf("USB/IP connection closed");
        }
    }

    static bool IsDisconnect(Exception e) => e is EOFException or ObjectDisposedException ||
        e is IOException { InnerException: SocketException } || e is SocketException;

    sealed class Connection(UsbIpServer server, TcpClient client)
    {
        readonly NetworkStream _stream = client.GetStream();
        readonly object _writeLock = new();
        bool _dead;

        byte[] Read(int n) => Bytes.ReadExactly(_stream, n);

        public void Handle()
        {
            while (true)
            {
                var h = new ByteReader(Read(8));
                h.U16BE(); var command = h.U16BE(); h.U32BE();
                switch (command)
                {
                    case OpReqDevlist:
                    {
                        var ms = new MemoryStream();
                        ms.Write(ControlHeader(OpRepDevlist, OpStatusOK));
                        ms.Write(Bytes.BE32((uint)server._devices.Count));
                        foreach (var d in server._devices) ms.Write(d.DeviceSummary().ToBytes());
                        Write(ms.ToArray());
                        break;
                    }
                    case OpReqImport:
                    {
                        var raw = Read(32);
                        var end = Array.IndexOf(raw, (byte)0);
                        var busId = Encoding.ASCII.GetString(raw, 0, end < 0 ? raw.Length : end);
                        var device = server._devices.FirstOrDefault(d => d.BusID == busId);
                        if (device == null)
                        {
                            ErrLogger.Printf($"USB/IP host asked for unknown device \"{busId}\"");
                            Write(ControlHeader(OpRepImport, OpStatusNoDevice));
                            return;
                        }
                        lock (server._mu)
                        {
                            if (!server._imported.Add(busId))
                            {
                                ErrLogger.Printf($"USB/IP host asked for device {busId}, which is already attached elsewhere");
                                Write(ControlHeader(OpRepImport, OpStatusDeviceBusy));
                                return;
                            }
                        }
                        ServeImport(busId, device);
                        return;
                    }
                    default: throw new InvalidDataException($"unknown USB/IP operation 0x{command:x}");
                }
            }
        }

        static byte[] ControlHeader(ushort command, uint status) => Bytes.Concat(Bytes.BE16(Version), Bytes.BE16(command), Bytes.BE32(status));

        void ServeImport(string busId, IUsbIpDevice device)
        {
            device.Attached();
            try
            {
                Write(Bytes.Concat(ControlHeader(OpRepImport, OpStatusOK), device.DeviceSummary().HeaderBytes()));
                server.OnImportChanged?.Invoke(busId, true);
                while (true)
                {
                    var h = new ByteReader(Read(20));
                    var command = h.U32BE(); var seq = h.U32BE(); h.U32BE(); var direction = h.U32BE(); var endpoint = h.U32BE();
                    switch (command)
                    {
                        case CmdSubmit: HandleSubmit(device, seq, direction, endpoint); break;
                        case CmdUnlink: HandleUnlink(device, seq); break;
                        default: throw new InvalidDataException($"unsupported USB/IP command {command}");
                    }
                }
            }
            finally
            {
                device.Detached();
                lock (server._mu) server._imported.Remove(busId);
                server.OnImportChanged?.Invoke(busId, false);
            }
        }

        static byte[] ReplyHeader(uint command, uint seq) => Bytes.Concat(Bytes.BE32(command), Bytes.BE32(seq), new byte[12]);

        void HandleSubmit(IUsbIpDevice device, uint seq, uint direction, uint endpoint)
        {
            var body = new ByteReader(Read(28));
            body.U32BE(); var length = body.U32BE(); body.U32BE(); body.U32BE(); body.U32BE();
            var setup = body.Take(8);
            if (length > MaxTransferLength) throw new InvalidDataException($"URB transfer length {length} exceeds the {MaxTransferLength} byte limit");
            var transferBuffer = new byte[length];
            if (direction == DirOut && length > 0) transferBuffer = Read((int)length);

            void OnReturn(byte[]? response, int status)
            {
                var actualLength = transferBuffer.Length;
                byte[] data = [];
                if (direction == DirIn)
                {
                    data = response ?? [];
                    if (data.Length > transferBuffer.Length) data = data[..transferBuffer.Length];
                    actualLength = data.Length;
                }
                if (status != UsbIpStatus.OK) { data = []; actualLength = 0; }
                var reply = Bytes.Concat(Bytes.BE32(status), Bytes.BE32((uint)actualLength), new byte[4 + 4 + 4 + 8]);
                Write(Bytes.Concat(ReplyHeader(RetSubmit, seq), reply, data));
            }
            device.HandleMessage(seq, OnReturn, endpoint, setup, transferBuffer);
        }

        void HandleUnlink(IUsbIpDevice device, uint seq)
        {
            var body = new ByteReader(Read(28));
            var unlinkSeq = body.U32BE();
            var status = device.RemoveWaitingRequest(unlinkSeq) ? UsbIpStatus.ConnectionReset : 0;
            Write(Bytes.Concat(ReplyHeader(RetUnlink, seq), Bytes.BE32(status), new byte[24]));
        }

        void Write(byte[] data)
        {
            lock (_writeLock)
            {
                if (_dead) return;
                try { _stream.Write(data); }
                catch (Exception e)
                {
                    _dead = true;
                    Logger.Printf($"USB/IP write failed, dropping connection: {e.Message}");
                    try { client.Close(); } catch { }
                }
            }
        }

        public void Close()
        {
            lock (_writeLock) _dead = true;
            try { client.Close(); } catch { }
        }
    }
}
