using System.Threading.Channels;
using VirtualPasskeyFIDO.UsbIp;
using VirtualPasskeyFIDO.Util;

namespace VirtualPasskeyFIDO.Usb;

public interface IUsbDeviceDelegate
{
    void HandleMessage(byte[] transferBuffer);
    void SetResponseHandler(Action<byte[]> handler);
}

public interface IHostAwareDelegate { void HostDisconnected(); }

public sealed class UsbDevice : IUsbIpDevice
{
    static readonly Logger Logger = new("[USB] ", LogLevel.Trace);
    static readonly Logger ErrLogger = new("[USB] ", LogLevel.Enabled);

    const byte ConfigurationValue = 1;
    const byte DescDevice = 1, DescConfiguration = 2, DescString = 3, DescInterface = 4, DescEndpoint = 5, DescHID = 33, DescHIDReport = 34;
    const byte ReqGetStatus = 0, ReqClearFeature = 1, ReqSetFeature = 3, ReqSetAddress = 5, ReqGetDescriptor = 6,
               ReqGetConfiguration = 8, ReqSetConfiguration = 9, ReqGetInterface = 10, ReqSetInterface = 11;
    const byte HidGetIdle = 2, HidGetProtocol = 3, HidSetIdle = 10, HidSetProtocol = 11;
    const uint EndpointControl = 0, EndpointOutput = 1, EndpointInput = 2;
    const byte InterfaceClassHID = 3;

    readonly IUsbDeviceDelegate _delegate;
    readonly RequestBuffer _requestBuffer = new();
    readonly Channel<byte[]> _outReports = Channel.CreateBounded<byte[]>(256);

    public UsbDevice(IUsbDeviceDelegate @delegate)
    {
        _delegate = @delegate;
        _delegate.SetResponseHandler(r => _requestBuffer.Respond(r));
        _ = Task.Run(DeliverReports);
    }

    async Task DeliverReports()
    {
        await foreach (var report in _outReports.Reader.ReadAllAsync())
        {
            try { _delegate.HandleMessage(report); }
            catch (Exception e) { ErrLogger.Printf($"Dropped a HID report that crashed its handler: {e.Message}"); }
        }
    }

    public string BusID => "2-2";

    public UsbIpDeviceSummary DeviceSummary() => new()
    {
        Path = "/device/0", BusID = "2-2", Busnum = 2, Devnum = 2, Speed = 2,
        BNumConfigurations = 1, BNumInterfaces = 1, BInterfaceClass = InterfaceClassHID,
    };

    public bool RemoveWaitingRequest(uint id) => _requestBuffer.CancelRequest(id);
    public void Attached() => _requestBuffer.Reset();

    public void Detached()
    {
        _requestBuffer.Reset();
        if (_delegate is IHostAwareDelegate d) d.HostDisconnected();
    }

    public void HandleMessage(uint id, Action<byte[]?, int> onFinish, uint endpoint, byte[] setupBytes, byte[] data)
    {
        var r = new ByteReader(setupBytes);
        var setup = new Setup(r.U8(), r.U8(), r.U16LE(), r.U16LE(), r.U16LE());
        switch (endpoint)
        {
            case EndpointControl:
            {
                var (reply, status) = HandleControl(setup);
                if (status != UsbIpStatus.OK) Logger.Printf($"Stalling unsupported control request: {setup}");
                onFinish(reply, status);
                break;
            }
            case EndpointOutput:
                _requestBuffer.Request(id, response => onFinish(response, UsbIpStatus.OK));
                break;
            case EndpointInput:
                _outReports.Writer.WriteAsync(data).AsTask().Wait();
                onFinish(null, UsbIpStatus.OK);
                break;
            default:
                ErrLogger.Printf($"Transfer to unknown endpoint {endpoint}, stalling");
                onFinish(null, UsbIpStatus.Stall);
                break;
        }
    }

    readonly record struct Setup(byte BmRequestType, byte BRequest, ushort WValue, ushort WIndex, ushort WLength)
    {
        public int RequestClass => (BmRequestType >> 5) & 0b11;
        public int Recipient => BmRequestType & 0b11111;
    }

    (byte[]?, int) HandleControl(Setup setup)
    {
        if (setup.RequestClass == 0) return HandleStandard(setup);
        if (setup.RequestClass == 1 && setup.Recipient == 1) return HandleHID(setup);
        return (null, UsbIpStatus.Stall);
    }

    (byte[]?, int) HandleStandard(Setup s)
    {
        switch (s.BRequest)
        {
            case ReqGetStatus: return (s.Recipient == 0 ? [1, 0] : [0, 0], UsbIpStatus.OK);
            case ReqClearFeature or ReqSetFeature or ReqSetAddress or ReqSetInterface or ReqSetConfiguration: return (null, UsbIpStatus.OK);
            case ReqGetConfiguration: return ([ConfigurationValue], UsbIpStatus.OK);
            case ReqGetInterface: return ([0], UsbIpStatus.OK);
            case ReqGetDescriptor:
                var type = (byte)(s.WValue >> 8);
                var index = (byte)(s.WValue & 0xFF);
                var d = s.Recipient switch
                {
                    0 => GetDescriptor(type, index),
                    1 => type switch { DescHID => HidDescriptor(), DescHIDReport => HidReport, _ => null },
                    _ => null,
                };
                return d == null ? (null, UsbIpStatus.Stall) : (d, UsbIpStatus.OK);
        }
        return (null, UsbIpStatus.Stall);
    }

    static (byte[]?, int) HandleHID(Setup s) => s.BRequest switch
    {
        HidSetIdle or HidSetProtocol => (null, UsbIpStatus.OK),
        HidGetIdle => ([0], UsbIpStatus.OK),
        HidGetProtocol => ([1], UsbIpStatus.OK),
        _ => (null, UsbIpStatus.Stall),
    };

    static byte[]? GetDescriptor(byte type, byte index)
    {
        Logger.Printf($"GET DESCRIPTOR: Type: {type} Index: {index}");
        switch (type)
        {
            case DescDevice:
                return Bytes.Concat([18, DescDevice], Bytes.LE16(0x0110), [0, 0, 0, 64], Bytes.LE16(0), Bytes.LE16(0), Bytes.LE16(1), [1, 2, 3, 1]);
            case DescConfiguration:
            {
                var body = Bytes.Concat(
                    [9, DescInterface, 0, 0, 2, InterfaceClassHID, 0, 0, 5],
                    HidDescriptor(),
                    Bytes.Concat([7, DescEndpoint, 0b10000001, 0b00000011], Bytes.LE16(64), [255]),
                    Bytes.Concat([7, DescEndpoint, 0b00000010, 0b00000011], Bytes.LE16(64), [255]));
                var header = Bytes.Concat([9, DescConfiguration], Bytes.LE16((ushort)(9 + body.Length)), [1, ConfigurationValue, 4, 0b11000000, 0]);
                return Bytes.Concat(header, body);
            }
            case DescString:
                var message = StringDescriptor(index);
                return message == null ? null : Bytes.Concat([(byte)(2 + message.Length), DescString], message);
        }
        return null;
    }

    static byte[] HidDescriptor() => Bytes.Concat([9, DescHID], Bytes.LE16(0x0101), [0, 1, DescHIDReport], Bytes.LE16((ushort)HidReport.Length));

    static readonly byte[] HidReport =
    [
        0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01,
        0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
        0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
        0xC0,
    ];

    static byte[]? StringDescriptor(byte index) => index switch
    {
        0 => Bytes.LE16(0x0409),
        1 => Bytes.Utf16Encode("No Company"),
        2 => Bytes.Utf16Encode("Virtual Passkey FIDO"),
        3 => Bytes.Utf16Encode("No Serial Number"),
        4 => Bytes.Utf16Encode("String 4"),
        5 => Bytes.Utf16Encode("Default Interface"),
        _ => null,
    };
}
