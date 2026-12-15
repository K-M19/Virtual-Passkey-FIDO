using System.Runtime.InteropServices;

namespace VirtualPasskeyFIDO.UI.Platform;

internal static class ScreenCaptureProtection
{
    const uint WdaNone = 0x00000000;
    const uint WdaMonitor = 0x00000001;
    const uint WdaExcludeFromCapture = 0x00000011;

    [DllImport("user32.dll")]
    static extern IntPtr GetActiveWindow();

    [DllImport("user32.dll")]
    static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("kernel32.dll")]
    static extern uint GetCurrentProcessId();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetWindowDisplayAffinity(IntPtr window, uint affinity);

    public static bool TryEnable(out string error)
    {
        error = "";
        if (!OperatingSystem.IsWindows())
        {
            error = "Windows screen-capture protection is unavailable on this platform.";
            return false;
        }

        var window = GetActiveWindow();
        if (!IsOwnWindow(window)) window = GetForegroundWindow();
        if (!IsOwnWindow(window))
        {
            error = "The Virtual Passkey FIDO window handle is not available yet.";
            return false;
        }

        if (SetWindowDisplayAffinity(window, WdaExcludeFromCapture) || SetWindowDisplayAffinity(window, WdaMonitor))
            return true;

        error = $"Windows rejected screen-capture protection (error {Marshal.GetLastWin32Error()}).";
        return false;
    }

    static bool IsOwnWindow(IntPtr window)
    {
        if (window == IntPtr.Zero) return false;
        _ = GetWindowThreadProcessId(window, out var processId);
        return processId == GetCurrentProcessId();
    }
}
