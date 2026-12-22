using System.Runtime.InteropServices;
using VirtualPasskeyFIDO.UI;

namespace VirtualPasskeyFIDO.UI.Platform;

internal static class NativeFileDialog
{
    const uint ClsctxInprocServer = 1;
    const uint FosOverwritePrompt = 0x00000002;
    const uint FosNoChangeDir = 0x00000008;
    const uint FosPickFolders = 0x00000020;
    const uint FosForceFileSystem = 0x00000040;
    const uint FosPathMustExist = 0x00000800;
    const uint FosFileMustExist = 0x00001000;
    const uint FosDontAddToRecent = 0x02000000;
    const uint SigdnFileSystemPath = 0x80058000;
    const int HrCancelled = unchecked((int)0x800704C7);

    static readonly Guid FileOpenDialogClsid = new("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7");
    static readonly Guid FileSaveDialogClsid = new("C0B4E2F3-BA21-4773-8DBA-335EC946EB8B");
    static readonly Guid FileDialogIid = new("42F85136-DB7E-439C-85F1-E4075D135FC8");
    static readonly Guid ShellItemIid = new("43826D1E-E718-42EE-BC55-A1E261C37BFE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FilterSpec
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        [MarshalAs(UnmanagedType.LPWStr)] public string Pattern;
        public FilterSpec(string name, string pattern) { Name = name; Pattern = pattern; }
    }

    [ComImport, Guid("42F85136-DB7E-439C-85F1-E4075D135FC8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IFileDialog
    {
        [PreserveSig] int Show(IntPtr owner);
        [PreserveSig] int SetFileTypes(uint count, [In, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 0)] FilterSpec[] filters);
        [PreserveSig] int SetFileTypeIndex(uint index);
        [PreserveSig] int GetFileTypeIndex(out uint index);
        [PreserveSig] int Advise(IntPtr sink, out uint cookie);
        [PreserveSig] int Unadvise(uint cookie);
        [PreserveSig] int SetOptions(uint options);
        [PreserveSig] int GetOptions(out uint options);
        [PreserveSig] int SetDefaultFolder([MarshalAs(UnmanagedType.Interface)] IShellItem folder);
        [PreserveSig] int SetFolder([MarshalAs(UnmanagedType.Interface)] IShellItem folder);
        [PreserveSig] int GetFolder([MarshalAs(UnmanagedType.Interface)] out IShellItem folder);
        [PreserveSig] int GetCurrentSelection([MarshalAs(UnmanagedType.Interface)] out IShellItem item);
        [PreserveSig] int SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        [PreserveSig] int GetFileName(out IntPtr name);
        [PreserveSig] int SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        [PreserveSig] int SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
        [PreserveSig] int SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        [PreserveSig] int GetResult([MarshalAs(UnmanagedType.Interface)] out IShellItem item);
        [PreserveSig] int AddPlace([MarshalAs(UnmanagedType.Interface)] IShellItem item, uint location);
        [PreserveSig] int SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string extension);
        [PreserveSig] int Close(int result);
        [PreserveSig] int SetClientGuid(ref Guid guid);
        [PreserveSig] int ClearClientData();
        [PreserveSig] int SetFilter(IntPtr filter);
    }

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItem
    {
        [PreserveSig] int BindToHandler(IntPtr bindContext, ref Guid handler, ref Guid iid, out IntPtr result);
        [PreserveSig] int GetParent([MarshalAs(UnmanagedType.Interface)] out IShellItem parent);
        [PreserveSig] int GetDisplayName(uint nameType, out IntPtr name);
        [PreserveSig] int GetAttributes(uint mask, out uint attributes);
        [PreserveSig] int Compare([MarshalAs(UnmanagedType.Interface)] IShellItem other, uint hint, out int order);
    }

    [DllImport("ole32.dll", ExactSpelling = true, PreserveSig = true)]
    static extern int CoInitializeEx(IntPtr reserved, uint concurrencyMode);

    [DllImport("ole32.dll", ExactSpelling = true)]
    static extern void CoUninitialize();

    [DllImport("ole32.dll", ExactSpelling = true, PreserveSig = true)]
    static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint context, ref Guid iid,
        [MarshalAs(UnmanagedType.Interface)] out IFileDialog dialog);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    static extern int SHCreateItemFromParsingName(string path, IntPtr bindContext, ref Guid iid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItem item);

    [DllImport("user32.dll")]
    static extern IntPtr GetActiveWindow();

    public static string? Show(string title, BrowseMode mode, string startPath, string[] extensions, string defaultName)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();

        Marshal.ThrowExceptionForHR(CoInitializeEx(IntPtr.Zero, 0x2));
        try { return ShowOnInitializedComThread(title, mode, startPath, extensions, defaultName); }
        finally { CoUninitialize(); }
    }

    static string? ShowOnInitializedComThread(string title, BrowseMode mode, string startPath, string[] extensions, string defaultName)
    {
        var clsid = mode == BrowseMode.SaveFile ? FileSaveDialogClsid : FileOpenDialogClsid;
        var iid = FileDialogIid;
        Marshal.ThrowExceptionForHR(CoCreateInstance(ref clsid, IntPtr.Zero, ClsctxInprocServer, ref iid, out var dialog));
        try
        {
            Marshal.ThrowExceptionForHR(dialog.SetTitle(title));
            var options = FosNoChangeDir | FosForceFileSystem | FosDontAddToRecent;
            options |= mode switch
            {
                BrowseMode.OpenFile => FosPathMustExist | FosFileMustExist,
                BrowseMode.SaveFile => FosPathMustExist | FosOverwritePrompt,
                BrowseMode.Folder => FosPathMustExist | FosPickFolders,
                _ => 0,
            };
            Marshal.ThrowExceptionForHR(dialog.SetOptions(options));

            var fullStart = string.IsNullOrWhiteSpace(startPath) ? "" : Path.GetFullPath(startPath);
            var initialFolder = fullStart;
            var initialName = defaultName;
            if (fullStart != "" && !Directory.Exists(fullStart))
            {
                var parent = Path.GetDirectoryName(fullStart) ?? "";
                if (Directory.Exists(parent))
                {
                    initialFolder = parent;
                    if (initialName == "" || mode == BrowseMode.SaveFile)
                        initialName = Path.GetFileName(fullStart);
                }
            }

            if (initialFolder != "" && Directory.Exists(initialFolder))
            {
                var shellIid = ShellItemIid;
                if (SHCreateItemFromParsingName(initialFolder, IntPtr.Zero, ref shellIid, out var folder) >= 0)
                {
                    try { Marshal.ThrowExceptionForHR(dialog.SetFolder(folder)); }
                    finally { if (Marshal.IsComObject(folder)) Marshal.FinalReleaseComObject(folder); }
                }
            }

            if (mode != BrowseMode.Folder)
            {
                if (extensions.Length > 0)
                {
                    var pattern = string.Join(';', extensions.Select(e => "*" + (e.StartsWith('.') ? e : "." + e)));
                    Marshal.ThrowExceptionForHR(dialog.SetFileTypes(1, [new FilterSpec("Supported files", pattern)]));
                    Marshal.ThrowExceptionForHR(dialog.SetDefaultExtension(extensions[0].TrimStart('.')));
                }
                if (initialName != "")
                    Marshal.ThrowExceptionForHR(dialog.SetFileName(initialName));
            }

            var result = dialog.Show(GetActiveWindow());
            if (result == HrCancelled) return null;
            Marshal.ThrowExceptionForHR(result);

            Marshal.ThrowExceptionForHR(dialog.GetResult(out var selected));
            try
            {
                Marshal.ThrowExceptionForHR(selected.GetDisplayName(SigdnFileSystemPath, out var rawPath));
                try { return Marshal.PtrToStringUni(rawPath); }
                finally { Marshal.FreeCoTaskMem(rawPath); }
            }
            finally { if (Marshal.IsComObject(selected)) Marshal.FinalReleaseComObject(selected); }
        }
        finally { if (Marshal.IsComObject(dialog)) Marshal.FinalReleaseComObject(dialog); }
    }
}
