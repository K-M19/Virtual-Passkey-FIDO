using System.Runtime.InteropServices;

namespace VirtualPasskeyFIDO.UI;

static class NativePreload
{
    public static void Run()
    {
        try
        {
            var dirs = new List<string>();
            if (AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") is string list)
                dirs.AddRange(list.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries));
            dirs.Add(AppContext.BaseDirectory);
            if (Environment.ProcessPath is { } exe && Path.GetDirectoryName(exe) is { } exeDir) dirs.Add(exeDir);

            Load(dirs, OperatingSystem.IsWindows() ? ["glfw3.dll"] : ["libglfw.so.3", "libglfw.so"]);
            Load(dirs, OperatingSystem.IsWindows() ? ["cimgui.dll"] : ["cimgui.so"]);
        }
        catch {  }
    }

    static void Load(List<string> dirs, string[] names)
    {
        foreach (var name in names)
            foreach (var dir in dirs)
            {
                var path = Path.Combine(dir, name);
                if (File.Exists(path) && NativeLibrary.TryLoad(path, out _)) return;
            }
    }
}
