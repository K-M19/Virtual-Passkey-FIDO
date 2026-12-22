using System.Numerics;
using System.Reflection;
using ImGuiNET;
using Silk.NET.Core;
using Silk.NET.Input;
using Silk.NET.Maths;
using Silk.NET.OpenGL;
using Silk.NET.OpenGL.Extensions.ImGui;
using Silk.NET.Windowing;
using VirtualPasskeyFIDO.Desktop;
using VirtualPasskeyFIDO.Identities;
using VirtualPasskeyFIDO.UI.Platform;

namespace VirtualPasskeyFIDO.UI;

enum Screen { Login, Main }

public sealed partial class UiApp : IDisposable
{
    readonly Settings _settings;
    readonly Service _service;
    readonly Exception? _settingsError;
    const float UiZoom = 1.2f;
    readonly float _dpi;
    readonly float _scale;
    readonly FileBrowser _browser;

    IWindow _window = null!;
    GL _gl = null!;
    IInputContext _input = null!;
    ImGuiController _imgui = null!;
    uint _logoTexture;
    int _logoWidth, _logoHeight;
    bool _fontLoaded;

    Screen _screen = Screen.Login;
    volatile bool _raiseRequested;
    volatile bool _loggedOutByService;
    bool _screenCaptureBlocked, _screenCaptureProtectionFailed;
    int _screenCaptureProtectionAttempts;
    CancellationTokenSource _pollStop = new();
    readonly SemaphoreSlim _pollWake = new(0, 1);

    void WakePoller() { try { _pollWake.Release(); } catch (SemaphoreFullException) { } }

    readonly object _snapLock = new();
    ServiceStatus _status = new();
    List<CredentialInfo> _credentials = new();

    public UiApp(Settings settings, Exception? settingsError)
    {
        _settings = settings;
        _settingsError = settingsError;
        _dpi = Os.DisplayScale();
        _scale = _dpi * UiZoom;
        _browser = new FileBrowser(_scale);
        _service = new Service(settings, new UsbipAttacher(() => settings.UsbipPath));
        _service.RouteLogOutput();
        InitLogin();
        WireService();
    }

    void WireService()
    {
        _service.OnLogout = _ => _loggedOutByService = true;
        _service.Approvals.OnRequest = r => { _approval = r; _approvalPopupOpened = false; _raiseRequested = true; };
        _service.Approvals.OnResolved = r =>
        {
            if (ReferenceEquals(_approval, r)) _approval = null;
        };
        if (Program.Instance != null) Program.Instance.ShowRequested += () => _raiseRequested = true;
    }

    public void Run()
    {
        var options = WindowOptions.Default;
        options.Size = new Vector2D<int>((int)(1060 * _dpi), (int)(700 * _dpi));
        options.Title = "Virtual Passkey FIDO";
        options.VSync = true;
        options.WindowBorder = WindowBorder.Resizable;
        _window = Window.Create(options);
        _window.Load += OnLoad;
        _window.Render += OnRender;
        _window.Resize += size => _gl?.Viewport(size);
        _window.Closing += OnClosing;
        _window.Run();
    }

    unsafe void OnLoad()
    {
        _gl = GL.GetApi(_window);
        _input = _window.CreateInput();

        var fontPath = Os.FindUiFont();
        ImGuiFontConfig? font = fontPath != null ? new ImGuiFontConfig(fontPath, (int)Math.Round(17 * _scale)) : null;
        _imgui = new ImGuiController(_gl, _window, _input, font);
        _fontLoaded = font != null;
        var io = ImGui.GetIO();
        io.NativePtr->IniFilename = null;
        if (!_fontLoaded) io.FontGlobalScale = 1.25f * _scale;
        Theme.Apply(_scale);
        EnsureScreenCaptureProtection();

        LoadLogo();
        StartPoller();
        StartUpdateCheck();
        if (_settingsError != null) ShowMessage("Settings", "Your settings could not be read and were reset: " + _settingsError.Message, error: true);
    }

    unsafe uint MakeTexture(int w, int h, byte[] rgba)
    {
        var tex = _gl.GenTexture();
        _gl.BindTexture(TextureTarget.Texture2D, tex);
        _gl.TexParameter(TextureTarget.Texture2D, TextureParameterName.TextureMinFilter, (int)TextureMinFilter.Linear);
        _gl.TexParameter(TextureTarget.Texture2D, TextureParameterName.TextureMagFilter, (int)TextureMagFilter.Linear);
        fixed (byte* p = rgba)
            _gl.TexImage2D(TextureTarget.Texture2D, 0, InternalFormat.Rgba8, (uint)w, (uint)h, 0, PixelFormat.Rgba, PixelType.UnsignedByte, p);
        return tex;
    }

    unsafe void LoadLogo()
    {
        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.png")!;
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            var (w, h, rgba) = PngDecoder.Decode(bytes);
            _logoWidth = w; _logoHeight = h;

            _logoTexture = MakeTexture(w, h, rgba);

            var icon = new RawImage(w, h, rgba);
            _window.SetWindowIcon(ref icon);
        }
        catch (Exception e) { _service.Log.Printf("Could not load the app icon: " + e.Message); }
    }

    void Logo(float size)
    {
        if (_logoTexture == 0) { ImGui.Dummy(new Vector2(size, size)); return; }
        ImGui.Image((IntPtr)_logoTexture, new Vector2(size, size));
    }

    void OnRender(double deltaTime)
    {
        _imgui.Update((float)deltaTime);
        FrameHousekeeping();
        EnsureScreenCaptureProtection();

        _gl.ClearColor(0.078f, 0.082f, 0.106f, 1f);
        _gl.Clear((uint)ClearBufferMask.ColorBufferBit);

        var io = ImGui.GetIO();
        ImGui.SetNextWindowPos(Vector2.Zero);
        ImGui.SetNextWindowSize(io.DisplaySize);
        const ImGuiWindowFlags flags = ImGuiWindowFlags.NoTitleBar | ImGuiWindowFlags.NoResize | ImGuiWindowFlags.NoMove |
                                       ImGuiWindowFlags.NoCollapse | ImGuiWindowFlags.NoBringToFrontOnFocus | ImGuiWindowFlags.NoSavedSettings;
        ImGui.Begin("##root", flags);
        if (_screen == Screen.Login) DrawLogin(); else DrawMain();
        DrawModals();
        ImGui.End();

        _imgui.Render();

        if (_window.WindowState == WindowState.Minimized) Thread.Sleep(100);
    }

    void FrameHousekeeping()
    {
        var io = ImGui.GetIO();
        if (io.MouseDelta != Vector2.Zero || io.MouseWheel != 0 || ImGui.IsAnyItemActive()) _service.Touch();

        if (_loggedOutByService)
        {
            _loggedOutByService = false;
            GoToLogin();
        }
        if (_raiseRequested)
        {
            _raiseRequested = false;
            RaiseWindow();
        }
        if (_approval == null && _wasTopMost)
        {
            _wasTopMost = false;
            _window.TopMost = false;
        }
    }

    bool _wasTopMost;

    void RaiseWindow()
    {
        try
        {
            if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
            _window.TopMost = true;
            _wasTopMost = true;
        }
        catch { }
    }

    void EnsureScreenCaptureProtection()
    {
        if (!OperatingSystem.IsWindows() || _screenCaptureBlocked || _screenCaptureProtectionFailed) return;
        if (ScreenCaptureProtection.TryEnable(out var error))
        {
            _screenCaptureBlocked = true;
            _service.Log.Printf("Windows screen-capture protection enabled (display affinity).");
            return;
        }
        if (error != "The Virtual Passkey FIDO window handle is not available yet." && ++_screenCaptureProtectionAttempts >= 120)
        {
            _screenCaptureProtectionFailed = true;
            _service.Log.Printf("WARNING: Could not enable Windows screen-capture protection: " + error);
        }
    }

    void OnClosing()
    {
        _pollStop.Cancel();
        _service.Approvals.DenyCurrent();
        try { Task.Run(_service.Logout).Wait(TimeSpan.FromSeconds(8)); } catch { }
    }

    void Exit()
    {
        _window.Close();
    }

    void StartPoller()
    {
        var token = _pollStop.Token;
        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    var status = _service.Status();
                    var creds = status.Unlocked ? _service.Credentials() : new List<CredentialInfo>();
                    var folders = status.Unlocked ? _service.Folders() : new List<FolderView>();
                    lock (_snapLock) { _status = status; _credentials = creds; _folders = folders; }
                }
                catch {  }
                try { await _pollWake.WaitAsync(500, token); } catch (OperationCanceledException) { return; }
            }
        });
    }

    ServiceStatus Status() { lock (_snapLock) return _status; }
    List<CredentialInfo> Credentials() { lock (_snapLock) return _credentials; }

    void SaveSettings()
    {
        try { _settings.Save(); }
        catch (Exception e) { _service.Log.Printf($"Could not save settings: {e.Message}"); }
    }

    void RunBackground(Action work, string failurePrefix = "")
    {
        _ = Task.Run(() =>
        {
            try { work(); }
            catch (Exception e)
            {
                _service.Log.Printf($"{failurePrefix}{e.Message}");
                if (failurePrefix != "") ShowMessage("Virtual Passkey FIDO", failurePrefix + e.Message, error: true);
            }
        });
    }

    public void Dispose()
    {
        _pollStop.Cancel();
        try { _imgui?.Dispose(); _input?.Dispose(); _gl?.Dispose(); } catch { }
        try { _window?.Dispose(); } catch { }
    }
}
