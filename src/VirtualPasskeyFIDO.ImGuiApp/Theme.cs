using System.Numerics;
using ImGuiNET;

namespace VirtualPasskeyFIDO.UI;

public static class Theme
{
    public static readonly Vector4 Accent = Rgb(0x8E, 0x6B, 0xFF);
    public static readonly Vector4 AccentDim = Rgb(0x6C, 0x4F, 0xD6);
    public static readonly Vector4 AccentHot = Rgb(0xA0, 0x86, 0xFF);
    public static readonly Vector4 Good = Rgb(0x4A, 0xDE, 0x80);
    public static readonly Vector4 Warn = Rgb(0xFB, 0xBF, 0x24);
    public static readonly Vector4 Bad = Rgb(0xF8, 0x71, 0x71);
    public static readonly Vector4 Muted = Rgb(0x9C, 0xA3, 0xAF);
    public static readonly Vector4 Text = Rgb(0xF3, 0xF4, 0xF6);

    public static Vector4 Rgb(int r, int g, int b, float a = 1f) => new(r / 255f, g / 255f, b / 255f, a);

    public static void Apply(float scale)
    {
        ImGui.StyleColorsDark();
        var s = ImGui.GetStyle();
        s.WindowRounding = 0; s.ChildRounding = 8; s.FrameRounding = 7; s.PopupRounding = 10; s.TabRounding = 7; s.GrabRounding = 7; s.ScrollbarRounding = 8;
        s.FrameBorderSize = 0; s.WindowBorderSize = 0; s.PopupBorderSize = 1;
        s.WindowPadding = new Vector2(20, 16); s.FramePadding = new Vector2(11, 7); s.ItemSpacing = new Vector2(10, 10); s.ItemInnerSpacing = new Vector2(8, 6);
        s.ScrollbarSize = 13;

        void C(ImGuiCol c, Vector4 v) => s.Colors[(int)c] = v;
        var bg = Rgb(0x14, 0x15, 0x1B); var panel = Rgb(0x1C, 0x1E, 0x26); var field = Rgb(0x25, 0x28, 0x33);
        var hover = Rgb(0x31, 0x35, 0x45); var accentDim = AccentDim; var accentHot = AccentHot;
        C(ImGuiCol.WindowBg, bg); C(ImGuiCol.ChildBg, panel); C(ImGuiCol.PopupBg, Rgb(0x1A, 0x1C, 0x24));
        C(ImGuiCol.Text, Text); C(ImGuiCol.TextDisabled, Muted); C(ImGuiCol.Border, Rgb(0x3A, 0x3E, 0x50));
        C(ImGuiCol.FrameBg, field); C(ImGuiCol.FrameBgHovered, hover); C(ImGuiCol.FrameBgActive, hover);
        C(ImGuiCol.Button, field); C(ImGuiCol.ButtonHovered, accentDim); C(ImGuiCol.ButtonActive, accentHot);
        C(ImGuiCol.Header, Rgb(0x8E, 0x6B, 0xFF, 0.28f)); C(ImGuiCol.HeaderHovered, Rgb(0x8E, 0x6B, 0xFF, 0.45f)); C(ImGuiCol.HeaderActive, Rgb(0x8E, 0x6B, 0xFF, 0.60f));
        C(ImGuiCol.CheckMark, accentHot); C(ImGuiCol.SliderGrab, accentDim); C(ImGuiCol.SliderGrabActive, accentHot);
        C(ImGuiCol.Tab, panel); C(ImGuiCol.TabHovered, accentDim); C(ImGuiCol.TabActive, Rgb(0x4B, 0x3A, 0x94));
        C(ImGuiCol.Separator, Rgb(0x2E, 0x31, 0x40));
        C(ImGuiCol.TableHeaderBg, field); C(ImGuiCol.TableBorderLight, Rgb(0x2E, 0x31, 0x40)); C(ImGuiCol.TableBorderStrong, Rgb(0x2E, 0x31, 0x40));
        C(ImGuiCol.ModalWindowDimBg, new Vector4(0, 0, 0, 0.60f));
        C(ImGuiCol.TitleBg, panel); C(ImGuiCol.TitleBgActive, panel);
        s.ScaleAllSizes(scale);
    }
}
