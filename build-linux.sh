#!/usr/bin/env bash
# Builds publish/VirtualPasskeyFIDO_Linux_x86_64.AppImage (needs the .NET 10 SDK and curl).
# The Linux build is self-contained: the .NET runtime is bundled, so the target machine needs no .NET install.
set -euo pipefail
cd "$(dirname "$0")"
dotnet publish src/VirtualPasskeyFIDO.App/VirtualPasskeyFIDO.App.csproj -c Release -r linux-x64 --self-contained true -p:EnableCompressionInSingleFile=true -o publish/linux-x64

APPDIR=publish/AppDir
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin"
# The executable is named after <AssemblyName> in the csproj ("Virtual Passkey FIDO"); older builds used "vfido".
EXE=""
for c in "publish/linux-x64/Virtual Passkey FIDO" "publish/linux-x64/vfido"; do
  [ -f "$c" ] && EXE="$c" && break
done
if [ -z "$EXE" ]; then
  echo "Cannot find the published executable in publish/linux-x64:" >&2
  ls -la publish/linux-x64 >&2
  exit 1
fi
cp "$EXE" "$APPDIR/usr/bin/vfido"   # AppRun and the .desktop file start it as "vfido"
cp publish/linux-x64/*.so "$APPDIR/usr/bin/" 2>/dev/null || true
cp packaging/linux/AppRun "$APPDIR/AppRun"
cp packaging/linux/virtual-passkey-fido.desktop "$APPDIR/"
cp packaging/linux/virtual-passkey-fido.png "$APPDIR/"
chmod +x "$APPDIR/AppRun" "$APPDIR/usr/bin/vfido"

TOOL=tools/appimagetool-x86_64.AppImage
if [ ! -x "$TOOL" ]; then
  mkdir -p tools
  curl -fL -o "$TOOL" https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage
  chmod +x "$TOOL"
fi
ARCH=x86_64 "$TOOL" --appimage-extract-and-run "$APPDIR" publish/VirtualPasskeyFIDO_Linux_x86_64.AppImage
echo "Built publish/VirtualPasskeyFIDO_Linux_x86_64.AppImage"
