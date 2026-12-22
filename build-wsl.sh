#!/usr/bin/env bash
# Called by build.bat through WSL. Builds the Linux AppImage in the WSL file system
# (NTFS drives such as /mnt/g refuse chmod, which breaks "dotnet publish"),
# then copies the result back to <project>/publish/.
set -euo pipefail

SRC="$(pwd)"                                   # project folder (on the Windows drive)
WORK="$HOME/.cache/virtualpasskeyfido-build"   # build folder inside WSL
export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}"
export PATH="$PATH:$DOTNET_ROOT"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

command -v curl >/dev/null 2>&1 || { echo "curl is missing in WSL. Run: sudo apt install -y curl libicu-dev" >&2; exit 1; }

# 1. Install the .NET 10 SDK inside WSL if it is not there yet.
if ! command -v dotnet >/dev/null 2>&1 || ! dotnet --list-sdks 2>/dev/null | grep -q '^10\.'; then
  echo "Installing the .NET 10 SDK into $DOTNET_ROOT ..."
  curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
  bash /tmp/dotnet-install.sh --channel 10.0
fi

# 2. Copy the sources into WSL (without build output), keep the appimagetool cache.
mkdir -p "$WORK/tools"
rm -rf "$WORK/proj"
mkdir -p "$WORK/proj"
tar -C "$SRC" --exclude=./publish --exclude=./tools --exclude=./.git --exclude=bin --exclude=obj -cf - . | tar -C "$WORK/proj" --warning=no-timestamp -xf -
ln -s "$WORK/tools" "$WORK/proj/tools"

# 3. Fix Windows line endings, then build.
cd "$WORK/proj"
sed -i 's/\r$//' build-linux.sh packaging/linux/AppRun packaging/linux/virtual-passkey-fido.desktop
bash build-linux.sh

# 4. Copy the AppImage back to the Windows folder.
mkdir -p "$SRC/publish"
# "cat >" copies only the data: NTFS drives (/mnt/c, /mnt/g) refuse the chmod that "cp" tries to do.
cat publish/VirtualPasskeyFIDO_Linux_x86_64.AppImage > "$SRC/publish/VirtualPasskeyFIDO_Linux_x86_64.AppImage"
echo "Copied to $SRC/publish/VirtualPasskeyFIDO_Linux_x86_64.AppImage"