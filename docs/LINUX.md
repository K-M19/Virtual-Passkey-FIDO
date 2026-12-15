# VirtualPasskeyFIDO on Linux – Installation Guide

This guide covers everything you need to run the **AppImage** on Linux.

## 1. What you need

| Requirement | Needed? | Why |
|---|---|---|
| .NET runtime | **No** | The Linux AppImage already contains .NET (self-contained) |
| `usbip` tool | **Yes** | Plugs the virtual key into your computer |
| `vhci-hcd` kernel module | **Yes** | Kernel part of USB/IP; loaded automatically on Attach |
| `pkexec` (polkit) | **Yes** (recommended) | Shows the password prompt when Attach needs root |
| A desktop session (X11 or Wayland) with OpenGL 3.x | **Yes** | The app draws its own window |

## 2. Install the packages

Pick your distribution.

### Debian (tested on Debian 13 "trixie")

```bash
sudo apt update
sudo apt install usbip pkexec polkitd
```

### Ubuntu

```bash
sudo apt update
sudo apt install linux-tools-generic pkexec polkitd
```

On Ubuntu 22.04, install `policykit-1` instead of `pkexec polkitd`.

### Fedora

```bash
sudo dnf install usbip polkit
```

### Arch Linux

```bash
sudo pacman -S usbip polkit
```

> Package names differ between distributions: `usbip` on Debian, Fedora and Arch, `linux-tools-generic` on Ubuntu. If apt says `Unable to locate package linux-tools-generic`, you are on Debian: use `usbip`.

### KDE only: a password dialog agent

If you press **Attach** and no password dialog appears, install the polkit agent for your desktop:

```bash
sudo apt install polkit-kde-agent-1     # Debian/Ubuntu with KDE
```

GNOME, Xfce and most other desktops already ship one.

## 3. Check the installation

```bash
/usr/sbin/usbip version
sudo modprobe vhci-hcd
lsmod | grep vhci
which pkexec
```

Expected:
- `usbip version` prints a version.
- `modprobe` prints nothing, and `lsmod` shows `vhci_hcd`.
- `which pkexec` prints a path such as `/usr/bin/pkexec`.

> On Debian `usbip` lives in `/usr/sbin`, which is not in a normal user's `PATH`, so plain `usbip` may say `command not found`. This is fine: the app searches `/usr/sbin` itself. To use it in the terminal, run `echo 'export PATH=$PATH:/usr/sbin' >> ~/.bashrc && source ~/.bashrc`.

## 4. Run the AppImage

```bash
chmod +x VirtualPasskeyFIDO-x86_64.AppImage
./VirtualPasskeyFIDO-x86_64.AppImage
```

You can also double-click it in your file manager once it is executable.

1. Create a new `.vpkf` vault (name, folder, password) or open an existing one.
2. Press **Attach**. Enter your password in the polkit dialog.
3. The status should change to attached. A website that asks for a security key now sees the virtual key.
4. Approve each request in the pop-up.

`settings.json` is created next to the `.AppImage`, so keep the file in a folder you own (for example `~/Applications`).

## 5. Troubleshooting

| Message or symptom | Cause | Fix |
|---|---|---|
| `usbip attach failed: sudo: a password is required` | `pkexec` is not installed, so the app falls back to `sudo -n` | Install `pkexec polkitd` (section 2) |
| Attach does nothing, no password dialog | No polkit agent in your desktop session | Install the agent (KDE: `polkit-kde-agent-1`) |
| `Module vhci-hcd not found` | Kernel without USB/IP support | Install the standard distribution kernel (Debian: `linux-image-amd64`), reboot |
| `usbip: command not found` in a terminal | `/usr/sbin` is not in `PATH` | Use `/usr/sbin/usbip` or add it to `PATH` (section 3) |
| The app does not start, no window | No OpenGL 3.x or no display | Update graphics drivers; run from a desktop session, not plain SSH |
| Nothing happens when double-clicking | The file is not executable | `chmod +x VirtualPasskeyFIDO-x86_64.AppImage` |

For more detail open the **Log** tab.

## 6. Optional: no password prompt for Attach

Instead of polkit you can allow `sudo` for the two commands the app needs. Replace `buta` with your user name:

```bash
sudo visudo -f /etc/sudoers.d/virtualpasskeyfido
```

```
buta ALL=(root) NOPASSWD: /usr/sbin/usbip, /usr/sbin/modprobe
```

This is less secure: any program running as your user can then run these two commands as root. The polkit prompt is the safer choice.

## 7. Optional: build the AppImage yourself

### On Linux

```bash
curl -fsSL https://dot.net/v1/dotnet-install.sh -o dotnet-install.sh
bash dotnet-install.sh --channel 10.0
export DOTNET_ROOT=$HOME/.dotnet
export PATH=$PATH:$DOTNET_ROOT
sudo apt install curl
bash build-linux.sh
```

Result: `publish/VirtualPasskeyFIDO-x86_64.AppImage` (self-contained, about 30 MB). Build on a Linux file system: NTFS drives (`/mnt/c`, `/mnt/g`) refuse the permission changes that `dotnet publish` needs.

### From Windows through WSL

Run `build.bat`. It builds the Windows exe, then builds the AppImage in WSL (installing the .NET SDK there on first use) and copies it to `publish\`.

## 8. Uninstall

```bash
rm VirtualPasskeyFIDO-x86_64.AppImage settings.json    # the app and its settings
sudo apt remove usbip                           # optional
```

Your `.vpkf` vault and backups stay where you saved them. Delete them yourself only if you no longer need your passkeys.
