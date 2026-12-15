# Virtual Passkey FIDO

A software **FIDO2 (CTAP 2.1) / U2F security key** for Windows and Linux. Websites see it as a real USB key and can create and use **passkeys** with it. Every sign-in needs your approval, and all passkeys live in one password-protected vault file.

Built with C# / .NET 10 and a Dear ImGui desktop app. Full explanations are in [`docs/DOCS.md`](docs/DOCS.md); Linux setup is in [`docs/LINUX.md`](docs/LINUX.md).

## Features

| Feature | What it does |
|---|---|
| Virtual security key | FIDO2 + U2F device exposed over USB/IP on `127.0.0.1:3240`; the OS sees a normal USB key |
| Passkeys | Create, sign in, hmac-secret, several accounts per website |
| Approval prompt | Nothing is signed until you press **Approve** (timeout is configurable) |
| Account picker | If several passkeys match a site, you pick one, then approve it |
| Encrypted vault | One `.vpkf` file, two layers (Argon2id + XChaCha20-Poly1305 outside, KeePass KDBX 4 inside) |
| Passkey manager | Folders, search, drag and drop, edit title/notes, Recycle Bin |
| Token view | Shows a passkey's details; asks for the vault password again first |
| Backups | Encrypted copy after every save, optionally timestamped |
| Auto-logout | Locks the vault and detaches the key after inactivity (5 min by default) |
| Portable | `settings.json` sits next to the executable |

## Quick start

1. Windows only: install the **.NET 10 Runtime**. The Linux AppImage already contains .NET.
2. Install the USB/IP driver:
   - Windows: [usbip-win2](https://github.com/vadimgrn/usbip-win2/releases/latest)
   - Linux: `sudo apt update` then `sudo apt install usbip pkexec polkitd` (Debian/Ubuntu) or `sudo dnf install usbip` (Fedora)
3. Run `Virtual Passkey FIDO.exe` (Windows) or `VirtualPasskeyFIDO-x86_64.AppImage` (Linux) - [Releases](https://github.com/K-M19/Virtual-Passkey-FIDO/releases).
4. Create a new `.vpkf` vault, or open an existing one, and enter the password.
5. Press **Attach**. When a website asks for a security key, approve the request in the pop-up.
6. Test On [YubiKey test page](https://demo.yubico.com/webauthn-technical/registration)

## App tabs

- **Passkeys**: manage all passkeys (folders, search, edit, delete, Recycle Bin)
- **Token**: appears while editing a passkey; password re-check, private key hidden until revealed
- **Settings**: auto-attach, start with the OS, auto-logout, approval timeout, backups
- **About**: version and author
- **Log**: live activity log

Buttons: **Attach** (plug the key in), **Stop** (unplug), **Logout** (detach, lock the vault, show login).

## Recycle Bin

**Delete** moves a passkey to `Recycle Bin`. Recycled passkeys cannot sign in. Move one out to restore it. Deleting from the Recycle Bin is permanent and needs a confirmation checkbox plus the vault password.

## Security in short

- Passkeys are protected by your vault password, not by tamper-resistant hardware.
- A `.vpkf` file cannot be opened directly by KeePassXC (the outer layer); there is no plain `.kdbx` export.
- On Windows the main window is excluded from screen capture (best effort).
- It cannot defend against keyloggers at OS, driver or hardware level.
- The attestation certificate is self-signed.

## Build

Requires the .NET 10 SDK. The Windows exe is framework-dependent (small, needs the .NET 10 Runtime); the Linux AppImage is self-contained (larger, needs no .NET).

```
build.bat              # Windows: builds BOTH publish\win-x64\Virtual Passkey FIDO.exe and publish\VirtualPasskeyFIDO-x86_64.AppImage (Linux part runs through WSL)
bash build-linux.sh    # Linux only: publish/VirtualPasskeyFIDO-x86_64.AppImage
```

`build.bat` builds the AppImage inside the WSL file system through `build-wsl.sh` (installing the .NET 10 SDK in WSL on first use) and copies it back to `publish\`.

## Project layout

| Path | Content |
|---|---|
| `src/VirtualPasskeyFIDO.Core` | Authenticator logic, no NuGet dependencies |
| `src/VirtualPasskeyFIDO.ImGuiApp` | Current Dear ImGui desktop app |
| `src/VirtualPasskeyFIDO.App` | Older Avalonia UI, kept as a fallback |

## Version

The single source of truth is `Version.txt` in the repository root; `Directory.Build.props` applies it to every project.
