# Virtual Passkey FIDO

A software **FIDO2 (CTAP 2.1) / U2F security key** for Windows and Linux. Websites see it as a real USB key and can create and use **passkeys** with it. Every sign-in needs your approval, and all passkeys live in one password-protected vault file.

Full explanations are in [`docs/DOCS.md`](docs/DOCS.md).

## Quick start

<details open>
<summary><b>Linux</b></summary>

1. Install the USB/IP driver and polkit:

   ```bash
   sudo apt update && sudo apt install usbip pkexec polkitd
   ```

   On Fedora: `sudo dnf install usbip polkit`.

2. Download and run [VirtualPasskeyFIDO-x86_64.AppImage](https://github.com/K-M19/Virtual-Passkey-FIDO/releases/latest). It already contains .NET.
3. Create a new `.vpkf` vault, or open an existing one, and enter the password.
4. Press **Attach**. When a website asks for a security key, approve the request in the pop-up.
5. Test on the [YubiKey test page](https://demo.yubico.com/webauthn-technical/registration).

</details>

<details>
<summary><b>Windows</b></summary>

1. Install the [.NET 10 Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/10.0). Skip this if you already have it.
2. Install the USB/IP driver: [usbip-win2](https://github.com/vadimgrn/usbip-win2/releases/latest).
3. Download and run [Virtual.Passkey.FIDO.exe](https://github.com/K-M19/Virtual-Passkey-FIDO/releases/latest).
4. Create a new `.vpkf` vault, or open an existing one, and enter the password.
5. Press **Attach**. When a website asks for a security key, approve the request in the pop-up.
6. Test on the [YubiKey test page](https://demo.yubico.com/webauthn-technical/registration).

</details>

## Build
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

## Demo

<p align="center">
  <img src="docs/Images/Demo.webp" width="860">
</p>