# VirtualPasskeyFIDO – Features and Concepts

## 1. What is it?

VirtualPasskeyFIDO is a **virtual FIDO2/U2F security key** that runs as software. Instead of buying a USB key (such as a YubiKey), you run this program: websites think it is a real USB key and let you create **passkeys** (sign-in without a password).

All passkeys are stored in **one `.vpkf` file**, encrypted with your password.

## 2. How does it work?

```
Browser / Website
        │  (WebAuthn)
        ▼
Operating system ── sees a "USB key" ──► USB/IP driver
                                            │  127.0.0.1:3240
                                            ▼
                              VirtualPasskeyFIDO (this program)
                                            │
                                            ▼
                                Vault file .vpkf (encrypted)
```

- The program creates a virtual USB device and shares it over **USB/IP** at `127.0.0.1:3240`.
- A USB/IP driver (usbip-win2 on Windows, `usbip` + `vhci-hcd` on Linux) "plugs" that device into your computer.
- When a website asks for the key, the program shows a prompt. **Nothing is signed until you press Approve.**

## 3. Glossary

| Term | Plain meaning |
|---|---|
| Passkey | A key pair that replaces your password, one per website |
| FIDO2 / CTAP 2.1 | The modern security key standard used for passkeys |
| U2F | The older standard, used for two-factor authentication |
| USB/IP | A way to share a USB device over a network (here, only inside your own computer) |
| Vault / `.vpkf` | The encrypted file that holds all your passkeys |
| RP ID | The domain of the website asking for the key (for example `example.com`) |
| hmac-secret | A feature that lets a website derive a private secret from the key |
| Attach / Stop | Plug in / unplug the virtual key |

## 4. Features in detail

### 4.1 Virtual security key
- Supports creating passkeys, signing in, U2F, ClientPIN (PIN/UV protocols 1 and 2) and `authenticatorReset`.
- **Algorithms:** ES256 (P-256) and **EdDSA (Ed25519)**. The first algorithm in the website's list that we support is used.
- **Extensions:** `hmac-secret` (also with PIN protocol 2), `credProtect` (levels 1-3) and `credBlob` (up to 32 bytes).
- **pinUvAuthToken with permissions** (`mc`, `ga`, `cm`), bound to a website. Built-in user verification means "the vault is unlocked".
- **credentialManagement:** a browser or OS can list, rename and remove passkeys (Chrome/Edge: Settings → Privacy and security → Security → Manage security keys). A token that can manage passkeys always shows an Approve prompt.
- **Reset** (from the browser's "Reset security key"): asks for approval, clears the PIN and moves every passkey to the Recycle Bin, so it can be undone.
- Passkeys removed through credentialManagement also go to the Recycle Bin.
- The attestation certificate is self-signed (Ed25519 passkeys use packed self attestation).
- Not supported: `largeBlobs`, `authenticatorConfig` (`minPinLength` extension), biometric enrollment, and attestation that matches a real vendor.

### 4.2 Approval (Approve / Deny)
- Every time a website needs a signature, a prompt asks for permission; if you do nothing, **nothing is signed**.
- The timeout is set in **Settings** (0 = never time out). Press Esc to cancel.
- If several passkeys match one website, the **Choose a passkey** prompt appears first. After you pick an account, the same prompt switches to **Approve / Deny** for that account. Picking an account is **not** consent.

### 4.3 Screens and buttons
- **Login / create vault**: the password is required every time the app starts (there is no PIN while the vault is open).
- **Attach** plugs the key in. **Stop** unplugs it. **Logout** unplugs the key, locks the vault and returns to the login screen.
- Closing the main window unplugs the key and quits (there is no tray icon).

### 4.4 Tabs
| Tab | What it does |
|---|---|
| **Passkeys** | Folder tree, search bar (site, account, title, notes), drag and drop passkeys into folders, **Edit** (double-click a row), **Delete** |
| **Token** | Only visible while editing a passkey. Asks for the vault password again; the private key is shown only when you choose *Show the private key* |
| **Settings** | Auto-attach on start, start with the OS, auto-logout, approval timeout, backups |
| **About** | Version and author |
| **Log** | Activity log: website requests (received, passkey chosen, approved, denied, timed out), passkey and folder changes (edit, move, rename, delete), settings changes and login/logout. Passwords and private keys are never logged |

### 4.5 Recycle Bin
- The first **Delete** only moves the passkey into `Recycle Bin`.
- Passkeys in the Recycle Bin **cannot sign in** and are hidden from *All passkeys*.
- Move a passkey out of the Recycle Bin to restore it.
- Deleting from the Recycle Bin is **permanent**: you must tick the confirmation box and enter the vault password again.

### 4.6 Auto-logout
On by default, after **5 minutes** of inactivity (maximum 24 hours). The program unplugs the key, locks the vault and wipes the decryption keys from memory.

### 4.7 Backups
In **Settings → Vault and backup**, the program writes an encrypted `.vpkf` copy after every save:
- By default it overwrites `<VaultName>.bkup.vpkf`.
- Enable *Create a new timestamped backup on every save* to keep one `<VaultName>.<timestamp>.vpkf` file per save.
- **Turn off** disables backups.

### 4.8 Portable use
`settings.json` sits next to the executable (or next to the `.AppImage`), so you can copy the whole folder to another computer.

| `settings.json` key | Meaning | Default |
|---|---|---|
| `vault_path` | Path of the open vault | empty |
| `backup_dir` | Backup folder | empty (off) |
| `backup_timestamps` | Timestamped backups | off |
| `approval_timeout_seconds` | Seconds to wait for approval | 30 |
| `auto_attach` | Attach automatically on start | on |
| `auto_logout_enabled` / `auto_logout_minutes` | Auto-logout | on / 5 |

## 5. How is the vault protected?

A `.vpkf` file has **two layers**, both derived from your password:

```
Password ─► Argon2id ─► XChaCha20-Poly1305 ─► [ KeePass KDBX 4.1 vault ]
                                                    └ Argon2id ─► AES-256 + HMAC
```

- The outer layer resists password guessing and detects edits, truncation and reordering.
- Unlocking takes about 1.5 seconds (two Argon2id runs); saving is instant.
- Because of the outer layer, **KeePassXC cannot open a `.vpkf` directly**, and there is no plain `.kdbx` export.

### Inside the vault (KeePassXC layout)
- Every passkey is an **entry** in KeePassXC's passkey format, plus a few `VF_*` attributes (counter, hmac-secret key, discoverable flag).
- **Folders** are KeePass groups and **notes** are the standard notes field.
- The key's own state (device key, counters, PIN) lives in the group `Virtual Passkey FIDO device`. **Do not delete or edit** this group in KeePassXC.
- Old vaults (a single `State` entry, or the scrypt format) are converted automatically on first unlock.

## 6. Limitations

- The key is protected by your **password**, not by tamper-resistant hardware.
- It cannot defend against keyloggers at OS, driver or hardware level.
- On Windows the main window is excluded from screen capture (best effort, not absolute).
- It needs OpenGL 3.x; on Linux, copy/paste depends on the ImGui backend.
- Ed25519 is implemented in managed code (RFC 8032) and is not constant-time, like the rest of the software-only key handling.

## 7. Source layout

| Folder | Role |
|---|---|
| `src/VirtualPasskeyFIDO.Core` | Core: CBOR, COSE, CTAPHID, CTAP2, U2F, USB/IP, KDBX, cryptography, desktop service |
| `src/VirtualPasskeyFIDO.ImGuiApp` | Main UI (Dear ImGui) |
| `src/VirtualPasskeyFIDO.App` | Older Avalonia UI, kept as a fallback |

## 8. Build and version

- Requires the .NET 10 SDK: `build.bat` (Windows, also builds the Linux AppImage through WSL) or `bash build-linux.sh` (Linux).
- Windows exe: framework-dependent, needs the .NET 10 Runtime. Linux AppImage: self-contained, needs no .NET.
- The version number is edited in one place only: `Version.txt`.

## 9. Naming

The project name is **VirtualPasskeyFIDO** everywhere: folders, files, namespaces, `.csproj` / `.slnx`, the AppImage (`VirtualPasskeyFIDO-x86_64.AppImage`) and the Linux desktop entry (`virtual-passkey-fido.desktop`). The Windows executable is `Virtual Passkey FIDO.exe`; inside the AppImage it is started as `vfido`. After renaming, do a clean build (delete `bin/` and `obj/`).
