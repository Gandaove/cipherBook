# Cipher Book

English | [简体中文](README_zh.md)

> **Now migrated to pure Rust** (`src/cipherbook/`): a native desktop client powered by WebView2 and crisp Fluent SVG icons, packaged as a standalone **~2.5 MB** executable with zero Python runtime required, full-lifecycle active defenses, and a decoupled core ready for future mobile ports. The original Python / Qt 6 implementation is kept in `src/cipherbook_py/` as a reference track.

---

## Highlights & Architecture

- **Decoupled Cross-Platform Core**: All vault, crypto, search, undo/redo, and drag-out merge logic lives in `cipherbook-core-api` with zero desktop UI dependencies—ready for future Android / iOS hosts.
- **Hardened Offline Cryptography**: `Argon2id` (128 MiB default) + `SHA-512` / `HKDF-SHA512` / `HMAC-SHA512` + **`AES-256-GCM` & `XChaCha20-Poly1305` dual-cipher cascade** + 256-bit emergency recovery key. Vault name and timestamps stay encrypted inside the payload; only an optional plaintext hint remains in the header.
- **Full-Lifecycle Active Defenses**:
  - In-memory re-encryption for idle secrets and file attachments, `VirtualLock` / `CryptProtectMemory`, disabled crash dumps & remote DLL loads, and panic zeroizers;
  - Anti-screenshot / anti-recording toggle (ON by default) and auto-save & lock on `Win+L` / system sleep;
  - Native Win32 delayed-rendering paste-once clipboard (excluded from Clipboard History & Cloud Clipboard; clears immediately after one paste, or after 5 minutes if unused).
- **Seamless Legacy Compatibility**: Opens older `.cbk` files transparently and upgrades on save, or migrate explicitly using `scripts/migrate_security_upgrade.py`.

---

## Directory Layout

```text
AES_cipherBook/
├── src/
│   ├── cipherbook/        # Primary pure-Rust workspace + WebView2 Fluent frontend
│   │   ├── crates/
│   │   │   ├── cipherbook-crypto/    # Crypto primitives & dual-cipher cascade
│   │   │   ├── cipherbook-vault/     # Recursive tree, hidden-metadata container, history & i18n
│   │   │   ├── cipherbook-platform/  # Windows defenses, paste-once clipboard & OS drop resolver
│   │   │   ├── cipherbook-core-api/  # Platform-agnostic RPC engine (mobile-ready)
│   │   │   └── cipherbook-app/       # tao + wry native shell & real-window UI test suite
│   │   └── frontend/                 # Zero-dependency Fluent SVG frontend
│   └── cipherbook_py/     # Reference Python 3.13 + PySide6 / Qt 6 implementation
├── scripts/
│   ├── build-rust.ps1     # One-click Rust packaging (default -> dist\CipherBook.exe)
│   ├── build-py.ps1       # Python track packaging
│   ├── generate_icon.py   # Multi-resolution app_icon.ico generator
│   └── migrate_security_upgrade.py  # Legacy .cbk upgrade/migration tool
└── dist/
    └── CipherBook.exe     # Standalone executable
```

---

## User Guide — Before Unlocking

### 1. Three Unlock Modes
- **Password Only**: enter one master password—simplest for everyday use.
- **Keyfile Only**: pick a local file as a physical key—no password to remember.
- **Getting a Keyfile**: pick any existing file or click **Generate** for a dedicated `.cbkey` file (keep an offline backup!).
- **Password + Keyfile**: requires both factors every time for maximum security.

### 2. Open, Create & Recover
- **Open Vault**: click **Browse...** or pick a recent `.cbk` file from the dropdown.
- **Create Vault**: switch to **Create Vault**, set a name, file path, and unlock mode.
- **Emergency Recovery Key**: keep it checked during creation; exported HTML recovery cards keep the key on a single printable line.
- **Forgot Access**: click the bottom recovery link and enter your recovery key to reset credentials.
- **Top-Right Controls**: toggle **EN / 中文**, open the Getting Started guide (**?**), or switch Light / Dark theme.

---

## User Guide — Inside the Workspace (CRUD & Everyday Use)

### 1. Adding Items
- **New Field**: click **+ New Field** for usernames, URLs, plain text, or notes.
- **New Secret**: click **New Secret** for masked passwords (with built-in password generator).
- **New Group (Folder)**: click **New Group** or **`+`** in the sidebar; choose empty folder or a template.
- **Import Files / Folders**: use Import buttons, or drag files/folders directly onto the **right main panel** (the left tree rejects external drops).

### 2. View, Edit & Delete
- **Open & Go Back**: click left-tree folders to view; click card icons/titles to enter; use Back, `Alt+Left`, or **mouse side button** to return.
- **Show & Copy Passwords**: click the **eye** icon to toggle visibility; **Copy** (button or right-click) clears after 1 paste or 5 minutes.
- **Open URLs**: click the **globe** icon on URL rows to launch in your default browser.
- **Edit & Rename**: click the **pencil** icon on fields to edit values, tags, or notes; click pencil next to a folder title to rename.
- **Delete & Undo**: click the red **trash** icon to delete; use Undo / Redo (`Ctrl+Z` / `Ctrl+Y`, up to 50 steps).

### 3. Drag, Organize & Export
- **Reorder on the Right**: drag any card's empty area up or down for smooth live reordering (buttons and selectable text stay drag-free).
- **Move into a Folder**: drag a subfolder in the left tree (cursor turns into a grabbing hand) onto another folder and drop.
- **Move Up a Level**: drag a subfolder left in the tree until the blue guide box points to the parent, then release.
- **Export & Replace**: right-click to **Export**, or drag file/folder cards onto the Desktop or an Explorer folder (existing folders merge with an **Overwrite All** option). **Replace File** swaps contents and syncs the title.
- **Field Export Name**: single fields and group summaries export to `cipherBook_field_out.txt`.

### 4. Search, Save & Security
- **Global Search**: search names, tags, URLs, and filenames across all folders; check **Search Secrets** to match hidden passwords.
- **Save & Lock**: edits stay in memory until **Save** (`Ctrl+S`); **Lock** (`Ctrl+L`) or idle timeout auto-saves and wipes memory.
- **Sidebar Controls**: drag the wide divider to resize, or click the center arrow pill to collapse/expand.
- **Security Settings**: manage credentials, rotate secret factor & recovery key, shred old `.bak` backups, and toggle anti-screenshot or sleep-lock.

---

## Development, Testing & One-Click Packaging

### Primary Rust Track
Requirements: Rust (MSVC toolchain) and Windows 10/11 built-in WebView2 runtime.

```powershell
# Run all Rust unit tests + real visible-window UI/screenshot/drag E2E + cross-language interop
cargo test --manifest-path src\cipherbook\Cargo.toml --workspace -- --test-threads=1

# Package standalone EXE -> dist\CipherBook.exe
.\scripts\build-rust.ps1

# Package portable ZIP -> dist\CipherBook-win64.zip
.\scripts\build-rust.ps1 -Mode zip

# Build both targets
.\scripts\build-rust.ps1 -Mode both
```

### Legacy Vault Migration Script
```powershell
python scripts\migrate_security_upgrade.py --vault path\to\vault.cbk [--keyfile path\to\master.cbkey] [--enable-recovery]
```

### Reference Python / Qt 6 Track (`src/cipherbook_py/`)
```powershell
conda env create -f src\cipherbook_py\environment.yml
conda activate cipherbook
pytest src\cipherbook_py
.\scripts\build-py.ps1
```
