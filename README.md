# Cipher Book

English | [简体中文](README_zh.md)

> An offline recursive password manager and encrypted file vault built with **Python 3.13 + PySide6 (Fluent Design)**, featuring nested tree storage, Zstandard compression, and AES-256-GCM envelope encryption.

---

## Key Features

- **Nested Tree Storage**: Organize groups, typed fields (`text`, `secret`, `url`, `note`), and binary files to any depth with drag-and-drop reordering.
- **Drag-and-Drop Folder Compression**: Drop files or multi-level folders onto the tree to serialize (MessagePack), compress (Zstd), and encrypt them into a single `.cbk` file. Exports preserve the original folder hierarchy.
- **In-Memory Preview**: Preview encrypted images and UTF-8 text/code files directly in memory without writing plaintext temp files to disk.
- **Envelope Encryption & Recovery**:
  - Payload encrypted with a random 256-bit `DEK` via **AES-256-GCM**; header integrity protected by **HMAC-SHA256**.
  - Key slots derived via **Argon2id** + 256-bit random salt, supporting **Password**, **Keyfile**, or **Password + Keyfile**.
  - Optional **160-bit Base32 Recovery Key** and printable HTML/TXT Recovery Card to unlock and reset primary credentials without data loss.
- **Desktop Security**: Clipboard auto-clear timer, idle auto-lock with memory zeroing, atomic file writes with `.bak` backup, and light/dark Fluent themes.

---

## Setup (Conda + Python 3.13)

### Option 1: Using `environment.yml` (Recommended)
```powershell
conda env create -f environment.yml
conda activate cipherbook
```

### Option 2: Manual Conda Setup
```powershell
conda create -n cipherbook python=3.13 -y
conda activate cipherbook
pip install -e ".[dev]"
```

---

## Run & Test

```powershell
pytest
python -m cipherbook.main
```

---

## One-Click Packaging (Windows)

```powershell
# Default: single standalone executable -> dist\CipherBook.exe
.\scripts\build.ps1

# Portable archive -> dist\CipherBook-win64.zip
.\scripts\build.ps1 -Mode zip

# Build both targets
.\scripts\build.ps1 -Mode both

# Optionally specify a Conda environment name without activating it first
.\scripts\build.ps1 -CondaEnv cipherbook
```
