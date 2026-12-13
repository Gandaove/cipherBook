# Cipher Book

English | [简体中文](README_zh.md)

> A clean, offline desktop vault for organizing **passwords, URLs, private notes, files, and entire folders** to any depth inside one `.cbk` file.

---

## What Cipher Book Does

- **Save credentials**: store logins, masked passwords, URLs, and multiline notes together.
- **Save files & folders**: import images, documents, archives, or entire folders.
- **Unlimited nesting**: organize groups inside groups like regular folders, plus starter templates.
- **Single portable file**: everything lives inside one `.cbk` file for effortless backup.
- **100% offline**: no internet or cloud sync—nobody can open your data without your credentials.

---

## User Guide — Before Unlocking (Create & Unlock)

### 1. Three Credential Modes Explained
- **Password Only**: enter one master password to unlock—easiest for daily use.
- **Keyfile Only**: pick a local file as a physical key to unlock without typing a password.
- **Create keyfile**: choose any existing file or click **Generate** for a dedicated `.cbkey` file.
- **Keep a backup**: save an extra copy of your keyfile (e.g., on a USB drive) in case of loss.
- **Password + Keyfile**: requires both password and keyfile every time for maximum safety.

### 2. Opening, Creating & Recovering a Vault
- **Open vault**: click **Browse**, pick from **Recent Vaults**, or drag a `.cbk` file into the window.
- **Auto-detect mode**: selecting a `.cbk` file shows only the inputs required for that vault.
- **Create vault**: switch to **Create Vault**, set a name, file path, and unlock mode.
- **Recovery key**: keep **Emergency Recovery Key** checked and store the exported card safely offline.
- **Forgot access**: click the bottom recovery link and enter your recovery key to reset credentials.
- **Top-right buttons**: switch **中 / EN** language, open the Getting Started guide (**?**), or toggle Light/Dark theme.

---

## User Guide — Inside the Workspace

### 1. Left Directory Tree & Sidebar Controls
- **Click to view**: click any group or item on the left to show it on the right.
- **Expand & collapse**: click branch arrows, or use top buttons to expand or collapse all.
- **Quick create**: click **`+`** at the top of the tree to add subgroups, templates, or fields.
- **Right-click menu**: right-click any node to add, rename, import, export, or delete.
- **Tree drag & drop**: drag rows vertically to reorder, or drop onto a folder to move inside.
- **Move up a level**: drag left into ancestor indent columns (a dashed block previews placement).
- **Resize & hide sidebar**: drag the wide divider bar to resize, or click **`‹ / ›`** to collapse/expand.

### 2. Right Panel Viewing, Editing & Sorting
- **Enter & go back**: click a card icon/title to enter; click Back, breadcrumbs, mouse Back, or `Alt+Left` to return.
- **Drag to reorder**: hold the **`⋮⋮`** grip or open middle area of any card and drag vertically.
- **Copy text freely**: select and copy card text directly—drag only starts outside text and action buttons.
- **Password actions**: click the **eye** icon to keep plaintext visible; **Copy** auto-clears copied secrets.
- **Open URLs**: click the **globe** button on URL rows to open directly in your default browser.
- **Edit & delete**: use the right-side Edit or Delete icons to modify or remove items.

### 3. Files & Folders: Drag-In, Replace & Drag-Out Export
- **Drag in to store**: drop local files or whole folders onto the **right main panel** to add them.
- **Instant preview**: click stored images or text files to view them directly inside the app.
- **Replace file**: click **Replace File** to swap content and automatically sync the item title.
- **Save a copy**: click **Save As...** on files or **Export** on groups to pick any folder.
- **Drag out to export**: drag file or folder cards onto the **Desktop** or an **Explorer folder window**.
- **Merge & overwrite**: existing folders auto-merge; duplicates prompt with an **Overwrite all** checkbox.
- **Safe target check**: dropping onto Recycle Bin, regular files, or unrelated apps writes nothing.

### 4. Undo, Search, Save & Settings
- **Undo & Redo**: revert or reapply field edits, deletes, and reorders (`Ctrl+Z` / `Ctrl+Y`, up to 50 steps).
- **Global search**: search all levels via `Ctrl+F` / `Ctrl+K`; check **Search Secrets** to match password values.
- **Save & Lock**: edits stay in memory until **Save** (`Ctrl+S`); **Lock** (`Ctrl+L`) or idle auto-saves & locks.
- **Password Generator**: click the **key** icon to create strong random passwords.
- **Security & Settings**: click the **gear** icon for credentials, recovery keys, timers, and language.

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
