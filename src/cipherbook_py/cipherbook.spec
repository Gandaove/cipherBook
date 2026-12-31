# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for Cipher Book (supports single-file EXE and portable ZIP builds)."""

import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

ROOT_DIR = Path(SPECPATH)
SRC_DIR = ROOT_DIR / "src"
RESOURCES_DIR = SRC_DIR / "cipherbook" / "ui" / "resources"
ICO_PATH = RESOURCES_DIR / "app_icon.ico"

BUILD_MODE = os.environ.get("CIPHERBOOK_BUILD_MODE", "exe").strip().lower()
ONE_FILE = BUILD_MODE != "zip"

datas = [
    (str(RESOURCES_DIR), "cipherbook/ui/resources"),
]
datas += collect_data_files("qfluentwidgets")

hiddenimports = [
    "argon2",
    "_argon2_cffi_bindings",
    "cryptography",
    "msgpack",
    "zstandard",
    "PySide6.QtSvg",
]

excludes = [
    "PySide6.QtWebEngine",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.Qt3DInput",
    "PySide6.Qt3DLogic",
    "PySide6.Qt3DAnimation",
    "PySide6.Qt3DExtras",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtCharts",
    "PySide6.QtBluetooth",
    "PySide6.QtNfc",
    "PySide6.QtPositioning",
    "PySide6.QtLocation",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtSql",
    "PySide6.QtTest",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "PySide6.QtRemoteObjects",
    "PySide6.QtWebSockets",
    "tkinter",
    "unittest",
    "matplotlib",
    "numpy",
]

a = Analysis(
    [str(SRC_DIR / "cipherbook" / "main.py")],
    pathex=[str(SRC_DIR)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)

icon_arg = str(ICO_PATH) if ICO_PATH.is_file() else None

if ONE_FILE:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="CipherBook",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=icon_arg,
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="CipherBook",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=icon_arg,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name="CipherBook",
    )
