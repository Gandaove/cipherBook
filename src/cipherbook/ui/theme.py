"""Theme management, unified typography, resource resolution, and Windows DWM titlebar sync."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication, QWidget
from qfluentwidgets import Theme, isDarkTheme, qconfig, setTheme, setThemeColor

_ACCENT_COLOR = "#0F6CBD"

UI_FONT_FAMILIES = [
    "Segoe UI Variable Text",
    "Segoe UI",
    "Microsoft YaHei UI",
    "Microsoft YaHei",
]


def get_resource_path(relative: str) -> Path:
    """Resolve resource path across source tree and PyInstaller frozen bundles."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        frozen_path = Path(meipass) / "cipherbook" / "ui" / "resources" / relative
        if frozen_path.exists():
            return frozen_path
    return Path(__file__).resolve().parent / "resources" / relative


def load_app_icon() -> QIcon:
    """Load the application icon (preferring .ico on Windows if built, fallback to .svg)."""
    ico_path = get_resource_path("app_icon.ico")
    if ico_path.is_file():
        return QIcon(str(ico_path))
    svg_path = get_resource_path("app_icon.svg")
    if svg_path.is_file():
        return QIcon(str(svg_path))
    return QIcon()


def configure_app_font(app: QApplication) -> None:
    """Apply a crisp, unified antialiased font stack across the entire client."""
    font = QFont()
    font.setFamilies(UI_FONT_FAMILIES)
    font.setPointSize(10)
    font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    app.setFont(font)


def apply_app_theme(theme_name: str) -> None:
    """Apply Fluent theme and accent color once when needed."""
    mapping = {
        "dark": Theme.DARK,
        "light": Theme.LIGHT,
        "auto": Theme.AUTO,
    }
    setTheme(mapping.get(theme_name, Theme.AUTO), save=False)
    cur_color = qconfig.themeColor.value
    if cur_color.name().lower() != _ACCENT_COLOR.lower():
        setThemeColor(_ACCENT_COLOR, save=False)


def apply_windows_titlebar_theme(window: QWidget) -> None:
    """Sync native Windows 10/11 titlebar dark mode with current Fluent theme."""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(window.winId())
        dark_val = ctypes.c_int(1 if isDarkTheme() else 0)
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd,
            20,
            ctypes.byref(dark_val),
            ctypes.sizeof(dark_val),
        )
    except Exception:
        pass


def build_surface_qss() -> str:
    """Adaptive surface QSS with unified typography and high-contrast soft colors."""
    font_stack = '"Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif'

    if isDarkTheme():
        return f"""
        QWidget, QTreeView, QListWidget, QLineEdit, QPlainTextEdit {{
            font-family: {font_stack};
        }}
        QMainWindow, QWidget#MainPageContainer {{
            background-color: #1C1E22;
            color: #E6EAF0;
        }}
        QSplitter::handle {{
            background-color: transparent;
        }}
        QListWidget {{
            background-color: #23262C;
            color: #E6EAF0;
            border: 1px solid #30343D;
            border-radius: 8px;
            padding: 4px;
            font-size: 13px;
            outline: none;
        }}
        QListWidget::item {{
            padding: 6px 8px;
            border-radius: 6px;
        }}
        QListWidget::item:hover {{
            background-color: rgba(255, 255, 255, 0.07);
        }}
        QListWidget::item:selected {{
            background-color: rgba(59, 130, 246, 0.25);
            color: #FFFFFF;
        }}
        QLineEdit#CipherPasswordInput {{
            color: #F1F5F9;
            selection-background-color: #2563EB;
            selection-color: #FFFFFF;
        }}
        QLabel#ClickableItemTitle:hover {{
            color: #60A5FA;
        }}
        QPlainTextEdit#FileTextPreview {{
            background-color: #181A1F;
            color: #E5E7EB;
            border: 1px solid #30343D;
            border-radius: 8px;
            padding: 10px;
            font-family: "Cascadia Mono", Consolas, {font_stack};
            font-size: 13px;
        }}
        QLabel#ImagePreviewBox {{
            background-color: #181A1F;
            border: 1px solid #30343D;
            border-radius: 8px;
            padding: 12px;
        }}
        QLabel#MonospaceBadge {{
            background-color: #16181D;
            color: #93C5FD;
            border: 1px solid #2D3748;
            border-radius: 8px;
            padding: 12px 16px;
            font-family: "Cascadia Mono", Consolas, monospace;
            font-size: 16px;
            font-weight: 600;
            selection-background-color: #3B82F6;
            selection-color: #FFFFFF;
        }}
        QLabel#DirtyPill {{
            background-color: rgba(245, 158, 11, 0.18);
            color: #FBBF24;
            border: 1px solid rgba(245, 158, 11, 0.4);
            border-radius: 10px;
            padding: 2px 10px;
            font-size: 12px;
            font-weight: 600;
        }}
        QLabel#HintBanner {{
            background-color: rgba(15, 108, 189, 0.16);
            color: #93C5FD;
            border: 1px solid rgba(59, 130, 246, 0.35);
            border-radius: 8px;
            padding: 8px 12px;
        }}
        """

    return f"""
    QWidget, QTreeView, QListWidget, QLineEdit, QPlainTextEdit {{
        font-family: {font_stack};
    }}
    QMainWindow, QWidget#MainPageContainer {{
        background-color: #F4F6F9;
        color: #1F2937;
    }}
    QSplitter::handle {{
        background-color: transparent;
    }}
    QListWidget {{
        background-color: #FFFFFF;
        color: #1F2937;
        border: 1px solid #E5E7EB;
        border-radius: 8px;
        padding: 4px;
        font-size: 13px;
        outline: none;
    }}
    QListWidget::item {{
        padding: 6px 8px;
        border-radius: 6px;
    }}
    QListWidget::item:hover {{
        background-color: rgba(15, 108, 189, 0.08);
    }}
    QListWidget::item:selected {{
        background-color: rgba(15, 108, 189, 0.14);
        color: #0F6CBD;
    }}
    QLineEdit#CipherPasswordInput {{
        color: #111827;
        selection-background-color: #0F6CBD;
        selection-color: #FFFFFF;
    }}
    QLabel#ClickableItemTitle:hover {{
        color: #0F6CBD;
    }}
    QPlainTextEdit#FileTextPreview {{
        background-color: #FFFFFF;
        color: #111827;
        border: 1px solid #E5E7EB;
        border-radius: 8px;
        padding: 10px;
        font-family: "Cascadia Mono", Consolas, {font_stack};
        font-size: 13px;
    }}
    QLabel#ImagePreviewBox {{
        background-color: #FFFFFF;
        border: 1px solid #E5E7EB;
        border-radius: 8px;
        padding: 12px;
    }}
    QLabel#MonospaceBadge {{
        background-color: #F1F5F9;
        color: #111827;
        border: 1px solid #CBD5E1;
        border-radius: 8px;
        padding: 12px 16px;
        font-family: "Cascadia Mono", Consolas, monospace;
        font-size: 16px;
        font-weight: 600;
        selection-background-color: #0F6CBD;
        selection-color: #FFFFFF;
    }}
    QLabel#DirtyPill {{
        background-color: #FEF3C7;
        color: #B45309;
        border: 1px solid #FDE68A;
        border-radius: 10px;
        padding: 2px 10px;
        font-size: 12px;
        font-weight: 600;
    }}
    QLabel#HintBanner {{
        background-color: #EFF6FF;
        color: #1D4ED8;
        border: 1px solid #BFDBFE;
        border-radius: 8px;
        padding: 8px 12px;
    }}
    """
