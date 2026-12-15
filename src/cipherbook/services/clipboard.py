"""Secure clipboard service with Windows history exclusion, delayed paste-once clear, and Ctrl+C interception."""

from __future__ import annotations

import hashlib
import os
import sys
import weakref
from typing import Callable

from PySide6.QtCore import QEvent, QMimeData, QObject, QTimer, Qt, Signal
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPlainTextEdit, QTextEdit, QWidget

DEFAULT_SECRET_CLIPBOARD_SECONDS = 300
PASTE_CLEAR_DELAY_MS = 25
PASTE_CLEAR_RETRY_MS = 15
PASTE_CLEAR_MAX_RETRIES = 10

WIN_CLIP_EXCLUDE_MONITOR = "ExcludeClipboardContentFromMonitorProcessing"
WIN_CLIP_HISTORY = "CanIncludeInClipboardHistory"
WIN_CLIP_CLOUD = "CanUploadToCloudClipboard"
WINDOWS_CLIPBOARD_EXCLUSION_FORMATS = (
    WIN_CLIP_EXCLUDE_MONITOR,
    WIN_CLIP_HISTORY,
    WIN_CLIP_CLOUD,
)

SECRET_COPY_PROPERTY = "cipherbook_secret_copy"
MASKED_SECRET_PLACEHOLDER = "••••••••••••"


def mark_widget_secret_copy(widget: QWidget) -> None:
    """Tag a widget displaying secret plaintext so manual Ctrl+C gets full protection."""
    widget.setProperty(SECRET_COPY_PROPERTY, True)


_SHARED_CLIPBOARD_ATTR = "_cipherbook_shared_clipboard"


def register_shared_clipboard(clipboard: SecureClipboard) -> None:
    """Attach the application-wide SecureClipboard to QApplication for modal dialogs."""
    app = QApplication.instance()
    if app is not None:
        setattr(app, _SHARED_CLIPBOARD_ATTR, clipboard)


def get_shared_clipboard(fallback_parent: QObject | None = None) -> SecureClipboard:
    """Return the active MainWindow SecureClipboard (walking parent windows if needed)."""
    cur: QObject | None = fallback_parent
    while cur is not None:
        cand = getattr(cur, "_clipboard", None)
        if isinstance(cand, SecureClipboard):
            return cand
        cur = cur.parent()
    app = QApplication.instance()
    if app is not None:
        shared = getattr(app, _SHARED_CLIPBOARD_ATTR, None)
        if isinstance(shared, SecureClipboard):
            return shared
    return SecureClipboard(fallback_parent or app)


def _zero_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0
    buf.clear()


def _extract_selected_text(widget: QObject | None) -> str:
    if isinstance(widget, QLabel):
        return widget.selectedText().replace("\u2029", "\n")
    if isinstance(widget, QLineEdit):
        return widget.selectedText()
    if isinstance(widget, (QPlainTextEdit, QTextEdit)):
        return widget.textCursor().selectedText().replace("\u2029", "\n")
    return ""


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _MSG(ctypes.Structure):
        _fields_ = [
            ("hwnd", ctypes.c_void_p),
            ("message", ctypes.c_uint),
            ("wParam", ctypes.c_size_t),
            ("lParam", ctypes.c_ssize_t),
            ("time", wintypes.DWORD),
            ("pt", wintypes.POINT),
        ]

    _CF_UNICODETEXT = 13
    _GMEM_MOVEABLE = 0x0002
    _WM_RENDERFORMAT = 0x0305
    _WM_RENDERALLFORMATS = 0x0306
    _WM_DESTROYCLIPBOARD = 0x0307

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    _user32.OpenClipboard.restype = wintypes.BOOL
    _user32.CloseClipboard.argtypes = []
    _user32.CloseClipboard.restype = wintypes.BOOL
    _user32.EmptyClipboard.argtypes = []
    _user32.EmptyClipboard.restype = wintypes.BOOL
    _user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    _user32.SetClipboardData.restype = ctypes.c_void_p
    _user32.GetClipboardOwner.argtypes = []
    _user32.GetClipboardOwner.restype = ctypes.c_void_p
    _user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterClipboardFormatW.restype = wintypes.UINT

    _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = ctypes.c_void_p
    _kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalLock.restype = ctypes.c_void_p
    _kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalUnlock.restype = wintypes.BOOL
    _kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    _kernel32.GlobalFree.restype = ctypes.c_void_p

    def _alloc_global_bytes(payload: bytes) -> int | None:
        hmem = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(payload))
        if not hmem:
            return None
        ptr = _kernel32.GlobalLock(hmem)
        if not ptr:
            _kernel32.GlobalFree(hmem)
            return None
        try:
            ctypes.memmove(ptr, payload, len(payload))
        finally:
            _kernel32.GlobalUnlock(hmem)
        return hmem

    class _Win32DelayedClipboardBridge(QWidget):
        """Parentless hidden top-level message window handling Win32 delayed clipboard rendering."""

        def __init__(
            self,
            on_rendered: Callable[[], None],
            on_external_overwrite: Callable[[], None],
        ) -> None:
            # 必须保持无父级顶层窗口：若作为 MainWindow 子控件并调用 winId()，会导致 Qt 将叠加弹窗转换为原生子 HWND 并被模态禁用
            super().__init__(
                None,
                Qt.WindowType.Tool
                | Qt.WindowType.FramelessWindowHint
                | Qt.WindowType.WindowDoesNotAcceptFocus,
            )
            self.setFixedSize(0, 0)
            self.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
            self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
            self._on_rendered = on_rendered
            self._on_external_overwrite = on_external_overwrite
            self._pending_utf16 = bytearray()
            self._emptying_self: bool = False
            self._exclusion_formats: dict[str, int] = {
                name: _user32.RegisterClipboardFormatW(name)
                for name in WINDOWS_CLIPBOARD_EXCLUSION_FORMATS
            }
            # Ensure a real Win32 HWND exists before OpenClipboard calls.
            self._hwnd = int(self.winId())

        def wipe_pending(self) -> None:
            _zero_bytearray(self._pending_utf16)

        def is_clipboard_owner(self) -> bool:
            owner = _user32.GetClipboardOwner()
            return bool(owner and int(owner) == self._hwnd)

        def set_delayed_secret(self, text: str) -> bool:
            self.wipe_pending()
            raw_utf16 = text.encode("utf-16-le") + b"\x00\x00"

            if not self._open_clipboard_with_retry():
                return False

            try:
                # 若本桥接窗口原本就是剪贴板所有者，EmptyClipboard() 会同步重入 WM_DESTROYCLIPBOARD，必须忽略自身触发
                self._emptying_self = True
                try:
                    if not _user32.EmptyClipboard():
                        return False
                finally:
                    self._emptying_self = False

                self._pending_utf16 = bytearray(raw_utf16)

                # Signal Windows Clipboard History / Cloud Sync / Monitors not to record this entry.
                zero_dword = b"\x00\x00\x00\x00"
                for fmt_id in self._exclusion_formats.values():
                    if fmt_id:
                        h_flag = _alloc_global_bytes(zero_dword)
                        if h_flag:
                            if not _user32.SetClipboardData(fmt_id, h_flag):
                                _kernel32.GlobalFree(h_flag)

                # Delayed rendering: OS calls WM_RENDERFORMAT on first paste/read.
                _user32.SetClipboardData(_CF_UNICODETEXT, None)
                return True
            finally:
                _user32.CloseClipboard()

        def clear_if_owner(self) -> bool:
            self.wipe_pending()
            if not self.is_clipboard_owner():
                return False
            if not self._open_clipboard_with_retry():
                return False
            try:
                self._emptying_self = True
                try:
                    _user32.EmptyClipboard()
                finally:
                    self._emptying_self = False
                return True
            finally:
                _user32.CloseClipboard()

        def _open_clipboard_with_retry(self, attempts: int = 3) -> bool:
            for _ in range(attempts):
                if _user32.OpenClipboard(self._hwnd):
                    return True
            return False

        def nativeEvent(self, eventType, message):  # type: ignore[override]
            try:
                msg = _MSG.from_address(int(message))
            except Exception:
                return super().nativeEvent(eventType, message)

            if msg.message == _WM_RENDERFORMAT and int(msg.wParam) == _CF_UNICODETEXT:
                if self._pending_utf16:
                    hmem = _alloc_global_bytes(bytes(self._pending_utf16))
                    self.wipe_pending()
                    if hmem:
                        if _user32.SetClipboardData(_CF_UNICODETEXT, hmem):
                            self._on_rendered()
                        else:
                            _kernel32.GlobalFree(hmem)
                return True, 0

            if msg.message == _WM_RENDERALLFORMATS:
                # Never leave plaintext secrets behind on app shutdown/exit.
                self.wipe_pending()
                if self.is_clipboard_owner() and self._open_clipboard_with_retry(1):
                    try:
                        _user32.EmptyClipboard()
                    finally:
                        _user32.CloseClipboard()
                return True, 0

            if msg.message == _WM_DESTROYCLIPBOARD:
                if not self._emptying_self:
                    self.wipe_pending()
                    self._on_external_overwrite()
                return False, 0

            return super().nativeEvent(eventType, message)


class SecureClipboard(QObject):
    """Copies text safely: secrets get Windows history exclusion, paste-once clearing, and timeout."""

    cleared = Signal()
    secret_copied = Signal(int)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._last_digest: str | None = None
        self._internal_update: bool = False
        self._last_exclusion_formats: tuple[str, ...] = ()
        self._timeout_provider: Callable[[], int] = lambda: DEFAULT_SECRET_CLIPBOARD_SECONDS
        self._monitor_installed: bool = False
        self._paste_clear_retries: int = 0

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._on_timeout)

        self._paste_clear_timer = QTimer(self)
        self._paste_clear_timer.setSingleShot(True)
        self._paste_clear_timer.timeout.connect(self._on_paste_clear_timeout)

        self._win_bridge: _Win32DelayedClipboardBridge | None = None
        if sys.platform == "win32" and os.environ.get("QT_QPA_PLATFORM", "").lower() != "offscreen":
            try:
                on_rendered_ref = weakref.WeakMethod(self.notify_paste_consumed)
                on_overwrite_ref = weakref.WeakMethod(self._on_external_overwrite)

                def _cb_rendered() -> None:
                    fn = on_rendered_ref()
                    if fn is not None:
                        fn()

                def _cb_overwrite() -> None:
                    fn = on_overwrite_ref()
                    if fn is not None:
                        fn()

                bridge = _Win32DelayedClipboardBridge(
                    on_rendered=_cb_rendered,
                    on_external_overwrite=_cb_overwrite,
                )
                self._win_bridge = bridge
                self.destroyed.connect(bridge.close)
                self.destroyed.connect(bridge.deleteLater)
            except Exception:
                self._win_bridge = None

    def dispose(self) -> None:
        """Wipe pending secret bytes and destroy the parentless Win32 clipboard bridge window."""
        self._timer.stop()
        self._paste_clear_timer.stop()
        bridge = self._win_bridge
        self._win_bridge = None
        if bridge is not None:
            bridge.wipe_pending()
            bridge.close()
            bridge.deleteLater()

    @property
    def last_exclusion_formats(self) -> tuple[str, ...]:
        """Return the Windows clipboard exclusion markers applied to the latest secret copy."""
        return self._last_exclusion_formats

    def copy_text(
        self,
        text: str,
        is_secret: bool = False,
        clear_after_seconds: int = DEFAULT_SECRET_CLIPBOARD_SECONDS,
    ) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return

        self._timer.stop()
        self._paste_clear_timer.stop()
        self._paste_clear_retries = 0
        self._last_digest = None
        if self._win_bridge is not None:
            self._win_bridge.wipe_pending()

        self._internal_update = True
        try:
            if not is_secret or not text:
                self._last_exclusion_formats = ()
                clipboard.setText(text)
                return

            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            self._last_digest = digest
            self._last_exclusion_formats = WINDOWS_CLIPBOARD_EXCLUSION_FORMATS

            placed_delayed = False
            if self._win_bridge is not None:
                placed_delayed = self._win_bridge.set_delayed_secret(text)

            if not placed_delayed:
                mime = QMimeData()
                mime.setText(text)
                for fmt in WINDOWS_CLIPBOARD_EXCLUSION_FORMATS:
                    mime.setData(fmt, b"\x00\x00\x00\x00")
                clipboard.setMimeData(mime)

            if clear_after_seconds > 0:
                self._timer.start(clear_after_seconds * 1000)
        finally:
            self._internal_update = False

    def notify_paste_consumed(self, delay_ms: int = PASTE_CLEAR_DELAY_MS) -> None:
        """Clear clipboard almost immediately after a single paste reads the rendered secret."""
        if self._last_digest is None:
            return
        self._paste_clear_retries = 0
        self._paste_clear_timer.stop()
        self._paste_clear_timer.start(max(0, delay_ms))

    def clear_if_owned(self, *, force_win_owner: bool = False) -> None:
        if self._last_digest is None:
            return
        self._timer.stop()
        self._paste_clear_timer.stop()

        cleared_now = False
        self._internal_update = True
        try:
            if self._win_bridge is not None:
                cleared_now = self._win_bridge.clear_if_owner()
            else:
                clipboard = QApplication.clipboard()
                if clipboard is not None:
                    # 仅当剪贴板内容仍与此前复制的机密摘要一致时才清空，避免误删用户新复制的内容
                    current = clipboard.text()
                    current_digest = hashlib.sha256(current.encode("utf-8")).hexdigest()
                    if current_digest == self._last_digest:
                        clipboard.clear()
                        cleared_now = True
        finally:
            self._internal_update = False

        if cleared_now:
            self._paste_clear_retries = 0
            self._last_digest = None
            self.cleared.emit()

    def _on_timeout(self) -> None:
        self.clear_if_owned(force_win_owner=True)

    def _on_paste_clear_timeout(self) -> None:
        self.clear_if_owned(force_win_owner=True)
        # 若粘贴方尚未释放剪贴板句柄，短间隔快速重试直至彻底清空，阻止连按 Ctrl+V 二次粘贴
        if (
            self._last_digest is not None
            and self._win_bridge is not None
            and self._win_bridge.is_clipboard_owner()
            and self._paste_clear_retries < PASTE_CLEAR_MAX_RETRIES
        ):
            self._paste_clear_retries += 1
            self._paste_clear_timer.start(PASTE_CLEAR_RETRY_MS)

    def _on_external_overwrite(self) -> None:
        if self._internal_update:
            return
        self._timer.stop()
        self._paste_clear_timer.stop()
        self._paste_clear_retries = 0
        self._last_digest = None

    def install_secret_copy_monitor(self, timeout_provider: Callable[[], int]) -> None:
        """Intercept Ctrl+C and right-click Copy from tagged secret widgets application-wide."""
        self._timeout_provider = timeout_provider
        app = QApplication.instance()
        if app is None or self._monitor_installed:
            return
        app.installEventFilter(self)
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.dataChanged.connect(self._on_clipboard_data_changed)
        self._monitor_installed = True

    def uninstall_secret_copy_monitor(self) -> None:
        if self._monitor_installed:
            app = QApplication.instance()
            if app is not None:
                app.removeEventFilter(self)
                if getattr(app, _SHARED_CLIPBOARD_ATTR, None) is self:
                    setattr(app, _SHARED_CLIPBOARD_ATTR, None)
            clipboard = QApplication.clipboard()
            if clipboard is not None:
                try:
                    clipboard.dataChanged.disconnect(self._on_clipboard_data_changed)
                except (RuntimeError, TypeError):
                    pass
            self._monitor_installed = False
        self.dispose()

    def _find_secret_widget(self, candidate: QObject | None) -> QWidget | None:
        widgets: list[QObject | None] = [
            candidate,
            candidate.parent() if candidate is not None else None,
            QApplication.focusWidget(),
        ]
        for obj in widgets:
            if isinstance(obj, QWidget) and bool(obj.property(SECRET_COPY_PROPERTY)):
                return obj
        return None

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if event.type() == QEvent.Type.KeyPress and event.matches(QKeySequence.StandardKey.Copy):
            secret_widget = self._find_secret_widget(watched)
            if secret_widget is not None:
                selected = _extract_selected_text(secret_widget)
                if selected and selected != MASKED_SECRET_PLACEHOLDER:
                    secs = self._timeout_provider()
                    self.copy_text(selected, is_secret=True, clear_after_seconds=secs)
                    self.secret_copied.emit(secs)
                    return True
        return super().eventFilter(watched, event)

    def _on_clipboard_data_changed(self) -> None:
        if self._internal_update:
            return
        # 当 Win32 延迟渲染桥仍是当前剪贴板所有者时，绝对不能读取 clipboard.text()，否则会提前自消费导致用户无法粘贴
        if self._win_bridge is not None and self._win_bridge.is_clipboard_owner():
            return
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return

        # Re-route context-menu Copy on tagged secret widgets through SecureClipboard.
        secret_widget = self._find_secret_widget(QApplication.focusWidget())
        if secret_widget is not None:
            text = clipboard.text()
            if text and text != MASKED_SECRET_PLACEHOLDER:
                selected = _extract_selected_text(secret_widget)
                if not selected or selected == text:
                    secs = self._timeout_provider()
                    QTimer.singleShot(
                        0,
                        lambda txt=text, s=secs: self._rewrap_manual_secret_copy(txt, s),
                    )
                    return

        if self._win_bridge is not None:
            self._on_external_overwrite()
            return

        if self._last_digest is not None:
            current_digest = hashlib.sha256(clipboard.text().encode("utf-8")).hexdigest()
            if current_digest != self._last_digest:
                self._timer.stop()
                self._paste_clear_timer.stop()
                self._last_digest = None

    def _rewrap_manual_secret_copy(self, text: str, secs: int) -> None:
        self.copy_text(text, is_secret=True, clear_after_seconds=secs)
        self.secret_copied.emit(secs)
