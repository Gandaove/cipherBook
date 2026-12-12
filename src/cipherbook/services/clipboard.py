"""Clipboard helper that clears copied secrets after a configurable timeout."""

from __future__ import annotations

import hashlib

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtWidgets import QApplication


class SecureClipboard(QObject):
    """Copies text to the system clipboard and auto-clears matching secrets."""

    cleared = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._last_digest: str | None = None
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._on_timeout)

    def copy_text(self, text: str, is_secret: bool = False, clear_after_seconds: int = 30) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        clipboard.setText(text)
        self._timer.stop()

        if is_secret and clear_after_seconds > 0 and text:
            self._last_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            self._timer.start(clear_after_seconds * 1000)
        else:
            self._last_digest = None

    def clear_if_owned(self) -> None:
        if self._last_digest is None:
            return
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        # 仅当剪贴板内容仍与此前复制的机密摘要一致时才清空，避免误删用户新复制的内容
        current = clipboard.text()
        current_digest = hashlib.sha256(current.encode("utf-8")).hexdigest()
        if current_digest == self._last_digest:
            clipboard.clear()
            self._last_digest = None
            self.cleared.emit()

    def _on_timeout(self) -> None:
        self.clear_if_owned()
