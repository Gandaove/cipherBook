"""Reusable UI widgets: persistent toggle password input and clickable item labels."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QMouseEvent, QPalette
from PySide6.QtWidgets import QHBoxLayout, QLineEdit, QWidget
from qfluentwidgets import (
    CaptionLabel,
    FluentIcon,
    LineEdit,
    StrongBodyLabel,
    ToggleToolButton,
    isDarkTheme,
    setCustomStyleSheet,
)

from cipherbook.core.i18n import t


class TogglePasswordLineEdit(QWidget):
    """Password input with a click-to-toggle preview button and high-contrast text color."""

    textChanged = Signal(str)
    returnPressed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self._edit = LineEdit(self)
        self._edit.setObjectName("CipherPasswordInput")
        self._edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._edit.setClearButtonEnabled(True)

        # 使用 setCustomStyleSheet 追加颜色规则，完整保留 Fluent LineEdit 自带边框与聚焦动画
        setCustomStyleSheet(
            self._edit,
            "LineEdit { color: #111827; selection-background-color: #0F6CBD; selection-color: #FFFFFF; }",
            "LineEdit { color: #F1F5F9; selection-background-color: #2563EB; selection-color: #FFFFFF; }",
        )

        self._toggle_btn = ToggleToolButton(FluentIcon.VIEW, self)
        self._toggle_btn.setToolTip(t("pwd.toggle_tip"))
        self._toggle_btn.setFixedSize(34, 33)

        layout.addWidget(self._edit, 1)
        layout.addWidget(self._toggle_btn)

        self._toggle_btn.toggled.connect(self._on_toggled)
        self._edit.textChanged.connect(self.textChanged)
        self._edit.returnPressed.connect(self.returnPressed)
        self._sync_palette()

    def _on_toggled(self, checked: bool) -> None:
        self._edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )
        self._toggle_btn.setToolTip(
            t("pwd.toggle_tip_on") if checked else t("pwd.toggle_tip_off")
        )

    def retranslate_ui(self) -> None:
        self._toggle_btn.setToolTip(
            t("pwd.toggle_tip_on") if self._toggle_btn.isChecked() else t("pwd.toggle_tip")
        )

    def _sync_palette(self) -> None:
        dark = isDarkTheme()
        text_color = QColor("#F1F5F9" if dark else "#111827")
        placeholder_color = QColor("#94A3B8" if dark else "#6B7280")
        palette = self._edit.palette()
        palette.setColor(QPalette.ColorRole.Text, text_color)
        palette.setColor(QPalette.ColorRole.WindowText, text_color)
        palette.setColor(QPalette.ColorRole.PlaceholderText, placeholder_color)
        self._edit.setPalette(palette)

    def text(self) -> str:
        return self._edit.text()

    def setText(self, text: str) -> None:
        self._edit.setText(text)

    def clear(self) -> None:
        self._edit.clear()

    def setPlaceholderText(self, text: str) -> None:
        self._edit.setPlaceholderText(text)

    def selectAll(self) -> None:
        self._edit.selectAll()

    def setFocus(self, reason: Qt.FocusReason = Qt.FocusReason.OtherFocusReason) -> None:
        self._edit.setFocus(reason)

    def set_preview_mode(self, enabled: bool) -> None:
        self._toggle_btn.setChecked(enabled)

    def is_preview_mode(self) -> bool:
        return self._toggle_btn.isChecked()


class ClickableLabel(StrongBodyLabel):
    """Clickable item title label for entering groups, files, or fields."""

    clicked = Signal()

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        # FluentLabelBase.__init__ 使用 @singledispatchmethod，必须单参数调用后再 setText，否则会二次分发报错
        super().__init__(parent)
        self.setText(text)
        self.setObjectName("ClickableItemTitle")
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(
            event.position().toPoint()
        ):
            self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)


class ClickableCaptionLabel(CaptionLabel):
    """Clickable subtitle label paired with ClickableLabel."""

    clicked = Signal()

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setText(text)
        self.setObjectName("ClickableItemMeta")
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(
            event.position().toPoint()
        ):
            self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)
