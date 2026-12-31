"""Concise, plain-language in-app user guide dialogs with outer-to-inner color hover."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget
from qfluentwidgets import (
    MessageBoxBase,
    SmoothScrollArea,
    StrongBodyLabel,
    SubtitleLabel,
    isDarkTheme,
    setCustomStyleSheet,
)

from cipherbook.core.i18n import t


def _format_bullet_html(raw_line: str) -> str:
    """Escape text cleanly and bold only the short prefix before '：' or ': '."""
    text = raw_line.lstrip("• ").strip()
    for sep in ("：", ": "):
        if sep in text:
            head, tail = text.split(sep, 1)
            return f"<b>{html.escape(head)}{html.escape(sep)}</b>{html.escape(tail)}"
    return html.escape(text)


class _HelpItemCard(QFrame):
    """Inner bullet card highlighting gently by color on hover while parent section stays calm."""

    def __init__(self, raw_line: str, section_card: _HelpSectionCard) -> None:
        super().__init__(section_card)
        self._section_card = section_card
        self.plain_text = raw_line.lstrip("• ").strip()
        self._hovered = False
        self.setObjectName("HelpItemCard")

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 9, 12, 9)
        layout.setSpacing(8)

        dot = QLabel("•", self)
        dot.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)
        dot.setFixedWidth(12)
        dot.setStyleSheet(
            f"QLabel {{ color: {'#60A5FA' if isDarkTheme() else '#0F6CBD'}; "
            f"font-size: 15px; font-weight: 700; background: transparent; border: none; }}"
        )

        self.textLabel = QLabel(_format_bullet_html(raw_line), self)
        self.textLabel.setTextFormat(Qt.TextFormat.RichText)
        self.textLabel.setWordWrap(True)
        self.textLabel.setMinimumWidth(0)
        self.textLabel.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        self.textLabel.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        self.textLabel.setCursor(Qt.CursorShape.IBeamCursor)
        self.textLabel.setStyleSheet(
            f"QLabel {{ color: {'#E6EAF0' if isDarkTheme() else '#1F2937'}; "
            f"font-size: 14px; background: transparent; border: none; }}"
        )

        layout.addWidget(dot, 0, Qt.AlignmentFlag.AlignTop)
        layout.addWidget(self.textLabel, 1)
        self._apply_style(hovered=False)

    def _apply_style(self, *, hovered: bool) -> None:
        dark = isDarkTheme()
        if dark:
            bg = "#2E3748" if hovered else "#252A33"
            border = "#3B82F6" if hovered else "#323846"
        else:
            bg = "#EEF5FC" if hovered else "#FFFFFF"
            border = "#0F6CBD" if hovered else "#E2E8F0"
        self.setStyleSheet(
            f"QFrame#HelpItemCard {{ background-color: {bg}; border: 1px solid {border}; border-radius: 7px; }}"
        )

    def _set_hovered(self, hovered: bool) -> None:
        if self._hovered == hovered:
            return
        self._hovered = hovered
        self._apply_style(hovered=hovered)

    def enterEvent(self, event) -> None:
        self._set_hovered(True)
        self._section_card.set_active_item(self)
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._set_hovered(False)
        self._section_card.clear_active_item(self)
        super().leaveEvent(event)


class _HelpSectionCard(QFrame):
    """Outer section block highlighting on outer hover and yielding immediately when hovering inner items."""

    def __init__(self, heading: str, desc: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("HelpSectionCard")
        self._mouse_in_section = False
        self._active_item: _HelpItemCard | None = None
        self._highlighted = False
        self.item_cards: list[_HelpItemCard] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)

        self.headerLabel = StrongBodyLabel(heading, self)
        self.headerLabel.setWordWrap(True)
        self.headerLabel.setMinimumWidth(0)
        self.headerLabel.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        self.headerLabel.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        self.headerLabel.setCursor(Qt.CursorShape.IBeamCursor)
        self.headerLabel.setStyleSheet("font-size: 15px; font-weight: 700; padding-left: 2px;")
        layout.addWidget(self.headerLabel)

        for raw_line in desc.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            item_card = _HelpItemCard(line, self)
            self.item_cards.append(item_card)
            layout.addWidget(item_card)

        self._apply_style(highlighted=False)

    def _apply_style(self, *, highlighted: bool) -> None:
        dark = isDarkTheme()
        if dark:
            bg = "#242A36" if highlighted else "#1E222A"
            border = "#3B82F6" if highlighted else "#2E333E"
        else:
            bg = "#F0F6FD" if highlighted else "#F8FAFC"
            border = "#93C5FD" if highlighted else "#E2E8F0"
        self.setStyleSheet(
            f"QFrame#HelpSectionCard {{ background-color: {bg}; border: 1px solid {border}; border-radius: 10px; }}"
        )

    def _sync_highlight(self) -> None:
        should_highlight = self._mouse_in_section and self._active_item is None
        if self._highlighted != should_highlight:
            self._highlighted = should_highlight
            self._apply_style(highlighted=should_highlight)

    def set_active_item(self, item: _HelpItemCard) -> None:
        self._mouse_in_section = True
        self._active_item = item
        self._sync_highlight()

    def clear_active_item(self, item: _HelpItemCard) -> None:
        if self._active_item is item:
            self._active_item = None
            self._sync_highlight()

    def enterEvent(self, event) -> None:
        self._mouse_in_section = True
        self._sync_highlight()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._mouse_in_section = False
        self._active_item = None
        self._sync_highlight()
        super().leaveEvent(event)


class _FitWidthScrollArea(SmoothScrollArea):
    """SmoothScrollArea locking its inner content widget to the exact viewport width."""

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        inner = self.widget()
        if inner is not None and self.viewport().width() > 0:
            inner.setMaximumWidth(self.viewport().width())


class HelpDialog(MessageBoxBase):
    """Enlarged scrollable user guide with outer-to-inner color hover and copyable items."""

    def __init__(self, parent: QWidget | None = None, *, mode: str = "workspace") -> None:
        super().__init__(parent)
        self.mode = mode if mode in ("unlock", "workspace") else "workspace"
        prefix = "help.unlock" if self.mode == "unlock" else "help.ws"

        self.titleLabel = SubtitleLabel(t(f"{prefix}.title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        # Prominent red credential-safety warning at top of Help dialog
        self.credentialWarningBanner = QFrame(self)
        self.credentialWarningBanner.setObjectName("CredentialWarningBanner")
        warn_l = QHBoxLayout(self.credentialWarningBanner)
        warn_l.setContentsMargins(14, 10, 14, 10)
        self.credentialWarningLabel = QLabel(
            t("common.credential_warning"), self.credentialWarningBanner
        )
        self.credentialWarningLabel.setObjectName("CredentialWarningLabel")
        self.credentialWarningLabel.setWordWrap(True)
        warn_l.addWidget(self.credentialWarningLabel)
        setCustomStyleSheet(
            self.credentialWarningBanner,
            "QFrame#CredentialWarningBanner { background-color: #FEF2F2; border: 1px solid #FCA5A5; border-radius: 8px; }",
            "QFrame#CredentialWarningBanner { background-color: #3B181C; border: 1px solid #991B1B; border-radius: 8px; }",
        )
        setCustomStyleSheet(
            self.credentialWarningLabel,
            "QLabel#CredentialWarningLabel { color: #DC2626; font-size: 13px; font-weight: 700; background: transparent; border: none; }",
            "QLabel#CredentialWarningLabel { color: #FCA5A5; font-size: 13px; font-weight: 700; background: transparent; border: none; }",
        )
        self.viewLayout.addWidget(self.credentialWarningBanner)

        scroll = _FitWidthScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        scroll.setMinimumHeight(460)
        scroll.setMaximumHeight(580)

        content = QWidget(scroll)
        content.setStyleSheet("background: transparent;")
        content_l = QVBoxLayout(content)
        content_l.setContentsMargins(2, 4, 18, 6)
        content_l.setSpacing(14)

        self.section_texts: list[tuple[str, str]] = [
            (t(f"{prefix}.s{i}_title"), t(f"{prefix}.s{i}_desc"))
            for i in range(1, 5)
        ]
        self.section_cards: list[_HelpSectionCard] = []
        self.item_cards: list[_HelpItemCard] = []

        for heading, desc in self.section_texts:
            sec_card = _HelpSectionCard(heading, desc, content)
            self.section_cards.append(sec_card)
            self.item_cards.extend(sec_card.item_cards)
            content_l.addWidget(sec_card)

        content_l.addStretch(1)
        scroll.setWidget(content)
        if scroll.viewport().width() > 0:
            content.setMaximumWidth(scroll.viewport().width())
        self.viewLayout.addWidget(scroll)

        self.widget.setMinimumWidth(740)
        self.widget.setMaximumWidth(860)
        self.yesButton.setText(t("help.ack"))
        self.cancelButton.hide()
