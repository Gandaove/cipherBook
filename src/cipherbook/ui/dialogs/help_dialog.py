"""Concise in-app user guide dialog."""

from __future__ import annotations

from PySide6.QtWidgets import QVBoxLayout, QWidget
from qfluentwidgets import BodyLabel, MessageBoxBase, SimpleCardWidget, StrongBodyLabel, SubtitleLabel

from cipherbook.core.i18n import t


class HelpDialog(MessageBoxBase):
    """Concise usage guide explaining tree navigation, compression, recovery, and shortcuts."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.titleLabel = SubtitleLabel(t("help.title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        sections = [
            (t("help.s1_title"), t("help.s1_desc")),
            (t("help.s2_title"), t("help.s2_desc")),
            (t("help.s3_title"), t("help.s3_desc")),
            (t("help.s4_title"), t("help.s4_desc")),
        ]

        for heading, desc in sections:
            card = SimpleCardWidget(self)
            card_l = QVBoxLayout(card)
            card_l.setContentsMargins(14, 10, 14, 10)
            card_l.setSpacing(4)
            card_l.addWidget(StrongBodyLabel(heading, card))
            body = BodyLabel(desc, card)
            body.setWordWrap(True)
            card_l.addWidget(body)
            self.viewLayout.addWidget(card)

        self.widget.setMinimumWidth(520)
        self.yesButton.setText(t("help.ack"))
        self.cancelButton.hide()
