"""Dialogs for creating and editing groups, fields, templates, and renaming nodes."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QDialog, QGraphicsOpacityEffect, QHBoxLayout, QWidget
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    ComboBox,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    LineEdit,
    MessageBoxBase,
    ProgressBar,
    PushButton,
    SubtitleLabel,
    TextEdit,
    isDarkTheme,
)

from cipherbook.core.i18n import t
from cipherbook.core.models import FieldKind
from cipherbook.core.password_gen import evaluate_password_strength
from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
from cipherbook.ui.widgets import TogglePasswordLineEdit


def get_field_kind_items() -> list[tuple[FieldKind, str]]:
    return [
        (FieldKind.TEXT, t("kind.text")),
        (FieldKind.SECRET, t("kind.secret")),
        (FieldKind.URL, t("kind.url")),
        (FieldKind.NOTE, t("kind.note")),
    ]


def get_template_items() -> list[tuple[str, str]]:
    return [
        ("login", t("tpl.login")),
        ("server", t("tpl.server")),
        ("card", t("tpl.card")),
        ("note", t("tpl.note")),
        ("empty", t("tpl.empty")),
    ]


class _FastDialogBase(MessageBoxBase):
    """Lightweight Fluent modal dialog with snappy 75ms OutCubic fade and zero full-window blur stutter."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._fade_anim: QPropertyAnimation | None = None
        mask_color = QColor(0, 0, 0, 96) if isDarkTheme() else QColor(15, 23, 42, 56)
        self.setMaskColor(mask_color)
        self._apply_light_shadow()

    def _apply_light_shadow(self) -> None:
        self.setShadowEffect(blurRadius=22, offset=(0, 6), color=QColor(0, 0, 0, 75))

    def showEvent(self, e) -> None:
        QDialog.showEvent(self, e)
        effect = QGraphicsOpacityEffect(self.widget)
        self.widget.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity", self)
        anim.setStartValue(0.4)
        anim.setEndValue(1.0)
        anim.setDuration(75)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.finished.connect(self._apply_light_shadow)
        self._fade_anim = anim
        anim.start()

    def done(self, code: int) -> None:
        if self._fade_anim is not None:
            self._fade_anim.stop()
            self._fade_anim = None
        self.widget.setGraphicsEffect(None)
        QDialog.done(self, code)


class FieldEditDialog(_FastDialogBase):
    """Create or edit a typed FIELD node."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        title: str | None = None,
        name: str = "",
        field_kind: FieldKind = FieldKind.TEXT,
        value: str = "",
        tags: list[str] | None = None,
        note: str = "",
    ) -> None:
        super().__init__(parent)
        self.titleLabel = SubtitleLabel(title or t("fedit.new_title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        self.viewLayout.addWidget(BodyLabel(t("fedit.name_label"), self))
        self.nameEdit = LineEdit(self)
        self.nameEdit.setPlaceholderText(t("fedit.name_ph"))
        self.nameEdit.setText(name)
        self.viewLayout.addWidget(self.nameEdit)

        self.viewLayout.addWidget(BodyLabel(t("fedit.kind_label"), self))
        self.kindCombo = ComboBox(self)
        kind_items = get_field_kind_items()
        for kind, label in kind_items:
            self.kindCombo.addItem(label, userData=kind.value)
        idx = next((i for i, (k, _) in enumerate(kind_items) if k == field_kind), 0)
        self.kindCombo.setCurrentIndex(idx)
        self.viewLayout.addWidget(self.kindCombo)

        self.viewLayout.addWidget(BodyLabel(t("fedit.value_label"), self))

        # Single-line normal / URL editor
        self.textValueEdit = LineEdit(self)
        self.textValueEdit.setPlaceholderText(t("fedit.value_ph"))
        self.viewLayout.addWidget(self.textValueEdit)

        # Secret password editor + generator button + strength bar
        self.secretContainer = QWidget(self)
        secret_row = QHBoxLayout(self.secretContainer)
        secret_row.setContentsMargins(0, 0, 0, 0)
        self.secretValueEdit = TogglePasswordLineEdit(self.secretContainer)
        self.secretValueEdit.setPlaceholderText(t("fedit.secret_ph"))
        self.genPwdBtn = PushButton(FluentIcon.VPN, t("fedit.gen_btn"), self.secretContainer)
        secret_row.addWidget(self.secretValueEdit, 1)
        secret_row.addWidget(self.genPwdBtn)
        self.viewLayout.addWidget(self.secretContainer)

        self.strengthContainer = QWidget(self)
        st_row = QHBoxLayout(self.strengthContainer)
        st_row.setContentsMargins(0, 0, 0, 0)
        self.strengthBar = ProgressBar(self.strengthContainer)
        self.strengthBar.setRange(0, 100)
        self.strengthLabel = CaptionLabel("", self.strengthContainer)
        st_row.addWidget(self.strengthBar, 1)
        st_row.addWidget(self.strengthLabel)
        self.viewLayout.addWidget(self.strengthContainer)

        # Multiline note editor
        self.noteValueEdit = TextEdit(self)
        self.noteValueEdit.setPlaceholderText(t("fedit.note_ph"))
        self.noteValueEdit.setMinimumHeight(160)
        self.viewLayout.addWidget(self.noteValueEdit)

        # Tags & memo
        self.viewLayout.addWidget(BodyLabel(t("fedit.tags_label"), self))
        self.tagsEdit = LineEdit(self)
        self.tagsEdit.setPlaceholderText(t("fedit.tags_ph"))
        self.tagsEdit.setText(", ".join(tags or []))
        self.viewLayout.addWidget(self.tagsEdit)

        self.viewLayout.addWidget(BodyLabel(t("fedit.memo_label"), self))
        self.memoEdit = LineEdit(self)
        self.memoEdit.setPlaceholderText(t("fedit.memo_ph"))
        self.memoEdit.setText(note)
        self.viewLayout.addWidget(self.memoEdit)

        # Populate initial value into matching editor
        if field_kind == FieldKind.SECRET:
            self.secretValueEdit.setText(value)
        elif field_kind == FieldKind.NOTE:
            self.noteValueEdit.setPlainText(value)
        else:
            self.textValueEdit.setText(value)

        self.widget.setMinimumWidth(600)
        self.yesButton.setText(t("common.save"))
        self.cancelButton.setText(t("common.cancel"))

        self.kindCombo.currentIndexChanged.connect(self._sync_value_widget)
        self.secretValueEdit.textChanged.connect(self._update_strength)
        self.genPwdBtn.clicked.connect(self._open_generator)

        self._sync_value_widget()
        if field_kind == FieldKind.SECRET or value:
            self._update_strength(self.secretValueEdit.text())

    def current_kind(self) -> FieldKind:
        data = self.kindCombo.currentData()
        return FieldKind(data) if data else FieldKind.TEXT

    def _sync_value_widget(self) -> None:
        kind = self.current_kind()
        is_secret = kind == FieldKind.SECRET
        is_note = kind == FieldKind.NOTE
        is_plain = kind in (FieldKind.TEXT, FieldKind.URL)

        self.textValueEdit.setVisible(is_plain)
        self.secretContainer.setVisible(is_secret)
        self.strengthContainer.setVisible(is_secret)
        self.noteValueEdit.setVisible(is_note)

    def _update_strength(self, text: str) -> None:
        st = evaluate_password_strength(text)
        self.strengthBar.setValue(st.score)
        self.strengthLabel.setText(f"{st.label}")

    def _open_generator(self) -> None:
        dlg = PasswordGeneratorDialog(self, select_mode=True)
        if dlg.exec():
            self.secretValueEdit.setText(dlg.selected_password)

    def field_name(self) -> str:
        return self.nameEdit.text().strip()

    def field_value(self) -> str:
        kind = self.current_kind()
        if kind == FieldKind.SECRET:
            return self.secretValueEdit.text()
        if kind == FieldKind.NOTE:
            return self.noteValueEdit.toPlainText()
        return self.textValueEdit.text()

    def field_tags(self) -> list[str]:
        raw = self.tagsEdit.text().replace("，", ",")
        return [part.strip() for part in raw.split(",") if part.strip()]

    def field_note(self) -> str:
        return self.memoEdit.text().strip()

    def validate(self) -> bool:
        if not self.field_name():
            InfoBar.warning(
                title=t("fedit.name_req_title"),
                content=t("fedit.name_req_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2200,
            )
            return False
        return True


class TemplateCreateDialog(_FastDialogBase):
    """Create an empty group or starter template group."""

    def __init__(self, parent: QWidget | None = None, default_key: str = "login") -> None:
        super().__init__(parent)
        self.titleLabel = SubtitleLabel(t("tcreate.title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        self.viewLayout.addWidget(BodyLabel(t("tcreate.tpl_label"), self))
        self.templateCombo = ComboBox(self)
        tpl_items = get_template_items()
        for key, label in tpl_items:
            self.templateCombo.addItem(label, userData=key)
        idx = next((i for i, (k, _) in enumerate(tpl_items) if k == default_key), 0)
        self.templateCombo.setCurrentIndex(idx)
        self.viewLayout.addWidget(self.templateCombo)

        self.viewLayout.addWidget(BodyLabel(t("tcreate.name_label"), self))
        self.nameEdit = LineEdit(self)
        self.nameEdit.setPlaceholderText(t("tcreate.name_ph"))
        self.viewLayout.addWidget(self.nameEdit)

        tip = CaptionLabel(t("tcreate.tip"), self)
        tip.setWordWrap(True)
        self.viewLayout.addWidget(tip)

        self.widget.setMinimumWidth(540)
        self.yesButton.setText(t("common.create"))
        self.cancelButton.setText(t("common.cancel"))

    def template_key(self) -> str:
        return str(self.templateCombo.currentData() or "empty")

    def group_name(self) -> str:
        return self.nameEdit.text().strip()

    def validate(self) -> bool:
        if not self.group_name():
            InfoBar.warning(
                title=t("common.name_empty_title"),
                content=t("tcreate.name_req_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2200,
            )
            return False
        return True


class RenameNodeDialog(_FastDialogBase):
    """Rename a group, field, or file node."""

    def __init__(self, parent: QWidget | None = None, current_name: str = "") -> None:
        super().__init__(parent)
        self.titleLabel = SubtitleLabel(t("rename.title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        self.nameEdit = LineEdit(self)
        self.nameEdit.setText(current_name)
        self.nameEdit.selectAll()
        self.viewLayout.addWidget(self.nameEdit)

        self.widget.setMinimumWidth(460)
        self.yesButton.setText(t("common.confirm"))
        self.cancelButton.setText(t("common.cancel"))

    def new_name(self) -> str:
        return self.nameEdit.text().strip()

    def validate(self) -> bool:
        if not self.new_name():
            InfoBar.warning(
                title=t("common.name_empty_title"),
                content=t("common.name_empty_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2000,
            )
            return False
        return True
