"""Emergency recovery key display card and recovery unlock/reset dialogs."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    CheckBox,
    ComboBox,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    LineEdit,
    MessageBoxBase,
    PrimaryPushButton,
    PushButton,
    SubtitleLabel,
)

from cipherbook.core.container import (
    VaultSession,
    open_vault_with_recovery,
    render_recovery_card_html,
    render_recovery_card_text,
    update_vault_slots,
)
from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    KdfParams,
    SlotType,
    generate_keyfile,
    is_valid_recovery_key,
    wrap_dek,
)
from cipherbook.core.exceptions import CipherBookError
from cipherbook.core.i18n import format_vault_error, t
from cipherbook.services.clipboard import (
    DEFAULT_SECRET_CLIPBOARD_SECONDS,
    SecureClipboard,
    get_shared_clipboard,
    mark_widget_secret_copy,
)
from cipherbook.ui.widgets import TogglePasswordLineEdit


def get_primary_auth_modes() -> list[tuple[AuthMode, str]]:
    return [
        (AuthMode.PASSWORD, t("auth.password")),
        (AuthMode.KEYFILE, t("auth.keyfile")),
        (AuthMode.PASSWORD_AND_KEYFILE, t("auth.password_and_keyfile")),
    ]


class RecoveryKeyDisplayDialog(MessageBoxBase):
    """Display newly generated emergency recovery key and allow exporting Recovery Card."""

    def __init__(
        self,
        parent: QWidget | None,
        *,
        vault_name: str,
        vault_id: str,
        recovery_key: str,
        created_at: str,
    ) -> None:
        super().__init__(parent)
        self._vault_name = vault_name
        self._vault_id = vault_id
        self._recovery_key = recovery_key
        self._created_at = created_at

        self.titleLabel = SubtitleLabel(t("rec.card_title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        desc = BodyLabel(t("rec.card_desc"), self)
        desc.setWordWrap(True)
        self.viewLayout.addWidget(desc)

        self.keyBadge = QLabel(recovery_key, self)
        self.keyBadge.setObjectName("MonospaceBadge")
        self.keyBadge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.keyBadge.setWordWrap(True)
        self.keyBadge.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        mark_widget_secret_copy(self.keyBadge)
        self.viewLayout.addWidget(self.keyBadge)

        btn_row = QHBoxLayout()
        self.copyBtn = PushButton(FluentIcon.COPY, t("rec.copy_btn"), self)
        self.exportHtmlBtn = PushButton(FluentIcon.DOCUMENT, t("rec.export_html"), self)
        self.exportTxtBtn = PushButton(FluentIcon.SAVE_AS, t("rec.export_txt"), self)
        btn_row.addWidget(self.copyBtn)
        btn_row.addWidget(self.exportHtmlBtn)
        btn_row.addWidget(self.exportTxtBtn)
        self.viewLayout.addLayout(btn_row)

        self.confirmCheck = CheckBox(t("rec.confirm_chk"), self)
        self.viewLayout.addWidget(self.confirmCheck)

        self.widget.setMinimumWidth(620)
        self.yesButton.setText(t("common.done"))
        self.cancelButton.hide()

        self.copyBtn.clicked.connect(self._copy_key)
        self.exportHtmlBtn.clicked.connect(self._export_html)
        self.exportTxtBtn.clicked.connect(self._export_txt)

    def _copy_key(self) -> None:
        app = QApplication.instance()
        if app is not None:
            clip = get_shared_clipboard(self)
            secs = getattr(
                getattr(getattr(clip.parent(), "_settings", None), "settings", None),
                "clipboard_clear_seconds",
                DEFAULT_SECRET_CLIPBOARD_SECONDS,
            )
            clip.copy_text(
                self._recovery_key,
                is_secret=True,
                clear_after_seconds=secs,
            )
            InfoBar.success(
                title=t("common.copied_title"),
                content=t("rec.copied_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2200,
            )

    def _export_html(self) -> None:
        default_name = f"{self._vault_name}-recovery-kit.html"
        path, _ = QFileDialog.getSaveFileName(
            self,
            t("rec.export_html_title"),
            default_name,
            t("rec.export_html_filter"),
        )
        if not path:
            return
        html_content = render_recovery_card_html(
            self._vault_name,
            self._vault_id,
            self._recovery_key,
            self._created_at,
        )
        Path(path).write_text(html_content, encoding="utf-8")
        InfoBar.success(
            t("detail.export_ok_title"),
            t("rec.export_saved", path=path),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def _export_txt(self) -> None:
        default_name = f"{self._vault_name}-recovery-kit.txt"
        path, _ = QFileDialog.getSaveFileName(
            self,
            t("rec.export_txt_title"),
            default_name,
            t("rec.export_txt_filter"),
        )
        if not path:
            return
        txt_content = render_recovery_card_text(
            self._vault_name,
            self._vault_id,
            self._recovery_key,
            self._created_at,
        )
        Path(path).write_text(txt_content, encoding="utf-8")
        InfoBar.success(
            t("detail.export_ok_title"),
            t("rec.export_saved", path=path),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def validate(self) -> bool:
        if not self.confirmCheck.isChecked():
            InfoBar.warning(
                title=t("rec.need_confirm_title"),
                content=t("rec.need_confirm_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2400,
            )
            return False
        return True


class RecoveryUnlockDialog(MessageBoxBase):
    """Two-step recovery dialog: verify recovery key -> reset primary credentials."""

    def __init__(self, parent: QWidget | None, vault_path: Path) -> None:
        super().__init__(parent)
        self._vault_path = Path(vault_path)
        self.recovered_session: VaultSession | None = None

        self.titleLabel = SubtitleLabel(t("rec.unlock_title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        self.stack = QStackedWidget(self)
        self.viewLayout.addWidget(self.stack)

        # Step 1: Enter recovery key
        step1 = QWidget(self)
        s1_layout = QVBoxLayout(step1)
        s1_layout.setContentsMargins(0, 4, 0, 4)
        s1_layout.addWidget(BodyLabel(t("rec.step1_label"), step1))
        self.recKeyEdit = LineEdit(step1)
        self.recKeyEdit.setPlaceholderText(t("rec.step1_ph"))
        s1_layout.addWidget(self.recKeyEdit)
        self.verifyBtn = PrimaryPushButton(FluentIcon.CERTIFICATE, t("rec.verify_btn"), step1)
        s1_layout.addWidget(self.verifyBtn)
        s1_layout.addStretch(1)
        self.stack.addWidget(step1)

        # Step 2: Reset primary credentials
        step2 = QWidget(self)
        s2_layout = QVBoxLayout(step2)
        s2_layout.setContentsMargins(0, 4, 0, 4)
        s2_layout.addWidget(BodyLabel(t("rec.step2_label"), step2))

        self.authCombo = ComboBox(step2)
        for mode, label in get_primary_auth_modes():
            self.authCombo.addItem(label, userData=mode.value)
        s2_layout.addWidget(self.authCombo)

        self.pwdSection = QWidget(step2)
        pwd_l = QVBoxLayout(self.pwdSection)
        pwd_l.setContentsMargins(0, 0, 0, 0)
        self.newPwdEdit = TogglePasswordLineEdit(self.pwdSection)
        self.newPwdEdit.setPlaceholderText(t("rec.new_pwd_ph"))
        self.confirmPwdEdit = TogglePasswordLineEdit(self.pwdSection)
        self.confirmPwdEdit.setPlaceholderText(t("rec.confirm_pwd_ph"))
        pwd_l.addWidget(self.newPwdEdit)
        pwd_l.addWidget(self.confirmPwdEdit)
        s2_layout.addWidget(self.pwdSection)

        self.kfSection = QWidget(step2)
        kf_l = QVBoxLayout(self.kfSection)
        kf_l.setContentsMargins(0, 0, 0, 0)
        kf_row = QHBoxLayout()
        self.kfPathEdit = LineEdit(self.kfSection)
        self.kfPathEdit.setPlaceholderText(t("rec.kf_ph"))
        self.kfBrowseBtn = PushButton(t("common.browse"), self.kfSection)
        self.kfGenBtn = PushButton(t("rec.kf_new_btn"), self.kfSection)
        kf_row.addWidget(self.kfPathEdit, 1)
        kf_row.addWidget(self.kfBrowseBtn)
        kf_row.addWidget(self.kfGenBtn)
        kf_l.addLayout(kf_row)
        s2_layout.addWidget(self.kfSection)

        s2_layout.addWidget(CaptionLabel(t("rec.keep_tip"), step2))
        self.stack.addWidget(step2)

        self.widget.setMinimumWidth(600)
        self.yesButton.setText(t("rec.finish_btn"))
        self.yesButton.setEnabled(False)
        self.cancelButton.setText(t("common.cancel"))

        self.verifyBtn.clicked.connect(self._verify_recovery_key)
        self.authCombo.currentIndexChanged.connect(self._sync_auth_fields)
        self.kfBrowseBtn.clicked.connect(self._browse_keyfile)
        self.kfGenBtn.clicked.connect(self._create_keyfile)
        self._sync_auth_fields()

    def _current_auth_mode(self) -> AuthMode:
        return AuthMode(str(self.authCombo.currentData() or AuthMode.PASSWORD.value))

    def _sync_auth_fields(self) -> None:
        mode = self._current_auth_mode()
        self.pwdSection.setVisible(mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE))
        self.kfSection.setVisible(mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE))

    def _browse_keyfile(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, t("unlock.dlg_kf_title"), "", t("common.all_files")
        )
        if path:
            self.kfPathEdit.setText(path)

    def _create_keyfile(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            t("rec.gen_kf_title"),
            "cipherbook-recovery.cbkey",
            t("common.keyfile_filter"),
        )
        if not path:
            return
        generate_keyfile(Path(path))
        self.kfPathEdit.setText(path)
        InfoBar.success(t("rec.kf_created_title"), path, parent=self, position=InfoBarPosition.TOP)

    def _verify_recovery_key(self) -> None:
        raw_key = self.recKeyEdit.text().strip()
        if not is_valid_recovery_key(raw_key):
            InfoBar.error(
                title=t("rec.bad_fmt_title"),
                content=t("rec.bad_fmt_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return
        try:
            self.recovered_session = open_vault_with_recovery(self._vault_path, raw_key)
        except CipherBookError as exc:
            InfoBar.error(
                t("rec.verify_fail_title"),
                format_vault_error(exc, is_recovery=True),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return
        except Exception as exc:
            InfoBar.error(
                t("rec.read_fail_title"),
                format_vault_error(exc, is_recovery=True),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        self.stack.setCurrentIndex(1)
        self.yesButton.setEnabled(True)
        InfoBar.success(
            title=t("rec.verify_ok_title"),
            content=t("rec.verify_ok_msg"),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def validate(self) -> bool:
        if self.recovered_session is None:
            return False

        mode = self._current_auth_mode()
        pwd = self.newPwdEdit.text()
        confirm = self.confirmPwdEdit.text()
        kf_text = self.kfPathEdit.text().strip()

        if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE):
            if not pwd:
                InfoBar.warning(
                    t("unlock.create_pwd_empty_title"),
                    t("rec.pwd_empty_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return False
            if pwd != confirm:
                InfoBar.warning(
                    t("rec.pwd_mismatch_title"),
                    t("rec.pwd_mismatch_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return False

        kf_path: Path | None = None
        if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
            if not kf_text or not Path(kf_text).is_file():
                InfoBar.warning(
                    t("rec.kf_invalid_title"),
                    t("rec.kf_invalid_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return False
            kf_path = Path(kf_text)

        effective_kdf = KdfParams()
        creds = Credentials(
            auth_mode=mode,
            password=pwd if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE) else None,
            keyfile_path=kf_path,
        )
        new_primary = wrap_dek(
            self.recovered_session.dek,
            self.recovered_session.vault.vault_id,
            creds,
            SlotType.PRIMARY,
            kdf=effective_kdf,
        )
        updated_slots = [new_primary]
        if self.recovered_session.recovery_slot is not None:
            updated_slots.append(self.recovered_session.recovery_slot)

        self.recovered_session.kdf_params = effective_kdf
        update_vault_slots(self.recovered_session, updated_slots, create_backup=True)
        self.recovered_session.set_session_auth_material(creds)
        return True

    def reject(self) -> None:
        if self.recovered_session is not None:
            self.recovered_session.lock()
            self.recovered_session = None
        super().reject()
