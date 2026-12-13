"""Vault security settings, slot rotation, recovery slot management, and app preferences."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    ComboBox,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    LineEdit,
    MessageBox,
    MessageBoxBase,
    PrimaryPushButton,
    PushButton,
    SegmentedWidget,
    SpinBox,
    StrongBodyLabel,
    SubtitleLabel,
    SwitchButton,
)

from cipherbook.core.container import VaultSession, save_vault_session, update_vault_slots
from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    SlotType,
    generate_keyfile,
    generate_recovery_key,
    wrap_dek,
)
from cipherbook.core.i18n import set_language, t
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.dialogs.recovery_dialog import RecoveryKeyDisplayDialog, get_primary_auth_modes
from cipherbook.ui.widgets import TogglePasswordLineEdit


class SecuritySettingsDialog(MessageBoxBase):
    """Manage vault metadata, primary credentials, recovery slot, and client preferences."""

    def __init__(
        self,
        parent: QWidget | None,
        session: VaultSession,
        settings_manager: SettingsManager,
    ) -> None:
        super().__init__(parent)
        self._session = session
        self._settings = settings_manager
        self.metadata_changed = False
        self.language_changed = False

        self.titleLabel = SubtitleLabel(t("sec.title"), self)
        self.viewLayout.addWidget(self.titleLabel)

        self.pivot = SegmentedWidget(self)
        self.stack = QStackedWidget(self)
        self.viewLayout.addWidget(self.pivot)
        self.viewLayout.addWidget(self.stack)

        self._build_general_tab()
        self._build_credentials_tab()
        self._build_recovery_tab()
        self._build_client_tab()

        self.pivot.setCurrentItem("general")
        self.stack.setCurrentIndex(0)

        self.widget.setMinimumWidth(700)
        self.widget.setMaximumWidth(820)
        self.stack.setMinimumHeight(340)
        self.yesButton.setText(t("sec.save_btn"))
        self.cancelButton.setText(t("common.close"))

    def _add_tab(self, route_key: str, text: str, widget: QWidget) -> None:
        self.stack.addWidget(widget)
        idx = self.stack.count() - 1
        self.pivot.addItem(
            routeKey=route_key,
            text=text,
            onClick=lambda: self.stack.setCurrentIndex(idx),
        )

    def _build_general_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 8)
        layout.setSpacing(10)

        layout.addWidget(BodyLabel(t("sec.vault_name_label"), tab))
        self.vaultNameEdit = LineEdit(tab)
        self.vaultNameEdit.setText(self._session.vault.name)
        layout.addWidget(self.vaultNameEdit)

        layout.addWidget(BodyLabel(t("sec.hint_label"), tab))
        self.hintEdit = LineEdit(tab)
        self.hintEdit.setPlaceholderText(t("sec.hint_ph"))
        self.hintEdit.setText(self._session.vault.hint)
        layout.addWidget(self.hintEdit)

        vid_lbl = CaptionLabel(t("sec.vault_id_line", id=self._session.vault.vault_id), tab)
        vid_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        vpath_lbl = CaptionLabel(t("sec.vault_path_line", path=self._session.path), tab)
        vpath_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(vid_lbl)
        layout.addWidget(vpath_lbl)
        layout.addStretch(1)
        self._add_tab("general", t("sec.tab.general"), tab)

    def _build_credentials_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 8)
        layout.setSpacing(10)

        current_mode = (
            self._session.primary_slot.auth_mode if self._session.primary_slot else AuthMode.PASSWORD
        )
        layout.addWidget(
            BodyLabel(t("sec.current_auth_line", mode=self._auth_mode_label(current_mode)), tab)
        )

        auth_modes = get_primary_auth_modes()
        self.authCombo = ComboBox(tab)
        for mode, label in auth_modes:
            self.authCombo.addItem(label, userData=mode.value)
        idx = next((i for i, (m, _) in enumerate(auth_modes) if m == current_mode), 0)
        self.authCombo.setCurrentIndex(idx)
        layout.addWidget(self.authCombo)

        self.pwdSection = QWidget(tab)
        pwd_l = QVBoxLayout(self.pwdSection)
        pwd_l.setContentsMargins(0, 0, 0, 0)
        self.newPwdEdit = TogglePasswordLineEdit(self.pwdSection)
        self.newPwdEdit.setPlaceholderText(t("rec.new_pwd_ph"))
        self.confirmPwdEdit = TogglePasswordLineEdit(self.pwdSection)
        self.confirmPwdEdit.setPlaceholderText(t("rec.confirm_pwd_ph"))
        pwd_l.addWidget(self.newPwdEdit)
        pwd_l.addWidget(self.confirmPwdEdit)
        layout.addWidget(self.pwdSection)

        self.kfSection = QWidget(tab)
        kf_l = QVBoxLayout(self.kfSection)
        kf_l.setContentsMargins(0, 0, 0, 0)
        kf_row = QHBoxLayout()
        self.kfPathEdit = LineEdit(self.kfSection)
        self.kfPathEdit.setPlaceholderText(t("sec.kf_ph"))
        self.kfBrowseBtn = PushButton(t("common.browse"), self.kfSection)
        self.kfGenBtn = PushButton(t("sec.gen_kf_btn"), self.kfSection)
        kf_row.addWidget(self.kfPathEdit, 1)
        kf_row.addWidget(self.kfBrowseBtn)
        kf_row.addWidget(self.kfGenBtn)
        kf_l.addLayout(kf_row)
        layout.addWidget(self.kfSection)

        self.applyCredBtn = PrimaryPushButton(
            FluentIcon.CERTIFICATE, t("sec.apply_cred_btn"), tab
        )
        layout.addWidget(self.applyCredBtn)
        note_lbl = CaptionLabel(t("sec.envelope_note"), tab)
        note_lbl.setWordWrap(True)
        layout.addWidget(note_lbl)
        layout.addStretch(1)

        self.authCombo.currentIndexChanged.connect(self._sync_cred_inputs)
        self.kfBrowseBtn.clicked.connect(self._browse_keyfile)
        self.kfGenBtn.clicked.connect(self._create_keyfile)
        self.applyCredBtn.clicked.connect(self._apply_primary_credentials)
        self._sync_cred_inputs()
        self._add_tab("credentials", t("sec.tab.credentials"), tab)

    def _build_recovery_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 8)
        layout.setSpacing(12)

        self.recStatusLabel = StrongBodyLabel("", tab)
        layout.addWidget(self.recStatusLabel)
        rec_desc = BodyLabel(t("sec.rec_desc"), tab)
        rec_desc.setWordWrap(True)
        layout.addWidget(rec_desc)

        btn_row = QHBoxLayout()
        self.rotateRecBtn = PrimaryPushButton(FluentIcon.SYNC, t("sec.rotate_rec_btn"), tab)
        self.disableRecBtn = PushButton(FluentIcon.DELETE, t("sec.disable_rec_btn"), tab)
        btn_row.addWidget(self.rotateRecBtn)
        btn_row.addWidget(self.disableRecBtn)
        layout.addLayout(btn_row)
        layout.addStretch(1)

        self.rotateRecBtn.clicked.connect(self._rotate_recovery_slot)
        self.disableRecBtn.clicked.connect(self._disable_recovery_slot)
        self._refresh_recovery_status()
        self._add_tab("recovery", t("sec.tab.recovery"), tab)

    def _build_client_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 8)
        layout.setSpacing(12)

        lang_row = QHBoxLayout()
        lang_row.addWidget(BodyLabel(t("sec.language_label"), tab), 1)
        self.langCombo = ComboBox(tab)
        self.langCombo.addItem("简体中文", userData="zh")
        self.langCombo.addItem("English", userData="en")
        lang_idx = 1 if self._settings.settings.language == "en" else 0
        self.langCombo.setCurrentIndex(lang_idx)
        lang_row.addWidget(self.langCombo)
        layout.addLayout(lang_row)

        lock_row = QHBoxLayout()
        lock_row.addWidget(BodyLabel(t("sec.auto_lock_label"), tab), 1)
        self.autoLockSpin = SpinBox(tab)
        self.autoLockSpin.setRange(0, 240)
        self.autoLockSpin.setValue(self._settings.settings.auto_lock_minutes)
        lock_row.addWidget(self.autoLockSpin)
        layout.addLayout(lock_row)

        clip_row = QHBoxLayout()
        clip_row.addWidget(BodyLabel(t("sec.clip_clear_label"), tab), 1)
        self.clipClearSpin = SpinBox(tab)
        self.clipClearSpin.setRange(0, 600)
        self.clipClearSpin.setValue(self._settings.settings.clipboard_clear_seconds)
        clip_row.addWidget(self.clipClearSpin)
        layout.addLayout(clip_row)

        bak_row = QHBoxLayout()
        bak_row.addWidget(BodyLabel(t("sec.backup_label"), tab), 1)
        self.backupSwitch = SwitchButton(tab)
        self.backupSwitch.setChecked(self._settings.settings.backup_on_save)
        bak_row.addWidget(self.backupSwitch)
        layout.addLayout(bak_row)

        layout.addStretch(1)
        self._add_tab("client", t("sec.tab.client"), tab)

    @staticmethod
    def _auth_mode_label(mode: AuthMode) -> str:
        for m, label in get_primary_auth_modes():
            if m == mode:
                return label
        return mode.value

    def _sync_cred_inputs(self) -> None:
        mode = AuthMode(str(self.authCombo.currentData() or AuthMode.PASSWORD.value))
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
            "cipherbook-new.cbkey",
            t("common.keyfile_filter"),
        )
        if not path:
            return
        generate_keyfile(Path(path))
        self.kfPathEdit.setText(path)
        InfoBar.success(t("rec.kf_created_title"), path, parent=self, position=InfoBarPosition.TOP)

    def _apply_primary_credentials(self) -> None:
        mode = AuthMode(str(self.authCombo.currentData() or AuthMode.PASSWORD.value))
        pwd = self.newPwdEdit.text()
        confirm = self.confirmPwdEdit.text()
        kf_text = self.kfPathEdit.text().strip()

        if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE):
            if not pwd:
                InfoBar.warning(
                    t("unlock.create_pwd_empty_title"),
                    t("sec.cred_pwd_empty"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            if pwd != confirm:
                InfoBar.warning(
                    t("sec.cred_mismatch_title"),
                    t("sec.cred_mismatch_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return

        kf_path: Path | None = None
        if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
            if not kf_text or not Path(kf_text).is_file():
                InfoBar.warning(
                    t("rec.kf_invalid_title"),
                    t("sec.cred_kf_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            kf_path = Path(kf_text)

        creds = Credentials(
            auth_mode=mode,
            password=pwd if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE) else None,
            keyfile_path=kf_path,
        )
        new_primary = wrap_dek(
            self._session.dek,
            self._session.vault.vault_id,
            creds,
            SlotType.PRIMARY,
            kdf=self._session.kdf_params,
        )
        slots = [new_primary]
        if self._session.recovery_slot is not None:
            slots.append(self._session.recovery_slot)
        update_vault_slots(
            self._session,
            slots,
            create_backup=self._settings.settings.backup_on_save,
        )
        self.newPwdEdit.clear()
        self.confirmPwdEdit.clear()
        InfoBar.success(
            t("sec.cred_updated_title"),
            t("sec.cred_updated_msg"),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def _refresh_recovery_status(self) -> None:
        if self._session.has_recovery_slot:
            self.recStatusLabel.setText(t("sec.rec_status_on"))
            self.rotateRecBtn.setText(t("sec.rotate_rec_btn_active"))
            self.disableRecBtn.setEnabled(True)
        else:
            self.recStatusLabel.setText(t("sec.rec_status_off"))
            self.rotateRecBtn.setText(t("sec.rotate_rec_btn_inactive"))
            self.disableRecBtn.setEnabled(False)

    def _rotate_recovery_slot(self) -> None:
        new_key = generate_recovery_key()
        dlg = RecoveryKeyDisplayDialog(
            self,
            vault_name=self._session.vault.name,
            vault_id=self._session.vault.vault_id,
            recovery_key=new_key,
            created_at=self._session.vault.updated_at,
        )
        if not dlg.exec():
            return

        rec_creds = Credentials(auth_mode=AuthMode.RECOVERY_KEY, recovery_key=new_key)
        rec_slot = wrap_dek(
            self._session.dek,
            self._session.vault.vault_id,
            rec_creds,
            SlotType.RECOVERY,
            kdf=self._session.kdf_params,
        )
        slots = [s for s in self._session.key_slots if s.slot_type != SlotType.RECOVERY]
        slots.append(rec_slot)
        update_vault_slots(
            self._session,
            slots,
            create_backup=self._settings.settings.backup_on_save,
        )
        self._refresh_recovery_status()
        InfoBar.success(
            t("sec.rec_updated_title"),
            t("sec.rec_updated_msg"),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def _disable_recovery_slot(self) -> None:
        confirm = MessageBox(
            t("sec.rec_disable_title"),
            t("sec.rec_disable_msg"),
            self,
        )
        confirm.yesButton.setText(t("sec.rec_disable_yes"))
        confirm.cancelButton.setText(t("common.cancel"))
        if not confirm.exec():
            return

        slots = [s for s in self._session.key_slots if s.slot_type != SlotType.RECOVERY]
        update_vault_slots(
            self._session,
            slots,
            create_backup=self._settings.settings.backup_on_save,
        )
        self._refresh_recovery_status()
        InfoBar.success(
            t("sec.rec_disabled_title"),
            t("sec.rec_disabled_msg"),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def validate(self) -> bool:
        new_name = self.vaultNameEdit.text().strip()
        if not new_name:
            InfoBar.warning(
                t("common.name_empty_title"),
                t("sec.vault_name_empty_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return False

        new_hint = self.hintEdit.text().strip()
        if new_name != self._session.vault.name or new_hint != self._session.vault.hint:
            self._session.vault.name = new_name
            self._session.vault.root.name = new_name
            self._session.vault.hint = new_hint
            self._session.dirty = True
            save_vault_session(
                self._session,
                create_backup=self._settings.settings.backup_on_save,
            )
            self.metadata_changed = True

        selected_lang = str(self.langCombo.currentData() or "zh")
        if selected_lang != self._settings.settings.language:
            self._settings.settings.language = set_language(selected_lang)
            self.language_changed = True

        self._settings.settings.auto_lock_minutes = self.autoLockSpin.value()
        self._settings.settings.clipboard_clear_seconds = self.clipClearSpin.value()
        self._settings.settings.backup_on_save = self.backupSwitch.isChecked()
        self._settings.save()
        return True
