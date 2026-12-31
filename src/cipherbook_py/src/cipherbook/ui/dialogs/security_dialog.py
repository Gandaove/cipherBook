"""Vault security settings, credential management, secret rotation, recovery, and app preferences."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    CheckBox,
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
    SmoothScrollArea,
    SpinBox,
    StrongBodyLabel,
    SubtitleLabel,
    SwitchButton,
    isDarkTheme,
)

from cipherbook.core.container import (
    VaultSession,
    rotate_dek_and_save,
    save_vault_session,
    update_vault_slots,
)
from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    KdfParams,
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
    """Manage vault metadata, primary credentials, recovery key, and client preferences."""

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
        self._staged_delete_pwd = False
        self._staged_delete_kf = False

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

        self.widget.setMinimumWidth(720)
        self.widget.setMaximumWidth(860)
        self.stack.setMinimumHeight(400)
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
        scroll = SmoothScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        tab = QWidget(scroll)
        tab.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(2, 8, 12, 8)
        layout.setSpacing(10)

        self.currentAuthLabel = StrongBodyLabel("", tab)
        layout.addWidget(self.currentAuthLabel)

        # Row 1: Master Password toggle + Delete
        pwd_row = QHBoxLayout()
        pwd_row.setSpacing(10)
        self.pwdActionCheck = CheckBox("", tab)
        self.deletePwdBtn = PushButton(FluentIcon.DELETE, t("common.delete"), tab)
        pwd_row.addWidget(self.pwdActionCheck, 1)
        pwd_row.addWidget(self.deletePwdBtn)
        layout.addLayout(pwd_row)

        # Row 2: Keyfile toggle + Delete
        kf_row_hdr = QHBoxLayout()
        kf_row_hdr.setSpacing(10)
        self.kfActionCheck = CheckBox("", tab)
        self.deleteKfBtn = PushButton(FluentIcon.DELETE, t("common.delete"), tab)
        kf_row_hdr.addWidget(self.kfActionCheck, 1)
        kf_row_hdr.addWidget(self.deleteKfBtn)
        layout.addLayout(kf_row_hdr)

        # Staged delete reminder caption
        self.stagedDeleteLabel = CaptionLabel("", tab)
        self.stagedDeleteLabel.setWordWrap(True)
        self.stagedDeleteLabel.setStyleSheet(
            f"color: {'#FBBF24' if isDarkTheme() else '#B45309'};"
        )
        self.stagedDeleteLabel.hide()
        layout.addWidget(self.stagedDeleteLabel)

        # Real-time old password verification section
        self.oldPwdSection = QWidget(tab)
        old_l = QVBoxLayout(self.oldPwdSection)
        old_l.setContentsMargins(0, 4, 0, 0)
        old_l.setSpacing(4)
        old_l.addWidget(BodyLabel(t("sec.old_pwd_label"), self.oldPwdSection))
        self.oldPwdEdit = TogglePasswordLineEdit(self.oldPwdSection)
        self.oldPwdEdit.setPlaceholderText(t("sec.old_pwd_ph"))
        self.oldPwdStatusLabel = CaptionLabel("", self.oldPwdSection)
        self.oldPwdStatusLabel.hide()
        old_l.addWidget(self.oldPwdEdit)
        old_l.addWidget(self.oldPwdStatusLabel)
        layout.addWidget(self.oldPwdSection)

        # Add / Update password inputs
        self.pwdSection = QWidget(tab)
        pwd_l = QVBoxLayout(self.pwdSection)
        pwd_l.setContentsMargins(0, 4, 0, 0)
        pwd_l.setSpacing(6)
        self.newPwdEdit = TogglePasswordLineEdit(self.pwdSection)
        self.newPwdEdit.setPlaceholderText(t("rec.new_pwd_ph"))
        self.confirmPwdEdit = TogglePasswordLineEdit(self.pwdSection)
        self.confirmPwdEdit.setPlaceholderText(t("rec.confirm_pwd_ph"))
        pwd_l.addWidget(self.newPwdEdit)
        pwd_l.addWidget(self.confirmPwdEdit)
        layout.addWidget(self.pwdSection)

        # Add / Update keyfile inputs
        self.kfSection = QWidget(tab)
        kf_l = QVBoxLayout(self.kfSection)
        kf_l.setContentsMargins(0, 4, 0, 0)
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

        # Plain-language secret factor rotation option
        self.rotateSecretCheck = CheckBox(t("sec.rotate_secret_chk"), tab)
        layout.addWidget(self.rotateSecretCheck)
        rotate_desc = CaptionLabel(t("sec.rotate_secret_desc"), tab)
        rotate_desc.setWordWrap(True)
        layout.addWidget(rotate_desc)

        self.applyCredBtn = PrimaryPushButton(
            FluentIcon.CERTIFICATE, t("sec.apply_cred_btn"), tab
        )
        layout.addWidget(self.applyCredBtn)
        layout.addStretch(1)

        scroll.setWidget(tab)

        self.pwdActionCheck.stateChanged.connect(self._on_pwd_action_toggled)
        self.kfActionCheck.stateChanged.connect(self._on_kf_action_toggled)
        self.deletePwdBtn.clicked.connect(self._toggle_delete_pwd)
        self.deleteKfBtn.clicked.connect(self._toggle_delete_kf)
        self.oldPwdEdit.textChanged.connect(self._on_old_pwd_changed)
        self.kfBrowseBtn.clicked.connect(self._browse_keyfile)
        self.kfGenBtn.clicked.connect(self._create_keyfile)
        self.rotateSecretCheck.stateChanged.connect(self._sync_cred_inputs)
        self.applyCredBtn.clicked.connect(self._apply_primary_credentials)

        self._sync_cred_inputs()
        self._add_tab("credentials", t("sec.tab.credentials"), scroll)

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

        # Hidden clipboard timeout setting preserved in AppSettings (300s default) for future display
        self.clipClearSpin = SpinBox(tab)
        self.clipClearSpin.setRange(0, 600)
        self.clipClearSpin.setValue(self._settings.settings.clipboard_clear_seconds)
        self.clipClearSpin.hide()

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

    def _current_auth_flags(self) -> tuple[AuthMode, bool, bool]:
        mode = self._session.primary_slot.auth_mode if self._session.primary_slot else AuthMode.PASSWORD
        has_pwd = mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE)
        has_kf = mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE)
        return mode, has_pwd, has_kf

    def _on_pwd_action_toggled(self) -> None:
        if self.pwdActionCheck.isChecked() and self._staged_delete_pwd:
            self._staged_delete_pwd = False
        self._sync_cred_inputs()

    def _on_kf_action_toggled(self) -> None:
        if self.kfActionCheck.isChecked() and self._staged_delete_kf:
            self._staged_delete_kf = False
        self._sync_cred_inputs()

    def _toggle_delete_pwd(self) -> None:
        _, has_pwd, has_kf = self._current_auth_flags()
        if not has_pwd:
            return
        if not self._staged_delete_pwd:
            eff_kf = has_kf and not self._staged_delete_kf
            if not eff_kf:
                InfoBar.warning(
                    t("common.op_done"),
                    t("sec.cred_need_one_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            self._staged_delete_pwd = True
            self.pwdActionCheck.blockSignals(True)
            self.pwdActionCheck.setChecked(False)
            self.pwdActionCheck.blockSignals(False)
        else:
            self._staged_delete_pwd = False
        self._sync_cred_inputs()

    def _toggle_delete_kf(self) -> None:
        _, has_pwd, has_kf = self._current_auth_flags()
        if not has_kf:
            return
        if not self._staged_delete_kf:
            eff_pwd = has_pwd and not self._staged_delete_pwd
            if not eff_pwd:
                InfoBar.warning(
                    t("common.op_done"),
                    t("sec.cred_need_one_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            self._staged_delete_kf = True
            self.kfActionCheck.blockSignals(True)
            self.kfActionCheck.setChecked(False)
            self.kfActionCheck.blockSignals(False)
        else:
            self._staged_delete_kf = False
        self._sync_cred_inputs()

    def _on_old_pwd_changed(self) -> None:
        text = self.oldPwdEdit.text()
        if not text:
            self.oldPwdStatusLabel.clear()
            self.oldPwdStatusLabel.hide()
            return
        if not self._session.has_session_password_verifier:
            self.oldPwdStatusLabel.hide()
            return
        ok = self._session.verify_password(text)
        dark = isDarkTheme()
        if ok:
            self.oldPwdStatusLabel.setText(t("sec.old_pwd_ok"))
            self.oldPwdStatusLabel.setStyleSheet(
                f"color: {'#34D399' if dark else '#15803D'}; font-weight: 600;"
            )
        else:
            self.oldPwdStatusLabel.setText(t("sec.old_pwd_bad"))
            self.oldPwdStatusLabel.setStyleSheet(
                f"color: {'#F87171' if dark else '#DC2626'}; font-weight: 600;"
            )
        self.oldPwdStatusLabel.show()

    def _sync_cred_inputs(self) -> None:
        mode, has_pwd, has_kf = self._current_auth_flags()
        self.currentAuthLabel.setText(t("sec.current_auth_line", mode=self._auth_mode_label(mode)))

        eff_pwd = has_pwd and not self._staged_delete_pwd
        eff_kf = has_kf and not self._staged_delete_kf

        self.pwdActionCheck.setText(t("sec.pwd_update") if eff_pwd else t("sec.pwd_add"))
        self.kfActionCheck.setText(t("sec.kf_update") if eff_kf else t("sec.kf_add"))

        self.deletePwdBtn.setText(t("sec.undo_delete") if self._staged_delete_pwd else t("common.delete"))
        self.deleteKfBtn.setText(t("sec.undo_delete") if self._staged_delete_kf else t("common.delete"))

        can_delete_pwd = has_pwd and (eff_kf or self._staged_delete_pwd)
        can_delete_kf = has_kf and (eff_pwd or self._staged_delete_kf)
        self.deletePwdBtn.setEnabled(can_delete_pwd)
        self.deleteKfBtn.setEnabled(can_delete_kf)
        self.deletePwdBtn.setToolTip("" if (can_delete_pwd or not has_pwd) else t("sec.last_cred_tip"))
        self.deleteKfBtn.setToolTip("" if (can_delete_kf or not has_kf) else t("sec.last_cred_tip"))

        staged_parts: list[str] = []
        if self._staged_delete_pwd:
            staged_parts.append(t("sec.staged_del_pwd"))
        if self._staged_delete_kf:
            staged_parts.append(t("sec.staged_del_kf"))
        if staged_parts:
            self.stagedDeleteLabel.setText(t("sec.staged_delete_note", items="、".join(staged_parts)))
            self.stagedDeleteLabel.show()
        else:
            self.stagedDeleteLabel.clear()
            self.stagedDeleteLabel.hide()

        any_change = (
            self.pwdActionCheck.isChecked()
            or self.kfActionCheck.isChecked()
            or self._staged_delete_pwd
            or self._staged_delete_kf
            or self.rotateSecretCheck.isChecked()
        )
        need_old_pwd = (
            has_pwd
            and any_change
            and self._session.has_session_password_verifier
        )
        self.oldPwdSection.setVisible(need_old_pwd)
        if not need_old_pwd:
            self.oldPwdStatusLabel.hide()
        self.pwdSection.setVisible(self.pwdActionCheck.isChecked())
        self.kfSection.setVisible(self.kfActionCheck.isChecked())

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
        _, cur_has_pwd, cur_has_kf = self._current_auth_flags()
        pwd_edit_checked = self.pwdActionCheck.isChecked()
        kf_edit_checked = self.kfActionCheck.isChecked()
        rotate_secret = self.rotateSecretCheck.isChecked()

        if not (
            pwd_edit_checked
            or kf_edit_checked
            or self._staged_delete_pwd
            or self._staged_delete_kf
            or rotate_secret
        ):
            InfoBar.warning(
                t("common.op_done"),
                t("sec.cred_no_change_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        final_has_pwd = (cur_has_pwd and not self._staged_delete_pwd) or pwd_edit_checked
        final_has_kf = (cur_has_kf and not self._staged_delete_kf) or kf_edit_checked

        if not final_has_pwd and not final_has_kf:
            InfoBar.warning(
                t("common.op_done"),
                t("sec.cred_need_one_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        if cur_has_pwd and self._session.has_session_password_verifier:
            old_pwd = self.oldPwdEdit.text()
            if not self._session.verify_password(old_pwd):
                self._on_old_pwd_changed()
                InfoBar.warning(
                    t("sec.old_pwd_bad_title"),
                    t("sec.old_pwd_req_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
        else:
            old_pwd = self.oldPwdEdit.text()

        effective_pwd: str | None = None
        if final_has_pwd:
            if pwd_edit_checked:
                pwd = self.newPwdEdit.text()
                confirm = self.confirmPwdEdit.text()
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
                effective_pwd = pwd
            else:
                if not old_pwd:
                    InfoBar.warning(
                        t("sec.old_pwd_bad_title"),
                        t("sec.old_pwd_req_msg"),
                        parent=self,
                        position=InfoBarPosition.TOP,
                    )
                    return
                effective_pwd = old_pwd

        kf_path: Path | None = None
        kf_hash: bytes | None = None
        if final_has_kf:
            if kf_edit_checked:
                kf_text = self.kfPathEdit.text().strip()
                if not kf_text or not Path(kf_text).is_file():
                    InfoBar.warning(
                        t("rec.kf_invalid_title"),
                        t("sec.cred_kf_msg"),
                        parent=self,
                        position=InfoBarPosition.TOP,
                    )
                    return
                kf_path = Path(kf_text)
            else:
                kf_hash = self._session.session_keyfile_hash
                if kf_hash is None:
                    InfoBar.warning(
                        t("rec.kf_invalid_title"),
                        t("sec.cred_kf_reselect_msg"),
                        parent=self,
                        position=InfoBarPosition.TOP,
                    )
                    return

        if final_has_pwd and final_has_kf:
            new_mode = AuthMode.PASSWORD_AND_KEYFILE
        elif final_has_pwd:
            new_mode = AuthMode.PASSWORD
        else:
            new_mode = AuthMode.KEYFILE

        creds = Credentials(
            auth_mode=new_mode,
            password=effective_pwd,
            keyfile_path=kf_path,
            keyfile_hash=kf_hash,
        )
        effective_kdf = KdfParams()

        if rotate_secret:
            new_rec_key: str | None = None
            if self._session.has_recovery_slot:
                new_rec_key = generate_recovery_key()
                dlg = RecoveryKeyDisplayDialog(
                    self,
                    vault_name=self._session.vault.name,
                    vault_id=self._session.vault.vault_id,
                    recovery_key=new_rec_key,
                    created_at=self._session.vault.updated_at,
                )
                if not dlg.exec():
                    return
            rotate_dek_and_save(
                self._session,
                creds,
                new_recovery_key=new_rec_key,
                create_backup=self._settings.settings.backup_on_save,
                kdf_params=effective_kdf,
            )
            self._refresh_recovery_status()
            success_msg = t("sec.cred_rotated_msg")
        else:
            new_primary = wrap_dek(
                self._session.dek,
                self._session.vault.vault_id,
                creds,
                SlotType.PRIMARY,
                kdf=effective_kdf,
            )
            slots = [new_primary]
            if self._session.recovery_slot is not None:
                slots.append(self._session.recovery_slot)
            self._session.kdf_params = effective_kdf
            update_vault_slots(
                self._session,
                slots,
                create_backup=self._settings.settings.backup_on_save,
            )
            self._session.set_session_auth_material(creds)
            success_msg = t("sec.cred_updated_msg")

        self._staged_delete_pwd = False
        self._staged_delete_kf = False
        self.pwdActionCheck.blockSignals(True)
        self.kfActionCheck.blockSignals(True)
        self.rotateSecretCheck.blockSignals(True)
        self.pwdActionCheck.setChecked(False)
        self.kfActionCheck.setChecked(False)
        self.rotateSecretCheck.setChecked(False)
        self.pwdActionCheck.blockSignals(False)
        self.kfActionCheck.blockSignals(False)
        self.rotateSecretCheck.blockSignals(False)

        self.oldPwdEdit.clear()
        self.newPwdEdit.clear()
        self.confirmPwdEdit.clear()
        self.kfPathEdit.clear()
        self._sync_cred_inputs()

        InfoBar.success(
            t("sec.cred_updated_title"),
            success_msg,
            parent=self,
            position=InfoBarPosition.TOP,
            duration=3500,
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
            kdf=KdfParams(),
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
