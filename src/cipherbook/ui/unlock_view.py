"""Welcome, unlock, recovery, and create-vault view."""

from __future__ import annotations

import math
import time
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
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
    ElevatedCardWidget,
    FluentIcon,
    HyperlinkButton,
    InfoBar,
    InfoBarPosition,
    LineEdit,
    PrimaryPushButton,
    ProgressBar,
    PushButton,
    SegmentedWidget,
    SmoothScrollArea,
    StrongBodyLabel,
    TitleLabel,
    ToolButton,
    setCustomStyleSheet,
)

from cipherbook.core.container import (
    VaultHeaderInfo,
    create_vault_file,
    inspect_vault_header,
    open_vault_file,
)
from cipherbook.core.crypto import AuthMode, Credentials, generate_keyfile
from cipherbook.core.exceptions import CipherBookError
from cipherbook.core.i18n import format_vault_error, t
from cipherbook.core.password_gen import evaluate_password_strength
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.dialogs.help_dialog import HelpDialog
from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
from cipherbook.ui.dialogs.recovery_dialog import (
    RecoveryKeyDisplayDialog,
    RecoveryUnlockDialog,
    get_primary_auth_modes,
)
from cipherbook.ui.theme import load_app_icon
from cipherbook.ui.widgets import TogglePasswordLineEdit


class UnlockView(QWidget):
    """Centered Fluent card view for opening or creating a Cipher Book vault."""

    vault_unlocked = Signal(object)
    theme_toggle_requested = Signal()
    language_toggle_requested = Signal()

    def __init__(self, settings_manager: SettingsManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._settings = settings_manager
        self._header_info: VaultHeaderInfo | None = None
        self._inspected_path: Path | None = None
        self._failed_attempts: int = 0
        self._cooldown_until: float = 0.0
        self.setAcceptDrops(True)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(20, 16, 20, 20)

        # Top right language, help & theme toggle
        top_bar = QHBoxLayout()
        top_bar.addStretch(1)
        self.langBtn = PushButton(t("common.lang_toggle_btn"), self)
        self.langBtn.setToolTip(t("common.lang_toggle_tip"))
        self.langBtn.clicked.connect(self.language_toggle_requested.emit)
        self.helpBtn = ToolButton(FluentIcon.HELP, self)
        self.helpBtn.setToolTip(t("common.help_tip"))
        self.helpBtn.clicked.connect(self._open_help)
        self.themeBtn = ToolButton(FluentIcon.CONSTRACT, self)
        self.themeBtn.setToolTip(t("common.theme_toggle_tip"))
        self.themeBtn.clicked.connect(self.theme_toggle_requested.emit)
        top_bar.addWidget(self.langBtn)
        top_bar.addWidget(self.helpBtn)
        top_bar.addWidget(self.themeBtn)
        root_layout.addLayout(top_bar)

        scroll = SmoothScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        root_layout.addWidget(scroll, 1)

        container = QWidget()
        container.setStyleSheet("background: transparent;")
        scroll.setWidget(container)

        outer = QVBoxLayout(container)
        outer.addStretch(1)

        center_row = QHBoxLayout()
        center_row.addStretch(1)

        self.card = ElevatedCardWidget(container)
        self.card.setMinimumWidth(500)
        self.card.setMaximumWidth(560)
        card_layout = QVBoxLayout(self.card)
        card_layout.setContentsMargins(32, 24, 32, 28)
        card_layout.setSpacing(14)

        # Prominent red credential-safety banner visible at the very top of Open/Create views
        self.credentialWarningBanner = QFrame(self.card)
        self.credentialWarningBanner.setObjectName("CredentialWarningBanner")
        warn_l = QHBoxLayout(self.credentialWarningBanner)
        warn_l.setContentsMargins(12, 9, 12, 9)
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
        card_layout.addWidget(self.credentialWarningBanner)

        # Logo & Title
        header_row = QHBoxLayout()
        header_row.setSpacing(14)
        self.logoLabel = QLabel(self.card)
        icon = load_app_icon()
        if not icon.isNull():
            self.logoLabel.setPixmap(icon.pixmap(52, 52))
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_col.addWidget(TitleLabel("Cipher Book", self.card))
        self.subtitleLabel = CaptionLabel(t("unlock.subtitle"), self.card)
        title_col.addWidget(self.subtitleLabel)
        header_row.addWidget(self.logoLabel)
        header_row.addLayout(title_col, 1)
        card_layout.addLayout(header_row)

        # Segmented Switcher
        self.pivot = SegmentedWidget(self.card)
        self.stack = QStackedWidget(self.card)
        card_layout.addWidget(self.pivot)
        card_layout.addWidget(self.stack)

        self._build_open_tab()
        self._build_create_tab()

        self.pivot.setCurrentItem("open")
        self.stack.setCurrentIndex(0)

        center_row.addWidget(self.card)
        center_row.addStretch(1)
        outer.addLayout(center_row)
        outer.addStretch(1)

        self.refresh_recent_files()

    def _add_tab(self, route_key: str, text: str, widget: QWidget) -> None:
        self.stack.addWidget(widget)
        idx = self.stack.count() - 1
        self.pivot.addItem(
            routeKey=route_key,
            text=text,
            onClick=lambda: self.stack.setCurrentIndex(idx),
        )

    def _build_open_tab(self) -> None:
        tab = QWidget(self.card)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 4)
        layout.setSpacing(10)

        # Recent vaults
        self.recentLabel = BodyLabel(t("unlock.recent_label"), tab)
        self.recentCombo = ComboBox(tab)
        layout.addWidget(self.recentLabel)
        layout.addWidget(self.recentCombo)

        # Path picker
        self.openFileLabel = BodyLabel(t("unlock.file_label"), tab)
        layout.addWidget(self.openFileLabel)
        path_row = QHBoxLayout()
        self.openPathEdit = LineEdit(tab)
        self.openPathEdit.setPlaceholderText(t("unlock.file_placeholder"))
        self.openBrowseBtn = PushButton(FluentIcon.FOLDER, t("unlock.browse"), tab)
        path_row.addWidget(self.openPathEdit, 1)
        path_row.addWidget(self.openBrowseBtn)
        layout.addLayout(path_row)

        # Inspected header info
        self.vaultMetaLabel = StrongBodyLabel("", tab)
        self.vaultMetaLabel.setVisible(False)
        layout.addWidget(self.vaultMetaLabel)

        self.hintBanner = QLabel("", tab)
        self.hintBanner.setObjectName("HintBanner")
        self.hintBanner.setWordWrap(True)
        self.hintBanner.setVisible(False)
        layout.addWidget(self.hintBanner)

        # Password input
        self.openPwdSection = QWidget(tab)
        pwd_l = QVBoxLayout(self.openPwdSection)
        pwd_l.setContentsMargins(0, 0, 0, 0)
        pwd_l.setSpacing(4)
        self.openPwdLabel = BodyLabel(t("unlock.pwd_label"), self.openPwdSection)
        pwd_l.addWidget(self.openPwdLabel)
        self.openPwdEdit = TogglePasswordLineEdit(self.openPwdSection)
        self.openPwdEdit.setPlaceholderText(t("unlock.pwd_placeholder"))
        pwd_l.addWidget(self.openPwdEdit)
        layout.addWidget(self.openPwdSection)

        # Keyfile input
        self.openKfSection = QWidget(tab)
        kf_l = QVBoxLayout(self.openKfSection)
        kf_l.setContentsMargins(0, 0, 0, 0)
        kf_l.setSpacing(4)
        self.openKfLabel = BodyLabel(t("unlock.kf_label"), self.openKfSection)
        kf_l.addWidget(self.openKfLabel)
        kf_row = QHBoxLayout()
        self.openKfEdit = LineEdit(self.openKfSection)
        self.openKfEdit.setPlaceholderText(t("unlock.kf_placeholder"))
        self.openKfBtn = PushButton(t("common.browse"), self.openKfSection)
        kf_row.addWidget(self.openKfEdit, 1)
        kf_row.addWidget(self.openKfBtn)
        kf_l.addLayout(kf_row)
        layout.addWidget(self.openKfSection)

        self.unlockBtn = PrimaryPushButton(FluentIcon.CERTIFICATE, t("unlock.open_btn"), tab)
        self.unlockBtn.setMinimumHeight(38)
        layout.addWidget(self.unlockBtn)

        rec_row = QHBoxLayout()
        rec_row.addStretch(1)
        self.recoveryLinkBtn = HyperlinkButton("", t("unlock.recovery_link"), tab)
        rec_row.addWidget(self.recoveryLinkBtn)
        rec_row.addStretch(1)
        layout.addLayout(rec_row)

        self.recentCombo.currentIndexChanged.connect(self._on_recent_selected)
        self.openBrowseBtn.clicked.connect(self._browse_open_vault)
        self.openPathEdit.editingFinished.connect(self._inspect_current_path)
        self.openKfBtn.clicked.connect(self._browse_open_keyfile)
        self.openPwdEdit.returnPressed.connect(self._unlock_vault)
        self.unlockBtn.clicked.connect(self._unlock_vault)
        self.recoveryLinkBtn.clicked.connect(self._open_recovery_dialog)

        self._add_tab("open", t("unlock.tab.open"), tab)

    def _build_create_tab(self) -> None:
        tab = QWidget(self.card)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 4)
        layout.setSpacing(10)

        self.createNameLabel = BodyLabel(t("unlock.create_name_label"), tab)
        layout.addWidget(self.createNameLabel)
        self.createNameEdit = LineEdit(tab)
        self.createNameEdit.setPlaceholderText(t("unlock.create_name_ph"))
        self.createNameEdit.setText(t("model.default_vault"))
        layout.addWidget(self.createNameEdit)

        self.createPathLabel = BodyLabel(t("unlock.create_path_label"), tab)
        layout.addWidget(self.createPathLabel)
        path_row = QHBoxLayout()
        self.createPathEdit = LineEdit(tab)
        self.createPathEdit.setPlaceholderText(t("unlock.create_path_ph"))
        self.createBrowseBtn = PushButton(FluentIcon.SAVE, t("unlock.create_path_btn"), tab)
        path_row.addWidget(self.createPathEdit, 1)
        path_row.addWidget(self.createBrowseBtn)
        layout.addLayout(path_row)

        self.createModeLabel = BodyLabel(t("unlock.create_mode_label"), tab)
        layout.addWidget(self.createModeLabel)
        self.createAuthCombo = ComboBox(tab)
        for mode, label in get_primary_auth_modes():
            self.createAuthCombo.addItem(label, userData=mode.value)
        layout.addWidget(self.createAuthCombo)

        self.createPwdSection = QWidget(tab)
        pwd_l = QVBoxLayout(self.createPwdSection)
        pwd_l.setContentsMargins(0, 0, 0, 0)
        pwd_l.setSpacing(6)

        pwd_hdr = QHBoxLayout()
        self.createPwdLabel = BodyLabel(t("unlock.pwd_label"), self.createPwdSection)
        pwd_hdr.addWidget(self.createPwdLabel, 1)
        self.genPwdBtn = HyperlinkButton("", t("unlock.create_gen_link"), self.createPwdSection)
        pwd_hdr.addWidget(self.genPwdBtn)
        pwd_l.addLayout(pwd_hdr)

        self.createPwdEdit = TogglePasswordLineEdit(self.createPwdSection)
        self.createPwdEdit.setPlaceholderText(t("unlock.create_pwd_ph"))
        self.createConfirmEdit = TogglePasswordLineEdit(self.createPwdSection)
        self.createConfirmEdit.setPlaceholderText(t("unlock.create_confirm_ph"))
        pwd_l.addWidget(self.createPwdEdit)
        pwd_l.addWidget(self.createConfirmEdit)

        st_row = QHBoxLayout()
        self.createStrengthBar = ProgressBar(self.createPwdSection)
        self.createStrengthBar.setRange(0, 100)
        self.createStrengthLabel = CaptionLabel(t("strength.none"), self.createPwdSection)
        st_row.addWidget(self.createStrengthBar, 1)
        st_row.addWidget(self.createStrengthLabel)
        pwd_l.addLayout(st_row)
        layout.addWidget(self.createPwdSection)

        self.createKfSection = QWidget(tab)
        kf_l = QVBoxLayout(self.createKfSection)
        kf_l.setContentsMargins(0, 0, 0, 0)
        kf_l.setSpacing(4)
        self.createKfLabel = BodyLabel(t("unlock.create_kf_label"), self.createKfSection)
        kf_l.addWidget(self.createKfLabel)
        kf_row = QHBoxLayout()
        self.createKfEdit = LineEdit(self.createKfSection)
        self.createKfEdit.setPlaceholderText(t("unlock.create_kf_ph"))
        self.createKfBrowseBtn = PushButton(t("common.browse"), self.createKfSection)
        self.createKfGenBtn = PushButton(t("unlock.create_kf_gen"), self.createKfSection)
        kf_row.addWidget(self.createKfEdit, 1)
        kf_row.addWidget(self.createKfBrowseBtn)
        kf_row.addWidget(self.createKfGenBtn)
        kf_l.addLayout(kf_row)
        layout.addWidget(self.createKfSection)

        self.createHintLabel = BodyLabel(t("unlock.create_hint_label"), tab)
        layout.addWidget(self.createHintLabel)
        self.createHintEdit = LineEdit(tab)
        self.createHintEdit.setPlaceholderText(t("unlock.create_hint_ph"))
        layout.addWidget(self.createHintEdit)

        self.enableRecoveryCheck = CheckBox(t("unlock.create_rec_check"), tab)
        self.enableRecoveryCheck.setChecked(True)
        layout.addWidget(self.enableRecoveryCheck)

        self.createBtn = PrimaryPushButton(FluentIcon.ADD, t("unlock.create_btn"), tab)
        self.createBtn.setMinimumHeight(38)
        layout.addWidget(self.createBtn)

        self.createBrowseBtn.clicked.connect(self._browse_create_vault)
        self.createAuthCombo.currentIndexChanged.connect(self._sync_create_fields)
        self.createPwdEdit.textChanged.connect(self._update_create_strength)
        self.genPwdBtn.clicked.connect(self._open_pwd_gen)
        self.createKfBrowseBtn.clicked.connect(self._browse_create_keyfile)
        self.createKfGenBtn.clicked.connect(self._generate_create_keyfile)
        self.createBtn.clicked.connect(self._create_vault)

        self._sync_create_fields()
        self._add_tab("create", t("unlock.tab.create"), tab)

    def refresh_recent_files(self, preferred_path: Path | None = None) -> None:
        self.recentCombo.blockSignals(True)
        self.recentCombo.clear()
        existing = [p for p in self._settings.settings.recent_files if Path(p).is_file()]
        target_str = str(preferred_path.resolve()) if preferred_path and preferred_path.is_file() else ""
        if existing:
            self.recentLabel.setVisible(True)
            self.recentCombo.setVisible(True)
            for p in existing:
                self.recentCombo.addItem(f"{Path(p).name}  ({p})", userData=p)
            if target_str:
                idx = next((i for i, p in enumerate(existing) if p == target_str), -1)
                if idx >= 0:
                    self.recentCombo.setCurrentIndex(idx)
                self.openPathEdit.setText(target_str)
                self.pivot.setCurrentItem("open")
                self.stack.setCurrentIndex(0)
            elif not self.openPathEdit.text().strip():
                self.openPathEdit.setText(existing[0])
        else:
            self.recentLabel.setVisible(False)
            self.recentCombo.setVisible(False)
            if target_str:
                self.openPathEdit.setText(target_str)
        self.recentCombo.blockSignals(False)
        if self.openPathEdit.text().strip():
            self._inspect_current_path()
        else:
            self._sync_open_fields_for_header(None)

    def clear_sensitive_inputs(self) -> None:
        self.openPwdEdit.clear()
        self.openPwdEdit.set_preview_mode(False)
        self.createPwdEdit.clear()
        self.createPwdEdit.set_preview_mode(False)
        self.createConfirmEdit.clear()
        self.createConfirmEdit.set_preview_mode(False)

    def _on_recent_selected(self) -> None:
        path = self.recentCombo.currentData()
        if path:
            self.openPathEdit.setText(str(path))
            self._inspect_current_path()

    def _browse_open_vault(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            t("unlock.dlg_open_title"),
            "",
            t("common.vault_filter_all"),
        )
        if path:
            self.openPathEdit.setText(path)
            self._inspect_current_path()

    def _browse_open_keyfile(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, t("unlock.dlg_kf_title"), "", t("common.all_files")
        )
        if path:
            self.openKfEdit.setText(path)

    def _inspect_current_path(self) -> None:
        raw = self.openPathEdit.text().strip()
        if not raw:
            self._sync_open_fields_for_header(None, None)
            return
        path = Path(raw)
        if not path.is_file():
            self._sync_open_fields_for_header(None, None)
            return
        try:
            header = inspect_vault_header(path)
        except CipherBookError as exc:
            self._sync_open_fields_for_header(None, None)
            InfoBar.warning(
                t("unlock.inspect_fail"),
                format_vault_error(exc),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return
        self._sync_open_fields_for_header(header, path.resolve())

    def _sync_open_fields_for_header(
        self,
        header: VaultHeaderInfo | None,
        inspected_path: Path | None = None,
    ) -> None:
        if inspected_path != self._inspected_path:
            self._failed_attempts = 0
            self._cooldown_until = 0.0
        self._header_info = header
        self._inspected_path = inspected_path
        if header is None:
            self.vaultMetaLabel.setVisible(False)
            self.hintBanner.setVisible(False)
            self.openPwdSection.setVisible(True)
            self.openKfSection.setVisible(False)
            return

        mode_names = {
            AuthMode.PASSWORD: t("auth.password"),
            AuthMode.KEYFILE: t("auth.keyfile"),
            AuthMode.PASSWORD_AND_KEYFILE: t("auth.password_and_keyfile_short"),
        }
        self.vaultMetaLabel.setText(
            t(
                "unlock.meta_summary",
                name=header.vault_name,
                mode=mode_names.get(header.primary_auth_mode, ""),
            )
        )
        self.vaultMetaLabel.setVisible(True)

        if header.hint:
            self.hintBanner.setText(t("unlock.hint_prefix", hint=header.hint))
            self.hintBanner.setVisible(True)
        else:
            self.hintBanner.setVisible(False)

        self.openPwdSection.setVisible(
            header.primary_auth_mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE)
        )
        self.openKfSection.setVisible(
            header.primary_auth_mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE)
        )

    def _unlock_vault(self) -> None:
        remaining = self._cooldown_until - time.monotonic()
        if remaining > 0:
            InfoBar.warning(
                t("unlock.cooldown_title"),
                t("unlock.cooldown_msg", seconds=max(1, math.ceil(remaining))),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2500,
            )
            return

        raw_path = self.openPathEdit.text().strip()
        if not raw_path or not Path(raw_path).is_file():
            InfoBar.warning(
                t("unlock.pick_file_title"),
                t("unlock.pick_file_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        path = Path(raw_path)
        if self._header_info is None or self._inspected_path != path.resolve():
            self._inspect_current_path()
        if self._header_info is None:
            return

        mode = self._header_info.primary_auth_mode
        pwd = self.openPwdEdit.text()
        kf_raw = self.openKfEdit.text().strip()

        if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE) and not pwd:
            InfoBar.warning(
                t("unlock.pwd_empty_title"),
                t("unlock.pwd_empty_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        kf_path: Path | None = None
        if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
            if not kf_raw or not Path(kf_raw).is_file():
                InfoBar.warning(
                    t("unlock.kf_pick_title"),
                    t("unlock.kf_pick_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            kf_path = Path(kf_raw)

        try:
            creds = Credentials(
                auth_mode=mode,
                password=pwd if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE) else None,
                keyfile_path=kf_path,
            )
            session = open_vault_file(path, creds)
        except (CipherBookError, FileNotFoundError) as exc:
            self._failed_attempts += 1
            if self._failed_attempts >= 5:
                delay = min(30.0, float(2 ** (self._failed_attempts - 5)))
                self._cooldown_until = time.monotonic() + delay
            InfoBar.error(
                t("unlock.fail_title"),
                format_vault_error(exc),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return
        except Exception as exc:
            InfoBar.error(
                t("common.unknown_error"),
                format_vault_error(exc),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        self._failed_attempts = 0
        self._cooldown_until = 0.0
        self.clear_sensitive_inputs()
        self._settings.add_recent_file(path)
        self.vault_unlocked.emit(session)

    def _open_recovery_dialog(self) -> None:
        raw_path = self.openPathEdit.text().strip()
        if not raw_path or not Path(raw_path).is_file():
            InfoBar.warning(
                t("unlock.pick_file_title"),
                t("unlock.pick_file_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return
        path = Path(raw_path)
        if self._header_info is None or self._inspected_path != path.resolve():
            self._inspect_current_path()
        if self._header_info is None:
            return
        if not self._header_info.has_recovery_slot:
            InfoBar.warning(
                t("unlock.no_recovery_title"),
                t("unlock.no_recovery_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=3000,
            )
            return
        dlg = RecoveryUnlockDialog(self, path)
        if dlg.exec() and dlg.recovered_session is not None:
            session = dlg.recovered_session
            self.clear_sensitive_inputs()
            self._settings.add_recent_file(session.path)
            self.vault_unlocked.emit(session)

    def _browse_create_vault(self) -> None:
        default_name = f"{self.createNameEdit.text().strip() or 'my-vault'}.cbk"
        path, _ = QFileDialog.getSaveFileName(
            self,
            t("unlock.dlg_create_title"),
            default_name,
            t("common.vault_filter"),
        )
        if path:
            if not path.lower().endswith(".cbk"):
                path += ".cbk"
            self.createPathEdit.setText(path)

    def _sync_create_fields(self) -> None:
        mode = AuthMode(str(self.createAuthCombo.currentData() or AuthMode.PASSWORD.value))
        self.createPwdSection.setVisible(mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE))
        self.createKfSection.setVisible(mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE))

    def _update_create_strength(self, text: str) -> None:
        if not text:
            self.createStrengthBar.setValue(0)
            self.createStrengthLabel.setText(t("strength.none"))
            return
        st = evaluate_password_strength(text)
        self.createStrengthBar.setValue(st.score)
        self.createStrengthLabel.setText(f"{st.label} ({st.entropy_bits} bits)")

    def _open_pwd_gen(self) -> None:
        dlg = PasswordGeneratorDialog(self, select_mode=True)
        if dlg.exec():
            self.createPwdEdit.setText(dlg.selected_password)
            self.createConfirmEdit.setText(dlg.selected_password)

    def _browse_create_keyfile(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, t("unlock.dlg_kf_title"), "", t("common.all_files")
        )
        if path:
            self.createKfEdit.setText(path)

    def _generate_create_keyfile(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            t("unlock.dlg_gen_kf_title"),
            "cipherbook.cbkey",
            t("common.keyfile_filter"),
        )
        if not path:
            return
        generate_keyfile(Path(path))
        self.createKfEdit.setText(path)
        InfoBar.success(
            t("unlock.kf_created_title"),
            t("unlock.kf_created_msg", path=path),
            parent=self,
            position=InfoBarPosition.TOP,
        )

    def _create_vault(self) -> None:
        name = self.createNameEdit.text().strip() or t("model.default_vault")
        raw_path = self.createPathEdit.text().strip()
        if not raw_path:
            InfoBar.warning(
                t("unlock.no_path_title"),
                t("unlock.no_path_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return
        path = Path(raw_path)
        if path.suffix.lower() != ".cbk":
            path = path.with_suffix(".cbk")

        mode = AuthMode(str(self.createAuthCombo.currentData() or AuthMode.PASSWORD.value))
        pwd = self.createPwdEdit.text()
        confirm = self.createConfirmEdit.text()
        kf_raw = self.createKfEdit.text().strip()

        if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE):
            if not pwd:
                InfoBar.warning(
                    t("unlock.create_pwd_empty_title"),
                    t("unlock.create_pwd_empty_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            if pwd != confirm:
                InfoBar.warning(
                    t("unlock.pwd_mismatch_title"),
                    t("unlock.pwd_mismatch_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return

        kf_path: Path | None = None
        if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
            if not kf_raw or not Path(kf_raw).is_file():
                InfoBar.warning(
                    t("unlock.kf_invalid_title"),
                    t("unlock.kf_invalid_msg"),
                    parent=self,
                    position=InfoBarPosition.TOP,
                )
                return
            kf_path = Path(kf_raw)

        try:
            creds = Credentials(
                auth_mode=mode,
                password=pwd if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE) else None,
                keyfile_path=kf_path,
            )
            session, recovery_key = create_vault_file(
                path=path,
                vault_name=name,
                primary_creds=creds,
                hint=self.createHintEdit.text().strip(),
                enable_recovery=self.enableRecoveryCheck.isChecked(),
            )
        except Exception as exc:
            InfoBar.error(
                t("unlock.create_fail_title"),
                format_vault_error(exc),
                parent=self,
                position=InfoBarPosition.TOP,
            )
            return

        if recovery_key is not None:
            dlg = RecoveryKeyDisplayDialog(
                self,
                vault_name=session.vault.name,
                vault_id=session.vault.vault_id,
                recovery_key=recovery_key,
                created_at=session.vault.created_at,
            )
            dlg.exec()

        self.clear_sensitive_inputs()
        self._settings.add_recent_file(path)
        self.vault_unlocked.emit(session)

    def retranslate_ui(self) -> None:
        self.langBtn.setText(t("common.lang_toggle_btn"))
        self.langBtn.setToolTip(t("common.lang_toggle_tip"))
        self.helpBtn.setToolTip(t("common.help_tip"))
        self.themeBtn.setToolTip(t("common.theme_toggle_tip"))
        self.credentialWarningLabel.setText(t("common.credential_warning"))
        self.subtitleLabel.setText(t("unlock.subtitle"))
        self.pivot.widget("open").setText(t("unlock.tab.open"))
        self.pivot.widget("create").setText(t("unlock.tab.create"))

        # Open tab
        self.recentLabel.setText(t("unlock.recent_label"))
        self.openFileLabel.setText(t("unlock.file_label"))
        self.openPathEdit.setPlaceholderText(t("unlock.file_placeholder"))
        self.openBrowseBtn.setText(t("unlock.browse"))
        self.openPwdLabel.setText(t("unlock.pwd_label"))
        self.openPwdEdit.setPlaceholderText(t("unlock.pwd_placeholder"))
        self.openPwdEdit.retranslate_ui()
        self.openKfLabel.setText(t("unlock.kf_label"))
        self.openKfEdit.setPlaceholderText(t("unlock.kf_placeholder"))
        self.openKfBtn.setText(t("common.browse"))
        self.unlockBtn.setText(t("unlock.open_btn"))
        self.recoveryLinkBtn.setText(t("unlock.recovery_link"))
        self._sync_open_fields_for_header(self._header_info, self._inspected_path)

        # Create tab
        self.createNameLabel.setText(t("unlock.create_name_label"))
        self.createNameEdit.setPlaceholderText(t("unlock.create_name_ph"))
        if self.createNameEdit.text().strip() in {"我的保险库", "My Vault"}:
            self.createNameEdit.setText(t("model.default_vault"))
        self.createPathLabel.setText(t("unlock.create_path_label"))
        self.createPathEdit.setPlaceholderText(t("unlock.create_path_ph"))
        self.createBrowseBtn.setText(t("unlock.create_path_btn"))
        self.createModeLabel.setText(t("unlock.create_mode_label"))

        current_mode_data = self.createAuthCombo.currentData()
        self.createAuthCombo.blockSignals(True)
        self.createAuthCombo.clear()
        for mode, label in get_primary_auth_modes():
            self.createAuthCombo.addItem(label, userData=mode.value)
        idx = self.createAuthCombo.findData(current_mode_data)
        self.createAuthCombo.setCurrentIndex(idx if idx >= 0 else 0)
        self.createAuthCombo.blockSignals(False)

        self.createPwdLabel.setText(t("unlock.pwd_label"))
        self.genPwdBtn.setText(t("unlock.create_gen_link"))
        self.createPwdEdit.setPlaceholderText(t("unlock.create_pwd_ph"))
        self.createPwdEdit.retranslate_ui()
        self.createConfirmEdit.setPlaceholderText(t("unlock.create_confirm_ph"))
        self.createConfirmEdit.retranslate_ui()
        self._update_create_strength(self.createPwdEdit.text())
        self.createKfLabel.setText(t("unlock.create_kf_label"))
        self.createKfEdit.setPlaceholderText(t("unlock.create_kf_ph"))
        self.createKfBrowseBtn.setText(t("common.browse"))
        self.createKfGenBtn.setText(t("unlock.create_kf_gen"))
        self.createHintLabel.setText(t("unlock.create_hint_label"))
        self.createHintEdit.setPlaceholderText(t("unlock.create_hint_ph"))
        self.enableRecoveryCheck.setText(t("unlock.create_rec_check"))
        self.createBtn.setText(t("unlock.create_btn"))

    def _open_help(self) -> None:
        HelpDialog(self.window(), mode="unlock").exec()

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile() and url.toLocalFile().lower().endswith(".cbk"):
                    event.acceptProposedAction()
                    return
        super().dragEnterEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                local = url.toLocalFile()
                if local and local.lower().endswith(".cbk"):
                    self.pivot.setCurrentItem("open")
                    self.stack.setCurrentIndex(0)
                    self.openPathEdit.setText(local)
                    self._inspect_current_path()
                    event.acceptProposedAction()
                    return
        super().dropEvent(event)
