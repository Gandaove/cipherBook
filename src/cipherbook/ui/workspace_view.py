"""Main unlocked workspace view combining toolbar, global recursive search, tree, and detail panels."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from qfluentwidgets import (
    CheckBox,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    PrimaryPushButton,
    PushButton,
    SearchLineEdit,
    SimpleCardWidget,
    StrongBodyLabel,
    ToolButton,
)

from cipherbook.core.container import VaultSession, save_vault_session
from cipherbook.core.history import MAX_HISTORY_STEPS, FieldAction, FieldHistoryManager
from cipherbook.core.i18n import t
from cipherbook.core.search import SearchResult, search_vault
from cipherbook.services.clipboard import SecureClipboard
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.detail_panel import VaultDetailPanel
from cipherbook.ui.dialogs.help_dialog import HelpDialog
from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
from cipherbook.ui.dialogs.security_dialog import SecuritySettingsDialog
from cipherbook.ui.tree_panel import VaultTreePanel


class WorkspaceView(QWidget):
    """Unlocked vault workspace."""

    lock_requested = Signal()
    theme_toggle_requested = Signal()
    dirty_changed = Signal(bool)
    language_changed = Signal()

    def __init__(
        self,
        settings_manager: SettingsManager,
        clipboard: SecureClipboard,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings_manager
        self._clipboard = clipboard
        self._session: VaultSession | None = None
        self._history = FieldHistoryManager(max_steps=MAX_HISTORY_STEPS)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 12)
        root.setSpacing(10)

        # Top command bar
        bar_card = SimpleCardWidget(self)
        bar = QHBoxLayout(bar_card)
        bar.setContentsMargins(14, 10, 14, 10)
        bar.setSpacing(10)

        self.vaultTitleLabel = StrongBodyLabel("Cipher Book", bar_card)
        self.dirtyBadge = QLabel(t("ws.dirty_badge"), bar_card)
        self.dirtyBadge.setObjectName("DirtyPill")
        self.dirtyBadge.setVisible(False)
        bar.addWidget(self.vaultTitleLabel)
        bar.addWidget(self.dirtyBadge)

        self.searchEdit = SearchLineEdit(bar_card)
        self.searchEdit.setPlaceholderText(t("ws.search_ph"))
        self.searchEdit.setMinimumWidth(260)
        self.searchSecretsCheck = CheckBox(t("ws.search_secrets"), bar_card)
        bar.addWidget(self.searchEdit, 1)
        bar.addWidget(self.searchSecretsCheck)

        self.undoBtn = ToolButton(FluentIcon.RETURN, bar_card)
        self.undoBtn.setToolTip(t("ws.undo_tip"))
        self.undoBtn.setEnabled(False)
        self.redoBtn = ToolButton(FluentIcon.ROTATE, bar_card)
        self.redoBtn.setToolTip(t("ws.redo_tip"))
        self.redoBtn.setEnabled(False)

        self.pwdGenBtn = ToolButton(FluentIcon.VPN, bar_card)
        self.pwdGenBtn.setToolTip(t("ws.pwd_gen_tip"))
        self.securityBtn = ToolButton(FluentIcon.SETTING, bar_card)
        self.securityBtn.setToolTip(t("ws.security_tip"))
        self.helpBtn = ToolButton(FluentIcon.HELP, bar_card)
        self.helpBtn.setToolTip(t("common.help_tip"))
        self.themeBtn = ToolButton(FluentIcon.CONSTRACT, bar_card)
        self.themeBtn.setToolTip(t("common.theme_toggle_tip"))
        self.saveBtn = PrimaryPushButton(FluentIcon.SAVE, t("common.save"), bar_card)
        self.saveBtn.setToolTip(t("ws.save_tip"))
        self.lockBtn = PushButton(FluentIcon.CLOSE, t("ws.lock_btn"), bar_card)
        self.lockBtn.setToolTip(t("ws.lock_tip"))

        for btn in (
            self.undoBtn,
            self.redoBtn,
            self.pwdGenBtn,
            self.securityBtn,
            self.helpBtn,
            self.themeBtn,
            self.saveBtn,
            self.lockBtn,
        ):
            bar.addWidget(btn)
        root.addWidget(bar_card)

        # Search results dropdown panel (visible only while searching)
        self.searchResultsCard = SimpleCardWidget(self)
        sr_layout = QVBoxLayout(self.searchResultsCard)
        sr_layout.setContentsMargins(12, 8, 12, 8)
        sr_layout.setSpacing(6)
        sr_hdr = QHBoxLayout()
        self.searchCountLabel = StrongBodyLabel(t("ws.search_title"), self.searchResultsCard)
        close_sr_btn = ToolButton(FluentIcon.CLOSE, self.searchResultsCard)
        close_sr_btn.clicked.connect(self._clear_search)
        sr_hdr.addWidget(self.searchCountLabel, 1)
        sr_hdr.addWidget(close_sr_btn)
        sr_layout.addLayout(sr_hdr)

        self.searchList = QListWidget(self.searchResultsCard)
        self.searchList.setMaximumHeight(190)
        sr_layout.addWidget(self.searchList)
        self.searchResultsCard.setVisible(False)
        root.addWidget(self.searchResultsCard)

        # Main split workspace
        self.splitter = QSplitter(Qt.Orientation.Horizontal, self)
        self.treePanel = VaultTreePanel(self.splitter)
        self.detailPanel = VaultDetailPanel(self.splitter)
        self.splitter.addWidget(self.treePanel)
        self.splitter.addWidget(self.detailPanel)
        self.splitter.setSizes([300, 760])
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        root.addWidget(self.splitter, 1)

        # Signals
        self.treePanel.node_selected.connect(self.detailPanel.show_node)
        self.treePanel.tree_mutated.connect(self._mark_dirty)
        self.treePanel.status_message.connect(self._show_status_toast)
        self.treePanel.field_action_recorded.connect(self._record_field_action)

        self.detailPanel.node_navigate.connect(self._navigate_to_node)
        self.detailPanel.back_requested.connect(self.go_parent)
        self.detailPanel.tree_mutated.connect(self._on_detail_mutated)
        self.detailPanel.copy_requested.connect(self._copy_to_clipboard)
        self.detailPanel.field_action_recorded.connect(self._record_field_action)

        self.searchEdit.textChanged.connect(self._run_search)
        self.searchEdit.searchSignal.connect(self._run_search)
        self.searchEdit.clearSignal.connect(self._clear_search)
        self.searchSecretsCheck.stateChanged.connect(lambda: self._run_search(self.searchEdit.text()))
        self.searchList.itemClicked.connect(self._on_search_result_clicked)

        self.undoBtn.clicked.connect(self.undo)
        self.redoBtn.clicked.connect(self.redo)
        self.pwdGenBtn.clicked.connect(self._open_password_gen)
        self.securityBtn.clicked.connect(self._open_security_settings)
        self.helpBtn.clicked.connect(self._open_help)
        self.themeBtn.clicked.connect(self.theme_toggle_requested.emit)
        self.saveBtn.clicked.connect(self.save_now)
        self.lockBtn.clicked.connect(self.lock_requested.emit)

        # Shortcuts
        QShortcut(QKeySequence("Ctrl+Z"), self, activated=self._on_undo_shortcut)
        QShortcut(QKeySequence("Ctrl+Y"), self, activated=self._on_redo_shortcut)
        QShortcut(QKeySequence("Ctrl+Shift+Z"), self, activated=self._on_redo_shortcut)
        QShortcut(QKeySequence("Ctrl+S"), self, activated=self.save_now)
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._focus_search)
        QShortcut(QKeySequence("Ctrl+K"), self, activated=self._focus_search)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.lock_requested.emit)
        QShortcut(QKeySequence("Alt+Left"), self, activated=self.go_parent)

    def load_session(self, session: VaultSession) -> None:
        self._history.clear()
        self._session = session
        self.vaultTitleLabel.setText(session.vault.name)
        self._sync_dirty_ui()
        self._sync_history_ui()
        self._clear_search()
        self.treePanel.set_vault(session.vault, select_node_id=session.vault.root.id)
        self.detailPanel.set_vault(session.vault, node_id=session.vault.root.id)

    def clear_session(self) -> None:
        self._history.clear()
        self._session = None
        self._clear_search()
        self.treePanel.set_vault(None)
        self.detailPanel.set_vault(None)
        self.dirtyBadge.setVisible(False)
        self._sync_history_ui()

    def save_now(self) -> bool:
        if self._session is None:
            return False
        try:
            save_vault_session(
                self._session,
                create_backup=self._settings.settings.backup_on_save,
            )
        except Exception as exc:
            InfoBar.error(
                t("ws.save_fail_title"), str(exc), parent=self.window(), position=InfoBarPosition.TOP
            )
            return False
        self._sync_dirty_ui()
        InfoBar.success(
            t("ws.save_ok_title"),
            t("ws.save_ok_msg", name=self._session.path.name),
            parent=self.window(),
            position=InfoBarPosition.TOP,
            duration=2000,
        )
        return True

    def _record_field_action(self, action: FieldAction) -> None:
        if self._session is None:
            return
        self._history.push(action)
        self._sync_history_ui()

    def _sync_history_ui(self) -> None:
        has_session = self._session is not None
        can_undo = has_session and self._history.can_undo
        can_redo = has_session and self._history.can_redo
        self.undoBtn.setEnabled(can_undo)
        self.redoBtn.setEnabled(can_redo)
        self.undoBtn.setToolTip(
            t("ws.undo_tip_count", count=self._history.undo_count) if can_undo else t("ws.undo_tip")
        )
        self.redoBtn.setToolTip(
            t("ws.redo_tip_count", count=self._history.redo_count) if can_redo else t("ws.redo_tip")
        )

    @staticmethod
    def _can_run_history_shortcut() -> bool:
        if QApplication.activeModalWidget() is not None:
            return False
        focused = QApplication.focusWidget()
        return not isinstance(focused, (QLineEdit, QPlainTextEdit, QTextEdit))

    def _on_undo_shortcut(self) -> None:
        if self._can_run_history_shortcut():
            self.undo()

    def _on_redo_shortcut(self) -> None:
        if self._can_run_history_shortcut():
            self.redo()

    def _apply_history_transition(self, result: tuple[FieldAction, str], *, is_undo: bool) -> None:
        action, focus_id = result
        was_viewing_field = self.detailPanel.current_node_id == action.node_id
        display_id = action.node_id if (was_viewing_field and focus_id == action.node_id) else action.parent_id

        self.detailPanel.invalidate_cache()
        self._mark_dirty()
        self.treePanel.refresh(select_node_id=display_id)
        self.detailPanel.show_node(display_id)
        if self.searchEdit.text().strip():
            self._run_search(self.searchEdit.text())
        self._sync_history_ui()

        title_key = "ws.undone_title" if is_undo else "ws.redone_title"
        InfoBar.info(
            t(title_key),
            t(action.label_key, name=action.field_name),
            parent=self.window(),
            position=InfoBarPosition.TOP,
            duration=2000,
        )

    def undo(self) -> bool:
        if self._session is None:
            return False
        result = self._history.undo(self._session.vault)
        if result is None:
            self._sync_history_ui()
            return False
        self._apply_history_transition(result, is_undo=True)
        return True

    def redo(self) -> bool:
        if self._session is None:
            return False
        result = self._history.redo(self._session.vault)
        if result is None:
            self._sync_history_ui()
            return False
        self._apply_history_transition(result, is_undo=False)
        return True

    def _mark_dirty(self) -> None:
        if self._session is not None:
            self._session.dirty = True
            self._sync_dirty_ui()

    def _on_detail_mutated(self) -> None:
        self._mark_dirty()
        self.treePanel.refresh()

    def _sync_dirty_ui(self) -> None:
        dirty = bool(self._session and self._session.dirty)
        self.dirtyBadge.setVisible(dirty)
        self.saveBtn.setEnabled(self._session is not None)
        self.dirty_changed.emit(dirty)

    def _navigate_to_node(self, node_id: str) -> None:
        self.treePanel.select_node(node_id)
        if self.detailPanel.current_node_id != node_id:
            self.detailPanel.show_node(node_id)

    def go_parent(self) -> bool:
        """Navigate one level up toward the vault root."""
        if self._session is None:
            return False
        current_id = self.detailPanel.current_node_id
        if not current_id or current_id == self._session.vault.root.id:
            return False
        try:
            parent = self._session.vault.find_parent(current_id)
        except Exception:
            return False
        if parent is None:
            return False
        self._navigate_to_node(parent.id)
        return True

    def _focus_search(self) -> None:
        self.searchEdit.setFocus()
        self.searchEdit.selectAll()

    def _clear_search(self) -> None:
        self.searchEdit.clear()
        self.searchList.clear()
        self.searchResultsCard.setVisible(False)

    def _run_search(self, query: str) -> None:
        if self._session is None:
            return
        text = query.strip()
        if not text:
            self.searchList.clear()
            self.searchResultsCard.setVisible(False)
            return

        hits = search_vault(
            self._session.vault,
            text,
            include_secrets=self.searchSecretsCheck.isChecked(),
        )
        self.searchList.clear()
        self.searchCountLabel.setText(t("ws.search_count", count=len(hits)))
        for hit in hits[:80]:
            path_str = " > ".join(hit.path_names)
            item_text = f"{hit.node_name}   [{hit.matched_in}: {hit.preview}]   —   {path_str}"
            item = QListWidgetItem(item_text)
            item.setData(Qt.ItemDataRole.UserRole, hit.node_id)
            self.searchList.addItem(item)
        self.searchResultsCard.setVisible(True)

    def _on_search_result_clicked(self, item: QListWidgetItem) -> None:
        node_id = str(item.data(Qt.ItemDataRole.UserRole) or "")
        if node_id:
            self._navigate_to_node(node_id)

    def _copy_to_clipboard(self, text: str, is_secret: bool) -> None:
        secs = self._settings.settings.clipboard_clear_seconds
        self._clipboard.copy_text(text, is_secret=is_secret, clear_after_seconds=secs)
        msg = (
            t("common.copied_secret", seconds=secs)
            if (is_secret and secs > 0)
            else t("common.copied_plain")
        )
        InfoBar.success(
            t("common.copied_title"), msg, parent=self.window(), position=InfoBarPosition.TOP, duration=2000
        )

    def _show_status_toast(self, message: str) -> None:
        InfoBar.success(
            t("common.op_done"), message, parent=self.window(), position=InfoBarPosition.TOP, duration=2200
        )

    def _open_password_gen(self) -> None:
        dlg = PasswordGeneratorDialog(self.window(), select_mode=False)
        dlg.exec()

    def _open_help(self) -> None:
        HelpDialog(self.window()).exec()

    def _open_security_settings(self) -> None:
        if self._session is None:
            return
        dlg = SecuritySettingsDialog(self.window(), self._session, self._settings)
        if dlg.exec():
            if dlg.metadata_changed:
                self.vaultTitleLabel.setText(self._session.vault.name)
                self.treePanel.refresh()
                self.detailPanel.show_node(self._session.vault.root.id)
                self._sync_dirty_ui()
            if dlg.language_changed:
                self.language_changed.emit()

    def retranslate_ui(self) -> None:
        self.dirtyBadge.setText(t("ws.dirty_badge"))
        self.searchEdit.setPlaceholderText(t("ws.search_ph"))
        self.searchSecretsCheck.setText(t("ws.search_secrets"))
        self.pwdGenBtn.setToolTip(t("ws.pwd_gen_tip"))
        self.securityBtn.setToolTip(t("ws.security_tip"))
        self.helpBtn.setToolTip(t("common.help_tip"))
        self.themeBtn.setToolTip(t("common.theme_toggle_tip"))
        self.saveBtn.setText(t("common.save"))
        self.saveBtn.setToolTip(t("ws.save_tip"))
        self.lockBtn.setText(t("ws.lock_btn"))
        self.lockBtn.setToolTip(t("ws.lock_tip"))
        self._sync_history_ui()
        self.treePanel.retranslate_ui()
        self.detailPanel.retranslate_ui()
        if self.searchEdit.text().strip():
            self._run_search(self.searchEdit.text())
        else:
            self.searchCountLabel.setText(t("ws.search_title"))
