"""Main application window coordinating unlock, workspace, theme sync, and idle auto-lock."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt, QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication, QMainWindow, QStackedWidget
from qfluentwidgets import InfoBar, InfoBarPosition, MessageBox, isDarkTheme, qconfig

from cipherbook import APP_NAME, __version__
from cipherbook.core.container import VaultSession, save_vault_session
from cipherbook.core.i18n import get_language, set_language, t
from cipherbook.services.clipboard import SecureClipboard, register_shared_clipboard
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.theme import (
    apply_app_theme,
    apply_windows_titlebar_theme,
    build_surface_qss,
    load_app_icon,
)
from cipherbook.ui.unlock_view import UnlockView
from cipherbook.ui.workspace_view import WorkspaceView


class MainWindow(QMainWindow):
    """Top-level Cipher Book desktop window."""

    def __init__(self, settings_manager: SettingsManager) -> None:
        super().__init__()
        self._settings = settings_manager
        self._session: VaultSession | None = None
        self._clipboard = SecureClipboard(self)
        register_shared_clipboard(self._clipboard)
        self._applied_theme_dark: bool | None = None

        self.setWindowTitle(APP_NAME)
        icon = load_app_icon()
        if not icon.isNull():
            self.setWindowIcon(icon)
        self.resize(1140, 740)
        self.setMinimumSize(880, 580)

        self.stack = QStackedWidget(self)
        self.stack.setObjectName("MainPageContainer")
        self.setCentralWidget(self.stack)

        self.unlockView = UnlockView(self._settings, self)
        self.workspaceView = WorkspaceView(self._settings, self._clipboard, self)
        self.stack.addWidget(self.unlockView)
        self.stack.addWidget(self.workspaceView)
        self.stack.setCurrentWidget(self.unlockView)

        # Idle auto-lock timer
        self._idle_timer = QTimer(self)
        self._idle_timer.setSingleShot(True)
        self._idle_timer.timeout.connect(self._on_idle_timeout)

        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)

        # Signals
        self.unlockView.vault_unlocked.connect(self._on_vault_unlocked)
        self.unlockView.theme_toggle_requested.connect(self._toggle_theme)
        self.unlockView.language_toggle_requested.connect(self._toggle_language)
        self.workspaceView.lock_requested.connect(self._on_manual_lock_requested)
        self.workspaceView.theme_toggle_requested.connect(self._toggle_theme)
        self.workspaceView.dirty_changed.connect(self._update_window_title)
        self.workspaceView.language_changed.connect(self._apply_language_change)
        self._clipboard.cleared.connect(self._on_clipboard_cleared)
        self._clipboard.secret_copied.connect(self._on_secret_manually_copied)
        self._clipboard.install_secret_copy_monitor(
            lambda: self._settings.settings.clipboard_clear_seconds
        )

        qconfig.themeChanged.connect(self._on_theme_changed)
        self._apply_surface_theme()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        apply_windows_titlebar_theme(self)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        # 解锁状态下监听全局键鼠与滚轮事件，持续重置空闲自动锁定计时器
        if self._session is not None:
            if event.type() in (
                QEvent.Type.MouseButtonPress,
                QEvent.Type.KeyPress,
                QEvent.Type.Wheel,
            ):
                self._reset_idle_timer()
            # 支持鼠标侧键「后退」返回上一层目录（弹窗打开时不拦截）
            if (
                event.type() == QEvent.Type.MouseButtonPress
                and event.button() == Qt.MouseButton.BackButton
                and self.stack.currentWidget() is self.workspaceView
                and QApplication.activeModalWidget() is None
            ):
                self.workspaceView.go_parent()
                return True
        return super().eventFilter(watched, event)

    def _reset_idle_timer(self) -> None:
        self._idle_timer.stop()
        minutes = self._settings.settings.auto_lock_minutes
        if self._session is not None and minutes > 0:
            self._idle_timer.start(minutes * 60 * 1000)

    def _on_vault_unlocked(self, session: VaultSession) -> None:
        self._session = session
        self.workspaceView.load_session(session)
        self.stack.setCurrentWidget(self.workspaceView)
        self._update_window_title(session.dirty)
        self._reset_idle_timer()

    def _update_window_title(self, dirty: bool = False) -> None:
        if self._session is None:
            self.setWindowTitle(APP_NAME)
        else:
            marker = " *" if dirty else ""
            self.setWindowTitle(f"{self._session.vault.name}{marker} — {APP_NAME}")

    def _lock_vault(self, *, clear_clipboard: bool = True) -> None:
        self._idle_timer.stop()
        if clear_clipboard:
            self._clipboard.clear_if_owned()
        locked_path = self._session.path if self._session is not None else None
        if self._session is not None:
            self._session.lock()
            self._session = None
        self.workspaceView.clear_session()
        self.unlockView.clear_sensitive_inputs()
        self.unlockView.refresh_recent_files(preferred_path=locked_path)
        self.stack.setCurrentWidget(self.unlockView)
        self._update_window_title(False)

    def _on_manual_lock_requested(self) -> None:
        if self._session is None:
            return
        if self._session.dirty:
            box = MessageBox(
                t("win.unsaved_lock_title"),
                t("win.unsaved_lock_msg"),
                self,
            )
            box.yesButton.setText(t("win.save_and_lock"))
            box.cancelButton.setText(t("win.discard_and_lock"))
            if box.exec():
                if not self.workspaceView.save_now():
                    return
        self._lock_vault()
        InfoBar.info(
            t("win.locked_title"),
            t("win.locked_msg"),
            parent=self,
            position=InfoBarPosition.TOP,
            duration=2200,
        )

    def _on_idle_timeout(self) -> None:
        if self._session is None:
            return
        # 空闲超时先自动安全落盘（如有未保存修改），再擦除内存 DEK 并退回锁屏页
        was_dirty = self._session.dirty
        if was_dirty:
            try:
                save_vault_session(
                    self._session,
                    create_backup=self._settings.settings.backup_on_save,
                )
            except Exception:
                pass
        self._lock_vault()
        msg = t("win.idle_saved_msg") if was_dirty else t("win.idle_msg")
        InfoBar.warning(
            t("win.idle_title"), msg, parent=self, position=InfoBarPosition.TOP, duration=3500
        )

    def _on_clipboard_cleared(self) -> None:
        if self.isVisible():
            InfoBar.info(
                t("win.clip_cleared_title"),
                t("win.clip_cleared_msg"),
                parent=self,
                position=InfoBarPosition.TOP,
                duration=2000,
            )

    def _on_secret_manually_copied(self, seconds: int) -> None:
        if not self.isVisible():
            return
        if seconds >= 60 and seconds % 60 == 0:
            msg = t("common.copied_secret", minutes=seconds // 60)
        elif seconds > 0:
            msg = t("common.copied_secret_sec", seconds=seconds)
        else:
            msg = t("common.copied_plain")
        InfoBar.success(
            t("common.copied_title"),
            msg,
            parent=self,
            position=InfoBarPosition.TOP,
            duration=2200,
        )

    def _toggle_language(self) -> None:
        next_lang = "en" if get_language() == "zh" else "zh"
        self._settings.settings.language = set_language(next_lang)
        self._settings.save()
        self._apply_language_change()

    def _apply_language_change(self) -> None:
        self.unlockView.retranslate_ui()
        self.workspaceView.retranslate_ui()
        self._update_window_title(bool(self._session and self._session.dirty))

    def _toggle_theme(self) -> None:
        new_theme = "light" if isDarkTheme() else "dark"
        self._settings.settings.theme = new_theme
        self._settings.save()

        self.setUpdatesEnabled(False)
        try:
            active_node_id = self.workspaceView.prepare_theme_switch()
            apply_app_theme(new_theme)
            self._apply_surface_theme()
            self.workspaceView.finish_theme_switch(active_node_id)
        finally:
            self.setUpdatesEnabled(True)

    def _on_theme_changed(self) -> None:
        self._apply_surface_theme()

    def _apply_surface_theme(self, *, force: bool = False) -> None:
        dark = isDarkTheme()
        if not force and self._applied_theme_dark == dark:
            return
        self._applied_theme_dark = dark
        self.setStyleSheet(build_surface_qss())
        apply_windows_titlebar_theme(self)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._session is not None and self._session.dirty:
            box = MessageBox(
                t("win.unsaved_exit_title"),
                t("win.unsaved_exit_msg", name=self._session.vault.name),
                self,
            )
            box.yesButton.setText(t("win.save_and_exit"))
            box.cancelButton.setText(t("win.discard_and_exit"))
            if box.exec():
                if not self.workspaceView.save_now():
                    event.ignore()
                    return

        self._lock_vault(clear_clipboard=True)
        self._clipboard.uninstall_secret_copy_monitor()
        app = QApplication.instance()
        if app is not None:
            app.removeEventFilter(self)
        super().closeEvent(event)
