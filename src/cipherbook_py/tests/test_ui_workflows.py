"""Comprehensive end-to-end UI and user workflow tests (headless offscreen Qt)."""

from __future__ import annotations

import base64
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QMimeData, QPoint, QPointF, Qt, QUrl
from PySide6.QtGui import (
    QColor,
    QDrag,
    QDragEnterEvent,
    QDragMoveEvent,
    QDropEvent,
    QEnterEvent,
    QFont,
    QKeyEvent,
    QMouseEvent,
    QPalette,
)
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QStyleOptionViewItem,
    QWidget,
)
from qfluentwidgets import (
    BodyLabel,
    BreadcrumbBar,
    MessageBox,
    StrongBodyLabel,
    ToggleToolButton,
    ToolButton,
    isDarkTheme,
)

from cipherbook.core.container import open_vault_file, render_recovery_card_text
from cipherbook.core.crypto import AuthMode, Credentials, KdfParams, generate_keyfile
from cipherbook.core.i18n import get_language, set_language
from cipherbook.core.models import FieldKind, NodeType, VaultNode, create_template_group
from cipherbook.services.clipboard import (
    WINDOWS_CLIPBOARD_EXCLUSION_FORMATS,
    SecureClipboard,
)
from cipherbook.services.os_drop_target import DropTargetResult
from cipherbook.services.settings import AppSettings, SettingsManager
from cipherbook.ui.detail_panel import FIELD_REORDER_MIME, _DraggableFieldCard, _FieldDragHandle
from cipherbook.ui.dialogs.help_dialog import HelpDialog
from cipherbook.ui.dialogs.node_dialogs import FieldEditDialog, _FastDialogBase
from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
from cipherbook.ui.dialogs.recovery_dialog import RecoveryKeyDisplayDialog, RecoveryUnlockDialog
from cipherbook.ui.dialogs.security_dialog import SecuritySettingsDialog
from cipherbook.ui.main_window import MainWindow
from cipherbook.ui.theme import apply_app_theme, build_surface_qss, configure_app_font
from cipherbook.ui.widgets import ClickableCaptionLabel, ClickableLabel, TogglePasswordLineEdit

# 1x1 transparent PNG bytes for testing in-memory image preview
TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    configure_app_font(app)
    apply_app_theme("light")
    return app


@pytest.fixture()
def fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use fast Argon2id parameters in UI workflow tests for rapid execution."""
    orig_init = KdfParams.__init__

    def _fast_init(
        self,
        name: str = "argon2id",
        time_cost: int = 1,
        memory_cost: int = 8192,
        parallelism: int = 1,
        hash_len: int = 32,
    ) -> None:
        orig_init(
            self,
            name=name,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
        )

    monkeypatch.setattr(KdfParams, "__init__", _fast_init)


@pytest.fixture()
def window(qapp: QApplication, tmp_path: Path, fast_kdf: None) -> MainWindow:
    set_language("zh")
    settings_mgr = SettingsManager(tmp_path / "settings.json")
    win = MainWindow(settings_mgr)
    yield win
    if win._session is not None:
        win._session.lock()
        win._session = None
    win.close()
    set_language("zh")
    qapp.processEvents()


def _left_click(widget) -> None:
    center = QPointF(widget.width() / 2 or 5, widget.height() / 2 or 5)
    press = QMouseEvent(
        QMouseEvent.Type.MouseButtonPress,
        center,
        center,
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    release = QMouseEvent(
        QMouseEvent.Type.MouseButtonRelease,
        center,
        center,
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.NoButton,
        Qt.KeyboardModifier.NoModifier,
    )
    QApplication.sendEvent(widget, press)
    QApplication.sendEvent(widget, release)


def test_clickable_labels_and_toggle_password_widget(qapp: QApplication) -> None:
    title = ClickableLabel("测试标题")
    subtitle = ClickableCaptionLabel("测试副标题")
    clicks: list[str] = []
    title.clicked.connect(lambda: clicks.append("title"))
    subtitle.clicked.connect(lambda: clicks.append("subtitle"))

    _left_click(title)
    _left_click(subtitle)
    assert clicks == ["title", "subtitle"]

    pwd_widget = TogglePasswordLineEdit()
    pwd_widget.setText("Secret123!")
    assert pwd_widget._edit.echoMode() == QLineEdit.EchoMode.Password
    # Fluent LineEdit stylesheet should remain intact (~1300 chars)
    assert len(pwd_widget._edit.styleSheet()) > 800

    # Persistent toggle button: one click enters preview mode and stays there
    pwd_widget._toggle_btn.click()
    assert pwd_widget.is_preview_mode() is True
    assert pwd_widget._edit.echoMode() == QLineEdit.EchoMode.Normal

    # Second click hides back to password mask
    pwd_widget._toggle_btn.click()
    assert pwd_widget.is_preview_mode() is False
    assert pwd_widget._edit.echoMode() == QLineEdit.EchoMode.Password

    # Theme switching does not break palette/stylesheet
    apply_app_theme("dark")
    apply_app_theme("light")
    assert pwd_widget.text() == "Secret123!"


@pytest.mark.parametrize(
    "mode",
    [AuthMode.PASSWORD, AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE],
)
def test_create_edit_save_lock_reopen_all_auth_modes(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: AuthMode,
) -> None:
    vault_path = tmp_path / f"vault_{mode.value}.cbk"
    keyfile_path = tmp_path / f"key_{mode.value}.cbkey"
    generate_keyfile(keyfile_path)

    # Disable recovery modal during automated creation
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)

    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createNameEdit.setText("工作库")
    uv.createPathEdit.setText(str(vault_path))
    idx = uv.createAuthCombo.findData(mode.value)
    assert idx >= 0
    uv.createAuthCombo.setCurrentIndex(idx)
    uv.enableRecoveryCheck.setChecked(False)

    if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE):
        uv.createPwdEdit.setText("StrongPass#2026")
        uv.createConfirmEdit.setText("StrongPass#2026")
    if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
        uv.createKfEdit.setText(str(keyfile_path))

    uv._create_vault()
    assert window._session is not None
    assert window.stack.currentWidget() is window.workspaceView
    assert vault_path.is_file()

    # Build multi-level recursive structure + files + all field types
    vault = window._session.vault
    lvl1 = VaultNode.make_group("研发环境")
    lvl2 = VaultNode.make_group("数据库集群")
    lvl2.children.extend(
        [
            VaultNode.make_field("连接地址", "https://db.internal", FieldKind.URL),
            VaultNode.make_field("管理员", "db_admin", FieldKind.TEXT),
            VaultNode.make_field("root密码", "RootSecret!99", FieldKind.SECRET),
            VaultNode.make_field("运维备注", "第一行\n第二行", FieldKind.NOTE),
            VaultNode.make_file("配置.json", "config.json", b'{"port": 5432}'),
            VaultNode.make_file("logo.png", "logo.png", TINY_PNG),
        ]
    )
    lvl1.children.append(lvl2)
    vault.add_child(vault.root.id, lvl1)
    window.workspaceView._mark_dirty()
    window.workspaceView.treePanel.refresh()
    window.workspaceView.detailPanel.show_node(vault.root.id)
    assert window.workspaceView.save_now() is True

    # Lock / exit back to UnlockView
    window._lock_vault()
    assert window._session is None
    assert window.stack.currentWidget() is uv
    assert uv.stack.currentIndex() == 0
    assert uv.openPathEdit.text() == str(vault_path.resolve())
    assert uv.openPwdEdit.text() == ""

    # Wrong credentials must fail cleanly and stay locked
    if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE):
        uv.openPwdEdit.setText("WrongPassword")
    if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
        wrong_kf = tmp_path / "wrong.cbkey"
        generate_keyfile(wrong_kf)
        uv.openKfEdit.setText(str(wrong_kf))
    uv._unlock_vault()
    assert window._session is None
    assert window.stack.currentWidget() is uv

    # Re-enter with correct credentials (specifically covers password + cbkey re-entry!)
    if mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE):
        uv.openPwdEdit.setText("StrongPass#2026")
    if mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
        uv.openKfEdit.setText(str(keyfile_path))

    uv._unlock_vault()
    assert window._session is not None
    assert window.stack.currentWidget() is window.workspaceView
    assert window.workspaceView.detailPanel.current_node_id == window._session.vault.root.id

    # Navigate into level-1 and level-2 after re-entry and confirm children render cleanly
    reopened_lvl1 = next(c for c in window._session.vault.root.children if c.name == "研发环境")
    reopened_lvl2 = reopened_lvl1.children[0]
    window.workspaceView._navigate_to_node(reopened_lvl2.id)
    assert window.workspaceView.detailPanel.current_node_id == reopened_lvl2.id


def test_switching_between_different_vault_files_in_unlock_view(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    uv = window.unlockView

    # Create Vault A (PASSWORD)
    vault_a = tmp_path / "vault_a.cbk"
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createNameEdit.setText("VaultA")
    uv.createPathEdit.setText(str(vault_a))
    uv.createAuthCombo.setCurrentIndex(uv.createAuthCombo.findData(AuthMode.PASSWORD.value))
    uv.createPwdEdit.setText("pass-a")
    uv.createConfirmEdit.setText("pass-a")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()
    window._lock_vault()

    # Create Vault B (PASSWORD_AND_KEYFILE)
    vault_b = tmp_path / "vault_b.cbk"
    kf_b = tmp_path / "b.cbkey"
    generate_keyfile(kf_b)
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createNameEdit.setText("VaultB")
    uv.createPathEdit.setText(str(vault_b))
    uv.createAuthCombo.setCurrentIndex(
        uv.createAuthCombo.findData(AuthMode.PASSWORD_AND_KEYFILE.value)
    )
    uv.createPwdEdit.setText("pass-b")
    uv.createConfirmEdit.setText("pass-b")
    uv.createKfEdit.setText(str(kf_b))
    uv._create_vault()
    window._lock_vault()

    # Inspect Vault A first, then overwrite openPathEdit directly to Vault B without editingFinished
    uv.openPathEdit.setText(str(vault_a))
    uv._inspect_current_path()
    assert uv._header_info is not None
    assert uv._header_info.primary_auth_mode == AuthMode.PASSWORD

    uv.openPathEdit.setText(str(vault_b))
    uv.openPwdEdit.setText("pass-b")
    uv.openKfEdit.setText(str(kf_b))
    uv._unlock_vault()
    assert window._session is not None
    assert window._session.vault.name == "VaultB"


def test_level_navigation_click_icon_title_tree_and_breadcrumbs(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "nav.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("NavPass!1")
    uv.createConfirmEdit.setText("NavPass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    vault = window._session.vault
    grp = VaultNode.make_group("我的站点")
    sub = VaultNode.make_group("GitHub")
    secret_field = VaultNode.make_field("Token", "ghp_secret_123456", FieldKind.SECRET)
    txt_file = VaultNode.make_file("README", "readme.txt", b"hello cipher book")
    img_file = VaultNode.make_file("Avatar", "avatar.png", TINY_PNG)
    sub.children.extend([secret_field, txt_file, img_file])
    grp.children.append(sub)
    vault.add_child(vault.root.id, grp)

    ws = window.workspaceView
    ws.treePanel.refresh()
    ws.detailPanel.show_node(vault.root.id)

    # 1. Click subgroup title ClickableLabel at root -> enters grp
    root_titles = ws.detailPanel._content_widget.findChildren(ClickableLabel)
    grp_label = next(lbl for lbl in root_titles if lbl.text() == "我的站点")
    _left_click(grp_label)
    assert ws.detailPanel.current_node_id == grp.id

    # 2. Click subgroup leading folder ToolButton icon -> enters sub ("GitHub")
    sub_icons = [
        btn
        for btn in ws.detailPanel._content_widget.findChildren(ToolButton)
        if btn.toolTip() == "进入分组"
    ]
    assert len(sub_icons) == 1
    sub_icons[0].click()
    assert ws.detailPanel.current_node_id == sub.id

    # 3. On sub ("GitHub") group card, toggle secret mask button and verify persistent preview
    row_toggles = ws.detailPanel._content_widget.findChildren(ToggleToolButton)
    assert len(row_toggles) == 1
    row_toggles[0].click()
    assert row_toggles[0].isChecked() is True
    assert any(
        lbl.text() == "ghp_secret_123456"
        for lbl in ws.detailPanel._content_widget.findChildren(BodyLabel)
    )

    # 4. Click text file title -> opens file detail with "内容预览" and decoded text
    file_labels = ws.detailPanel._content_widget.findChildren(ClickableLabel)
    readme_lbl = next(lbl for lbl in file_labels if lbl.text() == "README")
    _left_click(readme_lbl)
    assert ws.detailPanel.current_node_id == txt_file.id
    preview_editors = ws.detailPanel._content_widget.findChildren(QPlainTextEdit)
    assert len(preview_editors) == 1
    assert preview_editors[0].toPlainText() == "hello cipher book"
    assert any(
        w.text() == "内容预览"
        for w in ws.detailPanel._content_widget.findChildren(StrongBodyLabel)
    )

    # 5. Navigate via tree selection to image file -> renders in-memory QPixmap
    ws.treePanel.select_node(img_file.id)
    assert ws.detailPanel.current_node_id == img_file.id
    img_box = ws.detailPanel._content_widget.findChild(QLabel, "ImagePreviewBox")
    assert img_box is not None
    assert not img_box.pixmap().isNull()

    # 6. Navigate via tree to secret field detail -> verify persistent ToggleToolButton
    ws.treePanel.select_node(secret_field.id)
    assert ws.detailPanel.current_node_id == secret_field.id
    detail_toggles = ws.detailPanel._content_widget.findChildren(ToggleToolButton)
    assert len(detail_toggles) == 1
    detail_toggles[0].click()
    assert detail_toggles[0].isChecked() is True
    badge = ws.detailPanel._content_widget.findChild(QLabel, "MonospaceBadge")
    assert badge is not None
    assert badge.text() == "ghp_secret_123456"
    detail_toggles[0].click()
    assert detail_toggles[0].isChecked() is False
    assert badge.text() == "••••••••••••"

    # 7. Navigate back up via BreadcrumbBar
    breadcrumb = ws.detailPanel.findChild(BreadcrumbBar)
    assert breadcrumb is not None
    ws.detailPanel._on_breadcrumb_clicked(grp.id)
    assert ws.detailPanel.current_node_id == grp.id


def test_field_edit_and_tree_mutations_and_drag_drop(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "tree_ops.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("TreeOps#1")
    uv.createConfirmEdit.setText("TreeOps#1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    g1 = create_template_group("login", "网站")
    g2 = VaultNode.make_group("归档")
    vault.add_child(vault.root.id, g1)
    vault.add_child(vault.root.id, g2)
    ws.treePanel.refresh()

    # FieldEditDialog validation & secret edit
    dlg = FieldEditDialog(window, title="编辑密码", name="密码", field_kind=FieldKind.SECRET, value="Old!")
    assert dlg.validate() is True
    dlg.secretValueEdit.setText("NewSecret!888")
    assert dlg.field_value() == "NewSecret!888"
    dlg.close()

    # Internal drag-drop reparenting
    ws.treePanel._on_internal_node_dropped(g1.id, g2.id)
    assert vault.find_parent(g1.id).id == g2.id

    # Cycle guard: dragging ancestor g2 into descendant g1 must be rejected cleanly
    ws.treePanel._on_internal_node_dropped(g2.id, g1.id)
    assert vault.find_parent(g1.id).id == g2.id

    # Left tree must REJECT external OS file/folder drops; right detail panel ACCEPTS them into active group
    drop_dir = tmp_path / "drop_folder"
    (drop_dir / "nested").mkdir(parents=True)
    (drop_dir / "nested" / "cert.txt").write_text("CERTDATA", encoding="utf-8")

    ext_mime = QMimeData()
    ext_mime.setUrls([QUrl.fromLocalFile(str(drop_dir))])

    tree_enter = QDragEnterEvent(
        QPoint(10, 10), Qt.DropAction.CopyAction, ext_mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier
    )
    ws.treePanel.tree.dragEnterEvent(tree_enter)
    assert tree_enter.isAccepted() is False

    ws._navigate_to_node(g2.id)
    detail_enter = QDragEnterEvent(
        QPoint(20, 20), Qt.DropAction.CopyAction, ext_mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier
    )
    ws.detailPanel.dragEnterEvent(detail_enter)
    assert detail_enter.isAccepted() is True
    assert ws.detailPanel.externalDropBanner.isHidden() is False
    ws.detailPanel.import_external_paths([str(drop_dir)])
    ws.detailPanel._hide_external_drop_banner()

    imported = next(c for c in g2.children if c.name == "drop_folder")
    assert imported.children[0].children[0].data == b"CERTDATA"
    assert ws.treePanel._find_item(imported.id) is not None

    # Delete node with mocked confirmation (root deletion must remain blocked)
    monkeypatch.setattr(MessageBox, "exec", lambda self: 1)
    ws.treePanel.delete_node(vault.root.id)
    assert vault.root is not None
    ws.treePanel.delete_node(imported.id)
    assert all(c.id != imported.id for c in g2.children)


def test_global_recursive_search_and_secure_clipboard(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "search.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("SearchPass!1")
    uv.createConfirmEdit.setText("SearchPass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    deep = VaultNode.make_group("生产")
    sec = VaultNode.make_field("API密钥", "TopSecretApi999", FieldKind.SECRET, tags=["prod"])
    deep.children.append(sec)
    vault.add_child(vault.root.id, deep)
    ws.treePanel.refresh()

    # Search secret value while searchSecretsCheck is unchecked -> 0 hits
    ws.searchEdit.setText("TopSecretApi999")
    assert ws.searchList.count() == 0

    # Enable searchSecretsCheck -> hits the deep secret node and navigates on click
    ws.searchSecretsCheck.setChecked(True)
    ws._run_search("TopSecretApi999")
    assert ws.searchList.count() == 1
    ws._on_search_result_clicked(ws.searchList.item(0))
    assert ws.detailPanel.current_node_id == sec.id

    # SecureClipboard clears matching secret, preserves user-overwritten clipboard
    cb = SecureClipboard()
    cb.copy_text("TopSecretApi999", is_secret=True, clear_after_seconds=30)
    assert QApplication.clipboard().text() == "TopSecretApi999"
    cb.clear_if_owned()
    assert QApplication.clipboard().text() == ""

    cb.copy_text("FirstSecret", is_secret=True, clear_after_seconds=30)
    QApplication.clipboard().setText("UserCopiedSomethingElse")
    cb.clear_if_owned()
    assert QApplication.clipboard().text() == "UserCopiedSomethingElse"


def test_recovery_unlock_and_security_settings_and_help_dialogs(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_rec: list[str] = []

    def _capture_rec(self) -> int:
        captured_rec.append(self._recovery_key)
        return 1

    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", _capture_rec)

    vault_path = tmp_path / "rec.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createNameEdit.setText("RecoveryVault")
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("OldPass!1")
    uv.createConfirmEdit.setText("OldPass!1")
    uv.enableRecoveryCheck.setChecked(True)
    uv._create_vault()

    assert len(captured_rec) == 1
    rec_key = captured_rec[0]

    # Test SecuritySettingsDialog updates metadata & settings
    sec_dlg = SecuritySettingsDialog(window, window._session, window._settings)
    sec_dlg.vaultNameEdit.setText("UpdatedVault")
    sec_dlg.hintEdit.setText("新提示")
    sec_dlg.autoLockSpin.setValue(5)
    assert sec_dlg.validate() is True
    assert window._session.vault.name == "UpdatedVault"
    assert window._settings.settings.auto_lock_minutes == 5
    sec_dlg.close()

    # Test HelpDialog & PasswordGeneratorDialog instantiate cleanly
    help_dlg = HelpDialog(window)
    help_dlg.close()
    gen_dlg = PasswordGeneratorDialog(window, select_mode=True)
    assert len(gen_dlg.selected_password) >= 8
    gen_dlg.close()

    window._lock_vault()

    # Recover via RecoveryUnlockDialog and reset primary auth to PASSWORD_AND_KEYFILE
    new_kf = tmp_path / "new_primary.cbkey"
    generate_keyfile(new_kf)
    rec_dlg = RecoveryUnlockDialog(window, vault_path)
    rec_dlg.recKeyEdit.setText(rec_key.lower())
    rec_dlg._verify_recovery_key()
    assert rec_dlg.recovered_session is not None
    rec_dlg.authCombo.setCurrentIndex(
        rec_dlg.authCombo.findData(AuthMode.PASSWORD_AND_KEYFILE.value)
    )
    rec_dlg.newPwdEdit.setText("BrandNewPass!9")
    rec_dlg.confirmPwdEdit.setText("BrandNewPass!9")
    rec_dlg.kfPathEdit.setText(str(new_kf))
    assert rec_dlg.validate() is True
    rec_dlg.recovered_session.lock()
    rec_dlg.close()

    # Verify new PASSWORD_AND_KEYFILE works cleanly via UnlockView
    uv.openPathEdit.setText(str(vault_path))
    uv._inspect_current_path()
    assert uv._header_info is not None
    assert uv._header_info.primary_auth_mode == AuthMode.PASSWORD_AND_KEYFILE
    uv.openPwdEdit.setText("BrandNewPass!9")
    uv.openKfEdit.setText(str(new_kf))
    uv._unlock_vault()
    assert window._session is not None
    assert window._session.vault.name == "UpdatedVault"


def test_idle_auto_lock_auto_saves_dirty_changes(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "idle.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("IdlePass!1")
    uv.createConfirmEdit.setText("IdlePass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    session = window._session
    assert session is not None
    dek_ref = session.dek
    session.vault.add_child(
        session.vault.root.id,
        VaultNode.make_field("AutoSavedField", "PersistedValue", FieldKind.TEXT),
    )
    window.workspaceView._mark_dirty()

    # Trigger idle timeout -> must save dirty edits, zero DEK, and lock UI
    window._on_idle_timeout()
    assert window._session is None
    assert window.stack.currentWidget() is uv
    assert all(b == 0 for b in dek_ref)

    reopened = open_vault_file(
        vault_path,
        Credentials(auth_mode=AuthMode.PASSWORD, password="IdlePass!1"),
    )
    assert any(
        n.name == "AutoSavedField" and n.value == "PersistedValue"
        for n in reopened.vault.iter_nodes()
    )
    reopened.lock()


def test_language_switch_zh_en_live_refresh_and_persistence(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "lang.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("LangPass!1")
    uv.createConfirmEdit.setText("LangPass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    txt_file = VaultNode.make_file("Notes", "notes.txt", b"hello english")
    vault.add_child(vault.root.id, txt_file)
    ws.treePanel.refresh()
    ws.detailPanel.show_node(txt_file.id)

    assert ws.treePanel.titleLabel.text() == "层级目录"
    assert ws.saveBtn.text() == "保存"
    assert any(w.text() == "内容预览" for w in ws.detailPanel._content_widget.findChildren(StrongBodyLabel))

    # Switch language to English via SecuritySettingsDialog
    sec_dlg = SecuritySettingsDialog(window, window._session, window._settings)
    en_idx = sec_dlg.langCombo.findData("en")
    assert en_idx >= 0
    sec_dlg.langCombo.setCurrentIndex(en_idx)
    assert sec_dlg.validate() is True
    assert sec_dlg.language_changed is True
    sec_dlg.close()
    window._apply_language_change()

    assert get_language() == "en"
    assert window._settings.settings.language == "en"
    assert SettingsManager(tmp_path / "settings.json").settings.language == "en"

    assert ws.treePanel.titleLabel.text() == "Vault Tree"
    assert ws.saveBtn.text() == "Save"
    assert ws.lockBtn.text() == "Lock"
    assert any(
        w.text() == "Content Preview"
        for w in ws.detailPanel._content_widget.findChildren(StrongBodyLabel)
    )
    assert any(
        w.text().startswith("Updated: ") and len(w.text()) == len("Updated: 2026-12-12 20:30:00")
        for w in ws.detailPanel._content_widget.findChildren(QLabel)
    )

    # HelpDialog and Recovery Card also render in English
    help_en = HelpDialog(window)
    assert help_en.titleLabel.text() == "Cipher Book User Guide"
    help_en.close()
    card_en = render_recovery_card_text("Test", "id-1", "ABCD-EFGH", "2026-06-15T00:30:45Z")
    assert "Emergency Recovery Kit" in card_en

    # Lock and toggle back to Chinese using UnlockView's quick language toggle button
    window._lock_vault()
    assert uv.unlockBtn.text() == "Unlock Vault"
    assert uv.langBtn.text() == "中文"
    uv.langBtn.click()
    assert get_language() == "zh"
    assert uv.unlockBtn.text() == "解锁保险库"
    assert uv.langBtn.text() == "EN"
    assert SettingsManager(tmp_path / "settings.json").settings.language == "zh"


def test_tree_drag_drop_immediate_refresh_arrows_and_font(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "dnd.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("DndPass!1")
    uv.createConfirmEdit.setText("DndPass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    target_grp = VaultNode.make_group("目标目录")
    child_stub = VaultNode.make_field("说明", "ok", FieldKind.TEXT)
    target_grp.children.append(child_stub)
    vault.add_child(vault.root.id, target_grp)
    ws.treePanel.refresh()
    ws.detailPanel.show_node(vault.root.id)

    window.show()
    qapp.processEvents()

    tree = ws.treePanel.tree
    target_item = ws.treePanel._find_item(target_grp.id)
    assert target_item is not None

    # 1. Delegate typography check: 15px & DemiBold for group, Medium for field
    opt_grp = QStyleOptionViewItem()
    tree.itemDelegate().initStyleOption(opt_grp, tree.indexFromItem(target_item))
    assert opt_grp.font.pixelSize() == 15
    assert opt_grp.font.weight() == QFont.Weight.DemiBold

    # 2. Enlarged branch arrow hitbox check (collapse then expand via x = level*indent + 20)
    target_item.setExpanded(False)
    qapp.processEvents()
    assert target_item.isExpanded() is False
    item_rect = tree.visualItemRect(target_item)
    level = tree._item_level(target_item)
    hit_x = level * tree.indentation() + 20  # wider than old 10px limit
    hit_y = item_rect.center().y()
    press = QMouseEvent(
        QMouseEvent.Type.MouseButtonPress,
        QPointF(hit_x, hit_y),
        QPointF(hit_x, hit_y),
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    QApplication.sendEvent(tree.viewport(), press)
    assert target_item.isExpanded() is True

    # 3. External folder drop is blocked on left tree, accepted on right detail panel and refreshes both
    drop_folder = tmp_path / "DraggedFolder"
    (drop_folder / "sub").mkdir(parents=True)
    (drop_folder / "sub" / "hello.txt").write_text("hi", encoding="utf-8")

    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(drop_folder))])
    drop_pos = QPointF(tree.visualItemRect(target_item).center())
    drop_ev = QDropEvent(
        drop_pos,
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    tree.dropEvent(drop_ev)
    qapp.processEvents()
    assert drop_ev.isAccepted() is False
    assert all(c.name != "DraggedFolder" for c in target_grp.children)

    ws._navigate_to_node(target_grp.id)
    detail_drop_ev = QDropEvent(
        QPointF(24, 24),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    ws.detailPanel.dropEvent(detail_drop_ev)
    qapp.processEvents()
    assert detail_drop_ev.isAccepted() is True

    imported = next((c for c in target_grp.children if c.name == "DraggedFolder"), None)
    assert imported is not None
    assert ws.treePanel._find_item(imported.id) is not None
    assert ws.detailPanel.current_node_id == target_grp.id

    # 4. Internal node drag-drop via real QDropEvent updates immediately without disappearing
    movable = VaultNode.make_group("待移动目录")
    vault.add_child(vault.root.id, movable)
    ws.treePanel.refresh(select_node_id=movable.id)
    qapp.processEvents()

    movable_item = ws.treePanel._find_item(movable.id)
    target_item = ws.treePanel._find_item(target_grp.id)
    assert movable_item is not None and target_item is not None
    tree.setCurrentItem(movable_item)
    movable_item.setSelected(True)

    class _FakeInternalDropEvent(QDropEvent):
        def __init__(self, pos, action, mime_data, buttons, mods, src) -> None:
            super().__init__(pos, action, mime_data, buttons, mods)
            self._src = src

        def source(self):
            return self._src

    empty_mime = QMimeData()
    internal_ev = _FakeInternalDropEvent(
        QPointF(tree.visualItemRect(target_item).center()),
        Qt.DropAction.MoveAction,
        empty_mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
        tree,
    )
    tree.dropEvent(internal_ev)
    qapp.processEvents()

    assert vault.find_parent(movable.id).id == target_grp.id
    rebuilt_item = ws.treePanel._find_item(movable.id)
    assert rebuilt_item is not None
    assert rebuilt_item.parent().data(0, Qt.ItemDataRole.UserRole) == target_grp.id
    assert ws.detailPanel.current_node_id == movable.id


def test_back_button_and_mouse_side_button_navigation(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "backnav.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("BackNav!1")
    uv.createConfirmEdit.setText("BackNav!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    l1 = VaultNode.make_group("L1")
    l2 = VaultNode.make_group("L2")
    leaf = VaultNode.make_field("Key", "Val", FieldKind.TEXT)
    l2.children.append(leaf)
    l1.children.append(l2)
    vault.add_child(vault.root.id, l1)
    ws.treePanel.refresh()

    ws._navigate_to_node(leaf.id)
    assert ws.detailPanel.current_node_id == leaf.id
    assert ws.detailPanel.backBtn.isEnabled() is True

    # 1. Click UI back button -> L2
    ws.detailPanel.backBtn.click()
    assert ws.detailPanel.current_node_id == l2.id

    # 2. Mouse side BackButton -> L1
    back_ev = QMouseEvent(
        QMouseEvent.Type.MouseButtonPress,
        QPointF(10, 10),
        QPointF(10, 10),
        Qt.MouseButton.BackButton,
        Qt.MouseButton.BackButton,
        Qt.KeyboardModifier.NoModifier,
    )
    QApplication.sendEvent(ws.detailPanel, back_ev)
    assert ws.detailPanel.current_node_id == l1.id

    # 3. Mouse side BackButton again -> Root, back button becomes disabled
    QApplication.sendEvent(ws.detailPanel, back_ev)
    assert ws.detailPanel.current_node_id == vault.root.id
    assert ws.detailPanel.backBtn.isEnabled() is False


def test_unlock_header_hides_recovery_and_unsupported_recovery_prompt(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault_path = tmp_path / "norec.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createNameEdit.setText("NoRecVault")
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("NoRecPass!1")
    uv.createConfirmEdit.setText("NoRecPass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()
    window._lock_vault()

    # Header summary must NOT disclose recovery status; recovery link remains enabled & clickable
    meta_text = uv.vaultMetaLabel.text()
    assert "NoRecVault" in meta_text
    assert "应急恢复" not in meta_text
    assert "Recovery" not in meta_text
    assert uv.recoveryLinkBtn.isEnabled() is True

    # Clicking recovery link on an unsupported vault shows warning InfoBar and does NOT open dialog
    opened_dialogs: list[object] = []
    monkeypatch.setattr(RecoveryUnlockDialog, "exec", lambda self: opened_dialogs.append(self) or 0)
    warnings: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "cipherbook.ui.unlock_view.InfoBar.warning",
        lambda title, content, **kwargs: warnings.append((title, content)),
    )

    uv._open_recovery_dialog()
    assert opened_dialogs == []
    assert any("未支持恢复码找回" in msg for _, msg in warnings)


def test_tree_outdent_horizontal_drag_preview_and_vertical_reorder(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "outdent_drag.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("DragTest!1")
    uv.createConfirmEdit.setText("DragTest!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    l1 = VaultNode.make_group("AncL1")
    l2 = VaultNode.make_group("AncL2")
    l3 = VaultNode.make_group("AncL3")
    deep_grp = VaultNode.make_group("DeepChild")
    sib_a = VaultNode.make_group("SibA")
    sib_b = VaultNode.make_group("SibB")
    l3.children.append(deep_grp)
    l2.children.append(l3)
    l1.children.extend([l2, sib_a, sib_b])
    vault.add_child(vault.root.id, l1)

    ws.treePanel.refresh()
    ws.treePanel.tree.expandAll()
    window.show()
    qapp.processEvents()

    tree = ws.treePanel.tree
    deep_item = ws.treePanel._find_item(deep_grp.id)
    assert deep_item is not None
    tree.setCurrentItem(deep_item)
    deep_item.setSelected(True)

    class _FakeDragMoveEvent(QDragMoveEvent):
        def __init__(self, pos, actions, mime_data, buttons, mods, src) -> None:
            super().__init__(pos, actions, mime_data, buttons, mods)
            self._src = src

        def source(self):
            return self._src

    class _FakeDropEvent(QDropEvent):
        def __init__(self, pos, action, mime_data, buttons, mods, src) -> None:
            super().__init__(pos, action, mime_data, buttons, mods)
            self._src = src

        def source(self):
            return self._src

    indent = tree.indentation()
    deep_rect = tree.visualItemRect(deep_item)
    mime_move = QMimeData()
    tree_geom_before = tree.geometry()

    # Dragging horizontally left into column 2 while staying on deep_item's Y row previews move to AncL1
    outdent_pt = QPoint(indent * 2 + 4, deep_rect.center().y())
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            outdent_pt,
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert ws.treePanel.dropPreviewBanner.isVisibleTo(ws.treePanel)
    assert "AncL1" in ws.treePanel.dropPreviewBanner.text()
    assert tree._drop_plan is not None
    assert tree._drop_plan.mode == "outdent"
    assert tree._drop_plan.block_rect is not None and tree._drop_plan.block_rect.height() >= 20
    assert tree._drop_plan.dragged_name == "DeepChild"
    outdent_l1_left = tree._drop_plan.block_rect.left()
    tree.viewport().grab()
    # Floating overlay banner must not shift the tree viewport geometry
    assert tree.geometry() == tree_geom_before

    # Dragging further left into column 0 previews moving all the way up to Root
    root_pt = QPoint(6, deep_rect.center().y())
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            root_pt,
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert vault.root.name in ws.treePanel.dropPreviewBanner.text()
    assert tree._drop_plan is not None and tree._drop_plan.block_rect is not None
    assert tree._drop_plan.block_rect.left() <= outdent_l1_left
    tree.viewport().grab()

    # Release at outdent_pt (level 1 -> AncL1): deep_grp reparents immediately into AncL1
    tree.dropEvent(
        _FakeDropEvent(
            QPointF(outdent_pt),
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    qapp.processEvents()

    assert not ws.treePanel.dropPreviewBanner.isVisibleTo(ws.treePanel)
    assert vault.find_parent(deep_grp.id).id == l1.id
    assert ws.treePanel._find_item(deep_grp.id) is not None
    assert ws.detailPanel.current_node_id == deep_grp.id
    assert window._session.dirty is True

    # Vertical sibling reorder: drag SibB to top 25% of SibA
    sib_a_item = ws.treePanel._find_item(sib_a.id)
    sib_b_item = ws.treePanel._find_item(sib_b.id)
    assert sib_a_item is not None and sib_b_item is not None
    tree.setCurrentItem(sib_b_item)
    sib_b_item.setSelected(True)
    sib_a_rect = tree.visualItemRect(sib_a_item)
    top_edge_pt = QPointF(sib_a_rect.center().x(), sib_a_rect.top() + 2)
    tree.dropEvent(
        _FakeDropEvent(
            top_edge_pt,
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    qapp.processEvents()

    l1_names = [c.name for c in l1.children]
    assert l1_names.index("SibB") < l1_names.index("SibA")

    # Adjacent sibling top edge skips no-op reorder and resolves cleanly to "into"
    sib_b_item = ws.treePanel._find_item(sib_b.id)
    sib_a_item = ws.treePanel._find_item(sib_a.id)
    assert sib_b_item is not None and sib_a_item is not None
    tree.setCurrentItem(sib_b_item)
    sib_b_item.setSelected(True)
    sib_a_rect = tree.visualItemRect(sib_a_item)
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            QPoint(sib_a_rect.center().x(), sib_a_rect.top() + 2),
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert tree._drop_plan is not None
    assert tree._drop_plan.mode == "into"
    assert tree._drop_plan.target_parent_id == sib_a.id

    # Hysteresis: "into" stays sticky down to rel_y=0.18; "reorder" stays sticky up to rel_y=0.25
    deep_item = ws.treePanel._find_item(deep_grp.id)
    assert deep_item is not None
    tree.setCurrentItem(deep_item)
    deep_item.setSelected(True)
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            QPoint(sib_a_rect.center().x(), sib_a_rect.center().y()),
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert tree._drop_plan is not None and tree._drop_plan.mode == "into"
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            QPoint(sib_a_rect.center().x(), sib_a_rect.top() + max(1, int(sib_a_rect.height() * 0.18))),
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert tree._drop_plan is not None and tree._drop_plan.mode == "into"

    # Fresh hover at top edge enters "reorder", then moving inward to rel_y=0.25 retains "reorder"
    tree._clear_drop_plan()
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            QPoint(sib_a_rect.center().x(), sib_a_rect.top() + 2),
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert tree._drop_plan is not None and tree._drop_plan.mode == "reorder"
    tree.dragMoveEvent(
        _FakeDragMoveEvent(
            QPoint(sib_a_rect.center().x(), sib_a_rect.top() + max(1, int(sib_a_rect.height() * 0.25))),
            Qt.DropAction.MoveAction,
            mime_move,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            tree,
        )
    )
    assert tree._drop_plan is not None and tree._drop_plan.mode == "reorder"


def test_detail_panel_field_vertical_drag_reorder(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "field_reorder.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("FieldOrd!1")
    uv.createConfirmEdit.setText("FieldOrd!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    grp = VaultNode.make_group("Credentials")
    f1 = VaultNode.make_field("Alpha", "1", FieldKind.TEXT)
    f2 = VaultNode.make_field("Beta", "2", FieldKind.SECRET)
    f3 = VaultNode.make_field("Gamma", "3", FieldKind.URL)
    sub = VaultNode.make_group("Sub")
    grp.children.extend([f1, f2, f3, sub])
    vault.add_child(vault.root.id, grp)

    window.resize(1100, 760)
    window.show()
    ws.treePanel.refresh(select_node_id=grp.id)
    ws._navigate_to_node(grp.id)
    window._session.dirty = False
    ws._sync_dirty_ui()
    qapp.processEvents()

    field_list = ws.detailPanel._field_list_widget
    assert field_list is not None
    assert len(field_list._cards) == 4  # f1, f2, f3, and subgroup sub are all unified draggable cards
    handles = field_list.findChildren(_FieldDragHandle)
    assert len(handles) == 4
    assert "}}" not in field_list.styleSheet()
    assert all("}}" not in h.styleSheet() for h in handles)
    assert all(isinstance(c, _DraggableFieldCard) for c in field_list._cards)

    # Field content label uses larger 16px font, is mouse-selectable, and does NOT initiate card drag
    card0, _card1, _card2, card_sub = field_list._cards
    val_lbl0 = card0.findChildren(BodyLabel)[0]
    assert val_lbl0.font().pixelSize() == 16
    assert bool(val_lbl0.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
    assert val_lbl0.cursor().shape() == Qt.CursorShape.IBeamCursor

    val_p0 = QPointF(val_lbl0.rect().center())
    val_g0 = QPointF(val_lbl0.mapToGlobal(val_p0.toPoint()))
    val_p1 = QPointF(val_p0.x(), val_p0.y() + 36)
    val_g1 = QPointF(val_lbl0.mapToGlobal(val_p1.toPoint()))
    QApplication.sendEvent(
        val_lbl0,
        QMouseEvent(
            QMouseEvent.Type.MouseButtonPress,
            val_p0,
            val_g0,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        ),
    )
    QApplication.sendEvent(
        val_lbl0,
        QMouseEvent(
            QMouseEvent.Type.MouseMove,
            val_p1,
            val_g1,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        ),
    )
    assert field_list._dragging_card is None
    QApplication.sendEvent(
        val_lbl0,
        QMouseEvent(
            QMouseEvent.Type.MouseButtonRelease,
            val_p1,
            val_g1,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.NoModifier,
        ),
    )

    # Subgroup card also has FieldDragZone & FieldActionsZone
    assert card_sub.findChild(QWidget, "FieldDragZone") is not None
    assert card_sub.findChild(QWidget, "FieldActionsZone") is not None

    # Live interactive sliding drag started from empty space in FieldDragZone moves Alpha past Sub
    drag_zone0 = card0.findChild(QWidget, "FieldDragZone")
    assert drag_zone0 is not None
    press_pos = QPointF(drag_zone0.width() - 10, drag_zone0.rect().center().y())
    press_global = QPointF(drag_zone0.mapToGlobal(press_pos.toPoint()))
    QApplication.sendEvent(
        drag_zone0,
        QMouseEvent(
            QMouseEvent.Type.MouseButtonPress,
            press_pos,
            press_global,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        ),
    )
    drag_dy = card_sub.geometry().bottom() - card0.geometry().center().y()
    move_pos = QPointF(press_pos.x(), press_pos.y() + drag_dy)
    move_global = QPointF(drag_zone0.mapToGlobal(move_pos.toPoint()))
    QApplication.sendEvent(
        drag_zone0,
        QMouseEvent(
            QMouseEvent.Type.MouseMove,
            move_pos,
            move_global,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        ),
    )

    # Sibling cards animate live into their shifted slots while still holding mouse button
    assert field_list._dragging_card is card0
    assert field_list._target_index == 3
    assert field_list._placeholder_rect is not None
    assert len(field_list._animations) >= 1

    QApplication.sendEvent(
        drag_zone0,
        QMouseEvent(
            QMouseEvent.Type.MouseButtonRelease,
            move_pos,
            move_global,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.NoModifier,
        ),
    )
    qapp.processEvents()

    assert [c.name for c in grp.children] == ["Beta", "Gamma", "Sub", "Alpha"]
    assert window._session.dirty is True
    # Left tree immediately reflects reordered mixed items
    grp_item = ws.treePanel._find_item(grp.id)
    assert grp_item is not None
    assert [grp_item.child(i).data(0, Qt.ItemDataRole.UserRole) for i in range(4)] == [
        f2.id,
        f3.id,
        sub.id,
        f1.id,
    ]

    # Undo & redo support mixed-item reorder cleanly
    ws.undoBtn.click()
    qapp.processEvents()
    assert [c.name for c in grp.children] == ["Alpha", "Beta", "Gamma", "Sub"]
    ws.redoBtn.click()
    qapp.processEvents()
    assert [c.name for c in grp.children] == ["Beta", "Gamma", "Sub", "Alpha"]

    # Ordinary click on a field title label still navigates to the field detail page
    rebuilt_list = ws.detailPanel._field_list_widget
    assert rebuilt_list is not None
    beta_lbl = rebuilt_list._cards[0].findChildren(ClickableLabel)[0]
    click_pos = QPointF(beta_lbl.rect().center())
    click_global = QPointF(beta_lbl.mapToGlobal(click_pos.toPoint()))
    for ev_type, btn in (
        (QMouseEvent.Type.MouseButtonPress, Qt.MouseButton.LeftButton),
        (QMouseEvent.Type.MouseButtonRelease, Qt.MouseButton.NoButton),
    ):
        QApplication.sendEvent(
            beta_lbl,
            QMouseEvent(
                ev_type,
                click_pos,
                click_global,
                Qt.MouseButton.LeftButton,
                btn,
                Qt.KeyboardModifier.NoModifier,
            ),
        )
    assert ws.detailPanel.current_node_id == f2.id

    # Tree enables O(1) uniform row heights; revisiting unchanged group hits LRU page cache
    assert ws.treePanel.tree.uniformRowHeights() is True
    ws._navigate_to_node(grp.id)
    assert ws.detailPanel._field_list_widget is rebuilt_list

    # Adding a child invalidates cache / updates fingerprint immediately
    f4 = VaultNode.make_field("Delta", "4", FieldKind.TEXT)
    vault.add_child(grp.id, f4)
    ws.detailPanel.show_node(grp.id)
    assert ws.detailPanel._field_list_widget is not rebuilt_list
    assert len(ws.detailPanel._field_list_widget._cards) == 5

    # QStackedWidget keeps cached group pages permanently parented (zero top-level window flash)
    for _fp, page, _fl in ws.detailPanel._group_pages.values():
        assert page.parent() is ws.detailPanel.pageStack
        assert page.isWindow() is False
        assert page.widget() is not None and page.widget().isWindow() is False

    # Fast modal edit dialog uses lightweight _FastDialogBase and opens/closes cleanly
    dlg = FieldEditDialog(window, name="Alpha", field_kind=FieldKind.TEXT, value="1")
    assert isinstance(dlg, _FastDialogBase)
    dlg.show()
    qapp.processEvents()
    dlg.accept()
    qapp.processEvents()

    # Right-side action buttons zone (eye/copy/edit/delete & padding) must NOT trigger card dragging
    active_list = ws.detailPanel._field_list_widget
    assert active_list is not None
    secret_card = active_list._cards[0]  # f2 ("Beta", FieldKind.SECRET)
    drag_zone = secret_card.findChild(QWidget, "FieldDragZone")
    actions_zone = secret_card.findChild(QWidget, "FieldActionsZone")
    assert drag_zone is not None and actions_zone is not None
    assert drag_zone.cursor().shape() == Qt.CursorShape.OpenHandCursor
    assert actions_zone.cursor().shape() == Qt.CursorShape.ArrowCursor

    eye_btn = actions_zone.findChildren(ToggleToolButton)[0]
    for target_w in (actions_zone, eye_btn):
        p0 = QPointF(2, 2)
        g0 = QPointF(target_w.mapToGlobal(p0.toPoint()))
        p1 = QPointF(2, 48)
        g1 = QPointF(target_w.mapToGlobal(p1.toPoint()))
        QApplication.sendEvent(
            target_w,
            QMouseEvent(
                QMouseEvent.Type.MouseButtonPress,
                p0,
                g0,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            ),
        )
        QApplication.sendEvent(
            target_w,
            QMouseEvent(
                QMouseEvent.Type.MouseMove,
                p1,
                g1,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            ),
        )
        assert active_list._dragging_card is None
        QApplication.sendEvent(
            target_w,
            QMouseEvent(
                QMouseEvent.Type.MouseButtonRelease,
                p1,
                g1,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.NoButton,
                Qt.KeyboardModifier.NoModifier,
            ),
        )

    # Deleting a field from the group detail view immediately refreshes without going blank
    monkeypatch.setattr(MessageBox, "exec", lambda self: 1)
    ws.detailPanel._delete_node(f4.id)
    qapp.processEvents()
    assert ws.detailPanel.current_node_id == grp.id
    assert ws.detailPanel.pageStack.currentWidget() is not ws.detailPanel._transientScroll
    assert ws.detailPanel._field_list_widget is not None
    assert len(ws.detailPanel._field_list_widget._cards) == 4
    assert [c.name for c in grp.children] == ["Beta", "Gamma", "Sub", "Alpha"]


def test_field_edit_and_delete_undo_redo_and_lock_scrub(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "undo_redo.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("UndoRedo!1")
    uv.createConfirmEdit.setText("UndoRedo!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    grp = VaultNode.make_group("VaultGrp")
    f1 = VaultNode.make_field("APIKey", "old-secret", FieldKind.SECRET, note="old-note")
    f2 = VaultNode.make_field("Host", "example.com", FieldKind.URL)
    vault.add_child(vault.root.id, grp)
    vault.add_child(grp.id, f1)
    vault.add_child(grp.id, f2)

    ws.treePanel.refresh(select_node_id=grp.id)
    ws._navigate_to_node(grp.id)
    qapp.processEvents()

    assert ws.undoBtn.isEnabled() is False
    assert ws.redoBtn.isEnabled() is False

    # 1. Edit field via mocked FieldEditDialog
    class _FakeEditDlg:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def exec(self) -> int:
            return 1

        def field_name(self) -> str:
            return "APIKey-V2"

        def current_kind(self) -> FieldKind:
            return FieldKind.SECRET

        def field_value(self) -> str:
            return "new-secret"

        def field_tags(self) -> list[str]:
            return ["prod"]

        def field_note(self) -> str:
            return "rotated"

    monkeypatch.setattr("cipherbook.ui.detail_panel.FieldEditDialog", _FakeEditDlg)
    ws.detailPanel._edit_field(f1.id)
    qapp.processEvents()

    assert f1.name == "APIKey-V2"
    assert f1.value == "new-secret"
    assert ws.undoBtn.isEnabled() is True
    assert ws.redoBtn.isEnabled() is False
    assert ws._history.undo_count == 1

    # 2. Delete field f1 via detail panel
    monkeypatch.setattr(MessageBox, "exec", lambda self: 1)
    ws.detailPanel._delete_node(f1.id)
    qapp.processEvents()

    assert [c.id for c in grp.children] == [f2.id]
    assert ws._history.undo_count == 2
    assert len(ws.detailPanel._field_list_widget._cards) == 1

    # 3. Undo delete -> f1 returns cleanly to original position 0 in both detail & tree
    ws.undoBtn.click()
    qapp.processEvents()
    assert [c.id for c in grp.children] == [f1.id, f2.id]
    restored = grp.children[0]
    assert restored.name == "APIKey-V2"
    assert restored.value == "new-secret"
    assert len(ws.detailPanel._field_list_widget._cards) == 2
    assert ws.treePanel._find_item(restored.id) is not None
    assert ws._history.undo_count == 1
    assert ws._history.redo_count == 1
    assert ws.redoBtn.isEnabled() is True

    # 4. Undo edit -> f1 reverts to original name/value/note
    ws.undoBtn.click()
    qapp.processEvents()
    assert restored.name == "APIKey"
    assert restored.value == "old-secret"
    assert restored.note == "old-note"
    assert ws.undoBtn.isEnabled() is False
    assert ws._history.redo_count == 2

    # 5. Redo edit & redo delete
    ws.redoBtn.click()
    qapp.processEvents()
    assert restored.name == "APIKey-V2"
    assert restored.value == "new-secret"

    ws.redoBtn.click()
    qapp.processEvents()
    assert [c.id for c in grp.children] == [f2.id]
    assert ws.redoBtn.isEnabled() is False

    # 6. Locking vault clears and scrubs undo/redo stacks completely
    window._lock_vault()
    qapp.processEvents()
    assert ws._history.undo_count == 0
    assert ws._history.redo_count == 0
    assert ws.undoBtn.isEnabled() is False
    assert ws.redoBtn.isEnabled() is False


def test_attachment_row_replace_file_and_light_secret_badge_visibility(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    apply_app_theme("light")
    window._apply_surface_theme(force=True)

    vault_path = tmp_path / "attach_secret.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("AttachSec!1")
    uv.createConfirmEdit.setText("AttachSec!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    grp = VaultNode.make_group("Assets")
    sec_fld = VaultNode.make_field("MasterToken", "S3cr3t!Value#9", FieldKind.SECRET)
    orig_file = tmp_path / "token_old.txt"
    orig_file.write_bytes(b"aaaa")
    file_node = VaultNode.make_file("CertFile", "token_old.txt", b"aaaa", "text/plain")
    vault.add_child(vault.root.id, grp)
    vault.add_child(grp.id, sec_fld)
    vault.add_child(grp.id, file_node)

    ws.treePanel.refresh(select_node_id=grp.id)
    ws._navigate_to_node(grp.id)
    qapp.processEvents()

    # 1. Attachment row card has Replace File button in right-hand FieldActionsZone
    file_card = next(
        c
        for c in ws.detailPanel._field_list_widget._cards
        if c.property("field_id") == file_node.id
    )
    actions_zone = file_card.findChild(QWidget, "FieldActionsZone")
    assert actions_zone is not None
    replace_btns = [
        b for b in actions_zone.findChildren(ToolButton)
        if b.toolTip() == "替换文件"
    ]
    assert len(replace_btns) == 1

    # Same-byte-length replacement with a new name verifies fingerprint & group-stay refresh
    new_file = tmp_path / "token_new.json"
    new_file.write_bytes(b"bbbb")
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda *args, **kwargs: (str(new_file), "All Files (*)"),
    )
    replace_btns[0].click()
    qapp.processEvents()

    assert file_node.name == "token_new.json"
    assert file_node.filename == "token_new.json"
    assert file_node.data == b"bbbb"
    # Replacing from group view refreshes in place without jumping away
    assert ws.detailPanel.current_node_id == grp.id
    refreshed_card = next(
        c
        for c in ws.detailPanel._field_list_widget._cards
        if c.property("field_id") == file_node.id
    )
    refreshed_texts = [lbl.text() for lbl in refreshed_card.findChildren(QLabel)]
    assert any("token_new.json" in txt for txt in refreshed_texts)
    assert all("application/json" not in txt and "text/plain" not in txt for txt in refreshed_texts)

    # Opening the replaced file detail view shows synced title and hides MIME type
    ws._navigate_to_node(file_node.id)
    qapp.processEvents()
    detail_texts = [lbl.text() for lbl in ws.detailPanel._transientScroll.findChildren(QLabel)]
    assert "token_new.json" in detail_texts
    assert all("application/json" not in txt and "类型：" not in txt and "Type:" not in txt for txt in detail_texts)

    # 2. Light-theme password field detail view shows readable normal black text
    qss = build_surface_qss()
    assert "color: #111827;" in qss
    assert "background-color: #F1F5F9;" in qss

    ws._navigate_to_node(sec_fld.id)
    qapp.processEvents()
    badge = ws.detailPanel.findChild(QLabel, "MonospaceBadge")
    assert badge is not None
    assert badge.testAttribute(Qt.WidgetAttribute.WA_StyledBackground) is True
    assert badge.palette().color(QPalette.ColorRole.WindowText) == QColor("#111827")
    assert badge.text() == "••••••••••••"

    eye_btn = badge.parentWidget().findChild(ToggleToolButton)
    assert eye_btn is not None
    eye_btn.click()
    qapp.processEvents()
    assert badge.text() == "S3cr3t!Value#9"
    assert badge.palette().color(QPalette.ColorRole.WindowText) == QColor("#111827")


def test_inplace_live_drag_reorder_and_fast_theme_switch(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    apply_app_theme("dark")
    window._apply_surface_theme(force=True)

    vault_path = tmp_path / "inplace_theme.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("FastDrag!1")
    uv.createConfirmEdit.setText("FastDrag!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    parent_grp = VaultNode.make_group("Projects")
    vault.add_child(vault.root.id, parent_grp)

    subfolders = [VaultNode.make_group(f"Folder-{i:02d}") for i in range(18)]
    for sf in subfolders:
        vault.add_child(parent_grp.id, sf)
        vault.add_child(sf.id, VaultNode.make_field("Note", f"inside {sf.name}", FieldKind.TEXT))

    # Populate multiple cached group pages before testing live drag and theme switch
    for sf in subfolders[:5]:
        ws.detailPanel.show_node(sf.id)
    ws.treePanel.refresh(select_node_id=parent_grp.id)
    ws._navigate_to_node(parent_grp.id)
    window.show()
    qapp.processEvents()

    fl_before = ws.detailPanel._field_list_widget
    assert fl_before is not None
    cards_before = list(fl_before._cards)
    assert len(cards_before) == 18

    # Move card 0 down to card 4 via live drag
    start_pos = cards_before[0].mapToGlobal(cards_before[0].rect().center())
    drop_pos = cards_before[4].mapToGlobal(cards_before[4].rect().center())
    assert fl_before.begin_live_drag(cards_before[0], start_pos) is True
    fl_before.update_live_drag(drop_pos)
    fl_before.finish_live_drag(cancel=False)
    qapp.processEvents()

    # In-place reorder must preserve the exact widget list & card objects (zero rebuild)
    assert ws.detailPanel._field_list_widget is fl_before
    expected_names = [f"Folder-{i:02d}" for i in range(1, 5)] + ["Folder-00"] + [
        f"Folder-{i:02d}" for i in range(5, 18)
    ]
    assert [c.name for c in parent_grp.children] == expected_names
    assert [card.property("field_id") for card in fl_before._cards] == [
        c.id for c in parent_grp.children
    ]
    assert set(fl_before._cards) == set(cards_before)

    # Left tree panel must also reflect the reordered children in O(1)
    tree_parent = ws.treePanel._find_item(parent_grp.id)
    assert tree_parent is not None
    tree_child_ids = [
        str(tree_parent.child(i).data(0, Qt.ItemDataRole.UserRole) or "")
        for i in range(tree_parent.childCount())
    ]
    assert tree_child_ids == [c.id for c in parent_grp.children]

    # Cached group fingerprint matches mutated model immediately
    cached_fp, _, _ = ws.detailPanel._group_pages[parent_grp.id]
    assert cached_fp == ws.detailPanel._group_fingerprint(parent_grp)

    # Undo/Redo still reverts & reapplies cleanly after in-place drag
    assert ws.undoBtn.isEnabled() is True
    ws.undoBtn.click()
    qapp.processEvents()
    assert [c.name for c in parent_grp.children] == [f"Folder-{i:02d}" for i in range(18)]

    ws.redoBtn.click()
    qapp.processEvents()
    assert [c.name for c in parent_grp.children] == expected_names

    # Toggle theme back and forth: stale offscreen pages cleared, active node preserved
    assert isDarkTheme() is True
    window._toggle_theme()
    qapp.processEvents()
    assert isDarkTheme() is False
    assert window._applied_theme_dark is False
    assert ws.detailPanel.current_node_id == parent_grp.id
    assert list(ws.detailPanel._group_pages.keys()) == [parent_grp.id]

    window._toggle_theme()
    qapp.processEvents()
    assert isDarkTheme() is True
    assert window._applied_theme_dark is True
    assert ws.detailPanel.current_node_id == parent_grp.id
    assert list(ws.detailPanel._group_pages.keys()) == [parent_grp.id]


def test_file_drag_out_save_as_overwrite_and_forbidden_targets(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "drag_out.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("DragOut!1")
    uv.createConfirmEdit.setText("DragOut!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    grp = VaultNode.make_group("Docs")
    file_node = VaultNode.make_file("DisplayName", "backup.txt", b"NEW_CIPHER_PAYLOAD")
    vault.add_child(vault.root.id, grp)
    vault.add_child(grp.id, file_node)

    ws.treePanel.refresh(select_node_id=grp.id)
    ws._navigate_to_node(grp.id)
    window.show()
    qapp.processEvents()

    out_dir = tmp_path / "DesktopDir"
    out_dir.mkdir()
    outside_pt = window.frameGeometry().bottomRight() + QPoint(120, 120)

    class _StubResolver:
        def __init__(self, res: DropTargetResult) -> None:
            self.res = res

        def resolve_at_cursor(self, *, fresh: bool = False) -> DropTargetResult:
            return self.res

    # 1. Valid Explorer/Desktop folder -> default filename written directly without prompt
    ws.detailPanel._drop_target_resolver = _StubResolver(DropTargetResult("directory", path=out_dir))
    ws.detailPanel.begin_file_drag_out(file_node.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is True
    target_path = out_dir / "backup.txt"
    assert target_path.read_bytes() == b"NEW_CIPHER_PAYLOAD"

    # 2. Collision prompt: Cancel keeps existing file untouched, Yes overwrites it
    target_path.write_bytes(b"EXISTING_DISK_DATA")
    monkeypatch.setattr(MessageBox, "exec", lambda self: 0)
    ws.detailPanel.begin_file_drag_out(file_node.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is False
    assert target_path.read_bytes() == b"EXISTING_DISK_DATA"

    monkeypatch.setattr(MessageBox, "exec", lambda self: 1)
    ws.detailPanel.begin_file_drag_out(file_node.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is True
    assert target_path.read_bytes() == b"NEW_CIPHER_PAYLOAD"

    # 3. Directory collision is safely blocked without error
    dir_collision_dir = tmp_path / "DirCollision"
    (dir_collision_dir / "backup.txt").mkdir(parents=True)
    ws.detailPanel._drop_target_resolver = _StubResolver(
        DropTargetResult("directory", path=dir_collision_dir)
    )
    ws.detailPanel.begin_file_drag_out(file_node.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is False
    assert (dir_collision_dir / "backup.txt").is_dir()

    # 4. Forbidden targets (Recycle Bin, files, other apps) write nothing
    forbidden_dir = tmp_path / "ShouldStayEmpty"
    forbidden_dir.mkdir()
    ws.detailPanel._drop_target_resolver = _StubResolver(
        DropTargetResult("forbidden", reason="recycle_bin_or_app")
    )
    ws.detailPanel.begin_file_drag_out(file_node.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is False
    assert list(forbidden_dir.iterdir()) == []


def test_folder_drag_out_merge_overwrite_all_and_drag_snap_restoration(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "folder_drag_snap.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("FolderDrag!1")
    uv.createConfirmEdit.setText("FolderDrag!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    vault = window._session.vault
    export_grp = VaultNode.make_group("ExportRoot")
    sub_grp = VaultNode.make_group("Nested")
    f_a = VaultNode.make_file("FileA", "a.txt", b"NEW_A")
    f_b = VaultNode.make_file("FileB", "b.txt", b"NEW_B")
    f_c = VaultNode.make_file("FileC", "c.txt", b"NEW_C")
    extra_flds = [VaultNode.make_field(f"Item-{i}", f"v{i}", FieldKind.TEXT) for i in range(4)]

    sub_grp.children.append(f_c)
    export_grp.children.extend([f_a, f_b, sub_grp])
    vault.add_child(vault.root.id, export_grp)
    for fld in extra_flds:
        vault.add_child(vault.root.id, fld)

    ws.treePanel.refresh(select_node_id=vault.root.id)
    ws.detailPanel.invalidate_cache()
    ws.detailPanel.show_node(vault.root.id)
    window.show()
    qapp.processEvents()

    fl = ws.detailPanel._field_list_widget
    assert fl is not None
    assert len(fl._cards) == 5

    # 1. Verify subgroup card is drag-out exportable
    grp_card = next(c for c in fl._cards if c.property("field_id") == export_grp.id)
    assert isinstance(grp_card, _DraggableFieldCard)
    assert grp_card._exportable_node_id == export_grp.id

    # 2. Verify live-drag layout snap restoration for cancel, same-slot drop, and cross-slot drop
    def _assert_contiguous_formatted_geometry(field_list) -> None:
        margins = field_list._list_layout.contentsMargins()
        spacing = field_list._list_layout.spacing()
        expected_y = margins.top()
        for c in field_list._cards:
            assert c.x() == margins.left()
            assert c.y() == expected_y
            expected_y += c.height() + spacing

    _assert_contiguous_formatted_geometry(fl)

    # Displace card 0 slightly without crossing slot 1, then release -> must snap back immediately
    orig_top_y = fl._cards[0].y()
    start_pt = fl._cards[0].mapToGlobal(fl._cards[0].rect().center())
    fl.begin_live_drag(fl._cards[0], start_pt)
    fl.update_live_drag(start_pt + QPoint(0, 8))
    assert fl._target_index == 0
    fl.finish_live_drag(cancel=False)
    qapp.processEvents()
    assert fl._cards[0].y() == orig_top_y
    _assert_contiguous_formatted_geometry(fl)

    # Displace card 0 and cancel mid-drag -> must snap cleanly back
    fl.begin_live_drag(fl._cards[0], start_pt)
    fl.update_live_drag(fl._cards[2].mapToGlobal(fl._cards[2].rect().center()))
    fl.finish_live_drag(cancel=True)
    qapp.processEvents()
    _assert_contiguous_formatted_geometry(fl)

    # Drag card 0 to slot 2 and commit -> must snap all cards cleanly to formatted positions
    fl.begin_live_drag(fl._cards[0], start_pt)
    fl.update_live_drag(fl._cards[2].mapToGlobal(fl._cards[2].rect().center()))
    fl.finish_live_drag(cancel=False)
    qapp.processEvents()
    _assert_contiguous_formatted_geometry(fl)

    # 3. Folder drag-out onto a fresh directory creates folder hierarchy recursively
    dest_root = tmp_path / "DesktopFolder"
    dest_root.mkdir()
    outside_pt = window.frameGeometry().bottomRight() + QPoint(140, 140)

    class _StubResolver:
        def __init__(self, res: DropTargetResult) -> None:
            self.res = res

        def resolve_at_cursor(self, *, fresh: bool = False) -> DropTargetResult:
            return self.res

    ws.detailPanel._drop_target_resolver = _StubResolver(DropTargetResult("directory", path=dest_root))
    ws.detailPanel.begin_file_drag_out(export_grp.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is True

    exported_dir = dest_root / "ExportRoot"
    assert (exported_dir / "a.txt").read_bytes() == b"NEW_A"
    assert (exported_dir / "b.txt").read_bytes() == b"NEW_B"
    assert (exported_dir / "Nested" / "c.txt").read_bytes() == b"NEW_C"

    # 4. Merge into existing folder with conflicting files & 'Overwrite All' checkbox
    (exported_dir / "keep_me.txt").write_bytes(b"KEEP_EXISTING")
    (exported_dir / "a.txt").write_bytes(b"OLD_A")
    (exported_dir / "b.txt").write_bytes(b"OLD_B")
    (exported_dir / "Nested" / "c.txt").write_bytes(b"OLD_C")

    prompt_calls = 0

    def _fake_msgbox_exec(mb_self) -> int:
        nonlocal prompt_calls
        prompt_calls += 1
        assert hasattr(mb_self, "overwriteAllCheckBox")
        if prompt_calls == 1:
            # First conflict (a.txt): skip
            return 0
        # Second conflict (b.txt): check 'Overwrite All' and confirm -> c.txt auto-overwrites without prompting
        mb_self.overwriteAllCheckBox.setChecked(True)
        return 1

    monkeypatch.setattr(MessageBox, "exec", _fake_msgbox_exec)
    ws.detailPanel.begin_file_drag_out(export_grp.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is True

    assert prompt_calls == 2
    assert (exported_dir / "keep_me.txt").read_bytes() == b"KEEP_EXISTING"
    assert (exported_dir / "a.txt").read_bytes() == b"OLD_A"
    assert (exported_dir / "b.txt").read_bytes() == b"NEW_B"
    assert (exported_dir / "Nested" / "c.txt").read_bytes() == b"NEW_C"

    # 5. Same-named regular file blocks folder merge safely
    file_block_dir = tmp_path / "BlockedByFile"
    file_block_dir.mkdir()
    (file_block_dir / "ExportRoot").write_bytes(b"NOT_A_DIR")
    ws.detailPanel._drop_target_resolver = _StubResolver(
        DropTargetResult("directory", path=file_block_dir)
    )
    ws.detailPanel.begin_file_drag_out(export_grp.id, outside_pt)
    assert ws.detailPanel.finish_file_drag_out(outside_pt) is False
    assert (file_block_dir / "ExportRoot").read_bytes() == b"NOT_A_DIR"


def test_workspace_splitter_wide_handle_and_sidebar_toggle(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "splitter_toggle.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("SplitTest!1")
    uv.createConfirmEdit.setText("SplitTest!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    ws = window.workspaceView
    window.show()
    qapp.processEvents()

    # 1. Handle grab width is widened and centered toggle button is visible
    assert ws.splitter.handleWidth() >= 14
    btn = ws.sidebarToggleBtn
    assert btn is not None
    assert btn.isVisible() is True
    assert btn.text() == "‹"
    assert btn.toolTip() == "收起左侧目录"
    initial_width = ws.splitter.sizes()[0]
    assert initial_width >= 200

    # 2. One-click collapse hides sidebar while keeping toggle button visible & flipped
    btn.click()
    qapp.processEvents()
    assert ws.splitter.sizes()[0] == 0
    assert btn.isVisible() is True
    assert btn.text() == "›"
    assert btn.toolTip() == "展开左侧目录"

    # 3. Clicking again restores previous sidebar width
    btn.click()
    qapp.processEvents()
    restored_width = ws.splitter.sizes()[0]
    assert restored_width >= 180
    assert btn.text() == "‹"

    # 4. Manual drag to left edge (0 width) automatically flips button so user can recover it
    total = sum(ws.splitter.sizes())
    ws.splitter.setSizes([0, total])
    ws._on_splitter_moved(0, 1)
    qapp.processEvents()
    assert btn.text() == "›"

    # English language switch updates toggle tooltip cleanly
    set_language("en")
    ws.retranslate_ui()
    assert btn.toolTip() == "Expand Sidebar"

    btn.click()
    qapp.processEvents()
    assert ws.splitter.sizes()[0] >= 180
    assert btn.toolTip() == "Collapse Sidebar"


def test_split_help_dialogs_unlock_and_workspace_modes(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    jargon_terms = ("Argon2id", "Zstd", "HMAC-SHA256", "MessagePack", "AEAD")

    for lang in ("zh", "en"):
        set_language(lang)
        unlock_dlg = HelpDialog(window, mode="unlock")
        ws_dlg = HelpDialog(window, mode="workspace")

        assert unlock_dlg.titleLabel.text() != ws_dlg.titleLabel.text()
        assert len(unlock_dlg.section_texts) == 4
        assert len(ws_dlg.section_texts) == 4
        assert len(unlock_dlg.section_cards) == 4
        assert len(ws_dlg.section_cards) == 4
        # Individual micro-bullet cards with generous spacing & enlarged width
        assert len(unlock_dlg.item_cards) >= 18
        assert len(ws_dlg.item_cards) >= 24
        assert unlock_dlg.widget.minimumWidth() >= 700
        assert ws_dlg.widget.minimumWidth() >= 700

        # No QGraphicsEffect on inner cards (prevents nested painter warnings & layout distortion)
        for sec in (*unlock_dlg.section_cards, *ws_dlg.section_cards):
            assert sec.graphicsEffect() is None
        for card in (*unlock_dlg.item_cards, *ws_dlg.item_cards):
            assert card.graphicsEffect() is None
            flags = card.textLabel.textInteractionFlags()
            assert bool(flags & Qt.TextInteractionFlag.TextSelectableByMouse)

        # Outer-to-inner exclusive hover:
        # hovering outer section highlights outer card; moving inward onto item turns outer calm
        outer_sec = ws_dlg.section_cards[0]
        inner_card = outer_sec.item_cards[0]
        assert outer_sec._highlighted is False
        assert inner_card._hovered is False

        outer_sec.enterEvent(QEnterEvent(QPointF(8, 8), QPointF(8, 8), QPointF(8, 8)))
        qapp.processEvents()
        assert outer_sec._highlighted is True
        assert inner_card._hovered is False

        inner_card.enterEvent(QEnterEvent(QPointF(10, 10), QPointF(10, 10), QPointF(10, 10)))
        qapp.processEvents()
        assert inner_card._hovered is True
        assert outer_sec._highlighted is False

        inner_card.leaveEvent(QEvent(QEvent.Type.Leave))
        qapp.processEvents()
        assert inner_card._hovered is False
        assert outer_sec._highlighted is True

        outer_sec.leaveEvent(QEvent(QEvent.Type.Leave))
        qapp.processEvents()
        assert outer_sec._highlighted is False

        unlock_body = "\n".join(f"{h}\n{d}" for h, d in unlock_dlg.section_texts)
        ws_body = "\n".join(f"{h}\n{d}" for h, d in ws_dlg.section_texts)

        for term in jargon_terms:
            assert term not in unlock_body
            assert term not in ws_body

        # Unlock guide explains all 3 credential modes & recovery
        assert ".cbkey" in unlock_body
        assert ".cbk" in unlock_body
        # Workspace guide covers drag-in/out, sidebar toggle, undo/redo, shortcuts
        assert "Ctrl+Z" in ws_body
        assert "Ctrl+S" in ws_body

        unlock_dlg.close()
        ws_dlg.close()

    # Verify enlarged widths on settings and editor dialogs too
    vault_path = tmp_path / "dlg_sizes.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("SizeTest!1")
    uv.createConfirmEdit.setText("SizeTest!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    sec_dlg = SecuritySettingsDialog(window, window._session, window._settings)
    edit_dlg = FieldEditDialog(window)
    pgen_dlg = PasswordGeneratorDialog(window)
    assert sec_dlg.widget.minimumWidth() >= 680
    assert edit_dlg.widget.minimumWidth() >= 580
    assert pgen_dlg.widget.minimumWidth() >= 540
    sec_dlg.close()
    edit_dlg.close()
    pgen_dlg.close()

    opened_modes: list[str] = []

    def _spy_exec(self) -> int:
        opened_modes.append(self.mode)
        return 1

    monkeypatch.setattr(HelpDialog, "exec", _spy_exec)
    window.unlockView._open_help()
    window.workspaceView._open_help()
    assert opened_modes == ["unlock", "workspace"]


def test_clipboard_paste_once_exclusion_5min_default_and_ctrl_c_interception(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Default secret clipboard timeout is 5 minutes (300s)
    assert AppSettings().clipboard_clear_seconds == 300
    assert window._settings.settings.clipboard_clear_seconds == 300

    # Copy sets plaintext and all 3 Windows history/cloud exclusion markers
    cb = window._clipboard
    cb.copy_text("VaultSecret!77", is_secret=True, clear_after_seconds=300)
    mime = qapp.clipboard().mimeData()
    assert mime is not None
    assert qapp.clipboard().text() == "VaultSecret!77"
    for fmt in WINDOWS_CLIPBOARD_EXCLUSION_FORMATS:
        assert mime.hasFormat(fmt)
        assert bytes(mime.data(fmt)) == b"\x00\x00\x00\x00"

    # Paste consumption immediately schedules clearing clipboard
    cb.notify_paste_consumed(delay_ms=15)
    qapp.processEvents()
    import time as _time

    deadline = _time.monotonic() + 0.5
    while qapp.clipboard().text() and _time.monotonic() < deadline:
        qapp.processEvents()
        _time.sleep(0.01)
    assert qapp.clipboard().text() == ""

    # Unlock vault with a SECRET field and verify manual Ctrl+C on secret widget goes through SecureClipboard
    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)
    vault_path = tmp_path / "clip_ctrl_c.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("ClipPass!1")
    uv.createConfirmEdit.setText("ClipPass!1")
    uv.enableRecoveryCheck.setChecked(False)
    uv._create_vault()

    session = window._session
    assert session is not None
    sec_field = VaultNode.make_field("APIKey", "ManualCopySecret#88", FieldKind.SECRET)
    plain_field = VaultNode.make_field("Note", "PlainPublicValue", FieldKind.TEXT)
    session.vault.add_child(session.vault.root.id, sec_field)
    session.vault.add_child(session.vault.root.id, plain_field)
    window.workspaceView.detailPanel.invalidate_cache()
    window.workspaceView.detailPanel.show_node(session.vault.root.id)

    # Reveal secret row label, select plaintext, and trigger Ctrl+C
    secret_lbl = next(
        lbl
        for lbl in window.workspaceView.detailPanel.findChildren(QLabel)
        if bool(lbl.property("cipherbook_secret_copy"))
    )
    toggles = window.workspaceView.detailPanel.findChildren(ToggleToolButton)
    assert toggles
    toggles[0].setChecked(True)
    qapp.processEvents()
    assert secret_lbl.text() == "ManualCopySecret#88"

    secret_lbl.setSelection(0, len("ManualCopySecret#88"))
    ctrl_c = QKeyEvent(
        QEvent.Type.KeyPress,
        Qt.Key.Key_C,
        Qt.KeyboardModifier.ControlModifier,
    )
    assert cb.eventFilter(secret_lbl, ctrl_c) is True
    assert qapp.clipboard().text() == "ManualCopySecret#88"
    mime2 = qapp.clipboard().mimeData()
    assert mime2 is not None
    for fmt in WINDOWS_CLIPBOARD_EXCLUSION_FORMATS:
        assert mime2.hasFormat(fmt)

    # PasswordGeneratorDialog & RecoveryKeyDisplayDialog badges are also tagged
    pgen = PasswordGeneratorDialog(window)
    assert bool(pgen.outputLabel.property("cipherbook_secret_copy")) is True
    pgen.close()

    rec_disp = RecoveryKeyDisplayDialog(
        window,
        vault_name="V",
        vault_id="id",
        recovery_key="AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH",
        created_at="2026-12-15 12:00:00",
    )
    assert bool(rec_disp.keyBadge.property("cipherbook_secret_copy")) is True
    rec_disp.close()


def test_credential_warning_banners_field_export_name_and_redesigned_security_dialog(
    window: MainWindow,
    qapp: QApplication,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_rec: list[str] = []

    def _capture_rec(self) -> int:
        captured_rec.append(self._recovery_key)
        return 1

    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", _capture_rec)

    # 1. Red credential warning banner on UnlockView (both tabs) & HelpDialog (both modes)
    set_language("zh")
    window.unlockView.retranslate_ui()
    assert "无法复原" in window.unlockView.credentialWarningLabel.text()
    help_u = HelpDialog(window, mode="unlock")
    help_w = HelpDialog(window, mode="workspace")
    assert "无法复原" in help_u.credentialWarningLabel.text()
    assert "无法复原" in help_w.credentialWarningLabel.text()
    help_u.close()
    help_w.close()

    # 2. Create password + recovery vault
    vault_path = tmp_path / "sec_redesign.cbk"
    uv = window.unlockView
    uv.pivot.setCurrentItem("create")
    uv.stack.setCurrentIndex(1)
    uv.createPathEdit.setText(str(vault_path))
    uv.createPwdEdit.setText("InitPass!123")
    uv.createConfirmEdit.setText("InitPass!123")
    uv.enableRecoveryCheck.setChecked(True)
    uv._create_vault()
    assert len(captured_rec) == 1
    rec_1 = captured_rec[0]

    session = window._session
    assert session is not None

    # Verify group text export uses cipherBook_field_out.txt
    grp = VaultNode.make_group("ExportFolder")
    grp.children.append(VaultNode.make_field("User", "alice", FieldKind.TEXT))
    session.vault.add_child(session.vault.root.id, grp)
    out_root = tmp_path / "drag_out"
    out_root.mkdir()
    assert window.workspaceView.detailPanel.export_group_to_directory(grp, out_root) is True
    assert (out_root / "ExportFolder" / "cipherBook_field_out.txt").is_file()

    # 3. Inspect SecuritySettingsDialog redesigned Credentials, Recovery, and Client tabs
    sec_dlg = SecuritySettingsDialog(window, session, window._settings)

    # Client tab hides clipboard clear SpinBox while preserving value
    assert sec_dlg.clipClearSpin.isHidden() is True
    assert sec_dlg.clipClearSpin.value() == 300

    # Recovery tab uses plain user-friendly text & renamed rotate button
    assert "DEK" not in sec_dlg.recStatusLabel.text()
    assert sec_dlg.rotateRecBtn.text() == "轮换恢复码并使旧码作废"

    # Primary credentials tab: PASSWORD mode -> "更新主密码" & "添加密钥文件", Delete blocked on last factor
    assert sec_dlg.pwdActionCheck.text() == "更新主密码"
    assert sec_dlg.kfActionCheck.text() == "添加密钥文件"
    assert sec_dlg.deletePwdBtn.isEnabled() is False
    assert sec_dlg.deleteKfBtn.isEnabled() is False

    # Add Keyfile while keeping Password + live old password check
    kf_path = tmp_path / "added.cbkey"
    generate_keyfile(kf_path)
    sec_dlg.kfActionCheck.setChecked(True)
    assert sec_dlg.oldPwdSection.isHidden() is False
    sec_dlg.oldPwdEdit.setText("wrong")
    assert "不正确" in sec_dlg.oldPwdStatusLabel.text()
    sec_dlg.oldPwdEdit.setText("InitPass!123")
    assert "正确" in sec_dlg.oldPwdStatusLabel.text()
    sec_dlg.kfPathEdit.setText(str(kf_path))
    sec_dlg._apply_primary_credentials()

    assert session.primary_slot is not None
    assert session.primary_slot.auth_mode == AuthMode.PASSWORD_AND_KEYFILE
    # Both rows now automatically display "更新..." and allow deleting one factor
    assert sec_dlg.pwdActionCheck.text() == "更新主密码"
    assert sec_dlg.kfActionCheck.text() == "更新密钥文件"
    assert sec_dlg.deletePwdBtn.isEnabled() is True
    assert sec_dlg.deleteKfBtn.isEnabled() is True

    # Staged Delete Password updates UI immediately ("添加主密码") WITHOUT modifying vault until Apply
    sec_dlg._toggle_delete_pwd()
    assert sec_dlg._staged_delete_pwd is True
    assert sec_dlg.pwdActionCheck.text() == "添加主密码"
    assert sec_dlg.deleteKfBtn.isEnabled() is False  # Cannot delete the last remaining credential
    assert session.primary_slot.auth_mode == AuthMode.PASSWORD_AND_KEYFILE

    # Provide verified old password + check "更新秘密因子" (DEK rotation) and Apply
    sec_dlg.oldPwdEdit.setText("InitPass!123")
    sec_dlg.rotateSecretCheck.setChecked(True)
    sec_dlg._apply_primary_credentials()

    # After applying: Vault switched to KEYFILE only, DEK rotated, AND new recovery key issued
    assert session.primary_slot.auth_mode == AuthMode.KEYFILE
    assert len(captured_rec) == 2
    rec_2 = captured_rec[1]
    assert rec_2 != rec_1
    assert sec_dlg.pwdActionCheck.text() == "添加主密码"
    assert sec_dlg.kfActionCheck.text() == "更新密钥文件"
    assert sec_dlg.deleteKfBtn.isEnabled() is False
    sec_dlg.close()

    # Old password+keyfile & old recovery key fail; keyfile-only & new recovery key work
    window._lock_vault()
    s_new = open_vault_file(vault_path, Credentials(auth_mode=AuthMode.KEYFILE, keyfile_path=kf_path))
    s_new.lock()
    from cipherbook.core.container import open_vault_with_recovery
    from cipherbook.core.exceptions import AuthenticationError

    with pytest.raises(AuthenticationError):
        open_vault_with_recovery(vault_path, rec_1)
    s_rec = open_vault_with_recovery(vault_path, rec_2)
    s_rec.lock()


def test_legacy_short_clipboard_timeout_migrated_to_5min(tmp_path: Path) -> None:
    import json

    cfg = tmp_path / "legacy_settings.json"
    cfg.write_text(
        json.dumps(
            {
                "theme": "light",
                "language": "zh",
                "auto_lock_minutes": 30,
                "clipboard_clear_seconds": 15,
                "backup_on_save": True,
            }
        ),
        encoding="utf-8",
    )
    mgr = SettingsManager(cfg)
    assert mgr.settings.clipboard_clear_seconds == 300
    assert mgr.settings.auto_lock_minutes == 30
    persisted = json.loads(cfg.read_text(encoding="utf-8"))
    assert persisted["clipboard_clear_seconds"] == 300
    assert persisted["settings_version"] == 2


def test_unlock_and_recovery_error_messages_are_localized(
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from qfluentwidgets import InfoBar
    from cipherbook.core.container import create_vault_file
    from cipherbook.core.i18n import format_vault_error
    from cipherbook.core.exceptions import AuthenticationError, InvalidVaultFormatError, VaultCorruptedError

    monkeypatch.setattr(RecoveryKeyDisplayDialog, "exec", lambda self: 1)

    vault_path = tmp_path / "err_loc.cbk"
    kf_path = tmp_path / "good.cbkey"
    bad_kf_path = tmp_path / "bad.cbkey"
    generate_keyfile(kf_path)
    generate_keyfile(bad_kf_path)
    s, _ = create_vault_file(
        vault_path,
        "ErrLocVault",
        Credentials(
            auth_mode=AuthMode.PASSWORD_AND_KEYFILE,
            password="CorrectPassword!1",
            keyfile_path=kf_path,
        ),
        enable_recovery=True,
        kdf_params=KdfParams(time_cost=1, memory_cost=8192, parallelism=1),
    )
    s.lock()

    captured_errors: list[tuple[str, str]] = []
    monkeypatch.setattr(
        InfoBar,
        "error",
        classmethod(lambda cls, title, content, **kwargs: captured_errors.append((str(title), str(content)))),
    )

    set_language("zh")
    assert "主密码或密钥文件不正确" in format_vault_error(AuthenticationError("Incorrect credentials or recovery key."))
    assert "应急恢复码不正确" in format_vault_error(
        AuthenticationError("Incorrect credentials or recovery key."), is_recovery=True
    )
    assert "损坏或被篡改" in format_vault_error(VaultCorruptedError("Vault payload authentication failed"))
    assert "无效的 Cipher Book" in format_vault_error(InvalidVaultFormatError("Invalid file signature"))

    # UI wrong password + wrong keyfile displays Chinese error, not raw English
    uv = window.unlockView
    uv.openPathEdit.setText(str(vault_path))
    uv._inspect_current_path()
    uv.openPwdEdit.setText("WrongPassword!")
    uv.openKfEdit.setText(str(bad_kf_path))
    uv._unlock_vault()
    assert captured_errors
    title, body = captured_errors[-1]
    assert title == "解锁失败"
    assert "主密码或密钥文件不正确" in body
    assert "Incorrect credentials" not in body

    # UI wrong recovery key displays Chinese error
    rec_dlg = RecoveryUnlockDialog(window, vault_path)
    rec_dlg.recKeyEdit.setText("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH")
    rec_dlg._verify_recovery_key()
    title_r, body_r = captured_errors[-1]
    assert title_r == "验证失败"
    assert "应急恢复码不正确" in body_r
    assert "Incorrect credentials" not in body_r
    rec_dlg.close()

    # English mode still yields clear English messages
    set_language("en")
    assert "Incorrect master password or keyfile" in format_vault_error(AuthenticationError("raw"))
    set_language("zh")
