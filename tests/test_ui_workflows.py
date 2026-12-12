"""Comprehensive end-to-end UI and user workflow tests (headless offscreen Qt)."""

from __future__ import annotations

import base64
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPlainTextEdit
from qfluentwidgets import (
    BodyLabel,
    BreadcrumbBar,
    MessageBox,
    StrongBodyLabel,
    ToggleToolButton,
    ToolButton,
)

from cipherbook.core.container import open_vault_file, render_recovery_card_text
from cipherbook.core.crypto import AuthMode, Credentials, KdfParams, generate_keyfile
from cipherbook.core.i18n import get_language, set_language
from cipherbook.core.models import FieldKind, NodeType, VaultNode, create_template_group
from cipherbook.services.clipboard import SecureClipboard
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.dialogs.help_dialog import HelpDialog
from cipherbook.ui.dialogs.node_dialogs import FieldEditDialog
from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
from cipherbook.ui.dialogs.recovery_dialog import RecoveryKeyDisplayDialog, RecoveryUnlockDialog
from cipherbook.ui.dialogs.security_dialog import SecuritySettingsDialog
from cipherbook.ui.main_window import MainWindow
from cipherbook.ui.theme import apply_app_theme, configure_app_font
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

    # External OS folder drop
    drop_dir = tmp_path / "drop_folder"
    (drop_dir / "nested").mkdir(parents=True)
    (drop_dir / "nested" / "cert.txt").write_text("CERTDATA", encoding="utf-8")
    ws.treePanel._on_external_paths_dropped(g2.id, [str(drop_dir)])
    imported = next(c for c in g2.children if c.name == "drop_folder")
    assert imported.children[0].children[0].data == b"CERTDATA"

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
