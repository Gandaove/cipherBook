"""Live Windows GUI interactivity tests (verifies real HWND modality, hit-testing, and mouse clicks)."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-specific HWND modality check")
def test_live_win32_dialogs_remain_clickable_and_non_blocking(tmp_path: Path) -> None:
    """Spawn a real Windows Qt session (NOT offscreen) to catch native HWND/modality freezes."""
    script = textwrap.dedent(
        """
        import ctypes
        import sys
        from pathlib import Path

        from PySide6.QtCore import QPoint, Qt, QTimer
        from PySide6.QtTest import QTest
        from PySide6.QtWidgets import QApplication

        from cipherbook.core.crypto import KdfParams
        from cipherbook.services.settings import SettingsManager
        from cipherbook.ui.dialogs.help_dialog import HelpDialog
        from cipherbook.ui.dialogs.node_dialogs import FieldEditDialog
        from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
        from cipherbook.ui.dialogs.security_dialog import SecuritySettingsDialog
        from cipherbook.ui.main_window import MainWindow

        tmp_dir = Path(sys.argv[1])
        u32 = ctypes.windll.user32

        app = QApplication([])
        settings = SettingsManager(tmp_dir / "settings.json")
        win = MainWindow(settings)
        win.show()
        app.processEvents()

        # 1. Win32 clipboard bridge must be parentless so it never turns MainWindow children native
        bridge = win._clipboard._win_bridge
        assert bridge is not None, "Expected active Win32 clipboard bridge on live Windows"
        assert bridge.parent() is None, "Clipboard bridge must be parentless"

        main_hwnd = int(win.winId())

        def assert_dialog_clickable(dlg) -> None:
            assert u32.IsWindowEnabled(ctypes.c_void_p(main_hwnd)) == 1, (
                f"MainWindow HWND disabled during {type(dlg).__name__} modal exec!"
            )
            assert dlg.testAttribute(Qt.WidgetAttribute.WA_NativeWindow) is False, (
                f"{type(dlg).__name__} unexpectedly became a native child HWND!"
            )
            center = dlg.yesButton.mapToGlobal(dlg.yesButton.rect().center())
            hit = QApplication.widgetAt(center)
            assert hit is dlg.yesButton or dlg.yesButton.isAncestorOf(hit), (
                f"Invisible blocker or wrong hit target above {type(dlg).__name__}.yesButton: {hit!r}"
            )

        # 2. Unlock HelpDialog real click
        help_unlock = HelpDialog(win, mode="unlock")
        def _act_help_unlock():
            assert_dialog_clickable(help_unlock)
            QTest.mouseClick(help_unlock.yesButton, Qt.MouseButton.LeftButton)
        QTimer.singleShot(80, _act_help_unlock)
        QTimer.singleShot(3000, lambda: help_unlock.reject())
        assert help_unlock.exec() == 1, "HelpDialog(unlock) did not close via real mouse click"

        # 3. Create vault & enter workspace (fast KDF in test script only)
        uv = win.unlockView
        uv.pivot.setCurrentItem("create")
        uv.stack.setCurrentIndex(1)
        uv.createPathEdit.setText(str(tmp_dir / "live.cbk"))
        uv.createPwdEdit.setText("LivePass!123")
        uv.createConfirmEdit.setText("LivePass!123")
        uv.enableRecoveryCheck.setChecked(False)
        import cipherbook.ui.unlock_view as uvmod
        orig_create = uvmod.create_vault_file
        uvmod.create_vault_file = lambda *a, **kw: orig_create(
            *a, **{**kw, "kdf_params": KdfParams(time_cost=1, memory_cost=8192, parallelism=1)}
        )
        uv._create_vault()
        app.processEvents()
        assert win._session is not None

        # 4. Workspace HelpDialog real click
        help_ws = HelpDialog(win, mode="workspace")
        def _act_help_ws():
            assert_dialog_clickable(help_ws)
            QTest.mouseClick(help_ws.yesButton, Qt.MouseButton.LeftButton)
        QTimer.singleShot(80, _act_help_ws)
        QTimer.singleShot(3000, lambda: help_ws.reject())
        assert help_ws.exec() == 1, "HelpDialog(workspace) did not close via real mouse click"

        # 5. SecuritySettingsDialog real interactions (switch tab, toggle pwd, live verify, close)
        sec_dlg = SecuritySettingsDialog(win, win._session, win._settings)
        def _act_sec():
            assert_dialog_clickable(sec_dlg)
            cred_tab_btn = sec_dlg.pivot.widget("credentials")
            QTest.mouseClick(cred_tab_btn, Qt.MouseButton.LeftButton)
            app.processEvents()
            assert sec_dlg.stack.currentIndex() == 1, "Failed to switch to credentials tab via click"
            chk_pos = QPoint(16, max(8, sec_dlg.pwdActionCheck.height() // 2))
            hit_chk = QApplication.widgetAt(sec_dlg.pwdActionCheck.mapToGlobal(chk_pos))
            assert hit_chk is sec_dlg.pwdActionCheck, f"Wrong hit above pwdActionCheck: {hit_chk!r}"
            QTest.mouseClick(sec_dlg.pwdActionCheck, Qt.MouseButton.LeftButton, pos=chk_pos)
            app.processEvents()
            assert sec_dlg.pwdActionCheck.isChecked() is True
            sec_dlg.oldPwdEdit.setFocus()
            QTest.keyClicks(sec_dlg.oldPwdEdit, "LivePass!123")
            app.processEvents()
            assert "正确" in sec_dlg.oldPwdStatusLabel.text() or "verified" in sec_dlg.oldPwdStatusLabel.text()
            QTest.mouseClick(sec_dlg.cancelButton, Qt.MouseButton.LeftButton)
        QTimer.singleShot(80, _act_sec)
        QTimer.singleShot(3000, lambda: sec_dlg.reject())
        assert sec_dlg.exec() == 0

        # 6. FieldEditDialog real typing & accept click
        edit_dlg = FieldEditDialog(win)
        def _act_edit():
            assert_dialog_clickable(edit_dlg)
            edit_dlg.nameEdit.setFocus()
            QTest.keyClicks(edit_dlg.nameEdit, "GitHubToken")
            edit_dlg.textValueEdit.setFocus()
            QTest.keyClicks(edit_dlg.textValueEdit, "ghp_live_123")
            app.processEvents()
            QTest.mouseClick(edit_dlg.yesButton, Qt.MouseButton.LeftButton)
        QTimer.singleShot(80, _act_edit)
        QTimer.singleShot(3000, lambda: edit_dlg.reject())
        assert edit_dlg.exec() == 1
        assert edit_dlg.field_name() == "GitHubToken"
        assert edit_dlg.field_value() == "ghp_live_123"

        # 7. PasswordGeneratorDialog real copy + close click
        pgen = PasswordGeneratorDialog(win, select_mode=True)
        def _act_pgen():
            assert_dialog_clickable(pgen)
            QTest.mouseClick(pgen.copyBtn, Qt.MouseButton.LeftButton)
            app.processEvents()
            QTest.mouseClick(pgen.yesButton, Qt.MouseButton.LeftButton)
        QTimer.singleShot(80, _act_pgen)
        QTimer.singleShot(3000, lambda: pgen.reject())
        assert pgen.exec() == 1
        assert len(pgen.selected_password) >= 8

        # 8. Closing MainWindow disposes the parentless Win32 clipboard bridge cleanly
        win.close()
        app.processEvents()
        assert win._clipboard._win_bridge is None
        print("LIVE_WIN32_UI_INTERACTIVITY_OK")
        """
    ).strip()

    runner = tmp_path / "_win32_ui_probe.py"
    runner.write_text(script, encoding="utf-8")

    env = dict(os.environ)
    env.pop("QT_QPA_PLATFORM", None)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
    result = subprocess.run(
        [sys.executable, str(runner), str(tmp_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, (
        f"Live Win32 UI test failed (rc={result.returncode}):\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    assert "LIVE_WIN32_UI_INTERACTIVITY_OK" in result.stdout


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-specific delayed clipboard paste check")
def test_live_win32_secret_copy_all_pathways_paste_to_external_edit_once(tmp_path: Path) -> None:
    """Verify every secret copy pathway pastes cleanly into an external Win32 EDIT (Notepad-style) window."""
    paste_worker = tmp_path / "_external_edit_paste.py"
    paste_worker.write_text(
        textwrap.dedent(
            """
            import ctypes
            from ctypes import wintypes

            u32 = ctypes.windll.user32
            k32 = ctypes.windll.kernel32
            u32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ]
            u32.CreateWindowExW.restype = ctypes.c_void_p
            u32.SendMessageW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
            u32.SendMessageW.restype = ctypes.c_ssize_t
            u32.DestroyWindow.argtypes = [ctypes.c_void_p]
            k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            k32.GetModuleHandleW.restype = ctypes.c_void_p

            WS_CHILD = 0x40000000
            WS_OVERLAPPEDWINDOW = 0x00CF0000
            WM_PASTE = 0x0302
            WM_GETTEXT = 0x000D

            hinst = k32.GetModuleHandleW(None)
            host = u32.CreateWindowExW(0, "STATIC", "host", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, None, None, hinst, None)
            edit = u32.CreateWindowExW(0, "EDIT", "", WS_CHILD, 0, 0, 180, 60, host, None, hinst, None)
            assert edit, "Failed to create Win32 EDIT control"
            u32.SendMessageW(edit, WM_PASTE, 0, 0)
            buf = ctypes.create_unicode_buffer(1024)
            u32.SendMessageW(edit, WM_GETTEXT, 1024, ctypes.addressof(buf))
            print(f"PASTE_OUT:{buf.value}")
            u32.DestroyWindow(host)
            """
        ).strip(),
        encoding="utf-8",
    )

    script = textwrap.dedent(
        """
        import subprocess
        import sys
        import time
        from pathlib import Path

        from PySide6.QtCore import Qt, QTimer
        from PySide6.QtTest import QTest
        from PySide6.QtWidgets import QApplication, QLabel
        from qfluentwidgets import ToggleToolButton, ToolButton

        from cipherbook.core.crypto import KdfParams
        from cipherbook.core.i18n import t
        from cipherbook.core.models import FieldKind, VaultNode
        from cipherbook.services.settings import SettingsManager
        from cipherbook.ui.dialogs.password_gen_dialog import PasswordGeneratorDialog
        from cipherbook.ui.main_window import MainWindow

        tmp_dir = Path(sys.argv[1])
        paste_worker = Path(sys.argv[2])

        app = QApplication([])
        settings = SettingsManager(tmp_dir / "settings.json")
        win = MainWindow(settings)
        win.show()
        app.processEvents()

        # Verify default timeout is 5 minutes (300s)
        assert win._settings.settings.clipboard_clear_seconds == 300

        # Create vault with a SECRET field and a normal TEXT field
        uv = win.unlockView
        uv.pivot.setCurrentItem("create")
        uv.stack.setCurrentIndex(1)
        uv.createPathEdit.setText(str(tmp_dir / "clip_live.cbk"))
        uv.createPwdEdit.setText("ClipLive!123")
        uv.createConfirmEdit.setText("ClipLive!123")
        uv.enableRecoveryCheck.setChecked(False)
        import cipherbook.ui.unlock_view as uvmod
        orig_create = uvmod.create_vault_file
        uvmod.create_vault_file = lambda *a, **kw: orig_create(
            *a, **{**kw, "kdf_params": KdfParams(time_cost=1, memory_cost=8192, parallelism=1)}
        )
        uv._create_vault()
        app.processEvents()
        session = win._session
        assert session is not None

        secret_val = "Secret#PasteOnce_2026!"
        plain_val = "PlainTextMultiPaste_OK"
        sec_fld = VaultNode.make_field("Pwd", secret_val, FieldKind.SECRET)
        txt_fld = VaultNode.make_field("Note", plain_val, FieldKind.TEXT)
        session.vault.add_child(session.vault.root.id, sec_fld)
        session.vault.add_child(session.vault.root.id, txt_fld)
        dp = win.workspaceView.detailPanel
        dp.invalidate_cache()
        dp.show_node(session.vault.root.id)
        app.processEvents()

        def pump_ms(ms: int) -> None:
            deadline = time.monotonic() + (ms / 1000.0)
            while time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.015)

        def external_wm_paste() -> str:
            proc = subprocess.Popen(
                [sys.executable, str(paste_worker)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            while proc.poll() is None:
                app.processEvents()
                time.sleep(0.01)
            out, err = proc.communicate(timeout=5)
            assert proc.returncode == 0, f"Paste helper failed: {err}"
            for line in out.splitlines():
                if line.startswith("PASTE_OUT:"):
                    return line.split("PASTE_OUT:", 1)[1]
            raise AssertionError(f"Missing PASTE_OUT in: {out!r}")

        def assert_paste_once_into_external_edit(expected: str, label: str) -> None:
            # Must survive idle wait before user switches to Notepad and pastes!
            pump_ms(800)
            first = external_wm_paste()
            assert first == expected, f"[{label}] First paste failed: got {first!r}, expected {expected!r}"
            # Rapid second paste right after first paste (120ms) must already be empty!
            pump_ms(120)
            second = external_wm_paste()
            assert second == "", f"[{label}] Second paste was NOT cleared rapidly: got {second!r}"

        # Pathway 1: Click row Copy button on SECRET field
        copy_btns = [b for b in dp.findChildren(ToolButton) if b.toolTip() == t("detail.copy_secret_tip")]
        assert copy_btns, "Expected secret copy ToolButton"
        QTest.mouseClick(copy_btns[0], Qt.MouseButton.LeftButton)
        assert_paste_once_into_external_edit(secret_val, "row-copy-button")

        # Pathway 2: Reveal secret, select text, press real Ctrl+C
        secret_lbl = next(
            lbl for lbl in dp.findChildren(QLabel) if bool(lbl.property("cipherbook_secret_copy"))
        )
        toggles = dp.findChildren(ToggleToolButton)
        assert toggles
        toggles[0].setChecked(True)
        app.processEvents()
        assert secret_lbl.text() == secret_val
        secret_lbl.setFocus()
        secret_lbl.setSelection(0, len(secret_val))
        QTest.keyClick(secret_lbl, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        assert_paste_once_into_external_edit(secret_val, "manual-ctrl-c")

        # Pathway 3: Reveal + right-click context Copy (simulated via QClipboard.setText while secret QLabel focused)
        secret_lbl.setFocus()
        secret_lbl.setSelection(0, len(secret_val))
        app.clipboard().setText(secret_val)
        pump_ms(60)
        assert_paste_once_into_external_edit(secret_val, "right-click-copy")

        # Pathway 4: PasswordGeneratorDialog Copy button + closes dialog before user pastes!
        pgen = PasswordGeneratorDialog(win, select_mode=True)
        gen_pwd = pgen.selected_password
        def _copy_and_close():
            QTest.mouseClick(pgen.copyBtn, Qt.MouseButton.LeftButton)
            app.processEvents()
            QTest.mouseClick(pgen.yesButton, Qt.MouseButton.LeftButton)
        QTimer.singleShot(80, _copy_and_close)
        QTimer.singleShot(3000, lambda: pgen.reject())
        assert pgen.exec() == 1
        assert_paste_once_into_external_edit(gen_pwd, "password-generator-copy")

        # Pathway 5: Non-secret plain text field remains multi-paste unrestricted
        win._clipboard.copy_text(plain_val, is_secret=False)
        pump_ms(100)
        assert external_wm_paste() == plain_val
        pump_ms(500)
        assert external_wm_paste() == plain_val

        win.close()
        app.processEvents()
        print("LIVE_WIN32_ALL_CLIPBOARD_PATHWAYS_OK")
        """
    ).strip()

    runner = tmp_path / "_win32_clip_probe.py"
    runner.write_text(script, encoding="utf-8")

    env = dict(os.environ)
    env.pop("QT_QPA_PLATFORM", None)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
    result = subprocess.run(
        [sys.executable, str(runner), str(tmp_path), str(paste_worker)],
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert result.returncode == 0, (
        f"Live Win32 clipboard paste test failed (rc={result.returncode}):\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    assert "LIVE_WIN32_ALL_CLIPBOARD_PATHWAYS_OK" in result.stdout
