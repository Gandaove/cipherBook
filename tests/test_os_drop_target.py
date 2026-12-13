"""Unit tests for OS drop-target path parsing and Explorer/Desktop item safety classification."""

from __future__ import annotations

from pathlib import Path

from cipherbook.services.os_drop_target import (
    DropTargetResult,
    classify_shell_item_target,
    file_url_to_path,
)


def test_file_url_to_path_handles_local_cjk_unc_and_rejects_virtual() -> None:
    assert file_url_to_path("file:///C:/Users/Alice/My%20Docs/%E6%B5%8B%E8%AF%95") == Path(
        "C:\\Users\\Alice\\My Docs\\测试"
    )
    assert file_url_to_path("file://fileserver/share/vaults") == Path("\\\\fileserver\\share\\vaults")

    assert file_url_to_path("") is None
    assert file_url_to_path("https://example.com/folder") is None
    assert file_url_to_path("shell:::{645FF040-5081-101B-9F08-00AA002F954E}") is None
    assert file_url_to_path("file:///virtual_without_drive") is None


def test_classify_shell_item_target_allows_only_real_directories(tmp_path: Path) -> None:
    subdir = tmp_path / "TargetFolder"
    subdir.mkdir()
    regular_file = tmp_path / "secret.txt"
    regular_file.write_text("hi", encoding="utf-8")
    shortcut_file = tmp_path / "Recycle Bin.lnk"
    shortcut_file.write_bytes(b"lnk")

    # Background / empty area inside a real directory window -> save directly into base_dir
    assert classify_shell_item_target(tmp_path, None) == DropTargetResult("directory", path=tmp_path)

    # Hovering a real subfolder inside Explorer or Desktop -> save into that subfolder
    assert classify_shell_item_target(tmp_path, "TargetFolder") == DropTargetResult(
        "directory", path=subdir
    )

    # Hovering files, shortcuts, Recycle Bin, This PC, traversal names -> strictly forbidden
    assert classify_shell_item_target(tmp_path, "secret.txt").kind == "forbidden"
    assert classify_shell_item_target(tmp_path, "Recycle Bin.lnk").kind == "forbidden"
    assert classify_shell_item_target(tmp_path, "回收站").kind == "forbidden"
    assert classify_shell_item_target(tmp_path, "Recycle Bin").kind == "forbidden"
    assert classify_shell_item_target(tmp_path, "此电脑").kind == "forbidden"
    assert classify_shell_item_target(tmp_path, "..").kind == "forbidden"
    assert classify_shell_item_target(tmp_path, "sub/child").kind == "forbidden"
    assert classify_shell_item_target(tmp_path / "missing", None).kind == "forbidden"
