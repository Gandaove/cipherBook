"""Unit tests for arbitrary-depth recursive trees, directory import/export, and search."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cipherbook.core.exceptions import InvalidTreeOperationError, NodeNotFoundError
from cipherbook.core.i18n import TRANSLATIONS, get_language, set_language
from cipherbook.core.models import (
    FieldKind,
    NodeType,
    Vault,
    VaultNode,
    create_template_group,
    export_node_to_dir,
    format_local_time,
    import_directory_node,
    local_now_str,
)
from cipherbook.core.search import search_vault


def test_arbitrary_depth_nesting_and_move_cycle_guard() -> None:
    vault = Vault.new("Deep Vault")
    parent_id = vault.root.id
    chain: list[VaultNode] = []
    for depth in range(1, 8):
        grp = VaultNode.make_group(f"Level-{depth}")
        vault.add_child(parent_id, grp)
        chain.append(grp)
        parent_id = grp.id

    leaf = VaultNode.make_field("Token", "secret-token-value", FieldKind.SECRET, tags=["prod"])
    vault.add_child(parent_id, leaf)

    path_nodes = vault.get_path(leaf.id)
    assert [n.name for n in path_nodes] == [
        "Deep Vault",
        "Level-1",
        "Level-2",
        "Level-3",
        "Level-4",
        "Level-5",
        "Level-6",
        "Level-7",
        "Token",
    ]

    # Moving a group into its own descendant must raise InvalidTreeOperationError
    with pytest.raises(InvalidTreeOperationError):
        vault.move_node(chain[0].id, chain[4].id)

    # Moving leaf to level-2 should succeed
    vault.move_node(leaf.id, chain[1].id)
    assert vault.find_parent(leaf.id).id == chain[1].id


def test_recursive_import_and_non_colliding_export(tmp_path: Path) -> None:
    src = tmp_path / "source_tree"
    (src / "sub_a").mkdir(parents=True)
    (src / "sub_b").mkdir(parents=True)
    # Same filename at two different levels (legacy v1 bug would overwrite!)
    (src / "sub_a" / "secret.txt").write_bytes(b"payload-A")
    (src / "sub_b" / "secret.txt").write_bytes(b"payload-B")

    imported_group = import_directory_node(src)
    vault = Vault.new("Files")
    vault.add_child(vault.root.id, imported_group)

    # Add a field inside imported_group to verify cipherBook_field_out.txt export
    fld = VaultNode.make_field("备注", "测试说明", FieldKind.TEXT)
    vault.add_child(imported_group.id, fld)

    out_dir = tmp_path / "exported"
    export_node_to_dir(imported_group, out_dir)

    assert (out_dir / "source_tree" / "sub_a" / "secret.txt").read_bytes() == b"payload-A"
    assert (out_dir / "source_tree" / "sub_b" / "secret.txt").read_bytes() == b"payload-B"
    assert (out_dir / "source_tree" / "cipherBook_field_out.txt").is_file()

    single_out = tmp_path / "single_field_export"
    export_node_to_dir(fld, single_out)
    assert (single_out / "cipherBook_field_out.txt").is_file()


def test_template_and_full_tree_search() -> None:
    vault = Vault.new("Searchable")
    login = create_template_group("login", "GitHub")
    # Update secret field value
    for child in login.children:
        if child.field_kind == FieldKind.SECRET:
            child.value = "MySuperSecret99"
        elif child.field_kind == FieldKind.TEXT:
            child.value = "gandaove"
    vault.add_child(vault.root.id, login)

    # Searching normal text hits username
    hits = search_vault(vault, "gandaove", include_secrets=False)
    assert len(hits) == 1
    assert hits[0].path_names == ["Searchable", "GitHub", "用户名 / 邮箱"]

    # Searching secret value only matches when include_secrets=True
    assert search_vault(vault, "MySuperSecret99", include_secrets=False) == []
    secret_hits = search_vault(vault, "MySuperSecret99", include_secrets=True)
    assert len(secret_hits) == 1
    assert secret_hits[0].preview == "••••••••"
    assert secret_hits[0].node_type == NodeType.FIELD


def test_local_timestamp_format_and_utc_conversion() -> None:
    now_str = local_now_str()
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", now_str)

    vault = Vault.new("TimeVault")
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", vault.created_at)
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", vault.root.updated_at)

    # Verify ISO-8601 UTC string converts into local timezone YYYY-MM-DD HH:MM:SS
    utc_sample = "2026-06-15T00:30:45+00:00"
    expected_local = (
        datetime(2026, 6, 15, 0, 30, 45, tzinfo=timezone.utc)
        .astimezone()
        .strftime("%Y-%m-%d %H:%M:%S")
    )
    assert format_local_time(utc_sample) == expected_local
    assert format_local_time("2026-06-15T00:30:45Z") == expected_local
    assert format_local_time("2026-12-12 20:30:00") == "2026-12-12 20:30:00"


def test_i18n_translation_parity() -> None:
    zh_keys = set(TRANSLATIONS["zh"].keys())
    en_keys = set(TRANSLATIONS["en"].keys())
    assert zh_keys == en_keys

    prev = get_language()
    try:
        set_language("en")
        tpl_en = create_template_group("login", "GitHub")
        assert [c.name for c in tpl_en.children] == ["URL", "Username / Email", "Password", "Notes"]
        set_language("zh")
        tpl_zh = create_template_group("login", "GitHub")
        assert [c.name for c in tpl_zh.children] == ["网址", "用户名 / 邮箱", "密码", "备注"]
    finally:
        set_language(prev)


def test_reorder_typed_child_preserves_other_node_types() -> None:
    vault = Vault.new("OrderVault")
    grp = VaultNode.make_group("Group")
    sub_a = VaultNode.make_group("SubA")
    sub_b = VaultNode.make_group("SubB")
    f1 = VaultNode.make_field("F1", "v1", FieldKind.TEXT)
    f2 = VaultNode.make_field("F2", "v2", FieldKind.SECRET)
    f3 = VaultNode.make_field("F3", "v3", FieldKind.URL)
    doc = VaultNode.make_file("a.txt", "a.txt", b"hi", "text/plain")

    grp.children.extend([sub_a, f1, f2, doc, f3, sub_b])
    vault.add_child(vault.root.id, grp)

    # Move f1 to last field slot -> other node type slots (sub_a, doc, sub_b) stay at indices 0, 3, 5
    moved = vault.reorder_typed_child(grp.id, f1.id, 2)
    assert moved is True
    assert [c.id for c in grp.children] == [sub_a.id, f2.id, f3.id, doc.id, f1.id, sub_b.id]

    # Moving to same index is a no-op returning False
    assert vault.reorder_typed_child(grp.id, f1.id, 2) is False

    # Out-of-bounds negative index clamps to first slot of that type
    assert vault.reorder_typed_child(grp.id, f3.id, -10) is True
    assert [c.id for c in grp.children if c.node_type == NodeType.FIELD] == [f3.id, f2.id, f1.id]

    with pytest.raises(NodeNotFoundError):
        vault.reorder_typed_child(grp.id, "missing-id", 0)

    # Unified mixed-item reorder moves fields/files/subgroups across one another freely
    assert vault.reorder_child(grp.id, f1.id, 0) is True
    assert [c.id for c in grp.children] == [f1.id, sub_a.id, f3.id, f2.id, doc.id, sub_b.id]
    assert vault.reorder_child(grp.id, sub_a.id, 99) is True
    assert vault.children_last_id if False else [c.id for c in grp.children] == [
        f1.id,
        f3.id,
        f2.id,
        doc.id,
        sub_b.id,
        sub_a.id,
    ]
    assert vault.reorder_child(grp.id, f1.id, 0) is False


def test_vault_index_consistency_and_fallback_rebuild() -> None:
    vault = Vault.new("IndexVault")
    g1 = VaultNode.make_group("G1")
    g2 = VaultNode.make_group("G2")
    leaf = VaultNode.make_field("Leaf", "secret", FieldKind.SECRET)
    vault.add_child(vault.root.id, g1)
    vault.add_child(g1.id, g2)
    vault.add_child(g2.id, leaf)

    assert vault.find_by_id(leaf.id) is leaf
    assert vault.find_parent(leaf.id) is g2
    assert [n.id for n in vault.get_path(leaf.id)] == [vault.root.id, g1.id, g2.id, leaf.id]
    assert vault.is_ancestor(g1.id, leaf.id) is True
    assert vault.is_ancestor(leaf.id, g1.id) is False

    # Move updates parent index and path
    vault.move_node(g2.id, vault.root.id)
    assert vault.find_parent(g2.id) is vault.root
    assert [n.id for n in vault.get_path(leaf.id)] == [vault.root.id, g2.id, leaf.id]
    assert vault.is_ancestor(g1.id, leaf.id) is False

    # Direct raw .children mutation triggers automatic index rebuild on miss
    direct = VaultNode.make_field("DirectAdded", "val", FieldKind.TEXT)
    g1.children.append(direct)
    assert vault.find_by_id(direct.id) is direct
    assert vault.find_parent(direct.id) is g1
    assert [n.id for n in vault.get_path(direct.id)] == [vault.root.id, g1.id, direct.id]

    # Removing subtree clears descendants from index
    vault.remove_node(g2.id)
    with pytest.raises(NodeNotFoundError):
        vault.find_by_id(leaf.id)
    with pytest.raises(NodeNotFoundError):
        vault.find_parent(leaf.id)
