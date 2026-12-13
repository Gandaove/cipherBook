"""Unit tests for the 50-step field undo/redo history stack and memory scrubbing."""

from __future__ import annotations

from cipherbook.core.history import (
    MAX_HISTORY_STEPS,
    FieldDeleteAction,
    FieldEditAction,
    FieldHistoryManager,
    FieldReorderAction,
    FieldSnapshot,
)
from cipherbook.core.models import FieldKind, Vault, VaultNode


def test_edit_delete_and_reorder_undo_redo_cycle() -> None:
    vault = Vault.new("HistoryVault")
    grp = VaultNode.make_group("Logins")
    sub = VaultNode.make_group("Sub")
    f1 = VaultNode.make_field("User", "alice", FieldKind.TEXT, note="initial", tags=["work"])
    f2 = VaultNode.make_field("Password", "s3cr3t!", FieldKind.SECRET, note="pw-note")
    doc = VaultNode.make_file("id.txt", "id.txt", b"hello", "text/plain")
    grp.children.extend([sub, f1, doc, f2])
    vault.add_child(vault.root.id, grp)

    mgr = FieldHistoryManager(max_steps=MAX_HISTORY_STEPS)
    assert mgr.max_steps == 50

    # 1. Edit field
    before = FieldSnapshot.from_node(f1)
    f1.name = "Email"
    f1.field_kind = FieldKind.URL
    f1.value = "alice@example.com"
    f1.tags = ["personal", "primary"]
    f1.note = "edited"
    after = FieldSnapshot.from_node(f1)
    mgr.push(FieldEditAction(node_id=f1.id, parent_id=grp.id, before=before, after=after))

    # 2. Delete field f2 (remember exact child index 3)
    del_snap = f2.to_dict()
    vault.remove_node(f2.id)
    mgr.push(
        FieldDeleteAction(
            node_id=f2.id,
            parent_id=grp.id,
            child_index=3,
            _field_name=f2.name,
            node_snapshot=del_snap,
        )
    )
    assert len(grp.children) == 3

    # 3. Re-add and reorder f2 before f1
    mgr.undo(vault)  # restores f2 at index 3
    assert [c.id for c in grp.children] == [sub.id, f1.id, doc.id, f2.id]
    mgr.redo(vault)  # deletes f2 again
    assert [c.id for c in grp.children] == [sub.id, f1.id, doc.id]

    mgr.undo(vault)  # restores f2 again
    vault.reorder_typed_child(grp.id, f2.id, 0)
    # Pushing a new action clears the previous redo stack (if any) and sets up reorder
    mgr.push(
        FieldReorderAction(
            node_id=f2.id,
            parent_id=grp.id,
            _field_name=f2.name,
            old_typed_index=1,
            new_typed_index=0,
        )
    )
    assert [c.id for c in grp.children] == [sub.id, f2.id, doc.id, f1.id]

    # Undo reorder -> restores [sub, f1, doc, f2]
    assert mgr.undo(vault) is not None
    assert [c.id for c in grp.children] == [sub.id, f1.id, doc.id, f2.id]

    # Undo edit -> restores original attributes of f1
    assert mgr.undo(vault) is not None
    assert f1.name == "User"
    assert f1.field_kind == FieldKind.TEXT
    assert f1.value == "alice"
    assert f1.tags == ["work"]
    assert f1.note == "initial"
    assert not mgr.can_undo

    # Redo edit + reorder
    assert mgr.redo(vault) is not None
    assert f1.name == "Email" and f1.value == "alice@example.com"
    assert mgr.redo(vault) is not None
    assert [c.id for c in grp.children] == [sub.id, f2.id, doc.id, f1.id]


def test_history_enforces_50_step_limit_and_scrubs_secrets() -> None:
    vault = Vault.new("CapVault")
    fld = VaultNode.make_field("Key", "val-0", FieldKind.SECRET, note="n-0")
    vault.add_child(vault.root.id, fld)

    mgr = FieldHistoryManager(max_steps=50)
    actions: list[FieldEditAction] = []
    for step in range(1, 61):
        before = FieldSnapshot.from_node(fld)
        fld.value = f"val-{step}"
        fld.note = f"n-{step}"
        after = FieldSnapshot.from_node(fld)
        act = FieldEditAction(node_id=fld.id, parent_id=vault.root.id, before=before, after=after)
        actions.append(act)
        mgr.push(act)

    assert mgr.undo_count == 50
    assert mgr.redo_count == 0

    # First 10 evicted actions must already be scrubbed
    for evicted in actions[:10]:
        assert evicted.before.value == ""
        assert evicted.after.value == ""
        assert evicted.before.note == ""

    # Undoing all 50 retained steps walks back from val-60 to val-10
    undone_steps = 0
    while mgr.undo(vault) is not None:
        undone_steps += 1
    assert undone_steps == 50
    assert fld.value == "val-10"
    assert mgr.undo_count == 0
    assert mgr.redo_count == 50

    # Pushing a new action clears & scrubs the entire redo stack
    newest_before = FieldSnapshot.from_node(fld)
    fld.value = "val-new"
    mgr.push(
        FieldEditAction(
            node_id=fld.id,
            parent_id=vault.root.id,
            before=newest_before,
            after=FieldSnapshot.from_node(fld),
        )
    )
    assert mgr.redo_count == 0
    assert actions[59].after.value == ""

    # Clearing history scrubs all remaining snapshots
    del_snap = fld.to_dict()
    del_act = FieldDeleteAction(
        node_id=fld.id,
        parent_id=vault.root.id,
        child_index=0,
        _field_name=fld.name,
        node_snapshot=del_snap,
    )
    mgr.push(del_act)
    mgr.clear()
    assert mgr.undo_count == 0
    assert mgr.redo_count == 0
    assert del_act.node_snapshot == {}
    assert newest_before.value == ""
