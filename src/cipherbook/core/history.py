"""Undo/redo history stack (up to 50 steps) for field edits, deletions, and reordering."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Protocol

from cipherbook.core.exceptions import InvalidTreeOperationError, NodeNotFoundError
from cipherbook.core.models import FieldKind, Vault, VaultNode

MAX_HISTORY_STEPS = 50


@dataclass(slots=True)
class FieldSnapshot:
    """Immutable-style snapshot of a FIELD node's editable attributes."""

    name: str
    field_kind: FieldKind
    value: str
    tags: tuple[str, ...]
    note: str
    updated_at: str

    @classmethod
    def from_node(cls, node: VaultNode) -> FieldSnapshot:
        return cls(
            name=node.name,
            field_kind=node.field_kind,
            value=node.value,
            tags=tuple(node.tags),
            note=node.note,
            updated_at=node.updated_at,
        )

    def apply_to(self, node: VaultNode) -> None:
        node.name = self.name
        node.field_kind = self.field_kind
        node.value = self.value
        node.tags = list(self.tags)
        node.note = self.note
        node.updated_at = self.updated_at

    def content_equals(self, other: FieldSnapshot) -> bool:
        return (
            self.name == other.name
            and self.field_kind == other.field_kind
            and self.value == other.value
            and self.tags == other.tags
            and self.note == other.note
        )

    def scrub(self) -> None:
        self.name = ""
        self.value = ""
        self.tags = ()
        self.note = ""


class FieldAction(Protocol):
    """Protocol implemented by undoable field commands."""

    node_id: str
    parent_id: str

    @property
    def label_key(self) -> str: ...

    @property
    def field_name(self) -> str: ...

    def undo(self, vault: Vault) -> str: ...

    def redo(self, vault: Vault) -> str: ...

    def scrub(self) -> None: ...


@dataclass(slots=True)
class FieldEditAction:
    """Edit or rename of an existing FIELD node."""

    node_id: str
    parent_id: str
    before: FieldSnapshot
    after: FieldSnapshot

    @property
    def label_key(self) -> str:
        return "ws.history.edit"

    @property
    def field_name(self) -> str:
        return self.after.name or self.before.name

    def undo(self, vault: Vault) -> str:
        node = vault.find_by_id(self.node_id)
        self.before.apply_to(node)
        vault.touch()
        return self.node_id

    def redo(self, vault: Vault) -> str:
        node = vault.find_by_id(self.node_id)
        self.after.apply_to(node)
        vault.touch()
        return self.node_id

    def scrub(self) -> None:
        self.before.scrub()
        self.after.scrub()


@dataclass(slots=True)
class FieldDeleteAction:
    """Deletion of a FIELD node, preserving its original slot index inside parent.children."""

    node_id: str
    parent_id: str
    child_index: int
    _field_name: str
    node_snapshot: dict[str, Any] = field(default_factory=dict)

    @property
    def label_key(self) -> str:
        return "ws.history.delete"

    @property
    def field_name(self) -> str:
        return self._field_name

    def undo(self, vault: Vault) -> str:
        parent = vault.find_by_id(self.parent_id)
        restored = VaultNode.from_dict(copy.deepcopy(self.node_snapshot))
        insert_idx = max(0, min(self.child_index, len(parent.children)))
        vault.add_child(self.parent_id, restored, index=insert_idx)
        return self.parent_id

    def redo(self, vault: Vault) -> str:
        vault.remove_node(self.node_id)
        return self.parent_id

    def scrub(self) -> None:
        self._field_name = ""
        if "value" in self.node_snapshot:
            self.node_snapshot["value"] = ""
        if "note" in self.node_snapshot:
            self.node_snapshot["note"] = ""
        self.node_snapshot.clear()


@dataclass(slots=True)
class FieldReorderAction:
    """Vertical reordering of a child node within its parent group."""

    node_id: str
    parent_id: str
    _field_name: str
    old_typed_index: int
    new_typed_index: int
    typed_only: bool = True

    @property
    def label_key(self) -> str:
        return "ws.history.reorder"

    @property
    def field_name(self) -> str:
        return self._field_name

    def undo(self, vault: Vault) -> str:
        if self.typed_only:
            vault.reorder_typed_child(self.parent_id, self.node_id, self.old_typed_index)
        else:
            vault.reorder_child(self.parent_id, self.node_id, self.old_typed_index)
        return self.parent_id

    def redo(self, vault: Vault) -> str:
        if self.typed_only:
            vault.reorder_typed_child(self.parent_id, self.node_id, self.new_typed_index)
        else:
            vault.reorder_child(self.parent_id, self.node_id, self.new_typed_index)
        return self.parent_id

    def scrub(self) -> None:
        self._field_name = ""


class FieldHistoryManager:
    """Bounded undo/redo manager for field mutations with full memory scrubbing."""

    def __init__(self, max_steps: int = MAX_HISTORY_STEPS) -> None:
        self.max_steps = max(1, int(max_steps))
        self._undo_stack: list[FieldAction] = []
        self._redo_stack: list[FieldAction] = []

    @property
    def undo_count(self) -> int:
        return len(self._undo_stack)

    @property
    def redo_count(self) -> int:
        return len(self._redo_stack)

    @property
    def can_undo(self) -> bool:
        return bool(self._undo_stack)

    @property
    def can_redo(self) -> bool:
        return bool(self._redo_stack)

    def push(self, action: FieldAction) -> None:
        # 记录新操作时清空并擦除原重做栈，超出上限时淘汰最旧快照并擦除明文
        for entry in self._redo_stack:
            entry.scrub()
        self._redo_stack.clear()

        self._undo_stack.append(action)
        while len(self._undo_stack) > self.max_steps:
            evicted = self._undo_stack.pop(0)
            evicted.scrub()

    def undo(self, vault: Vault) -> tuple[FieldAction, str] | None:
        while self._undo_stack:
            action = self._undo_stack.pop()
            try:
                focus_id = action.undo(vault)
            except (NodeNotFoundError, InvalidTreeOperationError):
                action.scrub()
                continue
            self._redo_stack.append(action)
            return action, focus_id
        return None

    def redo(self, vault: Vault) -> tuple[FieldAction, str] | None:
        while self._redo_stack:
            action = self._redo_stack.pop()
            try:
                focus_id = action.redo(vault)
            except (NodeNotFoundError, InvalidTreeOperationError):
                action.scrub()
                continue
            self._undo_stack.append(action)
            while len(self._undo_stack) > self.max_steps:
                evicted = self._undo_stack.pop(0)
                evicted.scrub()
            return action, focus_id
        return None

    def clear(self) -> None:
        for entry in self._undo_stack:
            entry.scrub()
        for entry in self._redo_stack:
            entry.scrub()
        self._undo_stack.clear()
        self._redo_stack.clear()
