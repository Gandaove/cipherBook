"""Recursive tree data models, templates, and directory import/export helpers."""

from __future__ import annotations

import hashlib
import mimetypes
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Iterator

from cipherbook.core.exceptions import InvalidTreeOperationError, NodeNotFoundError
from cipherbook.core.i18n import t

WINDOWS_FORBIDDEN_CHARS = '<>:"/\\|?*'
WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


class NodeType(StrEnum):
    """Node types inside the recursive vault tree."""

    GROUP = "group"
    FIELD = "field"
    FILE = "file"


class FieldKind(StrEnum):
    """Display and interaction semantics for FIELD nodes."""

    TEXT = "text"
    SECRET = "secret"
    URL = "url"
    NOTE = "note"


LOCAL_TIME_FMT = "%Y-%m-%d %H:%M:%S"


def local_now_str() -> str:
    """Return current local-timezone timestamp formatted as YYYY-MM-DD HH:MM:SS."""
    return datetime.now().astimezone().strftime(LOCAL_TIME_FMT)


def utc_now_iso() -> str:
    """Backward-compatible alias returning current local time as YYYY-MM-DD HH:MM:SS."""
    return local_now_str()


def format_local_time(raw: str) -> str:
    """Convert stored ISO-8601 (UTC/offset) or plain timestamps into local YYYY-MM-DD HH:MM:SS."""
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    if dt.tzinfo is not None:
        dt = dt.astimezone()
    return dt.strftime(LOCAL_TIME_FMT)


def format_size(num_bytes: int) -> str:
    """Format byte size into human-readable units."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024.0 or unit == "TB":
            return f"{value:.2f} {unit}"
    return f"{num_bytes} B"


def sanitize_filename(name: str, fallback: str = "item") -> str:
    """Sanitize an arbitrary node or file name into a safe Windows/POSIX path segment."""
    cleaned = "".join("_" if (ch in WINDOWS_FORBIDDEN_CHARS or ord(ch) < 32) else ch for ch in name)
    cleaned = cleaned.strip().rstrip(". ")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = fallback
    stem = Path(cleaned).stem.upper()
    if stem in WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"
    return cleaned


@dataclass(slots=True)
class VaultNode:
    """Recursive node representing a group, typed field, or embedded binary file."""

    id: str
    name: str
    node_type: NodeType
    created_at: str = field(default_factory=local_now_str)
    updated_at: str = field(default_factory=local_now_str)
    tags: list[str] = field(default_factory=list)
    note: str = ""
    children: list[VaultNode] = field(default_factory=list)
    field_kind: FieldKind = FieldKind.TEXT
    value: str = ""
    filename: str = ""
    mime_type: str = ""
    size: int = 0
    sha256: str = ""
    data: bytes = b""

    def touch(self) -> None:
        self.updated_at = local_now_str()

    @classmethod
    def make_group(
        cls,
        name: str,
        note: str = "",
        tags: list[str] | None = None,
    ) -> VaultNode:
        now = local_now_str()
        return cls(
            id=str(uuid.uuid4()),
            name=name.strip() or t("model.unnamed_group"),
            node_type=NodeType.GROUP,
            created_at=now,
            updated_at=now,
            tags=list(tags or []),
            note=note,
        )

    @classmethod
    def make_field(
        cls,
        name: str,
        value: str = "",
        field_kind: FieldKind = FieldKind.TEXT,
        note: str = "",
        tags: list[str] | None = None,
    ) -> VaultNode:
        now = local_now_str()
        return cls(
            id=str(uuid.uuid4()),
            name=name.strip() or t("model.unnamed_field"),
            node_type=NodeType.FIELD,
            created_at=now,
            updated_at=now,
            tags=list(tags or []),
            note=note,
            field_kind=field_kind,
            value=value,
        )

    @classmethod
    def make_file(
        cls,
        name: str,
        filename: str,
        data: bytes,
        mime_type: str = "",
        note: str = "",
        tags: list[str] | None = None,
    ) -> VaultNode:
        now = local_now_str()
        guessed_mime = mime_type
        if not guessed_mime:
            guessed_mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        digest = hashlib.sha256(data).hexdigest()
        return cls(
            id=str(uuid.uuid4()),
            name=(name or filename).strip() or t("model.unnamed_file"),
            node_type=NodeType.FILE,
            created_at=now,
            updated_at=now,
            tags=list(tags or []),
            note=note,
            filename=filename or (name or "file.bin"),
            mime_type=guessed_mime,
            size=len(data),
            sha256=digest,
            data=bytes(data),
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "node_type": self.node_type.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "tags": list(self.tags),
            "note": self.note,
        }
        if self.node_type == NodeType.GROUP:
            payload["children"] = [child.to_dict() for child in self.children]
        elif self.node_type == NodeType.FIELD:
            payload["field_kind"] = self.field_kind.value
            payload["value"] = self.value
        elif self.node_type == NodeType.FILE:
            payload["filename"] = self.filename
            payload["mime_type"] = self.mime_type
            payload["size"] = self.size
            payload["sha256"] = self.sha256
            payload["data"] = self.data
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> VaultNode:
        node_type = NodeType(raw["node_type"])
        now = utc_now_iso()
        node = cls(
            id=str(raw["id"]),
            name=str(raw["name"]),
            node_type=node_type,
            created_at=str(raw.get("created_at", now)),
            updated_at=str(raw.get("updated_at", now)),
            tags=[str(t) for t in raw.get("tags", [])],
            note=str(raw.get("note", "")),
        )
        if node_type == NodeType.GROUP:
            node.children = [cls.from_dict(child) for child in raw.get("children", [])]
        elif node_type == NodeType.FIELD:
            node.field_kind = FieldKind(raw.get("field_kind", FieldKind.TEXT.value))
            node.value = str(raw.get("value", ""))
        elif node_type == NodeType.FILE:
            data = bytes(raw.get("data", b""))
            node.filename = str(raw.get("filename", node.name))
            node.mime_type = str(raw.get("mime_type", "application/octet-stream"))
            node.data = data
            node.size = int(raw.get("size", len(data)))
            node.sha256 = str(raw.get("sha256") or hashlib.sha256(data).hexdigest())
        return node


@dataclass(slots=True)
class Vault:
    """In-memory representation of the decrypted recursive cipher vault."""

    vault_id: str
    name: str
    hint: str
    root: VaultNode
    created_at: str = field(default_factory=local_now_str)
    updated_at: str = field(default_factory=local_now_str)
    _node_index: dict[str, VaultNode] = field(default_factory=dict, init=False, repr=False, compare=False)
    _parent_index: dict[str, str | None] = field(default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        """重建节点 ID 与父节点 ID 的 O(1) 哈希索引。"""
        self._node_index.clear()
        self._parent_index.clear()
        self._index_subtree(self.root, None)

    def _index_subtree(self, node: VaultNode, parent_id: str | None) -> None:
        self._node_index[node.id] = node
        self._parent_index[node.id] = parent_id
        for child in node.children:
            self._index_subtree(child, node.id)

    def _unindex_subtree(self, node: VaultNode) -> None:
        self._node_index.pop(node.id, None)
        self._parent_index.pop(node.id, None)
        for child in node.children:
            self._unindex_subtree(child)

    @classmethod
    def new(cls, name: str, hint: str = "") -> Vault:
        now = local_now_str()
        clean_name = name.strip() or t("model.default_vault")
        root = VaultNode(
            id=str(uuid.uuid4()),
            name=clean_name,
            node_type=NodeType.GROUP,
            created_at=now,
            updated_at=now,
        )
        return cls(
            vault_id=str(uuid.uuid4()),
            name=clean_name,
            hint=hint.strip(),
            root=root,
            created_at=now,
            updated_at=now,
        )

    def touch(self) -> None:
        self.updated_at = local_now_str()

    def iter_nodes(self, start: VaultNode | None = None) -> Iterator[VaultNode]:
        current = start or self.root
        yield current
        for child in current.children:
            yield from self.iter_nodes(child)

    def find_by_id(self, node_id: str) -> VaultNode:
        node = self._node_index.get(node_id)
        if node is None:
            self._rebuild_index()
            node = self._node_index.get(node_id)
        if node is None:
            raise NodeNotFoundError(f"Node not found: {node_id}")
        return node

    def find_parent(self, node_id: str) -> VaultNode | None:
        if node_id == self.root.id:
            return None
        if node_id not in self._parent_index:
            self._rebuild_index()
        if node_id not in self._parent_index:
            raise NodeNotFoundError(f"Node not found: {node_id}")
        parent_id = self._parent_index[node_id]
        if parent_id is None:
            return None
        parent = self._node_index.get(parent_id)
        if parent is None:
            self._rebuild_index()
            parent_id = self._parent_index.get(node_id)
            parent = self._node_index.get(parent_id) if parent_id is not None else None
        return parent

    def get_path(self, node_id: str) -> list[VaultNode]:
        # 基于父节点索引在 O(depth) 时间内回溯完整路径，缓存失效时自动重建
        for attempt in range(2):
            trail: list[VaultNode] = []
            seen: set[str] = set()
            cur_id: str | None = node_id
            valid = True
            while cur_id is not None:
                if cur_id in seen:
                    valid = False
                    break
                node = self._node_index.get(cur_id)
                if node is None:
                    valid = False
                    break
                seen.add(cur_id)
                trail.append(node)
                cur_id = self._parent_index.get(cur_id)
            if valid and trail and trail[-1].id == self.root.id:
                trail.reverse()
                return trail
            if attempt == 0:
                self._rebuild_index()
        raise NodeNotFoundError(f"Node not found: {node_id}")

    def is_ancestor(self, ancestor_id: str, node_id: str) -> bool:
        for attempt in range(2):
            if node_id not in self._node_index:
                if attempt == 0:
                    self._rebuild_index()
                    continue
                raise NodeNotFoundError(f"Node not found: {node_id}")
            seen: set[str] = set()
            cur_id: str | None = node_id
            while cur_id is not None:
                if cur_id == ancestor_id:
                    return True
                if cur_id in seen:
                    break
                seen.add(cur_id)
                cur_id = self._parent_index.get(cur_id)
            if attempt == 0 and cur_id is None and self.root.id not in seen:
                self._rebuild_index()
                continue
            return False
        raise NodeNotFoundError(f"Node not found: {node_id}")

    def add_child(self, parent_id: str, node: VaultNode, index: int = -1) -> VaultNode:
        parent = self.find_by_id(parent_id)
        if parent.node_type != NodeType.GROUP:
            raise InvalidTreeOperationError("Only group nodes can contain children.")
        if index < 0 or index >= len(parent.children):
            parent.children.append(node)
        else:
            parent.children.insert(index, node)
        self._index_subtree(node, parent.id)
        parent.touch()
        self.touch()
        return node

    def remove_node(self, node_id: str) -> VaultNode:
        if node_id == self.root.id:
            raise InvalidTreeOperationError("Cannot remove root node.")
        parent = self.find_parent(node_id)
        assert parent is not None
        for idx, child in enumerate(parent.children):
            if child.id == node_id:
                removed = parent.children.pop(idx)
                self._unindex_subtree(removed)
                parent.touch()
                self.touch()
                return removed
        raise NodeNotFoundError(f"Node not found: {node_id}")

    def rename_node(self, node_id: str, new_name: str) -> VaultNode:
        clean = new_name.strip()
        if not clean:
            raise InvalidTreeOperationError("Node name cannot be empty.")
        node = self.find_by_id(node_id)
        node.name = clean
        if node.id == self.root.id:
            self.name = clean
        node.touch()
        self.touch()
        return node

    def move_node(self, node_id: str, target_parent_id: str, index: int = -1) -> None:
        if node_id == self.root.id:
            raise InvalidTreeOperationError("Cannot move the root node.")
        if node_id == target_parent_id:
            raise InvalidTreeOperationError("Cannot move a node into itself.")
        target_parent = self.find_by_id(target_parent_id)
        if target_parent.node_type != NodeType.GROUP:
            raise InvalidTreeOperationError("Target parent must be a group node.")
        if self.is_ancestor(node_id, target_parent_id):
            raise InvalidTreeOperationError("Cannot move a group into its own descendant.")

        old_parent = self.find_parent(node_id)
        assert old_parent is not None
        old_index = next(i for i, c in enumerate(old_parent.children) if c.id == node_id)
        node = old_parent.children.pop(old_index)

        # 同父节点内向后移动时，移除原位置元素会导致目标索引前移 1 位
        if old_parent.id == target_parent.id and index > old_index:
            index -= 1

        if index < 0 or index >= len(target_parent.children):
            target_parent.children.append(node)
        else:
            target_parent.children.insert(index, node)

        self._parent_index[node_id] = target_parent.id
        old_parent.touch()
        target_parent.touch()
        node.touch()
        self.touch()

    def reorder_typed_child(self, parent_id: str, node_id: str, new_typed_index: int) -> bool:
        """在父节点的同类型子节点序列内调整某一项的顺序，不影响其他类型子节点的相对槽位。"""
        parent = self.find_by_id(parent_id)
        if parent.node_type != NodeType.GROUP:
            raise InvalidTreeOperationError("Parent must be a group node.")
        target = next((c for c in parent.children if c.id == node_id), None)
        if target is None:
            raise NodeNotFoundError(f"Node '{node_id}' is not a direct child of '{parent_id}'.")

        typed_slots = [i for i, c in enumerate(parent.children) if c.node_type == target.node_type]
        typed_nodes = [parent.children[i] for i in typed_slots]
        old_typed_index = next(i for i, c in enumerate(typed_nodes) if c.id == node_id)

        clamped_index = max(0, min(new_typed_index, len(typed_nodes) - 1))
        if clamped_index == old_typed_index:
            return False

        moved = typed_nodes.pop(old_typed_index)
        typed_nodes.insert(clamped_index, moved)
        for slot, node in zip(typed_slots, typed_nodes):
            parent.children[slot] = node

        parent.touch()
        moved.touch()
        self.touch()
        return True

    def reorder_child(self, parent_id: str, node_id: str, new_index: int) -> bool:
        """在父节点的全部直接子节点（字段/附件/子分组混合序列）中直接调整某一项的位置。"""
        parent = self.find_by_id(parent_id)
        if parent.node_type != NodeType.GROUP:
            raise InvalidTreeOperationError("Parent must be a group node.")
        old_index = next((i for i, c in enumerate(parent.children) if c.id == node_id), -1)
        if old_index < 0:
            raise NodeNotFoundError(f"Node '{node_id}' is not a direct child of '{parent_id}'.")

        clamped_index = max(0, min(new_index, len(parent.children) - 1))
        if clamped_index == old_index:
            return False

        moved = parent.children.pop(old_index)
        parent.children.insert(clamped_index, moved)
        parent.touch()
        moved.touch()
        self.touch()
        return True

    def stats(self) -> dict[str, int]:
        groups = 0
        fields = 0
        files = 0
        total_bytes = 0
        for node in self.iter_nodes():
            if node.id == self.root.id:
                continue
            if node.node_type == NodeType.GROUP:
                groups += 1
            elif node.node_type == NodeType.FIELD:
                fields += 1
            elif node.node_type == NodeType.FILE:
                files += 1
                total_bytes += node.size
        return {
            "groups": groups,
            "fields": fields,
            "files": files,
            "total_file_bytes": total_bytes,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "vault_id": self.vault_id,
            "name": self.name,
            "hint": self.hint,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "root": self.root.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Vault:
        now = utc_now_iso()
        return cls(
            vault_id=str(raw["vault_id"]),
            name=str(raw["name"]),
            hint=str(raw.get("hint", "")),
            created_at=str(raw.get("created_at", now)),
            updated_at=str(raw.get("updated_at", now)),
            root=VaultNode.from_dict(raw["root"]),
        )


def create_template_group(template_key: str, title: str) -> VaultNode:
    """Create a 1Password-style starter group that remains infinitely extensible."""
    group = VaultNode.make_group(title)
    if template_key == "login":
        group.children.extend(
            [
                VaultNode.make_field(t("tpl.login.url"), "", FieldKind.URL),
                VaultNode.make_field(t("tpl.login.user"), "", FieldKind.TEXT),
                VaultNode.make_field(t("tpl.login.pwd"), "", FieldKind.SECRET),
                VaultNode.make_field(t("tpl.login.note"), "", FieldKind.NOTE),
            ]
        )
    elif template_key == "server":
        group.children.extend(
            [
                VaultNode.make_field(t("tpl.server.host"), "", FieldKind.TEXT),
                VaultNode.make_field(t("tpl.server.port"), "22", FieldKind.TEXT),
                VaultNode.make_field(t("tpl.server.user"), "root", FieldKind.TEXT),
                VaultNode.make_field(t("tpl.server.pwd"), "", FieldKind.SECRET),
                VaultNode.make_field(t("tpl.server.note"), "", FieldKind.NOTE),
            ]
        )
    elif template_key == "card":
        group.children.extend(
            [
                VaultNode.make_field(t("tpl.card.holder"), "", FieldKind.TEXT),
                VaultNode.make_field(t("tpl.card.number"), "", FieldKind.SECRET),
                VaultNode.make_field(t("tpl.card.expiry"), "", FieldKind.TEXT),
                VaultNode.make_field(t("tpl.card.cvv"), "", FieldKind.SECRET),
                VaultNode.make_field(t("tpl.card.note"), "", FieldKind.NOTE),
            ]
        )
    elif template_key == "note":
        group.children.append(VaultNode.make_field(t("tpl.note.content"), "", FieldKind.NOTE))
    return group


def import_file_node(file_path: Path, name: str | None = None) -> VaultNode:
    """Load a local file into an embedded FILE node."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    raw_bytes = path.read_bytes()
    return VaultNode.make_file(
        name=name or path.name,
        filename=path.name,
        data=raw_bytes,
    )


def import_directory_node(dir_path: Path) -> VaultNode:
    """Recursively import a local folder and all nested files/subfolders into a GROUP node."""
    # 按文件夹在前、文件在后的顺序递归扫描整个本地目录树并打包为对应分组结构
    path = Path(dir_path)
    if not path.is_dir():
        raise NotADirectoryError(f"Directory not found: {path}")

    group = VaultNode.make_group(path.name)
    entries = sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    for entry in entries:
        if entry.is_dir():
            group.children.append(import_directory_node(entry))
        elif entry.is_file():
            group.children.append(import_file_node(entry))
    return group


def _unique_target_path(directory: Path, filename: str) -> Path:
    safe_name = sanitize_filename(filename, fallback="file")
    candidate = directory / safe_name
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        alt = directory / f"{stem}_{counter}{suffix}"
        if not alt.exists():
            return alt
        counter += 1


FIELD_EXPORT_FILENAME = "cipherBook_field_out.txt"


def export_node_to_dir(node: VaultNode, dest_dir: Path) -> list[Path]:
    """Export a node (and any nested subtree) to disk while preserving directory hierarchy."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    exported: list[Path] = []

    if node.node_type == NodeType.FILE:
        target = _unique_target_path(dest_dir, node.filename or node.name)
        target.write_bytes(node.data)
        exported.append(target)
        return exported

    if node.node_type == NodeType.FIELD:
        target = _unique_target_path(dest_dir, FIELD_EXPORT_FILENAME)
        lines = [f"字段名称: {node.name}", f"字段类型: {node.field_kind.value}", f"内容:\n{node.value}"]
        if node.note:
            lines.append(f"备注:\n{node.note}")
        target.write_text("\n\n".join(lines), encoding="utf-8")
        exported.append(target)
        return exported

    # GROUP 节点：按原始树层级在磁盘创建同名子目录，直接字段汇总至 cipherBook_field_out.txt，附件与子分组递归导出
    group_dir = dest_dir / sanitize_filename(node.name, fallback="group")
    group_dir.mkdir(parents=True, exist_ok=True)

    direct_fields = [c for c in node.children if c.node_type == NodeType.FIELD]
    if direct_fields or node.note:
        summary_lines = [f"# {node.name}"]
        if node.note:
            summary_lines.append(f"备注: {node.note}")
        if node.tags:
            summary_lines.append(f"标签: {', '.join(node.tags)}")
        summary_lines.append("")
        for fld in direct_fields:
            summary_lines.append(f"[{fld.name}] ({fld.field_kind.value})")
            summary_lines.append(fld.value)
            if fld.note:
                summary_lines.append(f"  备注: {fld.note}")
            summary_lines.append("")
        fields_file = _unique_target_path(group_dir, FIELD_EXPORT_FILENAME)
        fields_file.write_text("\n".join(summary_lines), encoding="utf-8")
        exported.append(fields_file)

    for child in node.children:
        if child.node_type in (NodeType.GROUP, NodeType.FILE):
            exported.extend(export_node_to_dir(child, group_dir))

    return exported
