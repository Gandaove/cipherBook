"""Full-tree recursive fuzzy search across arbitrary vault depth."""

from __future__ import annotations

from dataclasses import dataclass

from cipherbook.core.i18n import t
from cipherbook.core.models import FieldKind, NodeType, Vault, VaultNode


@dataclass(slots=True)
class SearchResult:
    """Single search hit with full breadcrumb path."""

    node_id: str
    node_name: str
    node_type: NodeType
    field_kind: FieldKind | None
    path_names: list[str]
    matched_in: str
    preview: str
    score: int


def _score_match(text: str, query_lower: str) -> int:
    lower = text.lower()
    if lower == query_lower:
        return 100
    if lower.startswith(query_lower):
        return 80
    if query_lower in lower:
        return 60
    return 0


def search_vault(
    vault: Vault,
    query: str,
    include_secrets: bool = False,
) -> list[SearchResult]:
    """Recursively search node names, tags, notes, filenames, and field values."""
    clean = query.strip().lower()
    if not clean:
        return []

    results: list[SearchResult] = []

    def _walk(node: VaultNode, path_names: list[str]) -> None:
        current_path = [*path_names, node.name]
        if node.id != vault.root.id:
            best_score = 0
            matched_in = ""
            preview = ""

            name_score = _score_match(node.name, clean)
            if name_score > best_score:
                best_score = name_score + 20
                matched_in = t("search.match.name")
                preview = node.name

            for tag in node.tags:
                tag_score = _score_match(tag, clean)
                if tag_score > best_score:
                    best_score = tag_score + 10
                    matched_in = t("search.match.tag")
                    preview = f"#{tag}"

            if node.note:
                note_score = _score_match(node.note, clean)
                if note_score > best_score:
                    best_score = note_score
                    matched_in = t("search.match.note")
                    preview = node.note.splitlines()[0][:80]

            if node.node_type == NodeType.FIELD:
                # 默认跳过机密字段明文值的检索，防止旁观者通过模糊搜索探测密码内容
                can_search_value = node.field_kind != FieldKind.SECRET or include_secrets
                if can_search_value and node.value:
                    val_score = _score_match(node.value, clean)
                    if val_score > best_score:
                        best_score = val_score + 5
                        matched_in = t("search.match.value")
                        preview = "••••••••" if node.field_kind == FieldKind.SECRET else node.value.splitlines()[0][:80]

            elif node.node_type == NodeType.FILE and node.filename:
                file_score = _score_match(node.filename, clean)
                if file_score > best_score:
                    best_score = file_score + 10
                    matched_in = t("search.match.filename")
                    preview = node.filename

            if best_score > 0:
                results.append(
                    SearchResult(
                        node_id=node.id,
                        node_name=node.name,
                        node_type=node.node_type,
                        field_kind=node.field_kind if node.node_type == NodeType.FIELD else None,
                        path_names=current_path,
                        matched_in=matched_in,
                        preview=preview,
                        score=best_score,
                    )
                )

        for child in node.children:
            _walk(child, current_path)

    _walk(vault.root, [])
    results.sort(key=lambda r: (-r.score, len(r.path_names), r.node_name.lower()))
    return results
