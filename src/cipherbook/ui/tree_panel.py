"""Recursive tree navigation panel with internal reparenting and OS file/folder drag-drop."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QDragEnterEvent, QDragMoveEvent, QDropEvent, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)
from qfluentwidgets import (
    Action,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    MessageBox,
    RoundMenu,
    StrongBodyLabel,
    ToolButton,
    TreeWidget,
    setCustomStyleSheet,
)

from cipherbook.core.exceptions import InvalidTreeOperationError
from cipherbook.core.i18n import t
from cipherbook.core.models import (
    FieldKind,
    NodeType,
    Vault,
    VaultNode,
    create_template_group,
    export_node_to_dir,
    format_size,
    import_directory_node,
    import_file_node,
)
from cipherbook.ui.dialogs.node_dialogs import (
    FieldEditDialog,
    RenameNodeDialog,
    TemplateCreateDialog,
)

NODE_ID_ROLE = Qt.ItemDataRole.UserRole


def icon_for_node(node: VaultNode) -> QIcon:
    """Choose a clean Fluent icon based on node type and field kind."""
    if node.node_type == NodeType.GROUP:
        return FluentIcon.FOLDER.icon()
    if node.node_type == NodeType.FILE:
        if node.mime_type.startswith("image/"):
            return FluentIcon.PHOTO.icon()
        return FluentIcon.DOCUMENT.icon()
    if node.field_kind == FieldKind.SECRET:
        return FluentIcon.VPN.icon()
    if node.field_kind == FieldKind.URL:
        return FluentIcon.LINK.icon()
    if node.field_kind == FieldKind.NOTE:
        return FluentIcon.EDIT.icon()
    return FluentIcon.TAG.icon()


class _RecursiveTreeWidget(TreeWidget):
    """TreeWidget delegating drops back to Vault model instead of mutating Qt items directly."""

    external_paths_dropped = Signal(str, list)
    internal_node_dropped = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setHeaderHidden(True)
        self.setDragEnabled(True)
        self.setAcceptDrops(True)
        self.setDropIndicatorShown(True)
        self.setDragDropMode(QAbstractItemView.DragDropMode.DragDrop)
        self.setDefaultDropAction(Qt.DropAction.MoveAction)
        self.setIndentation(18)
        setCustomStyleSheet(
            self,
            """
            QTreeView {
                background-color: #FFFFFF;
                border: 1px solid #E5E7EB;
                border-radius: 10px;
                padding: 6px;
                font-size: 14px;
                color: #1F2937;
            }
            QTreeView::item {
                height: 32px;
                padding-left: 20px;
                border-radius: 6px;
                color: #1F2937;
            }
            QTreeView::item:hover {
                background-color: rgba(15, 108, 189, 0.08);
                color: #111827;
            }
            QTreeView::item:selected {
                background-color: rgba(15, 108, 189, 0.14);
                color: #0F6CBD;
                font-weight: 600;
            }
            """,
            """
            QTreeView {
                background-color: #23262C;
                border: 1px solid #30343D;
                border-radius: 10px;
                padding: 6px;
                font-size: 14px;
                color: #E6EAF0;
            }
            QTreeView::item {
                height: 32px;
                padding-left: 20px;
                border-radius: 6px;
                color: #E6EAF0;
            }
            QTreeView::item:hover {
                background-color: rgba(255, 255, 255, 0.07);
                color: #F8FAFC;
            }
            QTreeView::item:selected {
                background-color: rgba(59, 130, 246, 0.25);
                color: #FFFFFF;
                font-weight: 600;
            }
            """,
        )

    def _target_group_id_at(self, pos) -> str:
        item = self.itemAt(pos)
        if item is not None:
            return str(item.data(0, NODE_ID_ROLE) or "")
        root_item = self.topLevelItem(0)
        return str(root_item.data(0, NODE_ID_ROLE) or "") if root_item else ""

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls() or event.source() is self:
            event.acceptProposedAction()
            return
        super().dragEnterEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        if event.mimeData().hasUrls() or event.source() is self:
            event.acceptProposedAction()
            return
        super().dragMoveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        target_id = self._target_group_id_at(event.position().toPoint())
        if event.mimeData().hasUrls():
            paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
            if paths and target_id:
                self.external_paths_dropped.emit(target_id, paths)
                event.acceptProposedAction()
            return

        if event.source() is self:
            current = self.currentItem()
            if current is not None and target_id:
                dragged_id = str(current.data(0, NODE_ID_ROLE) or "")
                if dragged_id and dragged_id != target_id:
                    self.internal_node_dropped.emit(dragged_id, target_id)
            # 拦截 Qt 默认树拖拽，由业务层先更新 Vault 模型再重建视图，防止树节点状态不同步
            event.acceptProposedAction()
            return

        super().dropEvent(event)


class VaultTreePanel(QWidget):
    """Left panel displaying the infinite-depth recursive vault tree."""

    node_selected = Signal(str)
    tree_mutated = Signal()
    status_message = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault: Vault | None = None
        self._suppress_select = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 8, 10)
        layout.setSpacing(8)

        hdr = QHBoxLayout()
        self.titleLabel = StrongBodyLabel(t("tree.title"), self)
        hdr.addWidget(self.titleLabel, 1)
        self.expandAllBtn = ToolButton(FluentIcon.DOWN, self)
        self.expandAllBtn.setToolTip(t("tree.expand_tip"))
        self.collapseAllBtn = ToolButton(FluentIcon.UP, self)
        self.collapseAllBtn.setToolTip(t("tree.collapse_tip"))
        self.addBtn = ToolButton(FluentIcon.ADD, self)
        self.addBtn.setToolTip(t("tree.add_tip"))
        hdr.addWidget(self.expandAllBtn)
        hdr.addWidget(self.collapseAllBtn)
        hdr.addWidget(self.addBtn)
        layout.addLayout(hdr)

        self.tree = _RecursiveTreeWidget(self)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        layout.addWidget(self.tree, 1)

        self.expandAllBtn.clicked.connect(self.tree.expandAll)
        self.collapseAllBtn.clicked.connect(self._collapse_to_root)
        self.addBtn.clicked.connect(self._show_add_menu)
        self.tree.currentItemChanged.connect(self._on_current_item_changed)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)
        self.tree.external_paths_dropped.connect(self._on_external_paths_dropped)
        self.tree.internal_node_dropped.connect(self._on_internal_node_dropped)

    def retranslate_ui(self) -> None:
        self.titleLabel.setText(t("tree.title"))
        self.expandAllBtn.setToolTip(t("tree.expand_tip"))
        self.collapseAllBtn.setToolTip(t("tree.collapse_tip"))
        self.addBtn.setToolTip(t("tree.add_tip"))

    def set_vault(self, vault: Vault | None, select_node_id: str | None = None) -> None:
        self._vault = vault
        self.refresh(select_node_id=select_node_id or (vault.root.id if vault else None))
        if vault is not None:
            root_item = self.tree.topLevelItem(0)
            if root_item is not None:
                root_item.setExpanded(True)

    def _collect_expanded_ids(self) -> set[str]:
        expanded: set[str] = set()

        def _walk(item: QTreeWidgetItem) -> None:
            if item.isExpanded():
                nid = str(item.data(0, NODE_ID_ROLE) or "")
                if nid:
                    expanded.add(nid)
            for idx in range(item.childCount()):
                _walk(item.child(idx))

        for i in range(self.tree.topLevelItemCount()):
            _walk(self.tree.topLevelItem(i))
        return expanded

    def refresh(self, select_node_id: str | None = None) -> None:
        if self._vault is None:
            self.tree.clear()
            return

        # 重建树前记录已展开的分组 ID 与当前选中项，增删改节点后保持界面展开状态
        expanded_ids = self._collect_expanded_ids()
        if select_node_id is None:
            current = self.tree.currentItem()
            if current is not None:
                select_node_id = str(current.data(0, NODE_ID_ROLE) or "")

        self._suppress_select = True
        self.tree.clear()

        item_map: dict[str, QTreeWidgetItem] = {}

        def _build_item(node: VaultNode, parent_item: QTreeWidgetItem | None) -> QTreeWidgetItem:
            label = node.name
            if node.node_type == NodeType.GROUP and node.children:
                label = f"{node.name} ({len(node.children)})"
            elif node.node_type == NodeType.FILE:
                label = f"{node.name} [{format_size(node.size)}]"

            item = QTreeWidgetItem([label])
            item.setData(0, NODE_ID_ROLE, node.id)
            item.setIcon(0, icon_for_node(node))
            item.setToolTip(0, node.note or node.name)
            item_map[node.id] = item

            if parent_item is None:
                self.tree.addTopLevelItem(item)
            else:
                parent_item.addChild(item)

            for child in node.children:
                _build_item(child, item)

            if node.id == self._vault.root.id or node.id in expanded_ids:
                item.setExpanded(True)
            return item

        _build_item(self._vault.root, None)

        target_id = select_node_id if select_node_id in item_map else self._vault.root.id
        target_item = item_map.get(target_id)
        if target_item is not None:
            self.tree.setCurrentItem(target_item)
            # Ensure ancestors are expanded so selected item is visible
            anc = target_item.parent()
            while anc is not None:
                anc.setExpanded(True)
                anc = anc.parent()
        self._suppress_select = False

    def select_node(self, node_id: str) -> None:
        item = self._find_item(node_id)
        if item is not None:
            anc = item.parent()
            while anc is not None:
                anc.setExpanded(True)
                anc = anc.parent()
            self.tree.setCurrentItem(item)

    def _find_item(self, node_id: str) -> QTreeWidgetItem | None:
        def _walk(item: QTreeWidgetItem) -> QTreeWidgetItem | None:
            if item.data(0, NODE_ID_ROLE) == node_id:
                return item
            for i in range(item.childCount()):
                found = _walk(item.child(i))
                if found is not None:
                    return found
            return None

        for i in range(self.tree.topLevelItemCount()):
            found = _walk(self.tree.topLevelItem(i))
            if found is not None:
                return found
        return None

    def _collapse_to_root(self) -> None:
        self.tree.collapseAll()
        root_item = self.tree.topLevelItem(0)
        if root_item is not None:
            root_item.setExpanded(True)

    def _on_current_item_changed(self, current: QTreeWidgetItem | None, _prev) -> None:
        if self._suppress_select or current is None:
            return
        node_id = str(current.data(0, NODE_ID_ROLE) or "")
        if node_id:
            self.node_selected.emit(node_id)

    def _resolve_target_group(self, node_id: str | None = None) -> VaultNode | None:
        if self._vault is None:
            return None
        if not node_id:
            current = self.tree.currentItem()
            node_id = str(current.data(0, NODE_ID_ROLE) or "") if current else self._vault.root.id
        try:
            node = self._vault.find_by_id(node_id)
        except Exception:
            return self._vault.root
        if node.node_type == NodeType.GROUP:
            return node
        parent = self._vault.find_parent(node.id)
        return parent or self._vault.root

    def _show_add_menu(self) -> None:
        group = self._resolve_target_group()
        if group is None:
            return
        menu = self._build_group_create_menu(group.id)
        menu.exec(self.addBtn.mapToGlobal(self.addBtn.rect().bottomLeft()))

    def _build_group_create_menu(self, group_id: str) -> RoundMenu:
        menu = RoundMenu(parent=self)
        menu.addAction(
            Action(
                FluentIcon.FOLDER_ADD,
                t("tree.new_group"),
                triggered=lambda: self.create_group(group_id, default_template="empty"),
            )
        )
        menu.addAction(
            Action(
                FluentIcon.APPLICATION,
                t("tree.new_template"),
                triggered=lambda: self.create_group(group_id, default_template="login"),
            )
        )
        menu.addAction(
            Action(
                FluentIcon.ADD,
                t("tree.new_field"),
                triggered=lambda: self.create_field(group_id),
            )
        )
        menu.addSeparator()
        menu.addAction(
            Action(
                FluentIcon.DOCUMENT,
                t("tree.import_file"),
                triggered=lambda: self.import_files(group_id),
            )
        )
        menu.addAction(
            Action(
                FluentIcon.FOLDER,
                t("tree.import_folder"),
                triggered=lambda: self.import_folder(group_id),
            )
        )
        return menu

    def _on_context_menu(self, pos) -> None:
        if self._vault is None:
            return
        item = self.tree.itemAt(pos)
        if item is None:
            return
        self.tree.setCurrentItem(item)
        node_id = str(item.data(0, NODE_ID_ROLE) or "")
        node = self._vault.find_by_id(node_id)

        menu = RoundMenu(parent=self)
        if node.node_type == NodeType.GROUP:
            menu.addAction(
                Action(
                    FluentIcon.FOLDER_ADD,
                    t("tree.new_group"),
                    triggered=lambda: self.create_group(node.id, default_template="empty"),
                )
            )
            menu.addAction(
                Action(
                    FluentIcon.APPLICATION,
                    t("tree.new_template_short"),
                    triggered=lambda: self.create_group(node.id, default_template="login"),
                )
            )
            menu.addAction(
                Action(FluentIcon.ADD, t("tree.new_field"), triggered=lambda: self.create_field(node.id))
            )
            menu.addSeparator()
            menu.addAction(
                Action(FluentIcon.DOCUMENT, t("tree.import_file"), triggered=lambda: self.import_files(node.id))
            )
            menu.addAction(
                Action(
                    FluentIcon.FOLDER, t("tree.import_folder"), triggered=lambda: self.import_folder(node.id)
                )
            )
            menu.addSeparator()

        menu.addAction(
            Action(FluentIcon.SAVE_AS, t("tree.export_to"), triggered=lambda: self.export_node(node.id))
        )
        menu.addAction(
            Action(FluentIcon.EDIT, t("common.rename"), triggered=lambda: self.rename_node(node.id))
        )
        if node.id != self._vault.root.id:
            menu.addSeparator()
            menu.addAction(
                Action(FluentIcon.DELETE, t("common.delete"), triggered=lambda: self.delete_node(node.id))
            )

        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def create_group(self, parent_id: str, default_template: str = "empty") -> None:
        if self._vault is None:
            return
        dlg = TemplateCreateDialog(self.window(), default_key=default_template)
        if not dlg.exec():
            return
        new_group = create_template_group(dlg.template_key(), dlg.group_name())
        self._vault.add_child(parent_id, new_group)
        self.refresh(select_node_id=new_group.id)
        self.tree_mutated.emit()
        self.node_selected.emit(new_group.id)

    def create_field(self, parent_id: str, default_kind: FieldKind = FieldKind.TEXT) -> None:
        if self._vault is None:
            return
        dlg = FieldEditDialog(self.window(), title=t("fedit.new_title"), field_kind=default_kind)
        if not dlg.exec():
            return
        node = VaultNode.make_field(
            name=dlg.field_name(),
            value=dlg.field_value(),
            field_kind=dlg.current_kind(),
            note=dlg.field_note(),
            tags=dlg.field_tags(),
        )
        self._vault.add_child(parent_id, node)
        self.refresh(select_node_id=parent_id)
        self.tree_mutated.emit()
        self.node_selected.emit(parent_id)

    def import_files(self, parent_id: str) -> None:
        if self._vault is None:
            return
        paths, _ = QFileDialog.getOpenFileNames(
            self.window(), t("tree.dlg_import_files"), "", t("common.all_files")
        )
        if not paths:
            return
        count = 0
        last_id = parent_id
        for p in paths:
            node = import_file_node(Path(p))
            self._vault.add_child(parent_id, node)
            last_id = node.id
            count += 1
        self.refresh(select_node_id=last_id)
        self.tree_mutated.emit()
        self.node_selected.emit(last_id)
        self.status_message.emit(t("tree.imported_files", count=count))

    def import_folder(self, parent_id: str) -> None:
        if self._vault is None:
            return
        folder = QFileDialog.getExistingDirectory(self.window(), t("tree.dlg_import_folder"))
        if not folder:
            return
        group_node = import_directory_node(Path(folder))
        self._vault.add_child(parent_id, group_node)
        self.refresh(select_node_id=group_node.id)
        self.tree_mutated.emit()
        self.node_selected.emit(group_node.id)
        self.status_message.emit(t("tree.imported_folder", name=group_node.name))

    def rename_node(self, node_id: str) -> None:
        if self._vault is None:
            return
        node = self._vault.find_by_id(node_id)
        dlg = RenameNodeDialog(self.window(), current_name=node.name)
        if not dlg.exec():
            return
        self._vault.rename_node(node_id, dlg.new_name())
        self.refresh(select_node_id=node_id)
        self.tree_mutated.emit()
        self.node_selected.emit(node_id)

    def export_node(self, node_id: str) -> None:
        if self._vault is None:
            return
        node = self._vault.find_by_id(node_id)
        dest = QFileDialog.getExistingDirectory(
            self.window(), t("tree.dlg_export_title", name=node.name)
        )
        if not dest:
            return
        exported = export_node_to_dir(node, Path(dest))
        InfoBar.success(
            title=t("tree.export_done_title"),
            content=t("tree.export_done_msg", count=len(exported), dest=dest),
            parent=self.window(),
            position=InfoBarPosition.TOP,
            duration=3000,
        )

    def delete_node(self, node_id: str) -> None:
        if self._vault is None or node_id == self._vault.root.id:
            return
        node = self._vault.find_by_id(node_id)
        parent = self._vault.find_parent(node_id)
        confirm = MessageBox(
            t("tree.delete_title"),
            t("tree.delete_msg", name=node.name),
            self.window(),
        )
        confirm.yesButton.setText(t("tree.delete_yes"))
        confirm.cancelButton.setText(t("common.cancel"))
        if not confirm.exec():
            return
        self._vault.remove_node(node_id)
        fallback_id = parent.id if parent else self._vault.root.id
        self.refresh(select_node_id=fallback_id)
        self.tree_mutated.emit()
        self.node_selected.emit(fallback_id)

    def _on_external_paths_dropped(self, target_id: str, raw_paths: list[str]) -> None:
        if self._vault is None:
            return
        group = self._resolve_target_group(target_id)
        if group is None:
            return

        imported = 0
        last_id = group.id
        for raw in raw_paths:
            path = Path(raw)
            if path.is_dir():
                node = import_directory_node(path)
                self._vault.add_child(group.id, node)
                last_id = node.id
                imported += 1
            elif path.is_file():
                node = import_file_node(path)
                self._vault.add_child(group.id, node)
                last_id = node.id
                imported += 1

        if imported:
            self.refresh(select_node_id=last_id)
            self.tree_mutated.emit()
            self.node_selected.emit(last_id)
            self.status_message.emit(t("tree.dropped_msg", count=imported, name=group.name))

    def _on_internal_node_dropped(self, dragged_id: str, target_id: str) -> None:
        if self._vault is None:
            return
        target_group = self._resolve_target_group(target_id)
        if target_group is None:
            return
        try:
            self._vault.move_node(dragged_id, target_group.id)
        except InvalidTreeOperationError as exc:
            InfoBar.warning(
                t("tree.move_fail_title"), str(exc), parent=self.window(), position=InfoBarPosition.TOP
            )
            return
        self.refresh(select_node_id=dragged_id)
        self.tree_mutated.emit()
        self.node_selected.emit(dragged_id)
