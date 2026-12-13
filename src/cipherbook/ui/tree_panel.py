"""Recursive tree navigation panel with internal reparenting and OS file/folder drag-drop."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QEvent, QPoint, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QDragEnterEvent,
    QDragLeaveEvent,
    QDragMoveEvent,
    QDropEvent,
    QFont,
    QIcon,
    QPainter,
    QPainterPath,
    QPalette,
    QPen,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QStyledItemDelegate,
    QStyleOptionViewItem,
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
    TreeItemDelegate,
    TreeWidget,
    isDarkTheme,
    setCustomStyleSheet,
)

from cipherbook.core.exceptions import InvalidTreeOperationError
from cipherbook.core.history import FieldDeleteAction, FieldEditAction, FieldSnapshot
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
from cipherbook.ui.theme import UI_FONT_FAMILIES

NODE_ID_ROLE = Qt.ItemDataRole.UserRole
NODE_IS_GROUP_ROLE = Qt.ItemDataRole.UserRole + 1
NODE_NAME_ROLE = Qt.ItemDataRole.UserRole + 2
NODE_LEVEL_ROLE = Qt.ItemDataRole.UserRole + 3

_TREE_ICON_CACHE: dict[tuple[FluentIcon, bool], QIcon] = {}


def _cached_tree_icon(icon: FluentIcon) -> QIcon:
    key = (icon, isDarkTheme())
    cached = _TREE_ICON_CACHE.get(key)
    if cached is None:
        cached = icon.icon()
        _TREE_ICON_CACHE[key] = cached
    return cached


@dataclass(slots=True)
class _DropPlan:
    mode: str  # "into" | "outdent" | "reorder" | "external"
    target_parent_id: str
    insert_index: int
    highlight_rect: QRect | None
    line_y: int | None
    line_left_x: int
    preview_text: str


def icon_for_node(node: VaultNode) -> QIcon:
    """Choose a clean Fluent icon based on node type and field kind."""
    if node.node_type == NodeType.GROUP:
        return _cached_tree_icon(FluentIcon.FOLDER)
    if node.node_type == NodeType.FILE:
        if node.mime_type.startswith("image/"):
            return _cached_tree_icon(FluentIcon.PHOTO)
        return _cached_tree_icon(FluentIcon.DOCUMENT)
    if node.field_kind == FieldKind.SECRET:
        return _cached_tree_icon(FluentIcon.VPN)
    if node.field_kind == FieldKind.URL:
        return _cached_tree_icon(FluentIcon.LINK)
    if node.field_kind == FieldKind.NOTE:
        return _cached_tree_icon(FluentIcon.EDIT)
    return _cached_tree_icon(FluentIcon.TAG)


class _VaultTreeItemDelegate(TreeItemDelegate):
    """Custom delegate caching fonts, colors, and fixed row height for fast O(1) scrolling."""

    def __init__(self, parent) -> None:
        super().__init__(parent)
        self._row_size_hint = QSize(0, 36)
        self._group_font = QFont()
        self._group_font.setFamilies(UI_FONT_FAMILIES)
        self._group_font.setPixelSize(15)
        self._group_font.setWeight(QFont.Weight.DemiBold)
        self._group_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)

        self._item_font = QFont(self._group_font)
        self._item_font.setWeight(QFont.Weight.Medium)

        self._dark_text_color = QColor("#EDF1F7")
        self._light_text_color = QColor("#1F2937")

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        return self._row_size_hint

    def initStyleOption(self, option: QStyleOptionViewItem, index) -> None:
        QStyledItemDelegate.initStyleOption(self, option, index)
        is_group = bool(index.data(NODE_IS_GROUP_ROLE))
        option.font = self._group_font if is_group else self._item_font

        text_color = self._dark_text_color if isDarkTheme() else self._light_text_color
        option.palette.setColor(QPalette.ColorRole.Text, text_color)
        option.palette.setColor(QPalette.ColorRole.HighlightedText, text_color)


class _RecursiveTreeWidget(TreeWidget):
    """TreeWidget with enlarged branch chevrons and deferred drop updates synced with Vault."""

    external_paths_dropped = Signal(str, list)
    internal_node_dropped = Signal(str, str, int)
    drop_preview_changed = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._drop_plan: _DropPlan | None = None
        self._last_hover_id: str = ""
        self._branch_pen_dark = QPen(
            QColor("#CBD5E1"), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin
        )
        self._branch_pen_light = QPen(
            QColor("#4B5563"), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin
        )
        self.setHeaderHidden(True)
        self.setUniformRowHeights(True)
        self.setDragEnabled(True)
        self.setAcceptDrops(True)
        self.setDropIndicatorShown(False)
        self.setDragDropMode(QAbstractItemView.DragDropMode.DragDrop)
        self.setDefaultDropAction(Qt.DropAction.MoveAction)
        self.setItemDelegate(_VaultTreeItemDelegate(self))
        self.setIconSize(QSize(18, 18))
        self.setIndentation(24)
        v_smooth = getattr(getattr(self, "scrollDelagate", None), "verticalSmoothScroll", None)
        if v_smooth is not None:
            for eng_name in ("fixedStepScrollEngine", "adaptiveScrollEngine"):
                eng = getattr(v_smooth, eng_name, None)
                if eng is not None:
                    eng.duration = 150
                    eng.stepRatio = 1.8
        setCustomStyleSheet(
            self,
            """
            QTreeView {
                background-color: #FFFFFF;
                border: 1px solid #E5E7EB;
                border-radius: 10px;
                padding: 6px;
                color: #1F2937;
            }
            QTreeView::item {
                height: 36px;
                padding-left: 8px;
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
            }
            """,
            """
            QTreeView {
                background-color: #23262C;
                border: 1px solid #30343D;
                border-radius: 10px;
                padding: 6px;
                color: #EDF1F7;
            }
            QTreeView::item {
                height: 36px;
                padding-left: 8px;
                border-radius: 6px;
                color: #EDF1F7;
            }
            QTreeView::item:hover {
                background-color: rgba(255, 255, 255, 0.07);
                color: #FFFFFF;
            }
            QTreeView::item:selected {
                background-color: rgba(59, 130, 246, 0.25);
                color: #FFFFFF;
            }
            """,
        )

    @staticmethod
    def _item_level(item: QTreeWidgetItem) -> int:
        level = 0
        cur = item.parent()
        while cur is not None:
            level += 1
            cur = cur.parent()
        return level

    def drawBranches(self, painter: QPainter, rect, index) -> None:
        # 仅对含子节点的行绘制放大加粗的矢量折叠箭头，替换掉过小的内置箭头
        if not index.isValid() or not self.model().hasChildren(index):
            return
        raw_level = index.data(NODE_LEVEL_ROLE)
        if raw_level is not None:
            level = int(raw_level)
        else:
            item = self.itemFromIndex(index)
            if item is None:
                return
            level = self._item_level(item)
        indent = self.indentation()
        cx = level * indent + indent / 2.0
        cy = rect.center().y() + 0.5

        path = QPainterPath()
        if self.isExpanded(index):
            # 向下展开箭头 (v)
            path.moveTo(cx - 5.5, cy - 2.5)
            path.lineTo(cx, cy + 3.5)
            path.lineTo(cx + 5.5, cy - 2.5)
        else:
            # 向右折叠箭头 (>)
            path.moveTo(cx - 2.5, cy - 5.5)
            path.lineTo(cx + 3.5, cy)
            path.lineTo(cx - 2.5, cy + 5.5)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(self._branch_pen_dark if isDarkTheme() else self._branch_pen_light)
        painter.drawPath(path)
        painter.restore()

    def viewportEvent(self, event):
        if event.type() == QEvent.Type.MouseButtonPress and event.button() == Qt.MouseButton.LeftButton:
            pos = event.position().toPoint() if hasattr(event, "position") else event.pos()
            index = self.indexAt(pos)
            item = self.itemFromIndex(index)
            if item is not None and item.childCount() > 0:
                level = self._item_level(item)
                indent = self.indentation()
                branch_left = level * indent
                branch_right = (level + 1) * indent + 6
                if branch_left <= pos.x() <= branch_right:
                    if self.isExpanded(index):
                        self.collapse(index)
                    else:
                        self.expand(index)
                    return True
        return super().viewportEvent(event)

    def _target_group_id_at(self, pos) -> str:
        item = self.itemAt(pos)
        if item is not None:
            return str(item.data(0, NODE_ID_ROLE) or "")
        root_item = self.topLevelItem(0)
        return str(root_item.data(0, NODE_ID_ROLE) or "") if root_item else ""

    @staticmethod
    def _clean_item_name(item: QTreeWidgetItem) -> str:
        name = item.data(0, NODE_NAME_ROLE)
        return str(name) if name else item.text(0)

    @staticmethod
    def _is_descendant_or_self(candidate: QTreeWidgetItem | None, ancestor: QTreeWidgetItem) -> bool:
        cur = candidate
        while cur is not None:
            if cur is ancestor:
                return True
            cur = cur.parent()
        return False

    def _current_dragged_item(self) -> QTreeWidgetItem | None:
        selected = self.selectedItems()
        return selected[0] if selected else self.currentItem()

    def _clear_drop_plan(self) -> None:
        had_plan = self._drop_plan is not None
        self._drop_plan = None
        self._last_hover_id = ""
        if had_plan:
            self.viewport().update()
            self.drop_preview_changed.emit("")

    def compute_drop_plan(
        self, pos: QPoint, dragged_item: QTreeWidgetItem | None, *, is_external: bool = False
    ) -> _DropPlan | None:
        root_item = self.topLevelItem(0)
        if root_item is None:
            return None

        hover_item = self.itemAt(pos)
        hover_id = str(hover_item.data(0, NODE_ID_ROLE) or "") if hover_item is not None else ""
        prev_plan = self._drop_plan
        same_hover = bool(hover_item is not None and hover_id == self._last_hover_id)

        if is_external:
            target_item = hover_item or root_item
            while target_item is not None and not bool(target_item.data(0, NODE_IS_GROUP_ROLE)):
                target_item = target_item.parent()
            if target_item is None:
                target_item = root_item
            target_id = str(target_item.data(0, NODE_ID_ROLE) or "")
            if not target_id:
                return None
            return _DropPlan(
                mode="external",
                target_parent_id=target_id,
                insert_index=-1,
                highlight_rect=self.visualItemRect(target_item),
                line_y=None,
                line_left_x=0,
                preview_text=t("tree.drop_external", target=self._clean_item_name(target_item)),
            )

        if dragged_item is None or dragged_item.parent() is None:
            return None
        dragged_id = str(dragged_item.data(0, NODE_ID_ROLE) or "")
        dragged_parent = dragged_item.parent()
        assert dragged_parent is not None
        if not dragged_id:
            return None

        indent = max(1, self.indentation())

        # 拖到列表底部空白处时，支持直落根目录末尾
        if hover_item is None:
            root_id = str(root_item.data(0, NODE_ID_ROLE) or "")
            if not root_id:
                return None
            last_idx = max(0, root_item.childCount() - 1)
            last_child = root_item.child(last_idx) if root_item.childCount() else root_item
            line_y = self.visualItemRect(last_child).bottom() if last_child else self.viewport().height() - 6
            mode = "reorder" if dragged_parent is root_item else "outdent"
            preview_key = "tree.drop_reorder" if mode == "reorder" else "tree.drop_outdent"
            return _DropPlan(
                mode=mode,
                target_parent_id=root_id,
                insert_index=-1,
                highlight_rect=None,
                line_y=line_y,
                line_left_x=indent,
                preview_text=t(preview_key, target=self._clean_item_name(root_item)),
            )

        rect = self.visualItemRect(hover_item)
        hover_level = self._item_level(hover_item)

        # 向左横向拖入上级缩进列时，带滞回区按水平缩进深度计算目标祖先层级，防止边界 1px 抖动
        outdent_threshold = (
            (hover_level * indent + 6)
            if (same_hover and prev_plan is not None and prev_plan.mode == "outdent")
            else (hover_level * indent - 4)
        )
        if hover_level >= 1 and pos.x() < outdent_threshold:
            col = max(0, pos.x() // indent)
            desired_parent_level = 0 if hover_level <= 1 else max(0, min(col - 1, hover_level - 2))
            if (
                hover_level > 1
                and same_hover
                and prev_plan is not None
                and prev_plan.mode == "outdent"
            ):
                prev_level = max(0, (prev_plan.line_left_x // indent) - 1)
                if desired_parent_level < prev_level and pos.x() >= (prev_level + 1) * indent - 4:
                    desired_parent_level = prev_level
                elif desired_parent_level > prev_level and pos.x() < (prev_level + 2) * indent + 4:
                    desired_parent_level = prev_level

            # 构造从根目录到当前悬停行所属路径的祖先链，定位对应层级的父目录与落点索引
            chain: list[QTreeWidgetItem] = []
            cur: QTreeWidgetItem | None = hover_item
            while cur is not None:
                chain.append(cur)
                cur = cur.parent()
            chain.reverse()  # chain[0] == root_item (level 0), chain[L] == item at level L

            if desired_parent_level < len(chain) - 1:
                target_parent_item = chain[desired_parent_level]
                branch_child = chain[desired_parent_level + 1]
                if (
                    bool(target_parent_item.data(0, NODE_IS_GROUP_ROLE))
                    and target_parent_item is not dragged_parent
                    and not self._is_descendant_or_self(target_parent_item, dragged_item)
                ):
                    target_id = str(target_parent_item.data(0, NODE_ID_ROLE) or "")
                    insert_idx = target_parent_item.indexOfChild(branch_child) + 1
                    return _DropPlan(
                        mode="outdent",
                        target_parent_id=target_id,
                        insert_index=insert_idx,
                        highlight_rect=None,
                        line_y=rect.bottom(),
                        line_left_x=(desired_parent_level + 1) * indent,
                        preview_text=t("tree.drop_outdent", target=self._clean_item_name(target_parent_item)),
                    )

        if hover_item is dragged_item or self._is_descendant_or_self(hover_item, dragged_item):
            return None

        hover_parent = hover_item.parent()
        hover_is_group = bool(hover_item.data(0, NODE_IS_GROUP_ROLE))
        rel_y = (pos.y() - rect.top()) / max(1, rect.height())

        # 对分组行的“移入”和“同级重排”施加滞回区间，防止行边缘交界反复跳变
        top_thresh = 0.22
        bottom_thresh = 0.78
        if same_hover and prev_plan is not None:
            if prev_plan.mode == "into":
                top_thresh = 0.14
                bottom_thresh = 0.86
            elif prev_plan.mode == "reorder":
                top_thresh = 0.30
                bottom_thresh = 0.70

        allow_bottom_reorder = not (hover_is_group and hover_item.isExpanded() and hover_item.childCount() > 0)
        in_reorder_zone = hover_parent is not None and (
            (not hover_is_group)
            or rel_y < top_thresh
            or (rel_y > bottom_thresh and allow_bottom_reorder)
        )
        if in_reorder_zone and hover_parent is not None:
            idx_in_parent = hover_parent.indexOfChild(hover_item)
            if hover_is_group:
                place_before = rel_y < 0.5
            else:
                split_y = 0.50
                if same_hover and prev_plan is not None and prev_plan.mode == "reorder":
                    split_y = 0.58 if prev_plan.insert_index <= idx_in_parent else 0.42
                place_before = rel_y < split_y
            insert_idx = idx_in_parent if place_before else idx_in_parent + 1

            is_noop_adjacent = (
                hover_parent is dragged_parent
                and insert_idx in (dragged_parent.indexOfChild(dragged_item), dragged_parent.indexOfChild(dragged_item) + 1)
            )
            if not is_noop_adjacent:
                line_y = rect.top() if place_before else rect.bottom()
                parent_id = str(hover_parent.data(0, NODE_ID_ROLE) or "")
                return _DropPlan(
                    mode="reorder",
                    target_parent_id=parent_id,
                    insert_index=insert_idx,
                    highlight_rect=None,
                    line_y=line_y,
                    line_left_x=max(indent, hover_level * indent),
                    preview_text=t("tree.drop_reorder", target=self._clean_item_name(hover_parent)),
                )
            if not hover_is_group:
                return None

        target_group_item = hover_item if hover_is_group else (hover_parent or root_item)
        if self._is_descendant_or_self(target_group_item, dragged_item):
            return None
        target_id = str(target_group_item.data(0, NODE_ID_ROLE) or "")
        if not target_id or target_id == dragged_id:
            return None
        return _DropPlan(
            mode="into",
            target_parent_id=target_id,
            insert_index=-1,
            highlight_rect=self.visualItemRect(target_group_item),
            line_y=None,
            line_left_x=0,
            preview_text=t("tree.drop_into", target=self._clean_item_name(target_group_item)),
        )

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        is_ext = event.mimeData().hasUrls()
        if is_ext or event.source() is self:
            pos = event.position().toPoint()
            dragged = None if is_ext else self._current_dragged_item()
            hover_item = self.itemAt(pos)
            self._drop_plan = self.compute_drop_plan(pos, dragged, is_external=is_ext)
            self._last_hover_id = str(hover_item.data(0, NODE_ID_ROLE) or "") if hover_item is not None else ""
            self.drop_preview_changed.emit(self._drop_plan.preview_text if self._drop_plan else "")
            self.viewport().update()
            event.acceptProposedAction()
            return
        super().dragEnterEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        is_ext = event.mimeData().hasUrls()
        if is_ext or event.source() is self:
            pos = event.position().toPoint()
            dragged = None if is_ext else self._current_dragged_item()
            hover_item = self.itemAt(pos)
            prev_plan = self._drop_plan
            plan = self.compute_drop_plan(pos, dragged, is_external=is_ext)
            self._drop_plan = plan
            self._last_hover_id = str(hover_item.data(0, NODE_ID_ROLE) or "") if hover_item is not None else ""
            if plan != prev_plan:
                self.drop_preview_changed.emit(plan.preview_text if plan else "")
                self.viewport().update()
            if plan is not None or is_ext:
                event.acceptProposedAction()
            else:
                event.ignore()
            return
        super().dragMoveEvent(event)

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        self._clear_drop_plan()
        super().dragLeaveEvent(event)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        plan = self._drop_plan
        if plan is None:
            return
        painter = QPainter(self.viewport())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        accent = QColor("#3B82F6" if isDarkTheme() else "#0F6CBD")

        if plan.highlight_rect is not None and plan.line_y is None:
            fill = QColor(accent)
            fill.setAlpha(36 if isDarkTheme() else 26)
            painter.setBrush(fill)
            painter.setPen(QPen(accent, 1.5))
            painter.drawRoundedRect(plan.highlight_rect.adjusted(2, 1, -2, -1), 6, 6)

        if plan.line_y is not None:
            y = max(2, min(plan.line_y, self.viewport().height() - 3))
            x1 = max(6, min(plan.line_left_x, self.viewport().width() - 24))
            x2 = max(x1 + 12, self.viewport().width() - 8)
            painter.setPen(QPen(accent, 2.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawLine(x1, y, x2, y)
            painter.setBrush(accent)
            painter.drawEllipse(QPoint(x1, y), 4, 4)

        painter.end()

    def dropEvent(self, event: QDropEvent) -> None:
        pos = event.position().toPoint()
        is_ext = event.mimeData().hasUrls()
        dragged = None if is_ext else self._current_dragged_item()
        plan = self.compute_drop_plan(pos, dragged, is_external=is_ext)
        self._clear_drop_plan()

        if is_ext:
            target_id = plan.target_parent_id if plan else self._target_group_id_at(pos)
            paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
            if paths and target_id:
                event.acceptProposedAction()
                # 延后至 dropEvent 返回后重建树，避免 Qt 拖拽收尾逻辑干扰视图更新
                QTimer.singleShot(0, lambda tid=target_id, ps=paths: self.external_paths_dropped.emit(tid, ps))
            return

        if event.source() is self:
            if dragged is not None and plan is not None:
                dragged_id = str(dragged.data(0, NODE_ID_ROLE) or "")
                if dragged_id and dragged_id != plan.target_parent_id:
                    QTimer.singleShot(
                        0,
                        lambda did=dragged_id, tid=plan.target_parent_id, idx=plan.insert_index: (
                            self.internal_node_dropped.emit(did, tid, idx)
                        ),
                    )
            # 设为 CopyAction 阻止 Qt 在 startDrag 结束后自动删除源行，交由 Vault 原子重绘
            event.setDropAction(Qt.DropAction.CopyAction)
            event.accept()
            return

        super().dropEvent(event)


class VaultTreePanel(QWidget):
    """Left panel displaying the infinite-depth recursive vault tree."""

    node_selected = Signal(str)
    tree_mutated = Signal()
    status_message = Signal(str)
    field_action_recorded = Signal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault: Vault | None = None
        self._suppress_select = False
        self._item_map: dict[str, QTreeWidgetItem] = {}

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

        # 使用悬浮在标题栏上方的透明鼠标穿透提示条，避免显示/隐藏推挤树视图引发闪烁反馈环
        self.dropPreviewBanner = QLabel("", self)
        self.dropPreviewBanner.setWordWrap(False)
        self.dropPreviewBanner.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.dropPreviewBanner.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.dropPreviewBanner.setFixedHeight(32)
        self.dropPreviewBanner.hide()
        setCustomStyleSheet(
            self.dropPreviewBanner,
            "QLabel { background-color: #E8F2FC; color: #0F6CBD; border: 1px solid rgba(15, 108, 189, 0.45); border-radius: 6px; padding: 4px 10px; font-weight: 600; }",
            "QLabel { background-color: #1E2D45; color: #93C5FD; border: 1px solid rgba(59, 130, 246, 0.55); border-radius: 6px; padding: 4px 10px; font-weight: 600; }",
        )

        self.expandAllBtn.clicked.connect(self.tree.expandAll)
        self.collapseAllBtn.clicked.connect(self._collapse_to_root)
        self.addBtn.clicked.connect(self._show_add_menu)
        self.tree.currentItemChanged.connect(self._on_current_item_changed)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)
        self.tree.external_paths_dropped.connect(self._on_external_paths_dropped)
        self.tree.internal_node_dropped.connect(self._on_internal_node_dropped)
        self.tree.drop_preview_changed.connect(self._on_drop_preview_changed)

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

    def refresh(
        self,
        select_node_id: str | None = None,
        force_expand_ids: set[str] | None = None,
    ) -> None:
        if self._vault is None:
            self._item_map.clear()
            self.tree.clear()
            return

        # 重建树前记录已展开的分组 ID 与当前选中项，增删改节点后保持界面展开状态
        expanded_ids = self._collect_expanded_ids()
        if force_expand_ids:
            expanded_ids |= force_expand_ids
        if select_node_id is None:
            current = self.tree.currentItem()
            if current is not None:
                select_node_id = str(current.data(0, NODE_ID_ROLE) or "")

        self._suppress_select = True
        self.tree.setUpdatesEnabled(False)
        try:
            self.tree.clear()

            item_map: dict[str, QTreeWidgetItem] = {}
            to_expand: list[QTreeWidgetItem] = []

            def _build_item(
                node: VaultNode, parent_item: QTreeWidgetItem | None, level: int
            ) -> QTreeWidgetItem:
                label = node.name
                if node.node_type == NodeType.GROUP and node.children:
                    label = f"{node.name} ({len(node.children)})"
                elif node.node_type == NodeType.FILE:
                    label = f"{node.name} [{format_size(node.size)}]"

                item = QTreeWidgetItem([label])
                item.setData(0, NODE_ID_ROLE, node.id)
                item.setData(0, NODE_IS_GROUP_ROLE, node.node_type == NodeType.GROUP)
                item.setData(0, NODE_NAME_ROLE, node.name)
                item.setData(0, NODE_LEVEL_ROLE, level)
                item.setIcon(0, icon_for_node(node))
                item.setToolTip(0, node.note or node.name)
                item_map[node.id] = item

                if parent_item is not None:
                    parent_item.addChild(item)

                for child in node.children:
                    _build_item(child, item, level + 1)

                if node.id == self._vault.root.id or node.id in expanded_ids:
                    to_expand.append(item)
                return item

            root_item = _build_item(self._vault.root, None, 0)
            self._item_map = item_map
            self.tree.addTopLevelItem(root_item)
            for exp_item in to_expand:
                exp_item.setExpanded(True)

            target_id = select_node_id if select_node_id in item_map else self._vault.root.id
            target_item = item_map.get(target_id)
            if target_item is not None:
                self.tree.setCurrentItem(target_item)
                # Ensure ancestors are expanded so selected item is visible
                anc = target_item.parent()
                while anc is not None:
                    anc.setExpanded(True)
                    anc = anc.parent()
                self.tree.scrollToItem(target_item)
            self.tree.updateGeometries()
            self.tree.viewport().update()
        finally:
            self.tree.setUpdatesEnabled(True)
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
        item = self._item_map.get(node_id)
        if item is not None and item.treeWidget() is self.tree:
            return item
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
        before = FieldSnapshot.from_node(node) if node.node_type == NodeType.FIELD else None
        dlg = RenameNodeDialog(self.window(), current_name=node.name)
        if not dlg.exec():
            return
        self._vault.rename_node(node_id, dlg.new_name())
        if before is not None:
            after = FieldSnapshot.from_node(node)
            if not before.content_equals(after):
                parent = self._vault.find_parent(node.id)
                self.field_action_recorded.emit(
                    FieldEditAction(
                        node_id=node.id,
                        parent_id=parent.id if parent else self._vault.root.id,
                        before=before,
                        after=after,
                    )
                )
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

        delete_action: FieldDeleteAction | None = None
        if node.node_type == NodeType.FIELD and parent is not None:
            child_idx = next((i for i, c in enumerate(parent.children) if c.id == node_id), 0)
            delete_action = FieldDeleteAction(
                node_id=node.id,
                parent_id=parent.id,
                child_index=child_idx,
                _field_name=node.name,
                node_snapshot=node.to_dict(),
            )

        self._vault.remove_node(node_id)
        fallback_id = parent.id if parent else self._vault.root.id
        if delete_action is not None:
            self.field_action_recorded.emit(delete_action)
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
            self.refresh(select_node_id=last_id, force_expand_ids={group.id})
            self.tree_mutated.emit()
            self.node_selected.emit(last_id)
            self.status_message.emit(t("tree.dropped_msg", count=imported, name=group.name))

    def _position_drop_banner(self) -> None:
        self.dropPreviewBanner.setGeometry(10, 8, max(80, self.width() - 20), 32)
        self.dropPreviewBanner.raise_()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._position_drop_banner()

    def _on_drop_preview_changed(self, text: str) -> None:
        if text:
            self.dropPreviewBanner.setText(text)
            self._position_drop_banner()
            self.dropPreviewBanner.show()
        else:
            self.dropPreviewBanner.clear()
            self.dropPreviewBanner.hide()

    def _on_internal_node_dropped(self, dragged_id: str, target_id: str, insert_index: int = -1) -> None:
        if self._vault is None:
            return
        target_group = self._resolve_target_group(target_id)
        if target_group is None:
            return
        try:
            self._vault.move_node(dragged_id, target_group.id, index=insert_index)
        except InvalidTreeOperationError as exc:
            InfoBar.warning(
                t("tree.move_fail_title"), str(exc), parent=self.window(), position=InfoBarPosition.TOP
            )
            return
        self.refresh(select_node_id=dragged_id, force_expand_ids={target_group.id})
        self.tree_mutated.emit()
        self.node_selected.emit(dragged_id)
