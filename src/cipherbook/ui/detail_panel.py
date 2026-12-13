"""Right-hand detail panel with breadcrumb navigation, 1Password-style cards, and in-memory file preview."""

from __future__ import annotations

import webbrowser
from pathlib import Path

from PySide6.QtCore import (
    QEasingCurve,
    QEvent,
    QMimeData,
    QPoint,
    QPropertyAnimation,
    QRect,
    Qt,
    QTimer,
    QUrl,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QDesktopServices,
    QDragEnterEvent,
    QDragLeaveEvent,
    QDragMoveEvent,
    QDropEvent,
    QIcon,
    QMouseEvent,
    QPainter,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)
from qfluentwidgets import (
    BodyLabel,
    BreadcrumbBar,
    CaptionLabel,
    FluentIcon,
    InfoBar,
    InfoBarPosition,
    MessageBox,
    ProgressBar,
    PushButton,
    SimpleCardWidget,
    SmoothScrollArea,
    StrongBodyLabel,
    SubtitleLabel,
    TitleLabel,
    ToggleToolButton,
    ToolButton,
    isDarkTheme,
)

from cipherbook.core.history import (
    FieldDeleteAction,
    FieldEditAction,
    FieldReorderAction,
    FieldSnapshot,
)
from cipherbook.core.i18n import get_language, t
from cipherbook.core.models import (
    FieldKind,
    NodeType,
    Vault,
    VaultNode,
    create_template_group,
    export_node_to_dir,
    format_local_time,
    format_size,
    import_directory_node,
    import_file_node,
)
from cipherbook.core.password_gen import evaluate_password_strength
from cipherbook.ui.dialogs.node_dialogs import (
    FieldEditDialog,
    RenameNodeDialog,
    TemplateCreateDialog,
)
from cipherbook.ui.widgets import ClickableCaptionLabel, ClickableLabel

IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg", ".ico"})
TEXT_EXTENSIONS = frozenset(
    {
        ".txt",
        ".md",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".html",
        ".css",
        ".js",
        ".ts",
        ".py",
        ".ps1",
        ".sh",
        ".sql",
        ".csv",
        ".log",
        ".pem",
        ".pub",
        ".key",
        ".env",
    }
)
MAX_TEXT_PREVIEW_BYTES = 512 * 1024
FIELD_REORDER_MIME = "application/x-cipherbook-field-id"

_ICON_CACHE: dict[tuple[FluentIcon, bool], QIcon] = {}


def _cached_icon(icon: FluentIcon) -> QIcon:
    key = (icon, isDarkTheme())
    cached = _ICON_CACHE.get(key)
    if cached is None:
        cached = icon.icon()
        _ICON_CACHE[key] = cached
    return cached


class _FieldDragHandle(QLabel):
    """Visual grip indicator (⋮⋮) paired with card-wide live vertical drag-and-drop."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("⋮⋮", parent)
        self.setObjectName("FieldDragHandle")
        self.setFixedSize(22, 28)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setToolTip(t("detail.drag_reorder_tip"))


class _DraggableFieldCard(SimpleCardWidget):
    """Field card allowing live-sliding drag only inside its left/middle content zone."""

    def __init__(self, field_id: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._field_id = field_id
        self._drag_start_global: QPoint | None = None
        self._drag_started = False
        self._drag_zone: QWidget | None = None
        self._drag_children: set[QWidget] = set()

    def set_drag_zone(self, zone: QWidget) -> None:
        self._drag_zone = zone
        zone.installEventFilter(self)

    def register_drag_child(self, widget: QWidget) -> None:
        self._drag_children.add(widget)
        widget.installEventFilter(self)

    def _find_reorder_list(self) -> _ReorderableFieldList | None:
        p = self.parentWidget()
        while p is not None:
            if isinstance(p, _ReorderableFieldList):
                return p
            p = p.parentWidget()
        return None

    def set_dragging_visual(self, active: bool) -> None:
        if active:
            accent = "#3B82F6" if isDarkTheme() else "#0F6CBD"
            self.setStyleSheet(f"SimpleCardWidget {{ border: 1.5px solid {accent}; border-radius: 8px; }}")
            if self._drag_zone is not None:
                self._drag_zone.setCursor(Qt.CursorShape.ClosedHandCursor)
        else:
            self.setStyleSheet("")
            if self._drag_zone is not None:
                self._drag_zone.setCursor(Qt.CursorShape.OpenHandCursor)

    def eventFilter(self, watched, event) -> bool:
        if watched is not self._drag_zone and watched not in self._drag_children:
            return super().eventFilter(watched, event)
        etype = event.type()
        if etype == QEvent.Type.MouseButtonPress and isinstance(event, QMouseEvent):
            if event.button() == Qt.MouseButton.LeftButton:
                self._drag_start_global = event.globalPosition().toPoint()
                self._drag_started = False
                if watched is self._drag_zone and self._drag_zone is not None:
                    self._drag_zone.setCursor(Qt.CursorShape.ClosedHandCursor)
                    event.accept()
                    return True
        elif etype == QEvent.Type.MouseMove and isinstance(event, QMouseEvent):
            if (event.buttons() & Qt.MouseButton.LeftButton) and (
                self._drag_started or self._drag_start_global is not None
            ):
                cur_global = event.globalPosition().toPoint()
                field_list = self._find_reorder_list()
                if not self._drag_started and self._drag_start_global is not None:
                    if (cur_global - self._drag_start_global).manhattanLength() >= QApplication.startDragDistance():
                        if field_list is not None and field_list.begin_live_drag(self, self._drag_start_global):
                            self._drag_started = True
                            self._drag_start_global = None
                if self._drag_started and field_list is not None:
                    field_list.update_live_drag(cur_global)
                    return True
        elif etype == QEvent.Type.MouseButtonRelease and isinstance(event, QMouseEvent):
            self._drag_start_global = None
            if self._drag_zone is not None:
                self._drag_zone.setCursor(Qt.CursorShape.OpenHandCursor)
            if self._drag_started:
                self._drag_started = False
                field_list = self._find_reorder_list()
                if field_list is not None:
                    field_list.finish_live_drag()
                return True
            if watched is self._drag_zone:
                return True
        return super().eventFilter(watched, event)


class _ReorderableFieldList(QWidget):
    """Vertical field card container with real-time sibling sliding animation during drag."""

    reorder_requested = Signal(str, int)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._cards: list[QWidget] = []
        self._drop_slot: int | None = None

        # Live interactive sliding state
        self._dragging_card: _DraggableFieldCard | None = None
        self._orig_index: int = -1
        self._target_index: int = -1
        self._other_cards: list[QWidget] = []
        self._slot_y_for_dragged: list[int] = []
        self._slot_top_margin: int = 8
        self._slot_spacing: int = 12
        self._drag_press_global_y: int = 0
        self._drag_start_card_y: int = 0
        self._drag_start_scroll_y: int = 0
        self._last_global_pos: QPoint = QPoint()
        self._placeholder_rect: QRect | None = None
        self._animations: dict[int, QPropertyAnimation] = {}
        self._autoscroll_timer = QTimer(self)
        self._autoscroll_timer.setInterval(16)
        self._autoscroll_timer.timeout.connect(self._on_autoscroll_tick)

        self.setAcceptDrops(True)
        handle_color = "#8A94A6" if isDarkTheme() else "#9CA3AF"
        self.setStyleSheet(
            f"_ReorderableFieldList {{ background: transparent; }}"
            f"QLabel#FieldDragHandle {{ color: {handle_color}; font-size: 15px; font-weight: 700; "
            f"background: transparent; border-radius: 4px; }}"
            f"QLabel#FieldDragHandle:hover {{ background-color: rgba(128, 128, 128, 0.14); }}"
        )
        self._list_layout = QVBoxLayout(self)
        self._list_layout.setContentsMargins(0, 8, 0, 8)
        self._list_layout.setSpacing(12)

    def _find_scroll_area(self) -> QScrollArea | None:
        p = self.parentWidget()
        while p is not None:
            if isinstance(p, QScrollArea):
                return p
            p = p.parentWidget()
        return None

    def _current_scroll_y(self) -> int:
        sa = self._find_scroll_area()
        return sa.verticalScrollBar().value() if sa is not None else 0

    def begin_live_drag(self, card: _DraggableFieldCard, start_global_pos: QPoint) -> bool:
        if len(self._cards) <= 1 or card not in self._cards:
            return False
        self._orig_index = self._cards.index(card)
        self._target_index = self._orig_index
        self._dragging_card = card
        self._other_cards = [c for c in self._cards if c is not card]
        self._slot_top_margin = self._cards[0].geometry().top()
        self._slot_spacing = self._list_layout.spacing()
        self._drag_press_global_y = start_global_pos.y()
        self._drag_start_card_y = card.y()
        self._drag_start_scroll_y = self._current_scroll_y()
        self._last_global_pos = start_global_pos

        # 预先计算拖拽卡处于每个目标槽位时的精确 Y 起点，支持不同高度字段卡互换
        slot_ys: list[int] = []
        for k in range(len(self._cards)):
            ordered = self._other_cards[:k] + [card] + self._other_cards[k:]
            y = self._slot_top_margin
            for c in ordered:
                if c is card:
                    slot_ys.append(y)
                    break
                y += c.height() + self._slot_spacing
        self._slot_y_for_dragged = slot_ys

        self.setMinimumHeight(self.height())
        self._list_layout.setEnabled(False)
        card.raise_()
        card.set_dragging_visual(True)
        self._placeholder_rect = QRect(card.geometry())
        self._autoscroll_timer.start()
        self.update()
        return True

    def update_live_drag(self, cur_global_pos: QPoint) -> None:
        card = self._dragging_card
        if card is None:
            return
        self._last_global_pos = cur_global_pos
        scroll_dy = self._current_scroll_y() - self._drag_start_scroll_y
        dy = (cur_global_pos.y() - self._drag_press_global_y) + scroll_dy
        max_y = max(0, self.height() - card.height())
        new_y = max(0, min(self._drag_start_card_y + dy, max_y))
        card.move(card.x(), new_y)

        dragged_center_y = new_y + card.height() / 2.0
        best_idx = min(
            range(len(self._slot_y_for_dragged)),
            key=lambda idx: abs(dragged_center_y - (self._slot_y_for_dragged[idx] + card.height() / 2.0)),
        )
        if best_idx != self._target_index:
            cur_dist = abs(
                dragged_center_y - (self._slot_y_for_dragged[self._target_index] + card.height() / 2.0)
            )
            best_dist = abs(
                dragged_center_y - (self._slot_y_for_dragged[best_idx] + card.height() / 2.0)
            )
            if cur_dist - best_dist >= 6.0 or best_dist < 8.0:
                self._target_index = best_idx
                self._animate_siblings_for_target(best_idx)
        self.update()

    def _animate_siblings_for_target(self, target_idx: int) -> None:
        card = self._dragging_card
        if card is None:
            return
        ordered = self._other_cards[:target_idx] + [card] + self._other_cards[target_idx:]
        y = self._slot_top_margin
        for c in ordered:
            h = c.height()
            target_rect = QRect(c.x(), y, c.width(), h)
            if c is card:
                self._placeholder_rect = target_rect
            else:
                key = id(c)
                prev_anim = self._animations.pop(key, None)
                if prev_anim is not None:
                    prev_anim.stop()
                if c.geometry() != target_rect:
                    anim = QPropertyAnimation(c, b"geometry", self)
                    anim.setDuration(150)
                    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                    anim.setStartValue(c.geometry())
                    anim.setEndValue(target_rect)
                    anim.start()
                    self._animations[key] = anim
            y += h + self._slot_spacing

    def _on_autoscroll_tick(self) -> None:
        if self._dragging_card is None:
            self._autoscroll_timer.stop()
            return
        sa = self._find_scroll_area()
        if sa is None:
            return
        vp = sa.viewport()
        bar = sa.verticalScrollBar()
        vp_y = vp.mapFromGlobal(self._last_global_pos).y()
        edge = 48
        step = 0
        if vp_y < edge and bar.value() > bar.minimum():
            step = -max(3, min(12, int((edge - max(0, vp_y)) / 4)))
        elif vp_y > vp.height() - edge and bar.value() < bar.maximum():
            step = max(3, min(12, int((vp_y - (vp.height() - edge)) / 4)))
        if step != 0:
            bar.setValue(bar.value() + step)
            self.update_live_drag(self._last_global_pos)

    def finish_live_drag(self, *, cancel: bool = False) -> None:
        card = self._dragging_card
        if card is None:
            return
        self._autoscroll_timer.stop()
        for anim in self._animations.values():
            anim.stop()
        self._animations.clear()

        orig = self._orig_index
        target = self._target_index
        field_id = str(card.property("field_id") or "")

        card.set_dragging_visual(False)
        self._dragging_card = None
        self._other_cards = []
        self._slot_y_for_dragged = []
        self._placeholder_rect = None
        self._list_layout.setEnabled(True)
        self.setMinimumHeight(0)
        self.update()

        if not cancel and target != orig and field_id:
            slot = target + 1 if target > orig else target
            QTimer.singleShot(0, lambda fid=field_id, s=slot: self.reorder_requested.emit(fid, s))
        else:
            self._list_layout.activate()

    def add_field_card(self, field_id: str, card: QWidget) -> None:
        card.setProperty("field_id", field_id)
        self._cards.append(card)
        self._list_layout.addWidget(card)

    def compute_drop_slot(self, pos: QPoint) -> int:
        for i, card in enumerate(self._cards):
            if pos.y() < card.geometry().center().y():
                return i
        return len(self._cards)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasFormat(FIELD_REORDER_MIME):
            self._drop_slot = self.compute_drop_slot(event.position().toPoint())
            self.update()
            event.acceptProposedAction()
            return
        super().dragEnterEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        if event.mimeData().hasFormat(FIELD_REORDER_MIME):
            slot = self.compute_drop_slot(event.position().toPoint())
            if slot != self._drop_slot:
                self._drop_slot = slot
                self.update()
            event.acceptProposedAction()
            return
        super().dragMoveEvent(event)

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        if self._drop_slot is not None:
            self._drop_slot = None
            self.update()
        super().dragLeaveEvent(event)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if self._placeholder_rect is not None:
            painter = QPainter(self)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            accent = QColor("#3B82F6" if isDarkTheme() else "#0F6CBD")
            fill = QColor(accent)
            fill.setAlpha(28 if isDarkTheme() else 18)
            painter.setBrush(fill)
            painter.setPen(QPen(accent, 1.5, Qt.PenStyle.DashLine))
            painter.drawRoundedRect(self._placeholder_rect.adjusted(1, 1, -1, -1), 8, 8)
            painter.end()
            return

        slot = self._drop_slot
        if slot is None or not self._cards:
            return
        if slot <= 0:
            y = max(4, self._cards[0].geometry().top() - 4)
        elif slot >= len(self._cards):
            y = min(self.height() - 4, self._cards[-1].geometry().bottom() + 4)
        else:
            y = (self._cards[slot - 1].geometry().bottom() + self._cards[slot].geometry().top()) // 2

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        accent = QColor("#3B82F6" if isDarkTheme() else "#0F6CBD")
        painter.setPen(QPen(accent, 2.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawLine(8, y, max(20, self.width() - 8), y)
        painter.setBrush(accent)
        painter.drawEllipse(QPoint(8, y), 4, 4)
        painter.drawEllipse(QPoint(max(20, self.width() - 8), y), 4, 4)
        painter.end()

    def dropEvent(self, event: QDropEvent) -> None:
        if event.mimeData().hasFormat(FIELD_REORDER_MIME):
            raw = bytes(event.mimeData().data(FIELD_REORDER_MIME)).decode("utf-8", errors="ignore")
            slot = self.compute_drop_slot(event.position().toPoint())
            self._drop_slot = None
            self.update()
            if raw:
                QTimer.singleShot(0, lambda fid=raw, s=slot: self.reorder_requested.emit(fid, s))
            event.acceptProposedAction()
            return
        super().dropEvent(event)


class VaultDetailPanel(QWidget):
    """Right-side recursive detail & editor view."""

    node_navigate = Signal(str)
    back_requested = Signal()
    tree_mutated = Signal()
    copy_requested = Signal(str, bool)
    field_action_recorded = Signal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault: Vault | None = None
        self._current_node_id: str | None = None
        self._updating_breadcrumb = False
        self._field_list_widget: _ReorderableFieldList | None = None
        self._group_pages: dict[str, tuple[tuple, SmoothScrollArea, _ReorderableFieldList | None]] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 14, 10)
        layout.setSpacing(10)

        # Back button + Breadcrumb navigation
        nav_row = QHBoxLayout()
        nav_row.setSpacing(8)
        self.backBtn = ToolButton(FluentIcon.LEFT_ARROW, self)
        self.backBtn.setToolTip(t("detail.back_parent_tip"))
        self.backBtn.setEnabled(False)
        self.backBtn.clicked.connect(self.back_requested.emit)
        self.breadcrumb = BreadcrumbBar(self)
        self.breadcrumb.currentItemChanged.connect(self._on_breadcrumb_clicked)
        nav_row.addWidget(self.backBtn)
        nav_row.addWidget(self.breadcrumb, 1)
        layout.addLayout(nav_row)

        # 使用常驻 QStackedWidget 页面池替代拆装 QScrollArea，彻底消除切层闪窗与重布局卡顿
        self.pageStack = QStackedWidget(self)
        self.pageStack.setStyleSheet("QStackedWidget { background: transparent; border: none; }")
        self._transientScroll = self._create_scroll_area()
        self.pageStack.addWidget(self._transientScroll)
        layout.addWidget(self.pageStack, 1)

        self._content_widget = QWidget(self._transientScroll)
        self._content_widget.setStyleSheet("background: transparent;")
        self._transientScroll.setWidget(self._content_widget)

    def _create_scroll_area(self) -> SmoothScrollArea:
        sa = SmoothScrollArea(self.pageStack)
        sa.setWidgetResizable(True)
        sa.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        v_smooth = getattr(getattr(sa, "scrollDelagate", None), "verticalSmoothScroll", None)
        if v_smooth is not None:
            for eng_name in ("fixedStepScrollEngine", "adaptiveScrollEngine"):
                eng = getattr(v_smooth, eng_name, None)
                if eng is not None:
                    eng.duration = 150
                    eng.stepRatio = 1.8
        return sa

    @property
    def scroll(self) -> SmoothScrollArea:
        cur = self.pageStack.currentWidget()
        return cur if isinstance(cur, SmoothScrollArea) else self._transientScroll

    @property
    def current_node_id(self) -> str | None:
        return self._current_node_id

    def invalidate_cache(self) -> None:
        if self.pageStack.currentWidget() is not self._transientScroll:
            self.pageStack.setCurrentWidget(self._transientScroll)
        for _, page, _ in list(self._group_pages.values()):
            self.pageStack.removeWidget(page)
            page.hide()
            page.deleteLater()
        self._group_pages.clear()

    @staticmethod
    def _group_fingerprint(group: VaultNode) -> tuple:
        return (
            group.id,
            group.name,
            group.updated_at,
            isDarkTheme(),
            get_language(),
            tuple(
                (
                    c.id,
                    c.node_type,
                    c.name,
                    c.value,
                    c.field_kind,
                    tuple(c.tags),
                    c.note,
                    c.size,
                    len(c.children),
                )
                for c in group.children
            ),
        )

    def retranslate_ui(self) -> None:
        self.backBtn.setToolTip(t("detail.back_parent_tip"))
        self.invalidate_cache()
        if self._vault is not None and self._current_node_id is not None:
            self.show_node(self._current_node_id)

    def set_vault(self, vault: Vault | None, node_id: str | None = None) -> None:
        self._vault = vault
        self.invalidate_cache()
        if vault is None:
            self._current_node_id = None
            self._clear_content()
            return
        self.show_node(node_id or vault.root.id)

    def show_node(self, node_id: str) -> None:
        if self._vault is None:
            return
        try:
            node = self._vault.find_by_id(node_id)
            path_nodes = self._vault.get_path(node_id)
        except Exception:
            node = self._vault.root
            path_nodes = [self._vault.root]

        self._current_node_id = node.id
        self._field_list_widget = None
        self.backBtn.setEnabled(node.id != self._vault.root.id)
        self._update_breadcrumb(path_nodes)

        self.pageStack.setUpdatesEnabled(False)
        try:
            if node.node_type == NodeType.GROUP:
                fp = self._group_fingerprint(node)
                cached = self._group_pages.get(node.id)
                if cached is not None and cached[0] == fp:
                    # 命中页面池直接切换栈页，无父级拆装与闪窗，耗时 <1ms
                    self._group_pages[node.id] = self._group_pages.pop(node.id)
                    _, page, field_list = cached
                    for tb in page.findChildren(ToggleToolButton):
                        if tb.isChecked():
                            tb.setChecked(False)
                    page.verticalScrollBar().setValue(0)
                    self._content_widget = page.widget() or self._content_widget
                    self._field_list_widget = field_list
                    self.pageStack.setCurrentWidget(page)
                    return

                if cached is not None:
                    _, stale_page, _ = self._group_pages.pop(node.id)
                    if self.pageStack.currentWidget() is stale_page:
                        self.pageStack.setCurrentWidget(self._transientScroll)
                    self.pageStack.removeWidget(stale_page)
                    stale_page.hide()
                    stale_page.deleteLater()

                page = self._create_scroll_area()
                container = QWidget(page)
                container.setUpdatesEnabled(False)
                container.setStyleSheet("background: transparent;")
                vbox = QVBoxLayout(container)
                vbox.setContentsMargins(2, 2, 10, 20)
                vbox.setSpacing(14)
                self._render_group_view(node, vbox, container)
                vbox.addStretch(1)
                container.setUpdatesEnabled(True)

                page.setWidget(container)
                self.pageStack.addWidget(page)
                self._content_widget = container
                self._group_pages[node.id] = (fp, page, self._field_list_widget)
                while len(self._group_pages) > 24:
                    oldest_key = next(iter(self._group_pages))
                    _, evicted_page, _ = self._group_pages.pop(oldest_key)
                    if evicted_page is not page:
                        self.pageStack.removeWidget(evicted_page)
                        evicted_page.hide()
                        evicted_page.deleteLater()

                self.pageStack.setCurrentWidget(page)
                return

            # FIELD / FILE 等瞬态详情页在 _transientScroll 内部直接构建
            old = self._transientScroll.takeWidget()
            if old is not None:
                old.hide()
                old.deleteLater()

            container = QWidget(self._transientScroll)
            container.setUpdatesEnabled(False)
            container.setStyleSheet("background: transparent;")
            vbox = QVBoxLayout(container)
            vbox.setContentsMargins(2, 2, 10, 20)
            vbox.setSpacing(14)

            if node.node_type == NodeType.FIELD:
                self._render_field_view(node, vbox, container)
            elif node.node_type == NodeType.FILE:
                self._render_file_view(node, vbox, container)

            vbox.addStretch(1)
            container.setUpdatesEnabled(True)
            self._content_widget = container
            self._transientScroll.setWidget(container)
            self._transientScroll.verticalScrollBar().setValue(0)
            self.pageStack.setCurrentWidget(self._transientScroll)
        finally:
            self.pageStack.setUpdatesEnabled(True)

    def _clear_content(self) -> None:
        self.backBtn.setEnabled(False)
        self._updating_breadcrumb = True
        self.breadcrumb.clear()
        self._updating_breadcrumb = False
        self.pageStack.setCurrentWidget(self._transientScroll)
        old = self._transientScroll.takeWidget()
        if old is not None:
            old.hide()
            old.deleteLater()
        empty = QWidget(self._transientScroll)
        empty.setStyleSheet("background: transparent;")
        self._content_widget = empty
        self._transientScroll.setWidget(empty)

    def _update_breadcrumb(self, path_nodes: list[VaultNode]) -> None:
        # BreadcrumbBar.addItem 会改变当前项信号，用防重入标记避免触发循环跳转
        self._updating_breadcrumb = True
        self.breadcrumb.clear()
        for item in path_nodes:
            self.breadcrumb.addItem(routeKey=item.id, text=item.name)
        self._updating_breadcrumb = False

    def _on_breadcrumb_clicked(self, item_or_key: object) -> None:
        if self._updating_breadcrumb or not item_or_key:
            return
        if isinstance(item_or_key, str):
            route_key = item_or_key
        else:
            attr = getattr(item_or_key, "routeKey", "")
            route_key = attr() if callable(attr) else str(attr)
        if route_key and route_key != self._current_node_id:
            self.node_navigate.emit(route_key)

    # ------------------------------------------------------------------
    # GROUP VIEW
    # ------------------------------------------------------------------
    def _render_group_view(self, group: VaultNode, vbox: QVBoxLayout, container: QWidget) -> None:
        direct_groups = [c for c in group.children if c.node_type == NodeType.GROUP]
        direct_fields = [c for c in group.children if c.node_type == NodeType.FIELD]
        direct_files = [c for c in group.children if c.node_type == NodeType.FILE]

        # Header card
        hdr_card = SimpleCardWidget(container)
        hdr_l = QVBoxLayout(hdr_card)
        hdr_l.setContentsMargins(20, 18, 20, 18)
        hdr_l.setSpacing(10)

        top_row = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.setSpacing(3)
        title_col.addWidget(TitleLabel(group.name, hdr_card))
        summary = t(
            "detail.group_summary",
            groups=len(direct_groups),
            fields=len(direct_fields),
            files=len(direct_files),
        )
        title_col.addWidget(CaptionLabel(summary, hdr_card))
        top_row.addLayout(title_col, 1)

        if self._vault and group.id != self._vault.root.id:
            rename_btn = ToolButton(_cached_icon(FluentIcon.EDIT), hdr_card)
            rename_btn.setToolTip(t("detail.rename_group_tip"))
            rename_btn.clicked.connect(lambda: self._rename_node(group.id))
            export_btn = ToolButton(_cached_icon(FluentIcon.SAVE_AS), hdr_card)
            export_btn.setToolTip(t("detail.export_group_tip"))
            export_btn.clicked.connect(lambda: self._export_node(group.id))
            top_row.addWidget(rename_btn)
            top_row.addWidget(export_btn)

        hdr_l.addLayout(top_row)

        # Quick action bar
        actions_row = QHBoxLayout()
        actions_row.setSpacing(8)
        add_field_btn = PushButton(_cached_icon(FluentIcon.ADD), t("detail.btn_field"), hdr_card)
        add_secret_btn = PushButton(_cached_icon(FluentIcon.VPN), t("detail.btn_secret"), hdr_card)
        add_group_btn = PushButton(_cached_icon(FluentIcon.FOLDER_ADD), t("detail.btn_subgroup"), hdr_card)
        add_file_btn = PushButton(_cached_icon(FluentIcon.DOCUMENT), t("detail.btn_import_file"), hdr_card)
        add_dir_btn = PushButton(_cached_icon(FluentIcon.FOLDER), t("detail.btn_import_folder"), hdr_card)

        add_field_btn.clicked.connect(lambda: self._add_field(group.id, FieldKind.TEXT))
        add_secret_btn.clicked.connect(lambda: self._add_field(group.id, FieldKind.SECRET))
        add_group_btn.clicked.connect(lambda: self._add_group(group.id))
        add_file_btn.clicked.connect(lambda: self._import_files(group.id))
        add_dir_btn.clicked.connect(lambda: self._import_folder(group.id))

        for btn in (add_field_btn, add_secret_btn, add_group_btn, add_file_btn, add_dir_btn):
            actions_row.addWidget(btn)
        actions_row.addStretch(1)
        hdr_l.addLayout(actions_row)
        vbox.addWidget(hdr_card)

        if direct_fields:
            vbox.addWidget(StrongBodyLabel(t("detail.sec_fields"), container))
            field_list = _ReorderableFieldList(container)
            for fld in direct_fields:
                field_list.add_field_card(fld.id, self._build_field_row_card(fld, field_list))
            field_list.reorder_requested.connect(
                lambda fid, slot, gid=group.id: self._reorder_field(gid, fid, slot)
            )
            self._field_list_widget = field_list
            vbox.addWidget(field_list)

        if direct_files:
            vbox.addWidget(StrongBodyLabel(t("detail.sec_files"), container))
            for file_node in direct_files:
                vbox.addWidget(self._build_file_row_card(file_node, container))

        if direct_groups:
            vbox.addWidget(StrongBodyLabel(t("detail.sec_subgroups"), container))
            for sub in direct_groups:
                vbox.addWidget(self._build_subgroup_row_card(sub, container))

        if not direct_fields and not direct_files and not direct_groups:
            empty_card = SimpleCardWidget(container)
            empty_l = QVBoxLayout(empty_card)
            empty_l.setContentsMargins(24, 28, 24, 28)
            empty_l.addWidget(SubtitleLabel(t("detail.empty_title"), empty_card))
            empty_desc = BodyLabel(t("detail.empty_desc"), empty_card)
            empty_desc.setWordWrap(True)
            empty_l.addWidget(empty_desc)
            vbox.addWidget(empty_card)

    def _build_field_row_card(self, fld: VaultNode, parent: QWidget | None = None) -> QWidget:
        card = _DraggableFieldCard(fld.id, parent or self)
        outer = QHBoxLayout(card)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # 左侧+中部内容区域允许拖动排序；右侧操作按钮区（含密码/网页/复制/编辑/删除及周边留白）禁止触发拖拽
        drag_zone = QWidget(card)
        drag_zone.setObjectName("FieldDragZone")
        drag_zone.setStyleSheet("background: transparent;")
        drag_zone.setCursor(Qt.CursorShape.OpenHandCursor)
        drag_zone.setToolTip(t("detail.drag_reorder_tip"))
        card.set_drag_zone(drag_zone)

        row = QHBoxLayout(drag_zone)
        row.setContentsMargins(16, 12, 8, 12)
        row.setSpacing(12)

        kind_icon = {
            FieldKind.SECRET: FluentIcon.VPN,
            FieldKind.URL: FluentIcon.LINK,
            FieldKind.NOTE: FluentIcon.EDIT,
            FieldKind.TEXT: FluentIcon.TAG,
        }.get(fld.field_kind, FluentIcon.TAG)

        drag_handle = _FieldDragHandle(drag_zone)
        card.register_drag_child(drag_handle)
        row.addWidget(drag_handle)

        icon_btn = ToolButton(_cached_icon(kind_icon), drag_zone)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.view_field_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(fld.id))
        row.addWidget(icon_btn)

        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        name_row = QHBoxLayout()
        name_lbl = ClickableLabel(fld.name, drag_zone)
        name_lbl.setToolTip(t("detail.view_field_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(fld.id))
        card.register_drag_child(name_lbl)
        name_row.addWidget(name_lbl)
        if fld.tags:
            tags_lbl = CaptionLabel(" · ".join(f"#{tag}" for tag in fld.tags), drag_zone)
            tags_lbl.setCursor(Qt.CursorShape.OpenHandCursor)
            card.register_drag_child(tags_lbl)
            name_row.addWidget(tags_lbl)
        name_row.addStretch(1)
        text_col.addLayout(name_row)

        val_label = BodyLabel("", drag_zone)
        val_label.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        val_label.setCursor(Qt.CursorShape.OpenHandCursor)
        val_label.setWordWrap(True)
        card.register_drag_child(val_label)

        if fld.field_kind == FieldKind.SECRET:
            val_label.setText("••••••••••••" if fld.value else t("common.empty"))
        elif fld.field_kind == FieldKind.NOTE:
            preview = fld.value.strip().splitlines()[0] if fld.value.strip() else t("common.empty")
            if len(fld.value.splitlines()) > 1 or len(preview) > 90:
                preview = preview[:90] + " ..."
            val_label.setText(preview)
        else:
            val_label.setText(fld.value or t("common.empty"))

        text_col.addWidget(val_label)
        row.addLayout(text_col, 1)
        outer.addWidget(drag_zone, 1)

        actions_zone = QWidget(card)
        actions_zone.setObjectName("FieldActionsZone")
        actions_zone.setStyleSheet("background: transparent;")
        actions_zone.setCursor(Qt.CursorShape.ArrowCursor)
        actions_row = QHBoxLayout(actions_zone)
        actions_row.setContentsMargins(6, 12, 14, 12)
        actions_row.setSpacing(8)

        if fld.field_kind == FieldKind.SECRET and fld.value:
            eye_btn = ToggleToolButton(_cached_icon(FluentIcon.VIEW), actions_zone)
            eye_btn.setToolTip(t("detail.toggle_secret_tip"))

            def _toggle_secret(checked: bool) -> None:
                val_label.setText(fld.value if checked else "••••••••••••")
                eye_btn.setToolTip(t("pwd.toggle_tip_on") if checked else t("pwd.toggle_tip_off"))

            eye_btn.toggled.connect(_toggle_secret)
            actions_row.addWidget(eye_btn)

        if fld.field_kind == FieldKind.URL and fld.value.strip():
            open_url_btn = ToolButton(_cached_icon(FluentIcon.GLOBE), actions_zone)
            open_url_btn.setToolTip(t("detail.open_url_tip"))
            open_url_btn.clicked.connect(lambda: self._open_url(fld.value))
            actions_row.addWidget(open_url_btn)

        copy_btn = ToolButton(_cached_icon(FluentIcon.COPY), actions_zone)
        copy_btn.setToolTip(
            t("detail.copy_secret_tip")
            if fld.field_kind == FieldKind.SECRET
            else t("detail.copy_field_tip")
        )
        copy_btn.clicked.connect(
            lambda: self.copy_requested.emit(fld.value, fld.field_kind == FieldKind.SECRET)
        )
        actions_row.addWidget(copy_btn)

        edit_btn = ToolButton(_cached_icon(FluentIcon.EDIT), actions_zone)
        edit_btn.setToolTip(t("detail.edit_field_tip"))
        edit_btn.clicked.connect(lambda: self._edit_field(fld.id))
        actions_row.addWidget(edit_btn)

        del_btn = ToolButton(_cached_icon(FluentIcon.DELETE), actions_zone)
        del_btn.setToolTip(t("detail.delete_field_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(fld.id))
        actions_row.addWidget(del_btn)
        outer.addWidget(actions_zone)
        return card

    def _build_file_row_card(self, file_node: VaultNode, parent: QWidget | None = None) -> QWidget:
        card = SimpleCardWidget(parent or self)
        row = QHBoxLayout(card)
        row.setContentsMargins(16, 12, 14, 12)
        row.setSpacing(12)

        icon = FluentIcon.PHOTO if file_node.mime_type.startswith("image/") else FluentIcon.DOCUMENT
        icon_btn = ToolButton(_cached_icon(icon), card)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.open_preview_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        row.addWidget(icon_btn)

        col = QVBoxLayout()
        col.setSpacing(2)
        name_lbl = ClickableLabel(file_node.name, card)
        name_lbl.setToolTip(t("detail.open_preview_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        meta_lbl = ClickableCaptionLabel(
            f"{file_node.filename} · {format_size(file_node.size)} · {file_node.mime_type}",
            card,
        )
        meta_lbl.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        col.addWidget(name_lbl)
        col.addWidget(meta_lbl)
        row.addLayout(col, 1)

        view_btn = PushButton(_cached_icon(FluentIcon.VIEW), t("detail.preview_btn"), card)
        view_btn.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        save_btn = ToolButton(_cached_icon(FluentIcon.SAVE_AS), card)
        save_btn.setToolTip(t("detail.save_as_tip"))
        save_btn.clicked.connect(lambda: self._save_single_file(file_node))
        del_btn = ToolButton(_cached_icon(FluentIcon.DELETE), card)
        del_btn.setToolTip(t("detail.delete_file_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(file_node.id))

        row.addWidget(view_btn)
        row.addWidget(save_btn)
        row.addWidget(del_btn)
        return card

    def _build_subgroup_row_card(self, sub: VaultNode, parent: QWidget | None = None) -> QWidget:
        card = SimpleCardWidget(parent or self)
        row = QHBoxLayout(card)
        row.setContentsMargins(16, 12, 14, 12)
        row.setSpacing(12)

        icon_btn = ToolButton(_cached_icon(FluentIcon.FOLDER), card)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.enter_group_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        row.addWidget(icon_btn)

        col = QVBoxLayout()
        col.setSpacing(2)
        name_lbl = ClickableLabel(sub.name, card)
        name_lbl.setToolTip(t("detail.enter_group_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        sub_meta = ClickableCaptionLabel(t("detail.subgroup_count", count=len(sub.children)), card)
        sub_meta.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        col.addWidget(name_lbl)
        col.addWidget(sub_meta)
        row.addLayout(col, 1)

        enter_btn = PushButton(_cached_icon(FluentIcon.RIGHT_ARROW), t("detail.enter_btn"), card)
        enter_btn.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        del_btn = ToolButton(_cached_icon(FluentIcon.DELETE), card)
        del_btn.setToolTip(t("detail.delete_group_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(sub.id))

        row.addWidget(enter_btn)
        row.addWidget(del_btn)
        return card

    # ------------------------------------------------------------------
    # FIELD DETAIL VIEW
    # ------------------------------------------------------------------
    def _render_field_view(self, fld: VaultNode, vbox: QVBoxLayout, container: QWidget) -> None:
        card = SimpleCardWidget(container)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        hdr = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.addWidget(TitleLabel(fld.name, card))
        kind_map = {
            FieldKind.TEXT: t("detail.kind.text"),
            FieldKind.SECRET: t("detail.kind.secret"),
            FieldKind.URL: t("detail.kind.url"),
            FieldKind.NOTE: t("detail.kind.note"),
        }
        title_col.addWidget(
            CaptionLabel(
                t("detail.field_type_line", kind=kind_map.get(fld.field_kind, fld.field_kind.value)),
                card,
            )
        )
        hdr.addLayout(title_col, 1)

        edit_btn = PushButton(FluentIcon.EDIT, t("common.edit"), card)
        edit_btn.clicked.connect(lambda: self._edit_field(fld.id))
        copy_btn = PushButton(FluentIcon.COPY, t("detail.copy_content_btn"), card)
        copy_btn.clicked.connect(
            lambda: self.copy_requested.emit(fld.value, fld.field_kind == FieldKind.SECRET)
        )
        del_btn = ToolButton(FluentIcon.DELETE, card)
        del_btn.clicked.connect(lambda: self._delete_node(fld.id))

        hdr.addWidget(edit_btn)
        hdr.addWidget(copy_btn)
        hdr.addWidget(del_btn)
        layout.addLayout(hdr)

        if fld.field_kind == FieldKind.NOTE:
            editor = QPlainTextEdit(card)
            editor.setObjectName("FileTextPreview")
            editor.setReadOnly(True)
            editor.setPlainText(fld.value)
            editor.setMinimumHeight(220)
            layout.addWidget(editor)
        elif fld.field_kind == FieldKind.SECRET:
            sec_row = QHBoxLayout()
            val_lbl = QLabel("••••••••••••" if fld.value else t("common.empty"), card)
            val_lbl.setObjectName("MonospaceBadge")
            val_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            val_lbl.setWordWrap(True)
            eye_btn = ToggleToolButton(FluentIcon.VIEW, card)
            eye_btn.setToolTip(t("detail.toggle_secret_tip"))

            def _toggle(checked: bool) -> None:
                val_lbl.setText(fld.value if checked else "••••••••••••")
                eye_btn.setToolTip(t("pwd.toggle_tip_on") if checked else t("pwd.toggle_tip_off"))

            eye_btn.toggled.connect(_toggle)
            sec_row.addWidget(val_lbl, 1)
            sec_row.addWidget(eye_btn)
            layout.addLayout(sec_row)

            st = evaluate_password_strength(fld.value)
            st_row = QHBoxLayout()
            bar = ProgressBar(card)
            bar.setRange(0, 100)
            bar.setValue(st.score)
            st_row.addWidget(bar, 1)
            st_row.addWidget(
                CaptionLabel(t("detail.strength_line", label=st.label, bits=st.entropy_bits), card)
            )
            layout.addLayout(st_row)
        else:
            val_lbl = BodyLabel(fld.value or t("common.empty"), card)
            val_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            val_lbl.setWordWrap(True)
            layout.addWidget(val_lbl)
            if fld.field_kind == FieldKind.URL and fld.value.strip():
                url_btn = PushButton(FluentIcon.GLOBE, t("detail.open_browser_btn"), card)
                url_btn.clicked.connect(lambda: self._open_url(fld.value))
                layout.addWidget(url_btn, 0, Qt.AlignmentFlag.AlignLeft)

        if fld.tags:
            layout.addWidget(
                CaptionLabel(t("detail.tags_line", tags=" · ".join(f"#{tag}" for tag in fld.tags)), card)
            )
        if fld.note:
            layout.addWidget(BodyLabel(t("detail.note_line", note=fld.note), card))
        layout.addWidget(CaptionLabel(t("detail.updated_at", time=format_local_time(fld.updated_at)), card))
        vbox.addWidget(card)

    # ------------------------------------------------------------------
    # FILE DETAIL & IN-MEMORY ZERO-DISK PREVIEW
    # ------------------------------------------------------------------
    def _render_file_view(self, file_node: VaultNode, vbox: QVBoxLayout, container: QWidget) -> None:
        meta_card = SimpleCardWidget(container)
        meta_l = QVBoxLayout(meta_card)
        meta_l.setContentsMargins(20, 18, 20, 18)
        meta_l.setSpacing(10)

        hdr = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.addWidget(TitleLabel(file_node.name, meta_card))
        title_col.addWidget(
            CaptionLabel(
                t(
                    "detail.file_meta",
                    filename=file_node.filename,
                    size=format_size(file_node.size),
                    mime=file_node.mime_type,
                ),
                meta_card,
            )
        )
        hdr.addLayout(title_col, 1)

        save_btn = PushButton(FluentIcon.SAVE_AS, t("detail.save_as_tip"), meta_card)
        save_btn.clicked.connect(lambda: self._save_single_file(file_node))
        replace_btn = PushButton(FluentIcon.SYNC, t("detail.replace_file_btn"), meta_card)
        replace_btn.clicked.connect(lambda: self._replace_file_content(file_node))
        rename_btn = ToolButton(FluentIcon.EDIT, meta_card)
        rename_btn.setToolTip(t("common.rename"))
        rename_btn.clicked.connect(lambda: self._rename_node(file_node.id))
        del_btn = ToolButton(FluentIcon.DELETE, meta_card)
        del_btn.setToolTip(t("detail.delete_file_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(file_node.id))

        hdr.addWidget(save_btn)
        hdr.addWidget(replace_btn)
        hdr.addWidget(rename_btn)
        hdr.addWidget(del_btn)
        meta_l.addLayout(hdr)
        meta_l.addWidget(CaptionLabel(f"SHA-256：{file_node.sha256}", meta_card))
        meta_l.addWidget(
            CaptionLabel(t("detail.updated_at", time=format_local_time(file_node.updated_at)), meta_card)
        )
        vbox.addWidget(meta_card)

        # 直接从内存字节流解码预览图片或 UTF-8 文本，不在磁盘生成任何明文临时文件
        preview_card = SimpleCardWidget(container)
        prev_l = QVBoxLayout(preview_card)
        prev_l.setContentsMargins(20, 16, 20, 18)
        prev_l.setSpacing(10)
        prev_l.addWidget(StrongBodyLabel(t("detail.preview_title"), preview_card))

        suffix = Path(file_node.filename).suffix.lower()
        is_image = file_node.mime_type.startswith("image/") or suffix in IMAGE_EXTENSIONS
        is_text = file_node.mime_type.startswith("text/") or suffix in TEXT_EXTENSIONS

        if is_image:
            pixmap = QPixmap()
            if pixmap.loadFromData(file_node.data) and not pixmap.isNull():
                scaled = pixmap.scaled(
                    700,
                    460,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
                img_lbl = QLabel(preview_card)
                img_lbl.setObjectName("ImagePreviewBox")
                img_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                img_lbl.setPixmap(scaled)
                prev_l.addWidget(img_lbl)
            else:
                prev_l.addWidget(BodyLabel(t("detail.image_decode_err"), preview_card))
        elif is_text:
            if file_node.size > MAX_TEXT_PREVIEW_BYTES:
                prev_l.addWidget(
                    BodyLabel(
                        t("detail.text_too_large", size=format_size(file_node.size)),
                        preview_card,
                    )
                )
            else:
                try:
                    decoded = file_node.data.decode("utf-8")
                    editor = QPlainTextEdit(preview_card)
                    editor.setObjectName("FileTextPreview")
                    editor.setReadOnly(True)
                    editor.setPlainText(decoded)
                    editor.setMinimumHeight(300)
                    prev_l.addWidget(editor)
                except UnicodeDecodeError:
                    prev_l.addWidget(BodyLabel(t("detail.not_utf8"), preview_card))
        else:
            msg_lbl = BodyLabel(t("detail.binary_no_preview"), preview_card)
            msg_lbl.setWordWrap(True)
            prev_l.addWidget(msg_lbl)
        vbox.addWidget(preview_card)

    # ------------------------------------------------------------------
    # MUTATION HELPERS
    # ------------------------------------------------------------------
    def _reorder_field(self, group_id: str, field_id: str, target_slot: int) -> None:
        if self._vault is None:
            return
        group = self._vault.find_by_id(group_id)
        direct_fields = [c for c in group.children if c.node_type == NodeType.FIELD]
        old_index = next((i for i, c in enumerate(direct_fields) if c.id == field_id), -1)
        if old_index < 0:
            return
        new_index = target_slot - 1 if target_slot > old_index else target_slot
        clamped_new = max(0, min(new_index, len(direct_fields) - 1))
        field_name = direct_fields[old_index].name
        if not self._vault.reorder_typed_child(group_id, field_id, clamped_new):
            return
        self.invalidate_cache()
        self.field_action_recorded.emit(
            FieldReorderAction(
                node_id=field_id,
                parent_id=group_id,
                _field_name=field_name,
                old_typed_index=old_index,
                new_typed_index=clamped_new,
            )
        )
        self.tree_mutated.emit()
        self.show_node(group_id)

    def _add_field(self, parent_id: str, kind: FieldKind) -> None:
        if self._vault is None:
            return
        dlg = FieldEditDialog(self.window(), title=t("fedit.new_title"), field_kind=kind)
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
        self.invalidate_cache()
        self.tree_mutated.emit()
        self.show_node(parent_id)

    def _edit_field(self, node_id: str) -> None:
        if self._vault is None:
            return
        fld = self._vault.find_by_id(node_id)
        before = FieldSnapshot.from_node(fld)
        dlg = FieldEditDialog(
            self.window(),
            title=t("detail.edit_field_title", name=fld.name),
            name=fld.name,
            field_kind=fld.field_kind,
            value=fld.value,
            tags=fld.tags,
            note=fld.note,
        )
        if not dlg.exec():
            return
        fld.name = dlg.field_name()
        fld.field_kind = dlg.current_kind()
        fld.value = dlg.field_value()
        fld.tags = dlg.field_tags()
        fld.note = dlg.field_note()
        fld.touch()
        self._vault.touch()
        after = FieldSnapshot.from_node(fld)
        self.invalidate_cache()
        if not before.content_equals(after):
            parent = self._vault.find_parent(fld.id)
            self.field_action_recorded.emit(
                FieldEditAction(
                    node_id=fld.id,
                    parent_id=parent.id if parent else self._vault.root.id,
                    before=before,
                    after=after,
                )
            )
        self.tree_mutated.emit()
        if self._current_node_id:
            self.show_node(self._current_node_id)

    def _add_group(self, parent_id: str) -> None:
        if self._vault is None:
            return
        dlg = TemplateCreateDialog(self.window(), default_key="login")
        if not dlg.exec():
            return
        group = create_template_group(dlg.template_key(), dlg.group_name())
        self._vault.add_child(parent_id, group)
        self.invalidate_cache()
        self.tree_mutated.emit()
        self.node_navigate.emit(group.id)

    def _import_files(self, parent_id: str) -> None:
        if self._vault is None:
            return
        paths, _ = QFileDialog.getOpenFileNames(
            self.window(), t("tree.dlg_import_files"), "", t("common.all_files")
        )
        if not paths:
            return
        for p in paths:
            self._vault.add_child(parent_id, import_file_node(Path(p)))
        self.invalidate_cache()
        self.tree_mutated.emit()
        self.show_node(parent_id)

    def _import_folder(self, parent_id: str) -> None:
        if self._vault is None:
            return
        folder = QFileDialog.getExistingDirectory(self.window(), t("tree.dlg_import_folder"))
        if not folder:
            return
        group = import_directory_node(Path(folder))
        self._vault.add_child(parent_id, group)
        self.invalidate_cache()
        self.tree_mutated.emit()
        self.node_navigate.emit(group.id)

    def _rename_node(self, node_id: str) -> None:
        if self._vault is None:
            return
        node = self._vault.find_by_id(node_id)
        before = FieldSnapshot.from_node(node) if node.node_type == NodeType.FIELD else None
        dlg = RenameNodeDialog(self.window(), current_name=node.name)
        if not dlg.exec():
            return
        self._vault.rename_node(node_id, dlg.new_name())
        self.invalidate_cache()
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
        self.tree_mutated.emit()
        self.show_node(node_id)

    def _delete_node(self, node_id: str) -> None:
        if self._vault is None or node_id == self._vault.root.id:
            return
        node = self._vault.find_by_id(node_id)
        parent = self._vault.find_parent(node_id)
        confirm = MessageBox(
            t("detail.delete_confirm_title"),
            t("detail.delete_confirm_msg", name=node.name),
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
        target_id = parent.id if parent else self._vault.root.id
        self.invalidate_cache()
        if delete_action is not None:
            self.field_action_recorded.emit(delete_action)
        self.tree_mutated.emit()
        self.show_node(target_id)
        self.node_navigate.emit(target_id)

    def _export_node(self, node_id: str) -> None:
        if self._vault is None:
            return
        node = self._vault.find_by_id(node_id)
        dest = QFileDialog.getExistingDirectory(
            self.window(), t("detail.export_dlg", name=node.name)
        )
        if not dest:
            return
        exported = export_node_to_dir(node, Path(dest))
        InfoBar.success(
            t("detail.export_ok_title"),
            t("detail.export_ok_msg", count=len(exported), dest=dest),
            parent=self.window(),
            position=InfoBarPosition.TOP,
        )

    def _save_single_file(self, file_node: VaultNode) -> None:
        default_name = file_node.filename or file_node.name
        path, _ = QFileDialog.getSaveFileName(
            self.window(), t("detail.save_single_dlg"), default_name, t("common.all_files")
        )
        if not path:
            return
        Path(path).write_bytes(file_node.data)
        InfoBar.success(
            t("detail.file_exported_title"), path, parent=self.window(), position=InfoBarPosition.TOP
        )

    def _replace_file_content(self, file_node: VaultNode) -> None:
        if self._vault is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self.window(), t("detail.replace_dlg"), "", t("common.all_files")
        )
        if not path:
            return
        updated = import_file_node(Path(path), name=file_node.name)
        file_node.filename = updated.filename
        file_node.mime_type = updated.mime_type
        file_node.size = updated.size
        file_node.sha256 = updated.sha256
        file_node.data = updated.data
        file_node.touch()
        self._vault.touch()
        self.tree_mutated.emit()
        self.show_node(file_node.id)
        InfoBar.success(
            t("detail.file_replaced_title"),
            updated.filename,
            parent=self.window(),
            position=InfoBarPosition.TOP,
        )

    @staticmethod
    def _open_url(raw_url: str) -> None:
        url = raw_url.strip()
        if not url:
            return
        if "://" not in url:
            url = "https://" + url
        if not QDesktopServices.openUrl(QUrl(url)):
            webbrowser.open(url)
