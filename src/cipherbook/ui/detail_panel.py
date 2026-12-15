"""Right-hand detail panel with breadcrumb navigation, 1Password-style cards, and in-memory file preview."""

from __future__ import annotations

import time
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
    QFont,
    QIcon,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPalette,
    QPen,
    QPixmap,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)
from qfluentwidgets import (
    BodyLabel,
    BreadcrumbBar,
    CaptionLabel,
    CheckBox,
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
    setCustomStyleSheet,
)

from cipherbook.core.history import (
    FieldDeleteAction,
    FieldEditAction,
    FieldReorderAction,
    FieldSnapshot,
)
from cipherbook.core.i18n import get_language, t
from cipherbook.core.models import (
    FIELD_EXPORT_FILENAME,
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
    sanitize_filename,
)
from cipherbook.core.password_gen import evaluate_password_strength
from cipherbook.services.clipboard import mark_widget_secret_copy
from cipherbook.services.os_drop_target import DropTargetResult, WindowsDropTargetResolver
from cipherbook.ui.dialogs.node_dialogs import (
    FieldEditDialog,
    RenameNodeDialog,
    TemplateCreateDialog,
)
from cipherbook.ui.theme import UI_FONT_FAMILIES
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


def _deregister_fluent_subtree(widget: QWidget) -> None:
    """Synchronously deregister a discarded subtree from Fluent styleSheetManager."""
    try:
        from qfluentwidgets.common.style_sheet import styleSheetManager
    except Exception:
        return
    styleSheetManager.deregister(widget)
    for child in widget.findChildren(QWidget):
        styleSheetManager.deregister(child)


class _FieldDragHandle(QLabel):
    """Visual grip indicator (⋮⋮) paired with card-wide live vertical drag-and-drop."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__("⋮⋮", parent)
        self.setObjectName("FieldDragHandle")
        self.setFixedSize(22, 28)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setToolTip(t("detail.drag_reorder_tip"))


class _DragOutGhostPill(QWidget):
    """Floating cursor-following feedback badge shown during external file drag-out."""

    def __init__(self) -> None:
        super().__init__(
            None,
            Qt.WindowType.ToolTip
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowTransparentForInput,
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self._label = QLabel("", self)
        self._label.setWordWrap(False)
        layout.addWidget(self._label)
        self._allowed: bool | None = None
        self.set_state("", allowed=True)

    def set_state(self, text: str, *, allowed: bool) -> None:
        self._label.setText(text)
        if self._allowed != allowed:
            self._allowed = allowed
            if allowed:
                bg = "#1E2D45" if isDarkTheme() else "#E8F2FC"
                fg = "#93C5FD" if isDarkTheme() else "#0F6CBD"
                bd = "rgba(59, 130, 246, 0.7)" if isDarkTheme() else "rgba(15, 108, 189, 0.55)"
            else:
                bg = "#3B1C22" if isDarkTheme() else "#FEF2F2"
                fg = "#FCA5A5" if isDarkTheme() else "#B91C1C"
                bd = "rgba(248, 113, 113, 0.7)" if isDarkTheme() else "rgba(220, 38, 38, 0.5)"
            self._label.setStyleSheet(
                f"QLabel {{ background-color: {bg}; color: {fg}; border: 1.5px solid {bd}; "
                f"border-radius: 7px; padding: 6px 12px; font-weight: 600; font-size: 13px; }}"
            )
        self.adjustSize()


class _FilePreviewMetaCard(SimpleCardWidget):
    """File detail header card supporting drag-out Save-As from its surface."""

    def __init__(self, file_id: str, panel: VaultDetailPanel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._file_id = file_id
        self._panel = panel
        self._drag_start_global: QPoint | None = None
        self._drag_out_started = False
        self.setCursor(Qt.CursorShape.OpenHandCursor)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_start_global = event.globalPosition().toPoint()
            self._drag_out_started = False
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if event.buttons() & Qt.MouseButton.LeftButton:
            cur_global = event.globalPosition().toPoint()
            if (
                not self._drag_out_started
                and self._drag_start_global is not None
                and (cur_global - self._drag_start_global).manhattanLength() >= QApplication.startDragDistance()
            ):
                win = self.window()
                if win is not None and not win.frameGeometry().contains(cur_global):
                    self._drag_out_started = True
                    self._drag_start_global = None
                    self._panel.begin_file_drag_out(self._file_id, cur_global)
                    event.accept()
                    return
            elif self._drag_out_started:
                self._panel.update_file_drag_out(cur_global)
                event.accept()
                return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        cur_global = event.globalPosition().toPoint()
        self._drag_start_global = None
        if self._drag_out_started:
            self._drag_out_started = False
            self._panel.finish_file_drag_out(cur_global)
            event.accept()
            return
        super().mouseReleaseEvent(event)


class _DraggableFieldCard(SimpleCardWidget):
    """Field/file/group card allowing vertical reorder and (for files) drag-out Save-As."""

    def __init__(self, field_id: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._field_id = field_id
        self._exportable_node_id: str | None = None
        self._drag_start_global: QPoint | None = None
        self._drag_started = False
        self._drag_out_started = False
        self._waiting_drag_out = False
        self._is_dragging_visual = False
        self._drag_zone: QWidget | None = None
        self._drag_children: set[QWidget] = set()

    def set_exportable_node_id(self, node_id: str) -> None:
        self._exportable_node_id = node_id

    def set_exportable_file_id(self, file_id: str) -> None:
        self.set_exportable_node_id(file_id)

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

    def _find_detail_panel(self) -> VaultDetailPanel | None:
        p = self.parentWidget()
        while p is not None:
            if isinstance(p, VaultDetailPanel):
                return p
            p = p.parentWidget()
        return None

    def _is_outside_window(self, global_pos: QPoint) -> bool:
        win = self.window()
        return win is not None and not win.frameGeometry().contains(global_pos)

    def set_dragging_visual(self, active: bool) -> None:
        if self._is_dragging_visual != active:
            self._is_dragging_visual = active
            self.update()
        if self._drag_zone is not None:
            self._drag_zone.setCursor(
                Qt.CursorShape.ClosedHandCursor if active else Qt.CursorShape.OpenHandCursor
            )

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if self._is_dragging_visual:
            painter = QPainter(self)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            accent = QColor("#3B82F6" if isDarkTheme() else "#0F6CBD")
            painter.setPen(QPen(accent, 1.5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 8, 8)
            painter.end()

    def eventFilter(self, watched, event) -> bool:
        if watched is not self._drag_zone and watched not in self._drag_children:
            return super().eventFilter(watched, event)
        etype = event.type()
        if etype == QEvent.Type.MouseButtonPress and isinstance(event, QMouseEvent):
            if event.button() == Qt.MouseButton.LeftButton:
                self._drag_start_global = event.globalPosition().toPoint()
                self._drag_started = False
                self._drag_out_started = False
                self._waiting_drag_out = False
                if self._drag_zone is not None:
                    self._drag_zone.setCursor(Qt.CursorShape.ClosedHandCursor)
                event.accept()
                return True
        elif etype == QEvent.Type.MouseMove and isinstance(event, QMouseEvent):
            if (event.buttons() & Qt.MouseButton.LeftButton) and (
                self._drag_started
                or self._drag_out_started
                or self._waiting_drag_out
                or self._drag_start_global is not None
            ):
                cur_global = event.globalPosition().toPoint()
                panel = self._find_detail_panel() if self._exportable_node_id else None

                if self._drag_out_started and panel is not None:
                    panel.update_file_drag_out(cur_global)
                    return True

                field_list = self._find_reorder_list()
                if (
                    not self._drag_started
                    and not self._waiting_drag_out
                    and self._drag_start_global is not None
                ):
                    if (cur_global - self._drag_start_global).manhattanLength() >= QApplication.startDragDistance():
                        if self._exportable_node_id and panel is not None and self._is_outside_window(cur_global):
                            self._drag_out_started = True
                            self._drag_start_global = None
                            panel.begin_file_drag_out(self._exportable_node_id, cur_global)
                            return True
                        if field_list is not None and field_list.begin_live_drag(self, self._drag_start_global):
                            self._drag_started = True
                            self._drag_start_global = None
                        elif self._exportable_node_id:
                            # 目录仅有单个可导出卡时也允许直接拖出窗口导出
                            self._waiting_drag_out = True
                            self._drag_start_global = None

                if self._waiting_drag_out and self._exportable_node_id and panel is not None:
                    if self._is_outside_window(cur_global):
                        self._waiting_drag_out = False
                        self._drag_out_started = True
                        panel.begin_file_drag_out(self._exportable_node_id, cur_global)
                    return True

                if self._drag_started and field_list is not None:
                    if (
                        self._exportable_node_id
                        and panel is not None
                        and self._is_outside_window(cur_global)
                    ):
                        # 拖出主窗口外时从组内重排无缝切换为「拖出导出」
                        field_list.finish_live_drag(cancel=True)
                        self._drag_started = False
                        self._drag_out_started = True
                        panel.begin_file_drag_out(self._exportable_node_id, cur_global)
                        return True
                    field_list.update_live_drag(cur_global)
                    return True
        elif etype == QEvent.Type.MouseButtonRelease and isinstance(event, QMouseEvent):
            cur_global = event.globalPosition().toPoint()
            self._drag_start_global = None
            if self._drag_zone is not None:
                self._drag_zone.setCursor(Qt.CursorShape.OpenHandCursor)
            if self._drag_out_started:
                self._drag_out_started = False
                panel = self._find_detail_panel()
                if panel is not None:
                    panel.finish_file_drag_out(cur_global)
                return True
            if self._waiting_drag_out:
                self._waiting_drag_out = False
                return True
            if self._drag_started:
                self._drag_started = False
                field_list = self._find_reorder_list()
                if field_list is not None:
                    field_list.finish_live_drag()
                return True
            if watched is self._drag_zone or watched in self._drag_children:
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
        self._cached_scroll_area: QScrollArea | None = None
        self._in_place_reorder_pending: bool = False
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
        sa = self._cached_scroll_area or self._find_scroll_area()
        return sa.verticalScrollBar().value() if sa is not None else 0

    def begin_live_drag(self, card: _DraggableFieldCard, start_global_pos: QPoint) -> bool:
        if len(self._cards) <= 1 or card not in self._cards:
            return False
        self._orig_index = self._cards.index(card)
        self._target_index = self._orig_index
        self._dragging_card = card
        self._other_cards = [c for c in self._cards if c is not card]
        self._cached_scroll_area = self._find_scroll_area()
        self._slot_top_margin = self._cards[0].geometry().top()
        self._slot_spacing = self._list_layout.spacing()
        self._drag_press_global_y = start_global_pos.y()
        self._drag_start_card_y = card.y()
        self._drag_start_scroll_y = self._current_scroll_y()
        self._last_global_pos = start_global_pos

        # O(N) 前缀和计算每个槽位对应的精确 Y 起点，支持不同高度卡片
        y = self._slot_top_margin
        slot_ys: list[int] = [y]
        for c in self._other_cards:
            y += c.height() + self._slot_spacing
            slot_ys.append(y)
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

    def _animate_siblings_for_target(self, target_idx: int) -> None:
        card = self._dragging_card
        if card is None:
            return

        # 仅对视口可见区域及上下缓冲带内的卡片运行补间动画，视口外卡片直接定位以消除卡顿
        sa = self._cached_scroll_area or self._find_scroll_area()
        if sa is not None:
            scroll_val = sa.verticalScrollBar().value()
            vp_h = sa.viewport().height()
            list_top_in_scroll = self.mapTo(sa.widget(), QPoint(0, 0)).y() if sa.widget() is not None else 0
            vis_top = scroll_val - list_top_in_scroll - 240
            vis_bottom = scroll_val - list_top_in_scroll + vp_h + 240
        else:
            vis_top = -10_000_000
            vis_bottom = 10_000_000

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
                cur_rect = c.geometry()
                if cur_rect != target_rect:
                    near_viewport = not (
                        (cur_rect.bottom() < vis_top and target_rect.bottom() < vis_top)
                        or (cur_rect.top() > vis_bottom and target_rect.top() > vis_bottom)
                    )
                    if near_viewport:
                        anim = QPropertyAnimation(c, b"geometry", self)
                        anim.setDuration(150)
                        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                        anim.setStartValue(cur_rect)
                        anim.setEndValue(target_rect)
                        anim.start()
                        self._animations[key] = anim
                    else:
                        c.setGeometry(target_rect)
            y += h + self._slot_spacing
        self.update()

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

    def _snap_cards_to_layout(self) -> None:
        """Immediately restore every card in _cards to exact formatted layout geometries."""
        self._list_layout.setEnabled(True)
        self.setMinimumHeight(0)
        margins = self._list_layout.contentsMargins()
        spacing = self._list_layout.spacing()
        avail_w = max(0, self.width() - margins.left() - margins.right())
        if avail_w > 0 and self._cards:
            y = margins.top()
            for c in self._cards:
                h = c.height() if c.height() > 0 else c.sizeHint().height()
                c.setGeometry(QRect(margins.left(), y, avail_w, h))
                y += h + spacing
            total_h = max(0, y - spacing + margins.bottom())
            if total_h > 0:
                self.resize(self.width(), total_h)
        self._list_layout.invalidate()
        self._list_layout.activate()
        self.updateGeometry()
        parent = self.parentWidget()
        if parent is not None and parent.layout() is not None:
            parent.layout().activate()
        self.update()

    def hideEvent(self, event) -> None:
        if self._dragging_card is not None:
            self.finish_live_drag(cancel=True)
        super().hideEvent(event)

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
        self._cached_scroll_area = None

        if not cancel and target != orig and field_id:
            # 原位调整卡片与布局顺序并立刻对齐格式化几何位置，避免松手停顿或错位
            self.setUpdatesEnabled(False)
            try:
                moved = self._cards.pop(orig)
                self._cards.insert(target, moved)
                self._list_layout.removeWidget(moved)
                self._list_layout.insertWidget(target, moved)
                self._snap_cards_to_layout()
            finally:
                self.setUpdatesEnabled(True)

            slot = target + 1 if target > orig else target
            self._in_place_reorder_pending = True
            try:
                self.reorder_requested.emit(field_id, slot)
            finally:
                self._in_place_reorder_pending = False
            self.update()
        else:
            self.setUpdatesEnabled(False)
            try:
                self._snap_cards_to_layout()
            finally:
                self.setUpdatesEnabled(True)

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
        if event.mimeData().hasUrls():
            event.ignore()
            return
        if event.mimeData().hasFormat(FIELD_REORDER_MIME):
            self._drop_slot = self.compute_drop_slot(event.position().toPoint())
            self.update()
            event.acceptProposedAction()
            return
        super().dragEnterEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        if event.mimeData().hasUrls():
            event.ignore()
            return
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
        if event.mimeData().hasUrls():
            event.ignore()
            return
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
    child_reordered = Signal(str, str, int)
    copy_requested = Signal(str, bool)
    field_action_recorded = Signal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault: Vault | None = None
        self._current_node_id: str | None = None
        self._updating_breadcrumb = False
        self._field_list_widget: _ReorderableFieldList | None = None
        self._group_pages: dict[str, tuple[tuple, SmoothScrollArea, _ReorderableFieldList | None]] = {}
        self._drop_target_resolver = WindowsDropTargetResolver()
        self._drag_out_file_id: str | None = None
        self._drag_out_last_probe_ts: float = 0.0
        self._drag_out_ghost: _DragOutGhostPill | None = None
        self._drag_out_override_cursor: Qt.CursorShape | None = None
        self._drag_out_key_filter_installed = False
        self.setAcceptDrops(True)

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

        # 外部文件拖入悬浮提示条（鼠标穿透，不推挤布局）
        self.externalDropBanner = QLabel("", self)
        self.externalDropBanner.setWordWrap(False)
        self.externalDropBanner.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.externalDropBanner.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.externalDropBanner.setFixedHeight(34)
        self.externalDropBanner.hide()
        setCustomStyleSheet(
            self.externalDropBanner,
            "QLabel { background-color: #E8F2FC; color: #0F6CBD; border: 1.5px dashed rgba(15, 108, 189, 0.55); border-radius: 7px; padding: 4px 12px; font-weight: 600; }",
            "QLabel { background-color: #1E2D45; color: #93C5FD; border: 1.5px dashed rgba(59, 130, 246, 0.65); border-radius: 7px; padding: 4px 12px; font-weight: 600; }",
        )

        self._content_widget = QWidget(self._transientScroll)
        self._content_widget.setStyleSheet("background: transparent;")
        self._transientScroll.setWidget(self._content_widget)

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._position_external_drop_banner()

    def _position_external_drop_banner(self) -> None:
        if hasattr(self, "externalDropBanner") and hasattr(self, "pageStack"):
            g = self.pageStack.geometry()
            self.externalDropBanner.setGeometry(
                g.x() + 8, g.y() + 6, max(100, g.width() - 24), 34
            )
            self.externalDropBanner.raise_()

    def _resolve_drop_target_group(self) -> VaultNode | None:
        if self._vault is None:
            return None
        if self._current_node_id:
            try:
                cur = self._vault.find_by_id(self._current_node_id)
                if cur.node_type == NodeType.GROUP:
                    return cur
                parent = self._vault.find_parent(cur.id)
                if parent is not None and parent.node_type == NodeType.GROUP:
                    return parent
            except Exception:
                pass
        return self._vault.root

    @staticmethod
    def _extract_local_drop_paths(event) -> list[str]:
        if not event.mimeData().hasUrls():
            return []
        paths: list[str] = []
        for url in event.mimeData().urls():
            if url.isLocalFile():
                local = url.toLocalFile()
                if local:
                    paths.append(local)
        return paths

    def _hide_external_drop_banner(self) -> None:
        self.externalDropBanner.clear()
        self.externalDropBanner.hide()

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if self._vault is not None and self._extract_local_drop_paths(event):
            group = self._resolve_drop_target_group()
            if group is not None:
                self.externalDropBanner.setText(t("detail.drop_external_hint", target=group.name))
                self._position_external_drop_banner()
                self.externalDropBanner.show()
                event.acceptProposedAction()
                return
        super().dragEnterEvent(event)

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        if self._vault is not None and self._extract_local_drop_paths(event):
            group = self._resolve_drop_target_group()
            if group is not None:
                msg = t("detail.drop_external_hint", target=group.name)
                if self.externalDropBanner.text() != msg or not self.externalDropBanner.isVisible():
                    self.externalDropBanner.setText(msg)
                    self._position_external_drop_banner()
                    self.externalDropBanner.show()
                event.acceptProposedAction()
                return
        super().dragMoveEvent(event)

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:
        self._hide_external_drop_banner()
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        self._hide_external_drop_banner()
        paths = self._extract_local_drop_paths(event)
        if self._vault is not None and paths:
            group = self._resolve_drop_target_group()
            if group is not None:
                event.acceptProposedAction()
                gid = group.id
                QTimer.singleShot(0, lambda ps=paths, g=gid: self.import_external_paths(ps, g))
                return
        super().dropEvent(event)

    def import_external_paths(self, raw_paths: list[str], target_group_id: str | None = None) -> int:
        """Import dropped OS files/folders recursively into the active right-panel directory."""
        if self._vault is None:
            return 0
        try:
            group = (
                self._vault.find_by_id(target_group_id)
                if target_group_id
                else self._resolve_drop_target_group()
            )
        except Exception:
            group = self._vault.root
        if group is None or group.node_type != NodeType.GROUP:
            group = self._vault.root

        imported = 0
        for raw in raw_paths:
            p = Path(raw)
            if p.is_dir():
                node = import_directory_node(p)
                self._vault.add_child(group.id, node)
                imported += 1
            elif p.is_file():
                node = import_file_node(p)
                self._vault.add_child(group.id, node)
                imported += 1

        if imported:
            self.invalidate_cache()
            self.tree_mutated.emit()
            self.show_node(group.id)
            InfoBar.success(
                t("detail.dropped_msg", count=imported, name=group.name),
                "",
                parent=self.window(),
                position=InfoBarPosition.TOP,
                duration=2400,
            )
        return imported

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
            _deregister_fluent_subtree(page)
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
                    c.filename,
                    c.mime_type,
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
        self.finish_file_drag_out(QPoint(), cancel=True)
        self._hide_external_drop_banner()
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
                    _deregister_fluent_subtree(stale_page)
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
                        _deregister_fluent_subtree(evicted_page)
                        evicted_page.hide()
                        evicted_page.deleteLater()

                self.pageStack.setCurrentWidget(page)
                return

            # FIELD / FILE 等瞬态详情页在 _transientScroll 内部直接构建
            old = self._transientScroll.takeWidget()
            if old is not None:
                _deregister_fluent_subtree(old)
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
            _deregister_fluent_subtree(old)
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

        if group.children:
            item_list = _ReorderableFieldList(container)
            for child in group.children:
                if child.node_type == NodeType.FIELD:
                    item_list.add_field_card(child.id, self._build_field_row_card(child, item_list))
                elif child.node_type == NodeType.FILE:
                    item_list.add_field_card(child.id, self._build_file_row_card(child, item_list))
                elif child.node_type == NodeType.GROUP:
                    item_list.add_field_card(child.id, self._build_subgroup_row_card(child, item_list))
            item_list.reorder_requested.connect(
                lambda nid, slot, gid=group.id: self._reorder_item(gid, nid, slot)
            )
            self._field_list_widget = item_list
            vbox.addWidget(item_list)
        else:
            empty_card = SimpleCardWidget(container)
            empty_l = QVBoxLayout(empty_card)
            empty_l.setContentsMargins(24, 28, 24, 28)
            empty_l.addWidget(SubtitleLabel(t("detail.empty_title"), empty_card))
            empty_desc = BodyLabel(t("detail.empty_desc"), empty_card)
            empty_desc.setWordWrap(True)
            empty_l.addWidget(empty_desc)
            vbox.addWidget(empty_card)

    def _init_row_card_zones(
        self, node_id: str, parent: QWidget | None = None
    ) -> tuple[_DraggableFieldCard, QWidget, QHBoxLayout, QWidget, QHBoxLayout]:
        card = _DraggableFieldCard(node_id, parent or self)
        outer = QHBoxLayout(card)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # 左侧把手+中部空白区域可拖动排序；文本区本身可选中/点击，右侧按钮区禁止拖拽
        drag_zone = QWidget(card)
        drag_zone.setObjectName("FieldDragZone")
        drag_zone.setStyleSheet("background: transparent;")
        drag_zone.setCursor(Qt.CursorShape.OpenHandCursor)
        drag_zone.setToolTip(t("detail.drag_reorder_tip"))
        card.set_drag_zone(drag_zone)

        row = QHBoxLayout(drag_zone)
        row.setContentsMargins(16, 12, 8, 12)
        row.setSpacing(12)

        drag_handle = _FieldDragHandle(drag_zone)
        card.register_drag_child(drag_handle)
        row.addWidget(drag_handle)

        outer.addWidget(drag_zone, 1)

        actions_zone = QWidget(card)
        actions_zone.setObjectName("FieldActionsZone")
        actions_zone.setStyleSheet("background: transparent;")
        actions_zone.setCursor(Qt.CursorShape.ArrowCursor)
        actions_row = QHBoxLayout(actions_zone)
        actions_row.setContentsMargins(6, 12, 14, 12)
        actions_row.setSpacing(8)
        outer.addWidget(actions_zone)
        return card, drag_zone, row, actions_zone, actions_row

    def _build_field_row_card(self, fld: VaultNode, parent: QWidget | None = None) -> QWidget:
        card, drag_zone, row, actions_zone, actions_row = self._init_row_card_zones(fld.id, parent)

        kind_icon = {
            FieldKind.SECRET: FluentIcon.VPN,
            FieldKind.URL: FluentIcon.LINK,
            FieldKind.NOTE: FluentIcon.EDIT,
            FieldKind.TEXT: FluentIcon.TAG,
        }.get(fld.field_kind, FluentIcon.TAG)

        icon_btn = ToolButton(_cached_icon(kind_icon), drag_zone)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.view_field_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(fld.id))
        row.addWidget(icon_btn)

        text_col = QVBoxLayout()
        text_col.setSpacing(4)
        name_row = QHBoxLayout()
        name_lbl = ClickableLabel(fld.name, drag_zone)
        name_lbl.setToolTip(t("detail.view_field_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(fld.id))
        name_row.addWidget(name_lbl)
        if fld.tags:
            tags_lbl = CaptionLabel(" · ".join(f"#{tag}" for tag in fld.tags), drag_zone)
            tags_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            tags_lbl.setCursor(Qt.CursorShape.IBeamCursor)
            name_row.addWidget(tags_lbl)
        name_row.addStretch(1)
        text_col.addLayout(name_row)

        val_row = QHBoxLayout()
        val_row.setContentsMargins(0, 0, 0, 0)
        val_label = BodyLabel("", drag_zone)
        val_font = QFont()
        val_font.setFamilies(UI_FONT_FAMILIES)
        val_font.setPixelSize(16)
        val_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
        val_label.setFont(val_font)
        val_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        val_label.setCursor(Qt.CursorShape.IBeamCursor)
        val_label.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        val_label.setWordWrap(True)

        if fld.field_kind == FieldKind.SECRET:
            val_label.setText("••••••••••••" if fld.value else t("common.empty"))
            mark_widget_secret_copy(val_label)
        elif fld.field_kind == FieldKind.NOTE:
            preview = fld.value.strip().splitlines()[0] if fld.value.strip() else t("common.empty")
            if len(fld.value.splitlines()) > 1 or len(preview) > 90:
                preview = preview[:90] + " ..."
            val_label.setText(preview)
        else:
            val_label.setText(fld.value or t("common.empty"))

        val_row.addWidget(val_label)
        val_row.addStretch(1)
        text_col.addLayout(val_row)
        row.addLayout(text_col, 1)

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
        return card

    def _build_file_row_card(self, file_node: VaultNode, parent: QWidget | None = None) -> QWidget:
        card, drag_zone, row, actions_zone, actions_row = self._init_row_card_zones(
            file_node.id, parent
        )
        card.set_exportable_file_id(file_node.id)
        drag_zone.setToolTip(t("detail.drag_file_tip"))

        icon = FluentIcon.PHOTO if file_node.mime_type.startswith("image/") else FluentIcon.DOCUMENT
        icon_btn = ToolButton(_cached_icon(icon), drag_zone)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.open_preview_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        row.addWidget(icon_btn)

        col = QVBoxLayout()
        col.setSpacing(2)
        name_row = QHBoxLayout()
        name_lbl = ClickableLabel(file_node.name, drag_zone)
        name_lbl.setToolTip(t("detail.open_preview_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        name_row.addWidget(name_lbl)
        name_row.addStretch(1)

        meta_row = QHBoxLayout()
        meta_lbl = ClickableCaptionLabel(
            f"{file_node.filename} · {format_size(file_node.size)}",
            drag_zone,
        )
        meta_lbl.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        meta_lbl.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        meta_row.addWidget(meta_lbl)
        meta_row.addStretch(1)

        col.addLayout(name_row)
        col.addLayout(meta_row)
        row.addLayout(col, 1)

        view_btn = PushButton(_cached_icon(FluentIcon.VIEW), t("detail.preview_btn"), actions_zone)
        view_btn.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        replace_btn = ToolButton(_cached_icon(FluentIcon.SYNC), actions_zone)
        replace_btn.setToolTip(t("detail.replace_file_btn"))
        replace_btn.clicked.connect(lambda: self._replace_file_content(file_node))
        save_btn = ToolButton(_cached_icon(FluentIcon.SAVE_AS), actions_zone)
        save_btn.setToolTip(t("detail.save_as_tip"))
        save_btn.clicked.connect(lambda: self._save_single_file(file_node))
        del_btn = ToolButton(_cached_icon(FluentIcon.DELETE), actions_zone)
        del_btn.setToolTip(t("detail.delete_file_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(file_node.id))

        actions_row.addWidget(view_btn)
        actions_row.addWidget(replace_btn)
        actions_row.addWidget(save_btn)
        actions_row.addWidget(del_btn)
        return card

    def _build_subgroup_row_card(self, sub: VaultNode, parent: QWidget | None = None) -> QWidget:
        card, drag_zone, row, actions_zone, actions_row = self._init_row_card_zones(sub.id, parent)
        card.set_exportable_node_id(sub.id)
        drag_zone.setToolTip(t("detail.drag_group_tip"))

        icon_btn = ToolButton(_cached_icon(FluentIcon.FOLDER), drag_zone)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.enter_group_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        row.addWidget(icon_btn)

        col = QVBoxLayout()
        col.setSpacing(2)
        name_row = QHBoxLayout()
        name_lbl = ClickableLabel(sub.name, drag_zone)
        name_lbl.setToolTip(t("detail.enter_group_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        name_row.addWidget(name_lbl)
        name_row.addStretch(1)

        meta_row = QHBoxLayout()
        sub_meta = ClickableCaptionLabel(t("detail.subgroup_count", count=len(sub.children)), drag_zone)
        sub_meta.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        sub_meta.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        meta_row.addWidget(sub_meta)
        meta_row.addStretch(1)

        col.addLayout(name_row)
        col.addLayout(meta_row)
        row.addLayout(col, 1)

        enter_btn = PushButton(_cached_icon(FluentIcon.RIGHT_ARROW), t("detail.enter_btn"), actions_zone)
        enter_btn.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        del_btn = ToolButton(_cached_icon(FluentIcon.DELETE), actions_zone)
        del_btn.setToolTip(t("detail.delete_group_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(sub.id))

        actions_row.addWidget(enter_btn)
        actions_row.addWidget(del_btn)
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
            val_lbl.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            pal = val_lbl.palette()
            sec_fg = QColor("#F1F5F9" if isDarkTheme() else "#111827")
            pal.setColor(QPalette.ColorRole.WindowText, sec_fg)
            pal.setColor(QPalette.ColorRole.Text, sec_fg)
            val_lbl.setPalette(pal)
            val_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            val_lbl.setWordWrap(True)
            mark_widget_secret_copy(val_lbl)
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
        meta_card = _FilePreviewMetaCard(file_node.id, self, container)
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
    def _reorder_item(self, group_id: str, node_id: str, target_slot: int) -> None:
        if self._vault is None:
            return
        group = self._vault.find_by_id(group_id)
        old_index = next((i for i, c in enumerate(group.children) if c.id == node_id), -1)
        if old_index < 0:
            return
        new_index = target_slot - 1 if target_slot > old_index else target_slot
        clamped_new = max(0, min(new_index, len(group.children) - 1))
        node_name = group.children[old_index].name
        if not self._vault.reorder_child(group_id, node_id, clamped_new):
            return

        in_place = bool(
            self._field_list_widget is not None
            and self._field_list_widget._in_place_reorder_pending
            and self._current_node_id == group_id
            and group_id in self._group_pages
        )
        self.field_action_recorded.emit(
            FieldReorderAction(
                node_id=node_id,
                parent_id=group_id,
                _field_name=node_name,
                old_typed_index=old_index,
                new_typed_index=clamped_new,
                typed_only=False,
            )
        )
        if in_place:
            _, page, fl = self._group_pages[group_id]
            self._group_pages[group_id] = (self._group_fingerprint(group), page, fl)
            self.child_reordered.emit(group_id, node_id, clamped_new)
        else:
            self.invalidate_cache()
            self.tree_mutated.emit()
            self.show_node(group_id)

    def _reorder_field(self, group_id: str, field_id: str, target_slot: int) -> None:
        self._reorder_item(group_id, field_id, target_slot)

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

    def _set_drag_out_cursor(self, shape: Qt.CursorShape | None) -> None:
        if self._drag_out_override_cursor == shape:
            return
        if self._drag_out_override_cursor is not None:
            QApplication.restoreOverrideCursor()
            self._drag_out_override_cursor = None
        if shape is not None:
            QApplication.setOverrideCursor(shape)
            self._drag_out_override_cursor = shape

    def eventFilter(self, watched, event) -> bool:
        if (
            self._drag_out_file_id is not None
            and event.type() == QEvent.Type.KeyPress
            and isinstance(event, QKeyEvent)
            and event.key() == Qt.Key.Key_Escape
        ):
            self.finish_file_drag_out(QPoint(), cancel=True)
            return True
        return super().eventFilter(watched, event)

    def begin_file_drag_out(self, file_id: str, global_pos: QPoint) -> None:
        if self._vault is None:
            return
        self._drag_out_file_id = file_id
        self._drag_out_last_probe_ts = 0.0
        if self._drag_out_ghost is None:
            self._drag_out_ghost = _DragOutGhostPill()
        app = QApplication.instance()
        if app is not None and not self._drag_out_key_filter_installed:
            app.installEventFilter(self)
            self._drag_out_key_filter_installed = True
        self.update_file_drag_out(global_pos, force_probe=True)

    def update_file_drag_out(self, global_pos: QPoint, *, force_probe: bool = False) -> None:
        if self._vault is None or self._drag_out_file_id is None:
            return
        try:
            drag_node = self._vault.find_by_id(self._drag_out_file_id)
        except Exception:
            return

        now = time.monotonic()
        if force_probe or (now - self._drag_out_last_probe_ts) >= 0.04:
            self._drag_out_last_probe_ts = now
            win = self.window()
            if win is not None and win.frameGeometry().contains(global_pos):
                if self._drag_out_ghost is not None:
                    self._drag_out_ghost.hide()
                self._set_drag_out_cursor(Qt.CursorShape.ClosedHandCursor)
                return

            result = self._drop_target_resolver.resolve_at_cursor(fresh=False)
            if result.kind == "directory" and result.path is not None:
                dir_label = result.path.name or str(result.path)
                if drag_node.node_type == NodeType.GROUP:
                    folder_name = sanitize_filename(drag_node.name, fallback="group")
                    hint_text = t("detail.drag_out_save_group_hint", target=dir_label, folder=folder_name)
                else:
                    safe_name = sanitize_filename(drag_node.filename or drag_node.name, fallback="file")
                    hint_text = t("detail.drag_out_save_hint", target=dir_label, filename=safe_name)
                if self._drag_out_ghost is not None:
                    self._drag_out_ghost.set_state(hint_text, allowed=True)
                self._set_drag_out_cursor(Qt.CursorShape.DragCopyCursor)
            elif result.kind == "internal":
                if self._drag_out_ghost is not None:
                    self._drag_out_ghost.hide()
                self._set_drag_out_cursor(Qt.CursorShape.ClosedHandCursor)
                return
            else:
                if self._drag_out_ghost is not None:
                    self._drag_out_ghost.set_state(t("detail.drag_out_forbidden"), allowed=False)
                self._set_drag_out_cursor(Qt.CursorShape.ForbiddenCursor)

        if self._drag_out_ghost is not None:
            win = self.window()
            if win is None or not win.frameGeometry().contains(global_pos):
                self._drag_out_ghost.move(global_pos.x() + 18, global_pos.y() + 18)
                self._drag_out_ghost.show()

    def finish_file_drag_out(self, global_pos: QPoint, *, cancel: bool = False) -> bool:
        node_id = self._drag_out_file_id
        self._drag_out_file_id = None
        try:
            if cancel or not node_id or self._vault is None:
                return False
            win = self.window()
            if win is not None and win.frameGeometry().contains(global_pos):
                return False
            try:
                drag_node = self._vault.find_by_id(node_id)
            except Exception:
                return False
            if drag_node.node_type not in (NodeType.FILE, NodeType.GROUP):
                return False

            result = self._drop_target_resolver.resolve_at_cursor(fresh=True)
            if result.kind == "directory" and result.path is not None:
                if drag_node.node_type == NodeType.GROUP:
                    return self.export_group_to_directory(drag_node, result.path)
                return self.export_file_to_directory(drag_node, result.path)
            if result.kind == "forbidden":
                InfoBar.warning(
                    t("detail.drag_out_blocked_title"),
                    t("detail.drag_out_blocked_msg"),
                    parent=self.window(),
                    position=InfoBarPosition.TOP,
                    duration=2400,
                )
            return False
        finally:
            if self._drag_out_ghost is not None:
                self._drag_out_ghost.hide()
            self._set_drag_out_cursor(None)
            app = QApplication.instance()
            if app is not None and self._drag_out_key_filter_installed:
                app.removeEventFilter(self)
                self._drag_out_key_filter_installed = False

    def _prompt_file_overwrite(
        self, dest_path: Path, *, allow_overwrite_all: bool = False
    ) -> tuple[bool, bool]:
        """Prompt user before overwriting an existing file, optionally offering 'Overwrite all'."""
        confirm = MessageBox(
            t("detail.overwrite_title"),
            t(
                "detail.overwrite_msg",
                dir=dest_path.parent.name or str(dest_path.parent),
                filename=dest_path.name,
            ),
            self.window(),
        )
        confirm.yesButton.setText(t("detail.overwrite_yes"))
        confirm.cancelButton.setText(
            t("detail.overwrite_skip") if allow_overwrite_all else t("detail.overwrite_cancel")
        )
        overwrite_all_cb: CheckBox | None = None
        if allow_overwrite_all:
            overwrite_all_cb = CheckBox(t("detail.overwrite_all_check"), confirm)
            confirm.overwriteAllCheckBox = overwrite_all_cb
            confirm.textLayout.addWidget(overwrite_all_cb)

        accepted = bool(confirm.exec())
        apply_all = bool(accepted and overwrite_all_cb is not None and overwrite_all_cb.isChecked())
        return accepted, apply_all

    def export_file_to_directory(self, file_node: VaultNode, target_dir: Path) -> bool:
        """Write an encrypted attachment directly to target_dir using its default filename, confirming overwrites."""
        target_dir = Path(target_dir)
        if not target_dir.is_dir():
            return False
        safe_name = sanitize_filename(file_node.filename or file_node.name, fallback="file")
        dest_path = target_dir / safe_name

        if dest_path.exists():
            if dest_path.is_dir():
                InfoBar.warning(
                    t("detail.drag_out_blocked_title"),
                    t("detail.overwrite_is_dir", filename=safe_name),
                    parent=self.window(),
                    position=InfoBarPosition.TOP,
                )
                return False
            should_overwrite, _ = self._prompt_file_overwrite(dest_path, allow_overwrite_all=False)
            if not should_overwrite:
                return False

        dest_path.write_bytes(file_node.data)
        InfoBar.success(
            t("detail.file_exported_title"),
            str(dest_path),
            parent=self.window(),
            position=InfoBarPosition.TOP,
        )
        return True

    def export_group_to_directory(self, group_node: VaultNode, target_dir: Path) -> bool:
        """Export a folder recursively into target_dir, merging existing folders & prompting on duplicate files."""
        target_dir = Path(target_dir)
        if not target_dir.is_dir():
            return False

        folder_name = sanitize_filename(group_node.name, fallback="group")
        root_group_dir = target_dir / folder_name
        if root_group_dir.exists() and not root_group_dir.is_dir():
            InfoBar.warning(
                t("detail.drag_out_blocked_title"),
                t("detail.overwrite_is_file", folder=root_group_dir.name),
                parent=self.window(),
                position=InfoBarPosition.TOP,
            )
            return False

        overwrite_all = False
        exported_files: list[Path] = []

        def _write_file_with_conflict(dest_path: Path, data: bytes) -> None:
            nonlocal overwrite_all
            if dest_path.exists():
                if dest_path.is_dir():
                    InfoBar.warning(
                        t("detail.drag_out_blocked_title"),
                        t("detail.overwrite_is_dir", filename=dest_path.name),
                        parent=self.window(),
                        position=InfoBarPosition.TOP,
                    )
                    return
                if not overwrite_all:
                    should_overwrite, apply_all = self._prompt_file_overwrite(
                        dest_path, allow_overwrite_all=True
                    )
                    if apply_all:
                        overwrite_all = True
                    if not should_overwrite:
                        return
            dest_path.write_bytes(data)
            exported_files.append(dest_path)

        def _merge_group(node: VaultNode, dest_group_dir: Path) -> bool:
            if dest_group_dir.exists() and not dest_group_dir.is_dir():
                InfoBar.warning(
                    t("detail.drag_out_blocked_title"),
                    t("detail.overwrite_is_file", folder=dest_group_dir.name),
                    parent=self.window(),
                    position=InfoBarPosition.TOP,
                )
                return False
            dest_group_dir.mkdir(parents=True, exist_ok=True)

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
                _write_file_with_conflict(
                    dest_group_dir / FIELD_EXPORT_FILENAME,
                    "\n".join(summary_lines).encode("utf-8"),
                )

            for child in node.children:
                if child.node_type == NodeType.FILE:
                    safe_name = sanitize_filename(child.filename or child.name, fallback="file")
                    _write_file_with_conflict(dest_group_dir / safe_name, child.data)
                elif child.node_type == NodeType.GROUP:
                    sub_dir = dest_group_dir / sanitize_filename(child.name, fallback="group")
                    if not _merge_group(child, sub_dir):
                        return False
            return True

        if not _merge_group(group_node, root_group_dir):
            return False

        InfoBar.success(
            t("detail.export_ok_title"),
            t("detail.export_ok_msg", count=len(exported_files), dest=str(root_group_dir)),
            parent=self.window(),
            position=InfoBarPosition.TOP,
        )
        return True

    def _replace_file_content(self, file_node: VaultNode) -> None:
        if self._vault is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self.window(), t("detail.replace_dlg"), "", t("common.all_files")
        )
        if not path:
            return
        updated = import_file_node(Path(path))
        file_node.name = updated.name
        file_node.filename = updated.filename
        file_node.mime_type = updated.mime_type
        file_node.size = updated.size
        file_node.sha256 = updated.sha256
        file_node.data = updated.data
        file_node.touch()
        self._vault.touch()
        target_id = self._current_node_id or file_node.id
        self.invalidate_cache()
        self.tree_mutated.emit()
        self.show_node(target_id)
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
