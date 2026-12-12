"""Right-hand detail panel with breadcrumb navigation, 1Password-style cards, and in-memory file preview."""

from __future__ import annotations

import webbrowser
from pathlib import Path

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QPixmap
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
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
)

from cipherbook.core.i18n import t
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


class VaultDetailPanel(QWidget):
    """Right-side recursive detail & editor view."""

    node_navigate = Signal(str)
    tree_mutated = Signal()
    copy_requested = Signal(str, bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault: Vault | None = None
        self._current_node_id: str | None = None
        self._updating_breadcrumb = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 14, 10)
        layout.setSpacing(10)

        # Breadcrumb navigation
        self.breadcrumb = BreadcrumbBar(self)
        self.breadcrumb.currentItemChanged.connect(self._on_breadcrumb_clicked)
        layout.addWidget(self.breadcrumb)

        # Scroll area for cards
        self.scroll = SmoothScrollArea(self)
        self.scroll.setWidgetResizable(True)
        self.scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        layout.addWidget(self.scroll, 1)

        self._content_widget = QWidget()
        self._content_widget.setStyleSheet("background: transparent;")
        self.scroll.setWidget(self._content_widget)

    @property
    def current_node_id(self) -> str | None:
        return self._current_node_id

    def retranslate_ui(self) -> None:
        if self._vault is not None and self._current_node_id is not None:
            self.show_node(self._current_node_id)

    def set_vault(self, vault: Vault | None, node_id: str | None = None) -> None:
        self._vault = vault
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
        self._update_breadcrumb(path_nodes)

        # Rebuild content widget cleanly
        container = QWidget()
        container.setStyleSheet("background: transparent;")
        vbox = QVBoxLayout(container)
        vbox.setContentsMargins(2, 2, 10, 20)
        vbox.setSpacing(14)

        if node.node_type == NodeType.GROUP:
            self._render_group_view(node, vbox)
        elif node.node_type == NodeType.FIELD:
            self._render_field_view(node, vbox)
        elif node.node_type == NodeType.FILE:
            self._render_file_view(node, vbox)

        vbox.addStretch(1)
        self._content_widget = container
        self.scroll.setWidget(container)

    def _clear_content(self) -> None:
        self._updating_breadcrumb = True
        self.breadcrumb.clear()
        self._updating_breadcrumb = False
        empty = QWidget()
        empty.setStyleSheet("background: transparent;")
        self.scroll.setWidget(empty)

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
    def _render_group_view(self, group: VaultNode, vbox: QVBoxLayout) -> None:
        direct_groups = [c for c in group.children if c.node_type == NodeType.GROUP]
        direct_fields = [c for c in group.children if c.node_type == NodeType.FIELD]
        direct_files = [c for c in group.children if c.node_type == NodeType.FILE]

        # Header card
        hdr_card = SimpleCardWidget(self)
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
            rename_btn = ToolButton(FluentIcon.EDIT, hdr_card)
            rename_btn.setToolTip(t("detail.rename_group_tip"))
            rename_btn.clicked.connect(lambda: self._rename_node(group.id))
            export_btn = ToolButton(FluentIcon.SAVE_AS, hdr_card)
            export_btn.setToolTip(t("detail.export_group_tip"))
            export_btn.clicked.connect(lambda: self._export_node(group.id))
            top_row.addWidget(rename_btn)
            top_row.addWidget(export_btn)

        hdr_l.addLayout(top_row)

        # Quick action bar
        actions_row = QHBoxLayout()
        actions_row.setSpacing(8)
        add_field_btn = PushButton(FluentIcon.ADD, t("detail.btn_field"), hdr_card)
        add_secret_btn = PushButton(FluentIcon.VPN, t("detail.btn_secret"), hdr_card)
        add_group_btn = PushButton(FluentIcon.FOLDER_ADD, t("detail.btn_subgroup"), hdr_card)
        add_file_btn = PushButton(FluentIcon.DOCUMENT, t("detail.btn_import_file"), hdr_card)
        add_dir_btn = PushButton(FluentIcon.FOLDER, t("detail.btn_import_folder"), hdr_card)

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
            vbox.addWidget(StrongBodyLabel(t("detail.sec_fields"), self))
            for fld in direct_fields:
                vbox.addWidget(self._build_field_row_card(fld))

        if direct_files:
            vbox.addWidget(StrongBodyLabel(t("detail.sec_files"), self))
            for file_node in direct_files:
                vbox.addWidget(self._build_file_row_card(file_node))

        if direct_groups:
            vbox.addWidget(StrongBodyLabel(t("detail.sec_subgroups"), self))
            for sub in direct_groups:
                vbox.addWidget(self._build_subgroup_row_card(sub))

        if not direct_fields and not direct_files and not direct_groups:
            empty_card = SimpleCardWidget(self)
            empty_l = QVBoxLayout(empty_card)
            empty_l.setContentsMargins(24, 28, 24, 28)
            empty_l.addWidget(SubtitleLabel(t("detail.empty_title"), empty_card))
            empty_desc = BodyLabel(t("detail.empty_desc"), empty_card)
            empty_desc.setWordWrap(True)
            empty_l.addWidget(empty_desc)
            vbox.addWidget(empty_card)

    def _build_field_row_card(self, fld: VaultNode) -> QWidget:
        card = SimpleCardWidget(self)
        row = QHBoxLayout(card)
        row.setContentsMargins(16, 12, 14, 12)
        row.setSpacing(12)

        kind_icon = {
            FieldKind.SECRET: FluentIcon.VPN,
            FieldKind.URL: FluentIcon.LINK,
            FieldKind.NOTE: FluentIcon.EDIT,
            FieldKind.TEXT: FluentIcon.TAG,
        }.get(fld.field_kind, FluentIcon.TAG)

        icon_btn = ToolButton(kind_icon, card)
        icon_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        icon_btn.setToolTip(t("detail.view_field_tip"))
        icon_btn.clicked.connect(lambda: self.node_navigate.emit(fld.id))
        row.addWidget(icon_btn)

        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        name_row = QHBoxLayout()
        name_lbl = ClickableLabel(fld.name, card)
        name_lbl.setToolTip(t("detail.view_field_tip"))
        name_lbl.clicked.connect(lambda: self.node_navigate.emit(fld.id))
        name_row.addWidget(name_lbl)
        if fld.tags:
            name_row.addWidget(CaptionLabel(" · ".join(f"#{tag}" for tag in fld.tags), card))
        name_row.addStretch(1)
        text_col.addLayout(name_row)

        val_label = BodyLabel("", card)
        val_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        val_label.setWordWrap(True)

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

        if fld.field_kind == FieldKind.SECRET and fld.value:
            eye_btn = ToggleToolButton(FluentIcon.VIEW, card)
            eye_btn.setToolTip(t("detail.toggle_secret_tip"))

            def _toggle_secret(checked: bool) -> None:
                val_label.setText(fld.value if checked else "••••••••••••")
                eye_btn.setToolTip(t("pwd.toggle_tip_on") if checked else t("pwd.toggle_tip_off"))

            eye_btn.toggled.connect(_toggle_secret)
            row.addWidget(eye_btn)

        if fld.field_kind == FieldKind.URL and fld.value.strip():
            open_url_btn = ToolButton(FluentIcon.GLOBE, card)
            open_url_btn.setToolTip(t("detail.open_url_tip"))
            open_url_btn.clicked.connect(lambda: self._open_url(fld.value))
            row.addWidget(open_url_btn)

        copy_btn = ToolButton(FluentIcon.COPY, card)
        copy_btn.setToolTip(
            t("detail.copy_secret_tip")
            if fld.field_kind == FieldKind.SECRET
            else t("detail.copy_field_tip")
        )
        copy_btn.clicked.connect(
            lambda: self.copy_requested.emit(fld.value, fld.field_kind == FieldKind.SECRET)
        )
        row.addWidget(copy_btn)

        edit_btn = ToolButton(FluentIcon.EDIT, card)
        edit_btn.setToolTip(t("detail.edit_field_tip"))
        edit_btn.clicked.connect(lambda: self._edit_field(fld.id))
        row.addWidget(edit_btn)

        del_btn = ToolButton(FluentIcon.DELETE, card)
        del_btn.setToolTip(t("detail.delete_field_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(fld.id))
        row.addWidget(del_btn)
        return card

    def _build_file_row_card(self, file_node: VaultNode) -> QWidget:
        card = SimpleCardWidget(self)
        row = QHBoxLayout(card)
        row.setContentsMargins(16, 12, 14, 12)
        row.setSpacing(12)

        icon = FluentIcon.PHOTO if file_node.mime_type.startswith("image/") else FluentIcon.DOCUMENT
        icon_btn = ToolButton(icon, card)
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

        view_btn = PushButton(FluentIcon.VIEW, t("detail.preview_btn"), card)
        view_btn.clicked.connect(lambda: self.node_navigate.emit(file_node.id))
        save_btn = ToolButton(FluentIcon.SAVE_AS, card)
        save_btn.setToolTip(t("detail.save_as_tip"))
        save_btn.clicked.connect(lambda: self._save_single_file(file_node))
        del_btn = ToolButton(FluentIcon.DELETE, card)
        del_btn.setToolTip(t("detail.delete_file_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(file_node.id))

        row.addWidget(view_btn)
        row.addWidget(save_btn)
        row.addWidget(del_btn)
        return card

    def _build_subgroup_row_card(self, sub: VaultNode) -> QWidget:
        card = SimpleCardWidget(self)
        row = QHBoxLayout(card)
        row.setContentsMargins(16, 12, 14, 12)
        row.setSpacing(12)

        icon_btn = ToolButton(FluentIcon.FOLDER, card)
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

        enter_btn = PushButton(FluentIcon.RIGHT_ARROW, t("detail.enter_btn"), card)
        enter_btn.clicked.connect(lambda: self.node_navigate.emit(sub.id))
        del_btn = ToolButton(FluentIcon.DELETE, card)
        del_btn.setToolTip(t("detail.delete_group_tip"))
        del_btn.clicked.connect(lambda: self._delete_node(sub.id))

        row.addWidget(enter_btn)
        row.addWidget(del_btn)
        return card

    # ------------------------------------------------------------------
    # FIELD DETAIL VIEW
    # ------------------------------------------------------------------
    def _render_field_view(self, fld: VaultNode, vbox: QVBoxLayout) -> None:
        card = SimpleCardWidget(self)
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
    def _render_file_view(self, file_node: VaultNode, vbox: QVBoxLayout) -> None:
        meta_card = SimpleCardWidget(self)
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
        preview_card = SimpleCardWidget(self)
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
        self.tree_mutated.emit()
        self.show_node(parent_id)

    def _edit_field(self, node_id: str) -> None:
        if self._vault is None:
            return
        fld = self._vault.find_by_id(node_id)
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
        self.tree_mutated.emit()
        self.node_navigate.emit(group.id)

    def _rename_node(self, node_id: str) -> None:
        if self._vault is None:
            return
        node = self._vault.find_by_id(node_id)
        dlg = RenameNodeDialog(self.window(), current_name=node.name)
        if not dlg.exec():
            return
        self._vault.rename_node(node_id, dlg.new_name())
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
        self._vault.remove_node(node_id)
        target_id = parent.id if parent else self._vault.root.id
        self.tree_mutated.emit()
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
