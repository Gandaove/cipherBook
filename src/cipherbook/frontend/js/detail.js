// 右侧主面板：面包屑导航、全类型卡片实时平滑拖拽排序、文字可划选/按钮禁拖、
// 外部文件/文件夹拖出导出（含合并冲突询问）及零落盘内容预览。
import { invoke } from "./bridge.js";
import { icon } from "./icons.js";
import { esc, isEn, showToast, state, t } from "./state.js";

function fieldIconName(item) {
  if (item.node_type === "group") return "folder";
  if (item.node_type === "file") return item.is_image ? "image" : "file";
  switch (item.field_kind) {
    case "secret": return "key";
    case "url": return "globe";
    case "note": return "note";
    default: return "tag";
  }
}

let lastRenderedNodeId = null;

export function renderDetailPanel(container, callbacks) {
  const ws = state.workspace;
  if (!ws) return;
  const en = isEn();
  const prevScrollTop =
    lastRenderedNodeId === ws.current_node_id
      ? container.querySelector("#detail-scroll")?.scrollTop || 0
      : 0;
  lastRenderedNodeId = ws.current_node_id;

  container.setAttribute("data-drop-hint", en ? "Drop files or folders here to encrypt & import" : "松开以加密导入文件或文件夹");

  const crumbs = (ws.breadcrumbs || []).map((c, idx, arr) => {
    const isLast = idx === arr.length - 1;
    return `
      ${idx > 0 ? `<span class="crumb-sep">${icon("chevronRight", "sm")}</span>` : ""}
      <button class="crumb-btn ${isLast ? "current" : ""}" data-crumb-id="${esc(c.id)}">${esc(c.name)}</button>
    `;
  }).join("");

  let bodyHtml = "";
  if (ws.is_file_preview && ws.preview) {
    const p = ws.preview;
    bodyHtml = `
      <div class="preview-card">
        <div class="preview-header">
          <span class="card-icon-btn file">${icon(p.image_data_uri ? "image" : "file", "lg")}</span>
          <div style="flex:1;min-width:0;">
            <h2 class="group-header-title">${esc(p.name)}</h2>
            <div class="preview-meta">${esc(p.size_text)} · ${esc(p.updated_at)}</div>
          </div>
          <button id="btn-prev-replace" class="btn sm">${icon("sync", "sm")}<span>${esc(t("ws.replace_file_btn"))}</span></button>
          <button id="btn-prev-save" class="btn sm">${icon("save", "sm")}<span>${esc(t("ws.save_as_btn"))}</span></button>
          <button id="btn-prev-del" class="btn sm danger">${icon("trash", "sm")}<span>${esc(t("common.delete"))}</span></button>
        </div>
        <div style="font-size:12px;color:var(--text-muted);font-weight:700;">${esc(t("ws.preview_title"))}</div>
        ${p.image_data_uri
          ? `<div class="preview-img-box"><img src="${p.image_data_uri}" alt="${esc(p.name)}" /></div>`
          : p.is_binary
            ? `<div class="empty-state">${icon("file", "lg")}<span>${en ? "Binary file — click Save As to export." : "二进制文件，暂不支持直接预览，可点击「另存为」导出。"}</span></div>`
            : `<pre class="preview-text selectable-text">${esc(p.text)}</pre>`}
        <div class="preview-meta">SHA-256: ${esc(p.sha256)}</div>
      </div>
    `;
  } else {
    const items = ws.detail_items || [];
    bodyHtml = `
      <div class="group-header-card">
        <div class="group-header-top">
          <span class="ico lg" style="color:var(--accent-text);">${icon("folderOpen", "lg")}</span>
          <h2 class="group-header-title">${esc(ws.current_group_name)}</h2>
          ${!ws.is_root ? `
            <button id="btn-grp-rename" class="btn sm icon-only ghost" title="${esc(t("common.rename"))}">${icon("edit", "sm")}</button>
          ` : ""}
          <button id="btn-grp-export" class="btn sm" title="${esc(t("ws.export_group_btn"))}">${icon("download", "sm")}<span>${esc(t("ws.export_group_btn"))}</span></button>
        </div>
        <div class="group-header-actions">
          <button id="btn-add-field" class="btn sm primary">${icon("plus", "sm")}<span>${esc(t("ws.new_field_btn"))}</span></button>
          <button id="btn-add-secret" class="btn sm">${icon("key", "sm")}<span>${en ? "New Secret" : "新建密码"}</span></button>
          <button id="btn-add-group" class="btn sm">${icon("folderAdd", "sm")}<span>${esc(t("ws.new_group_btn"))}</span></button>
          <button id="btn-import-file" class="btn sm">${icon("upload", "sm")}<span>${esc(t("ws.import_file_btn"))}</span></button>
          <button id="btn-import-dir" class="btn sm">${icon("folder", "sm")}<span>${esc(t("ws.import_dir_btn"))}</span></button>
        </div>
      </div>

      ${items.length === 0 ? `
        <div class="empty-state">
          ${icon("folder", "lg")}
          <div style="font-size:14px;font-weight:600;color:var(--text-secondary);">${en ? "This group is empty" : "当前分组还是空的"}</div>
          <div style="font-size:12.5px;">${en ? "Add fields/subgroups above, or drag files & folders here." : "点击上方按钮新建条目，或直接将文件/文件夹拖入此处。"}</div>
        </div>
      ` : `
        <div id="detail-list" class="detail-list">
          ${items.map((it, idx) => renderCard(it, idx, en)).join("")}
        </div>
      `}
    `;
  }

  container.innerHTML = `
    <div class="detail-nav-bar">
      <button id="btn-go-back" class="btn sm icon-only ghost" ${ws.can_go_back ? "" : "disabled"} title="${en ? "Back (Alt+Left / Mouse Back)" : "返回上一级（Alt+← 或鼠标侧键）"}">
        ${icon("back")}
      </button>
      <div class="breadcrumbs">${crumbs}</div>
    </div>
    <div id="detail-scroll" class="detail-scroll">${bodyHtml}</div>
  `;
  const detailScroll = document.getElementById("detail-scroll");
  if (detailScroll && prevScrollTop > 0) {
    detailScroll.scrollTop = prevScrollTop;
  }

  document.getElementById("btn-go-back")?.addEventListener("click", callbacks.onGoBack);
  container.querySelectorAll("[data-crumb-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.workspace = await invoke("select_node", { id: btn.dataset.crumbId });
      callbacks.onWorkspaceUpdated();
    });
  });

  if (ws.is_file_preview && ws.preview) {
    const pid = ws.preview.id;
    document.getElementById("btn-prev-replace")?.addEventListener("click", async () => {
      try {
        const res = await invoke("replace_file_dialog", { id: pid });
        if (res.replaced) {
          state.workspace = res.workspace;
          callbacks.onWorkspaceUpdated();
          showToast(en ? "File replaced and title synced." : "文件已替换，标题已同步。", "success");
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    document.getElementById("btn-prev-save")?.addEventListener("click", async () => {
      try {
        const res = await invoke("save_file_as_dialog", { id: pid });
        if (res.saved) showToast(en ? "File exported." : "文件已另存导出。", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    document.getElementById("btn-prev-del")?.addEventListener("click", async () => {
      state.workspace = await invoke("delete_node", { id: pid });
      callbacks.onWorkspaceUpdated();
      showToast(en ? "File deleted." : "文件已删除。", "info");
    });
    return;
  }

  document.getElementById("btn-add-field")?.addEventListener("click", () => callbacks.onOpenNewField("text"));
  document.getElementById("btn-add-secret")?.addEventListener("click", () => callbacks.onOpenNewField("secret"));
  document.getElementById("btn-add-group")?.addEventListener("click", callbacks.onOpenNewGroup);
  document.getElementById("btn-grp-rename")?.addEventListener("click", () => callbacks.onOpenRename(ws.current_group_id, ws.current_group_name));
  document.getElementById("btn-grp-export")?.addEventListener("click", async () => {
    try {
      const res = await invoke("export_node_dialog", { id: ws.current_group_id });
      if (res.exported > 0) showToast(en ? `Exported ${res.exported} items.` : `已导出 ${res.exported} 个文件。`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  document.getElementById("btn-import-file")?.addEventListener("click", async () => {
    try {
      const res = await invoke("import_files_dialog");
      if (res.count > 0) {
        state.workspace = res.workspace;
        callbacks.onWorkspaceUpdated();
        showToast(en ? `Imported ${res.count} file(s).` : `已导入 ${res.count} 个加密文件。`, "success");
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  document.getElementById("btn-import-dir")?.addEventListener("click", async () => {
    try {
      const res = await invoke("import_folder_dialog");
      if (res.count > 0) {
        state.workspace = res.workspace;
        callbacks.onWorkspaceUpdated();
        showToast(en ? "Folder imported recursively." : "已递归导入文件夹。", "success");
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  const listEl = document.getElementById("detail-list");
  if (!listEl) return;

  // 卡片点击进入与右侧按钮操作
  listEl.querySelectorAll(".item-card").forEach((card) => {
    const id = card.dataset.id;
    const nodeType = card.dataset.type;

    card.querySelectorAll("[data-enter]").forEach((el) => {
      el.addEventListener("click", async (e) => {
        e.stopPropagation();
        if (nodeType === "group" || nodeType === "file") {
          state.workspace = await invoke("enter_node", { id });
          callbacks.onWorkspaceUpdated();
        } else {
          callbacks.onOpenEditField(id);
        }
      });
    });

    card.querySelector("[data-act='toggle']")?.addEventListener("click", async (e) => {
      e.stopPropagation();
      state.workspace = await invoke("toggle_reveal", { id });
      callbacks.onWorkspaceUpdated();
    });

    card.querySelector("[data-act='url']")?.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        await invoke("open_url", { id });
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    card.querySelector("[data-act='copy']")?.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const res = await invoke("copy_field", { id });
        showToast(res.message, "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    card.querySelector("[data-act='edit']")?.addEventListener("click", (e) => {
      e.stopPropagation();
      callbacks.onOpenEditField(id);
    });

    card.querySelector("[data-act='replace']")?.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const res = await invoke("replace_file_dialog", { id });
        if (res.replaced) {
          state.workspace = res.workspace;
          callbacks.onWorkspaceUpdated();
          showToast(en ? "File replaced and title synced." : "文件已替换，标题已同步。", "success");
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    card.querySelector("[data-act='save']")?.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        const res = await invoke("save_file_as_dialog", { id });
        if (res.saved) showToast(en ? "Saved." : "文件已另存。", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    card.querySelector("[data-act='del']")?.addEventListener("click", async (e) => {
      e.stopPropagation();
      state.workspace = await invoke("delete_node", { id });
      callbacks.onWorkspaceUpdated();
    });

    // 绑定实时动画拖拽排序（排除右侧操作按钮与可划选文字区）+ 文件/文件夹拖出窗口导出
    bindCardDrag(card, listEl, callbacks);
  });
}

function renderCard(it, idx, en) {
  const icoName = fieldIconName(it);
  const icoCls = it.node_type === "file" ? "file" : (it.is_secret ? "secret" : "");
  const tagsHtml = (it.tags || []).map((tg) => `<span class="tag-pill">${esc(tg)}</span>`).join("");

  let valueHtml = "";
  if (it.node_type === "field") {
    const valCls = it.is_secret
      ? (it.revealed ? "card-value mono selectable-text" : "card-value mono masked")
      : "card-value selectable-text";
    valueHtml = `<div class="${valCls}" data-secret-copy="${it.is_secret && it.revealed ? "1" : "0"}">${esc(it.display_value || (en ? "(empty)" : "(空)"))}</div>`;
  } else if (it.node_type === "group") {
    valueHtml = `<div class="card-sub">${it.child_count} ${en ? "items" : "项"} · ${esc(it.updated_at)}</div>`;
  } else {
    valueHtml = `<div class="card-sub">${esc(it.size_text)} · ${esc(it.updated_at)}</div>`;
  }

  let actionsHtml = "";
  if (it.node_type === "field") {
    actionsHtml = `
      ${it.is_secret && it.has_secret ? `
        <button class="btn sm icon-only ghost ${it.revealed ? "active" : ""}" data-act="toggle" title="${esc(t(it.revealed ? "ws.hide_btn" : "ws.reveal_btn"))}">
          ${icon(it.revealed ? "eyeOff" : "eye", "sm")}
        </button>` : ""}
      ${it.is_url ? `
        <button class="btn sm icon-only ghost" data-act="url" title="${esc(t("ws.open_url_btn"))}">
          ${icon("globe", "sm")}
        </button>` : ""}
      <button class="btn sm icon-only ghost" data-act="copy" title="${esc(t("common.copy"))}">${icon("copy", "sm")}</button>
      <button class="btn sm icon-only ghost" data-act="edit" title="${esc(t("common.edit"))}">${icon("edit", "sm")}</button>
    `;
  } else if (it.node_type === "file") {
    actionsHtml = `
      <button class="btn sm icon-only ghost" data-act="replace" title="${esc(t("ws.replace_file_btn"))}">${icon("sync", "sm")}</button>
      <button class="btn sm icon-only ghost" data-act="save" title="${esc(t("ws.save_as_btn"))}">${icon("save", "sm")}</button>
    `;
  } else {
    actionsHtml = `
      <button class="btn sm ghost" data-enter="1">${en ? "Open" : "进入"}${icon("arrowRight", "sm")}</button>
    `;
  }

  // 注意：绝不添加 ↑ / ↓ 排序按钮，保持原版纯粹的实时拖拽体验
  return `
    <div class="item-card ${it.highlighted ? "highlighted" : ""}"
         data-id="${esc(it.id)}"
         data-name="${esc(it.name)}"
         data-type="${esc(it.node_type)}"
         data-index="${idx}">
      <button class="card-icon-btn ${icoCls}" data-enter="1" aria-label="open">${icon(icoName, "lg")}</button>
      <div class="card-body">
        <div class="card-title-row">
          <span class="card-title-link" data-enter="1">${esc(it.name)}</span>
          ${tagsHtml}
        </div>
        ${valueHtml}
      </div>
      <div class="card-actions">
        ${actionsHtml}
        <button class="btn sm icon-only danger ghost" data-act="del" title="${esc(t("common.delete"))}">${icon("trash", "sm")}</button>
      </div>
    </div>
  `;
}

function bindCardDrag(card, listEl, callbacks) {
  const ghost = document.getElementById("drag-ghost");
  const en = isEn();
  const nodeId = card.dataset.id;
  const nodeType = card.dataset.type;
  const nodeName = card.dataset.name;
  const canDragOut = (nodeType === "file" || nodeType === "group") && state.capabilities.desktop_drag_out;

  card.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    // 右侧操作按钮区与可选中文本区禁止触发拖拽
    if (e.target.closest(".card-actions") || e.target.closest(".selectable-text")) {
      return;
    }

    const startX = e.clientX;
    const startY = e.clientY;
    const cards = Array.from(listEl.querySelectorAll(".item-card"));
    const originIdx = cards.indexOf(card);
    if (originIdx < 0) return;

    const rects = cards.map((c) => c.getBoundingClientRect());
    const slotHeights = rects.map((r) => r.height + 8);
    let dragging = false;
    let dragOutActive = false;
    let targetIdx = originIdx;
    let lastProbeTs = 0;
    let lastProbe = null;

    const onMove = (me) => {
      const dx = me.clientX - startX;
      const dy = me.clientY - startY;
      if (!dragging && Math.hypot(dx, dy) < 6) return;
      if (!dragging) {
        dragging = true;
        card.classList.add("dragging");
        document.body.classList.add("is-dragging");
        try { card.setPointerCapture(e.pointerId); } catch {}
      }

      // 检测是否拖出窗口边界进入桌面/资源管理器导出模式
      const outside = canDragOut && (
        me.clientX < 0 || me.clientY < 0 || me.clientX > window.innerWidth || me.clientY > window.innerHeight
      );
      if (outside) {
        dragOutActive = true;
        ghost.style.left = `${Math.max(8, Math.min(window.innerWidth - 180, me.clientX + 12))}px`;
        ghost.style.top = `${Math.max(8, Math.min(window.innerHeight - 40, me.clientY + 12))}px`;
        ghost.classList.remove("hidden");
        const now = performance.now();
        if (now - lastProbeTs > 60) {
          lastProbeTs = now;
          invoke("probe_drag_out").then((res) => {
            lastProbe = res;
            if (res.kind === "directory" && res.path) {
              ghost.classList.remove("forbidden");
              ghost.innerHTML = `${icon("download", "sm")}<span>${esc(en ? `Export to ${res.path}` : `导出到 ${res.path}`)}</span>`;
            } else {
              ghost.classList.add("forbidden");
              ghost.innerHTML = `${icon("ban", "sm")}<span>${esc(en ? "Cannot drop here" : "不可导出到此位置")}</span>`;
            }
          }).catch(() => {});
        }
        return;
      } else if (dragOutActive) {
        dragOutActive = false;
        lastProbe = null;
        ghost.classList.add("hidden");
      }

      // 实时动画位移：拖动当前卡片跟随鼠标，其他卡片平滑上下让位
      card.style.transform = `translateY(${dy}px)`;
      const draggedCenter = rects[originIdx].top + rects[originIdx].height / 2 + dy;

      let nextIdx = originIdx;
      for (let i = 0; i < cards.length; i++) {
        if (i === originIdx) continue;
        const mid = rects[i].top + rects[i].height / 2;
        if (i < originIdx && draggedCenter < mid && i < nextIdx) nextIdx = i;
        if (i > originIdx && draggedCenter > mid && i > nextIdx) nextIdx = i;
      }
      targetIdx = nextIdx;

      const shift = slotHeights[originIdx];
      for (let i = 0; i < cards.length; i++) {
        if (i === originIdx) continue;
        if (originIdx < targetIdx && i > originIdx && i <= targetIdx) {
          cards[i].style.transform = `translateY(${-shift}px)`;
        } else if (originIdx > targetIdx && i >= targetIdx && i < originIdx) {
          cards[i].style.transform = `translateY(${shift}px)`;
        } else {
          cards[i].style.transform = "";
        }
      }
    };

    const cleanup = () => {
      card.classList.remove("dragging");
      ghost.classList.add("hidden");
      document.body.classList.remove("is-dragging");
      for (const c of cards) {
        c.style.transform = "";
      }
    };

    const onCancel = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onCancel);
      if (dragging) cleanup();
    };

    const onUp = async () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onCancel);
      if (!dragging) return;

      const didDragOut = dragOutActive;
      const probeRes = lastProbe;
      cleanup();

      if (didDragOut) {
        if (probeRes && probeRes.kind === "directory" && probeRes.path) {
          callbacks.onTriggerDragOut(nodeId, nodeName, probeRes.path);
        } else {
          showToast(en ? "Drop target is not a valid folder." : "目标位置不是有效文件夹，已取消导出。", "warn");
        }
        return;
      }

      if (targetIdx !== originIdx) {
        try {
          state.workspace = await invoke("detail_reorder", {
            node_id: nodeId,
            new_index: targetIdx,
          });
          callbacks.onWorkspaceUpdated();
        } catch (err) {
          showToast(err.message, "error");
        }
      }
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onCancel);
  });
}
