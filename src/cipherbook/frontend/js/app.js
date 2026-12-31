// 应用主入口：路由解锁页 / 工作台、绑定顶部工具栏、宽分隔条、侧键返回、
// Ctrl+C 机密复制拦截、操作系统外部拖入（仅右侧允许）与定期安全巡检。
import { invoke } from "./bridge.js";
import { renderDetailPanel } from "./detail.js";
import { icon } from "./icons.js";
import {
  closeModal,
  openDragOutConflictModal,
  openFieldEditModal,
  openHelpModal,
  openNewGroupModal,
  openPasswordGeneratorModal,
  openRecoveryDisplayModal,
  openRecoveryUnlockModal,
  openRenameModal,
  openSecuritySettingsModal,
} from "./modals.js";
import { applyTheme, esc, isEn, showToast, state, t } from "./state.js";
import { renderTreePanel } from "./tree.js";
import { renderUnlockView } from "./unlock.js";

const appEl = document.getElementById("app");

async function toggleTheme() {
  const res = await invoke("set_theme", { dark: state.theme !== "dark" });
  applyTheme(res.theme);
  renderCurrentView();
}

async function toggleLanguage() {
  const res = await invoke("set_language", {});
  state.language = res.language;
  state.i18n = res.i18n;
  renderCurrentView();
}

async function goBack() {
  if (!state.unlocked || !state.workspace?.can_go_back) return;
  state.workspace = await invoke("go_back");
  renderWorkspacePanels();
}

async function saveVault() {
  if (!state.unlocked) return;
  try {
    const res = await invoke("save_vault");
    state.workspace = res.workspace;
    renderWorkspaceChrome();
    showToast(isEn() ? "Vault saved." : "保险库已加密保存。", "success");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function lockVault() {
  const lastPath = state.workspace?.vault_path || state.openPath || "";
  await invoke("lock_vault");
  closeModal();
  state.unlocked = false;
  state.workspace = null;
  state.unlockTab = "open";
  state.openPath = lastPath;
  state.openInspect = null;
  state.searchQuery = "";
  state.searchHits = [];
  state.searchOpen = false;
  renderCurrentView();
  if (lastPath) {
    try {
      const res = await invoke("inspect_vault", { path: lastPath });
      if (res.valid) {
        state.openInspect = res;
        renderCurrentView();
      }
    } catch {}
  }
}

async function handleDragOut(nodeId, nodeName, targetDir) {
  const en = isEn();
  try {
    const plan = await invoke("plan_drag_out", { node_id: nodeId, target_dir: targetDir });
    const run = async (overwriteMode, overwritePaths) => {
      const res = await invoke("execute_drag_out", {
        node_id: nodeId,
        target_dir: targetDir,
        overwrite_mode: overwriteMode,
        overwrite_paths: overwritePaths,
      });
      showToast(
        en ? `Exported ${res.written} file(s) (${res.skipped} skipped).` : `已导出 ${res.written} 个文件（跳过 ${res.skipped} 个）。`,
        "success"
      );
    };
    if (plan.conflicts && plan.conflicts.length > 0) {
      openDragOutConflictModal(plan, run);
    } else {
      await run("overwrite_all", []);
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

const detailCallbacks = {
  onGoBack: goBack,
  onWorkspaceUpdated: () => renderWorkspacePanels(),
  onOpenNewGroup: () => openNewGroupModal(() => renderWorkspacePanels()),
  onOpenNewField: (kind) => openFieldEditModal({
    defaultKind: kind,
    onDone: () => renderWorkspacePanels(),
    onOpenPgen: (cb) => openPasswordGeneratorModal(cb),
  }),
  onOpenEditField: (id) => openFieldEditModal({
    fieldId: id,
    onDone: () => renderWorkspacePanels(),
    onOpenPgen: (cb) => openPasswordGeneratorModal(cb),
  }),
  onOpenRename: (id, name) => openRenameModal(id, name, () => renderWorkspacePanels()),
  onTriggerDragOut: handleDragOut,
};

function renderWorkspaceChrome() {
  const ws = state.workspace;
  if (!ws) return;
  const titleEl = document.getElementById("ws-vault-title");
  if (titleEl) titleEl.textContent = ws.vault_name;
  const dirtyEl = document.getElementById("ws-dirty-pill");
  if (dirtyEl) dirtyEl.classList.toggle("hidden", !ws.dirty);
  const undoBtn = document.getElementById("btn-ws-undo");
  if (undoBtn) undoBtn.disabled = !ws.can_undo;
  const redoBtn = document.getElementById("btn-ws-redo");
  if (redoBtn) redoBtn.disabled = !ws.can_redo;
}

function renderWorkspacePanels() {
  renderWorkspaceChrome();
  const treeEl = document.getElementById("tree-panel");
  const detailEl = document.getElementById("detail-panel");
  if (treeEl) renderTreePanel(treeEl, detailCallbacks);
  if (detailEl) renderDetailPanel(detailEl, detailCallbacks);
}

function renderSearchDropdown() {
  const dd = document.getElementById("ws-search-dropdown");
  if (!dd) return;
  if (!state.searchOpen || !state.searchQuery.trim()) {
    dd.classList.add("hidden");
    dd.innerHTML = "";
    return;
  }
  const en = isEn();
  if (state.searchHits.length === 0) {
    dd.innerHTML = `<div style="padding:10px;text-align:center;color:var(--text-muted);font-size:12.5px;">${en ? "No matching items." : "未找到匹配条目。"}</div>`;
  } else {
    dd.innerHTML = state.searchHits.map((h) => `
      <div class="search-hit" data-hit-id="${esc(h.id)}">
        <span class="ico sm" style="color:var(--accent-text);">${icon(h.node_type === "group" ? "folder" : h.node_type === "file" ? "file" : "key", "sm")}</span>
        <span class="search-hit-name">${esc(h.name)}</span>
        <span class="search-hit-badge">${esc(h.matched_in)}: ${esc(h.preview)}</span>
        <span class="search-hit-path">${esc(h.path_text)}</span>
      </div>
    `).join("");
    dd.querySelectorAll(".search-hit").forEach((el) => {
      el.addEventListener("click", async () => {
        state.searchOpen = false;
        renderSearchDropdown();
        state.workspace = await invoke("select_node", { id: el.dataset.hitId });
        renderWorkspacePanels();
      });
    });
  }
  dd.classList.remove("hidden");
}

function renderWorkspaceShell() {
  const ws = state.workspace;
  if (!ws) return;
  const en = isEn();
  appEl.innerHTML = `
    <div class="workspace-shell">
      <header class="ws-topbar">
        <div class="ws-brand-group">
          <img src="assets/app_icon.svg" alt="Cipher Book" class="ws-brand-icon" />
          <span id="ws-vault-title" class="ws-vault-title">${esc(ws.vault_name)}</span>
          <span id="ws-dirty-pill" class="dirty-pill ${ws.dirty ? "" : "hidden"}">${esc(t("ws.dirty_badge"))}</span>
        </div>

        <div class="ws-search-group">
          <div class="ws-search-wrap">
            <span class="search-ico">${icon("search", "sm")}</span>
            <input id="ws-search-input" class="input" type="text" value="${esc(state.searchQuery)}" placeholder="${esc(t("ws.search_ph"))}" />
            <div id="ws-search-dropdown" class="search-dropdown hidden"></div>
          </div>
          <label class="check-label">
            <input id="ws-search-secrets" type="checkbox" ${state.searchSecrets ? "checked" : ""} />
            <span>${esc(t("ws.search_secrets"))}</span>
          </label>
        </div>

        <div class="ws-actions-group">
          <button id="btn-ws-undo" class="btn sm icon-only" ${ws.can_undo ? "" : "disabled"} title="${esc(t("ws.undo_btn"))} (Ctrl+Z)">${icon("undo", "sm")}</button>
          <button id="btn-ws-redo" class="btn sm icon-only" ${ws.can_redo ? "" : "disabled"} title="${esc(t("ws.redo_btn"))} (Ctrl+Y)">${icon("redo", "sm")}</button>
          <button id="btn-ws-pgen" class="btn sm" title="${esc(t("ws.pgen_btn"))}">${icon("sparkles", "sm")}<span>${en ? "Gen" : "生成密码"}</span></button>
          <button id="btn-ws-settings" class="btn sm" title="${esc(t("ws.settings_btn"))}">${icon("settings", "sm")}<span>${esc(t("ws.settings_btn"))}</span></button>
          <button id="btn-ws-help" class="btn sm icon-only" title="${esc(t("common.help_tip"))}">${icon("help", "sm")}</button>
          <button id="btn-ws-lang" class="btn sm" title="Language">${icon("lang", "sm")}<span>${esc(t("common.lang_toggle_btn"))}</span></button>
          <button id="btn-ws-theme" class="btn sm icon-only" title="${esc(t("common.theme_toggle_tip"))}">${icon(state.theme === "dark" ? "sun" : "moon", "sm")}</button>
          <button id="btn-ws-save" class="btn sm primary" title="Ctrl+S">${icon("save", "sm")}<span>${esc(t("ws.save_btn"))}</span></button>
          <button id="btn-ws-lock" class="btn sm danger" title="Ctrl+L">${icon("lock", "sm")}<span>${esc(t("ws.lock_btn"))}</span></button>
        </div>
      </header>

      <div class="ws-body">
        <aside id="tree-panel" class="tree-panel ${state.sidebarCollapsed ? "collapsed" : ""}" style="width:${state.sidebarWidth}px;"></aside>
        <div id="ws-splitter" class="ws-splitter">
          <button id="btn-toggle-sidebar" class="sidebar-toggle-pill" title="${en ? "Toggle Sidebar" : "收起 / 展开目录"}">
            ${icon(state.sidebarCollapsed ? "chevronRight" : "chevronLeft", "sm")}
          </button>
        </div>
        <main id="detail-panel" class="detail-panel"></main>
      </div>
    </div>
  `;

  renderWorkspacePanels();
  renderSearchDropdown();

  // Search wiring
  const searchInput = document.getElementById("ws-search-input");
  const runSearch = async () => {
    state.searchQuery = searchInput?.value || "";
    if (!state.searchQuery.trim()) {
      state.searchOpen = false;
      state.searchHits = [];
      renderSearchDropdown();
      return;
    }
    const res = await invoke("search_vault", { query: state.searchQuery, include_secrets: state.searchSecrets });
    state.searchHits = res.hits || [];
    state.searchOpen = true;
    renderSearchDropdown();
  };
  searchInput?.addEventListener("input", runSearch);
  document.getElementById("ws-search-secrets")?.addEventListener("change", (e) => {
    state.searchSecrets = e.target.checked;
    runSearch();
  });

  // Topbar actions
  document.getElementById("btn-ws-undo")?.addEventListener("click", async () => {
    state.workspace = await invoke("undo");
    renderWorkspacePanels();
  });
  document.getElementById("btn-ws-redo")?.addEventListener("click", async () => {
    state.workspace = await invoke("redo");
    renderWorkspacePanels();
  });
  document.getElementById("btn-ws-pgen")?.addEventListener("click", () => openPasswordGeneratorModal(null));
  document.getElementById("btn-ws-settings")?.addEventListener("click", () => {
    openSecuritySettingsModal({
      onUpdated: () => renderWorkspacePanels(),
      onToggleLanguage: toggleLanguage,
      onToggleTheme: toggleTheme,
    });
  });
  document.getElementById("btn-ws-help")?.addEventListener("click", () => openHelpModal(false));
  document.getElementById("btn-ws-lang")?.addEventListener("click", toggleLanguage);
  document.getElementById("btn-ws-theme")?.addEventListener("click", toggleTheme);
  document.getElementById("btn-ws-save")?.addEventListener("click", saveVault);
  document.getElementById("btn-ws-lock")?.addEventListener("click", lockVault);

  // 一键收起/展开侧边目录按钮 + 宽分隔条左右调宽
  const toggleBtn = document.getElementById("btn-toggle-sidebar");
  toggleBtn?.addEventListener("click", (e) => {
    e.stopPropagation();
    state.sidebarCollapsed = !state.sidebarCollapsed;
    const panel = document.getElementById("tree-panel");
    panel?.classList.toggle("collapsed", state.sidebarCollapsed);
    toggleBtn.innerHTML = icon(state.sidebarCollapsed ? "chevronRight" : "chevronLeft", "sm");
  });

  const splitter = document.getElementById("ws-splitter");
  splitter?.addEventListener("pointerdown", (e) => {
    if (e.target.closest("#btn-toggle-sidebar") || state.sidebarCollapsed) return;
    splitter.classList.add("dragging");
    const startX = e.clientX;
    const startW = state.sidebarWidth;
    const panel = document.getElementById("tree-panel");
    const onMove = (me) => {
      const next = Math.max(180, Math.min(520, startW + (me.clientX - startX)));
      state.sidebarWidth = next;
      if (panel) panel.style.width = `${next}px`;
    };
    const onUp = () => {
      splitter.classList.remove("dragging");
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  });
}

function renderCurrentView() {
  if (!state.unlocked) {
    renderUnlockView(appEl, {
      onToggleTheme: toggleTheme,
      onToggleLanguage: toggleLanguage,
      onOpenHelp: openHelpModal,
      onOpenPgen: openPasswordGeneratorModal,
      onOpenRecoveryUnlock: (p) => openRecoveryUnlockModal(p, () => renderCurrentView()),
      onUnlocked: (recoveryKey) => {
        renderCurrentView();
        if (recoveryKey) openRecoveryDisplayModal(recoveryKey);
      },
    });
  } else {
    renderWorkspaceShell();
  }
}

// 接收 Rust 宿主层透传的操作系统外部拖入事件：仅右侧主面板允许拖入，左侧目录拒绝。
// wry 在 Windows 上返回物理客户区像素坐标（ScreenToClient），需除以 devicePixelRatio 转换为 CSS 逻辑坐标。
window.__cbkOsDrag = async function (ev) {
  const detailEl = document.getElementById("detail-panel");
  if (!state.unlocked || !detailEl) return;
  if (ev.kind === "leave") {
    detailEl.classList.remove("os-drop-active");
    return;
  }
  const dpr = window.devicePixelRatio || 1;
  const lx = ev.x / dpr;
  const ly = ev.y / dpr;
  const rect = detailEl.getBoundingClientRect();
  const tol = 2;
  const inRightPanel =
    lx >= rect.left - tol &&
    lx <= rect.right + tol &&
    ly >= rect.top - tol &&
    ly <= rect.bottom + tol;
  if (ev.kind === "enter" || ev.kind === "over") {
    detailEl.classList.toggle("os-drop-active", inRightPanel);
  } else if (ev.kind === "drop") {
    detailEl.classList.remove("os-drop-active");
    if (!inRightPanel || !ev.paths?.length) {
      if (!inRightPanel) {
        showToast(isEn() ? "Drop files onto the right panel to import." : "请在右侧主区域拖入文件或文件夹。", "warn");
      }
      return;
    }
    try {
      const res = await invoke("import_paths", { paths: ev.paths });
      if (res.count > 0) {
        state.workspace = res.workspace;
        renderWorkspacePanels();
        showToast(isEn() ? `Imported ${res.count} item(s).` : `已导入 ${res.count} 个加密项。`, "success");
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }
};

// 全局右键菜单控制：完全禁用 WebView2 原生浏览器菜单，仅保留“复制”与“导出”
function hideCtxMenu() {
  const menu = document.getElementById("ctx-menu");
  if (menu) {
    menu.classList.add("hidden");
    menu.innerHTML = "";
  }
}

function showCtxMenu(x, y, items) {
  const menu = document.getElementById("ctx-menu");
  if (!menu || !items.length) {
    hideCtxMenu();
    return;
  }
  menu.innerHTML = items
    .map(
      (it, idx) =>
        `<button class="ctx-menu-item" role="menuitem" data-ctx-idx="${idx}">${icon(it.icon, "sm")}<span>${esc(it.label)}</span></button>`
    )
    .join("");
  menu.classList.remove("hidden");
  const mw = menu.offsetWidth || 156;
  const mh = menu.offsetHeight || items.length * 36 + 10;
  const left = Math.max(8, Math.min(window.innerWidth - mw - 8, x));
  const top = Math.max(8, Math.min(window.innerHeight - mh - 8, y));
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;
  menu.querySelectorAll("[data-ctx-idx]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const chosen = items[parseInt(btn.dataset.ctxIdx, 10)];
      hideCtxMenu();
      if (chosen && chosen.action) await chosen.action();
    });
  });
}

document.addEventListener("contextmenu", (e) => {
  e.preventDefault();
  if (!state.unlocked) {
    hideCtxMenu();
    return;
  }
  const en = isEn();
  const copyLabel = en ? "Copy" : "复制";
  const exportLabel = en ? "Export" : "导出";
  const target = e.target;
  const sel = window.getSelection();
  const selText = sel && !sel.isCollapsed ? sel.toString() : "";
  const selAnchor = sel?.anchorNode
    ? sel.anchorNode.nodeType === 1
      ? sel.anchorNode
      : sel.anchorNode.parentElement
    : null;

  const card = target.closest?.(".item-card");
  if (card) {
    const id = card.dataset.id;
    const nodeType = card.dataset.type;
    if (nodeType === "field") {
      showCtxMenu(e.clientX, e.clientY, [
        {
          icon: "copy",
          label: copyLabel,
          action: async () => {
            try {
              const res = await invoke("copy_field", { id });
              showToast(res.message, "success");
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        },
        {
          icon: "download",
          label: exportLabel,
          action: async () => {
            try {
              const res = await invoke("export_node_dialog", { id });
              if (res.exported > 0) {
                showToast(en ? `Exported ${res.exported} item(s).` : `已导出 ${res.exported} 个文件。`, "success");
              }
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        },
      ]);
      return;
    }
    if (nodeType === "file") {
      showCtxMenu(e.clientX, e.clientY, [
        {
          icon: "download",
          label: exportLabel,
          action: async () => {
            try {
              const res = await invoke("save_file_as_dialog", { id });
              if (res.saved) showToast(en ? "File exported." : "文件已另存导出。", "success");
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        },
      ]);
      return;
    }
    if (nodeType === "group") {
      showCtxMenu(e.clientX, e.clientY, [
        {
          icon: "download",
          label: exportLabel,
          action: async () => {
            try {
              const res = await invoke("export_node_dialog", { id });
              if (res.exported > 0) {
                showToast(en ? `Exported ${res.exported} item(s).` : `已导出 ${res.exported} 个文件。`, "success");
              }
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        },
      ]);
      return;
    }
  }

  const treeRow = target.closest?.(".tree-row");
  if (treeRow) {
    const id = treeRow.dataset.id;
    showCtxMenu(e.clientX, e.clientY, [
      {
        icon: "download",
        label: exportLabel,
        action: async () => {
          try {
            const res = await invoke("export_node_dialog", { id });
            if (res.exported > 0) {
              showToast(en ? `Exported ${res.exported} item(s).` : `已导出 ${res.exported} 个文件。`, "success");
            }
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);
    return;
  }

  const previewCard = target.closest?.(".preview-card");
  if (previewCard && state.workspace?.preview?.id) {
    const id = state.workspace.preview.id;
    const items = [];
    if (selText) {
      items.push({
        icon: "copy",
        label: copyLabel,
        action: async () => {
          const res = await invoke("copy_plain_raw", { text: selText });
          showToast(res.message, "success");
        },
      });
    }
    items.push({
      icon: "download",
      label: exportLabel,
      action: async () => {
        try {
          const res = await invoke("save_file_as_dialog", { id });
          if (res.saved) showToast(en ? "File exported." : "文件已另存导出。", "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      },
    });
    showCtxMenu(e.clientX, e.clientY, items);
    return;
  }

  if (selText && selAnchor?.closest?.(".selectable-text")) {
    const isSecret = !!selAnchor.closest("[data-secret-copy='1']");
    showCtxMenu(e.clientX, e.clientY, [
      {
        icon: "copy",
        label: copyLabel,
        action: async () => {
          const res = await invoke(isSecret ? "copy_secret_raw" : "copy_plain_raw", { text: selText });
          showToast(res.message, "success");
        },
      },
    ]);
    return;
  }

  hideCtxMenu();
});

document.addEventListener("pointerdown", (e) => {
  if (!e.target.closest?.("#ctx-menu")) hideCtxMenu();
});
window.addEventListener("blur", hideCtxMenu);
window.addEventListener("scroll", hideCtxMenu, true);

// 全局键盘快捷键与鼠标侧键返回（拦截 F5 / Ctrl+R 防止误刷新卡死页面）
window.addEventListener("mouseup", (e) => {
  if (e.button === 3 && state.unlocked) {
    e.preventDefault();
    goBack();
  }
});

window.addEventListener("keydown", (e) => {
  if (e.key === "F5" || (e.ctrlKey && e.key.toLowerCase() === "r")) {
    e.preventDefault();
    return;
  }
  if (e.key === "Escape") {
    const menu = document.getElementById("ctx-menu");
    if (menu && !menu.classList.contains("hidden")) {
      hideCtxMenu();
      return;
    }
    if (document.getElementById("active-modal-backdrop")) {
      closeModal();
      return;
    }
    if (state.searchOpen) {
      state.searchOpen = false;
      renderSearchDropdown();
    }
    return;
  }
  if (!state.unlocked) return;
  if (e.ctrlKey && e.key.toLowerCase() === "s") {
    e.preventDefault();
    saveVault();
  } else if (e.ctrlKey && e.key.toLowerCase() === "l") {
    e.preventDefault();
    lockVault();
  } else if (e.ctrlKey && e.key.toLowerCase() === "z" && !e.target.matches("input,textarea")) {
    e.preventDefault();
    invoke("undo").then((ws) => { state.workspace = ws; renderWorkspacePanels(); });
  } else if (e.ctrlKey && e.key.toLowerCase() === "y" && !e.target.matches("input,textarea")) {
    e.preventDefault();
    invoke("redo").then((ws) => { state.workspace = ws; renderWorkspacePanels(); });
  } else if (e.altKey && e.key === "ArrowLeft") {
    e.preventDefault();
    goBack();
  }
});

// 拦截机密明文区的手动 Ctrl+C，走一次性安全剪贴板通道
document.addEventListener("copy", (e) => {
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed) return;
  const anchorEl = sel.anchorNode?.nodeType === 1 ? sel.anchorNode : sel.anchorNode?.parentElement;
  if (anchorEl && anchorEl.closest("[data-secret-copy='1']")) {
    e.preventDefault();
    invoke("copy_secret_raw", { text: sel.toString() }).then((res) => {
      showToast(res.message, "success");
    });
  }
});

// 定期安全巡检（闲置自动锁定 + Win+L/休眠瞬锁）
setInterval(async () => {
  if (!state.unlocked) return;
  try {
    const res = await invoke("poll_housekeeping");
    if (res.auto_locked) {
      closeModal();
      state.unlocked = false;
      state.workspace = null;
      renderCurrentView();
      showToast(isEn() ? "Vault auto-locked for security." : "保险库已自动保存并安全锁定。", "info");
    }
  } catch {}
}, 1500);

// 启动加载 bootstrap
(async function boot() {
  const bootData = await invoke("bootstrap");
  state.language = bootData.language || "zh";
  state.i18n = bootData.i18n || {};
  state.recentFiles = bootData.recent_files || [];
  state.capabilities = bootData.capabilities || state.capabilities;
  state.unlocked = !!bootData.unlocked;
  applyTheme(bootData.theme || "light");
  renderCurrentView();
  window.__cbkReady = true;
})();
