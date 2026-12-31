// 左侧层级目录：大号展开箭头、加粗清晰字体、文件夹拖拽排序 + 水平外拖升层级 + 虚拟块落点预览。
import { invoke } from "./bridge.js";
import { icon } from "./icons.js";
import { esc, isEn, showToast, state } from "./state.js";

const INDENT_PX = 22;

export function renderTreePanel(container, callbacks) {
  const ws = state.workspace;
  if (!ws) return;
  const en = isEn();
  const rows = ws.tree_rows || [];
  // 重渲染前保留左侧目录滚动条位置，避免点击/展开条目时跳回顶部
  const prevScrollTop = container.querySelector("#tree-scroll")?.scrollTop || 0;

  container.innerHTML = `
    <div class="tree-header">
      <span class="tree-header-title">${en ? "Directory" : "层级目录"}</span>
      <button id="btn-tree-add" class="btn sm icon-only ghost" title="${en ? "New Group" : "新建分组"}">${icon("plus", "sm")}</button>
      <button id="btn-tree-exp" class="btn sm icon-only ghost" title="${en ? "Expand All" : "展开全部"}">${icon("expandAll", "sm")}</button>
      <button id="btn-tree-col" class="btn sm icon-only ghost" title="${en ? "Collapse All" : "折叠全部"}">${icon("collapseAll", "sm")}</button>
    </div>
    <div id="tree-scroll" class="tree-scroll">
      ${rows.map((r) => `
        <div class="tree-row ${r.selected ? "selected" : ""}"
             data-id="${esc(r.id)}"
             data-depth="${r.depth}"
             data-is-root="${r.is_root ? "1" : "0"}"
             data-has-children="${r.has_children ? "1" : "0"}"
             style="padding-left: ${6 + r.depth * INDENT_PX}px;">
          <button class="tree-arrow ${r.has_children ? (r.expanded ? "expanded" : "") : "empty"}"
                  data-toggle-id="${esc(r.id)}"
                  aria-label="toggle">
            ${icon("chevronRight", "sm")}
          </button>
          <span class="ico tree-md tree-folder-ico">${icon(r.selected || (r.has_children && r.expanded) ? "folderOpen" : "folder", "tree-md")}</span>
          <span class="tree-label">${esc(r.name)}</span>
          ${r.child_count > 0 ? `<span class="tree-count">${r.child_count}</span>` : ""}
        </div>
      `).join("")}
      <div id="tree-virtual-block" class="tree-virtual-block hidden"></div>
    </div>
  `;

  document.getElementById("btn-tree-add")?.addEventListener("click", callbacks.onOpenNewGroup);
  document.getElementById("btn-tree-exp")?.addEventListener("click", async () => {
    state.workspace = await invoke("expand_all");
    callbacks.onWorkspaceUpdated();
  });
  document.getElementById("btn-tree-col")?.addEventListener("click", async () => {
    state.workspace = await invoke("collapse_all");
    callbacks.onWorkspaceUpdated();
  });

  const scrollEl = document.getElementById("tree-scroll");
  if (scrollEl && prevScrollTop > 0) {
    scrollEl.scrollTop = prevScrollTop;
  }
  const virtualBlock = document.getElementById("tree-virtual-block");
  const ghost = document.getElementById("drag-ghost");
  const rowEls = Array.from(scrollEl.querySelectorAll(".tree-row"));

  // 构建父子关系索引，防止将目录拖进自身子孙节点
  const parentMap = new Map();
  const stack = [];
  for (const r of rows) {
    while (stack.length > r.depth) stack.pop();
    if (stack.length > 0) {
      parentMap.set(r.id, stack[stack.length - 1].id);
    }
    stack.push(r);
  }
  const byId = new Map(rows.map((r) => [r.id, r]));

  const isDescendantOrSelf = (candidateId, draggedId) => {
    let cur = candidateId;
    while (cur) {
      if (cur === draggedId) return true;
      cur = parentMap.get(cur);
    }
    return false;
  };

  // 计算拖拽落点计划（支持移入子目录、同级排序、向左外拖升层级）
  let prevPlan = null;
  function computePlan(draggedId, clientX, clientY) {
    const sRect = scrollEl.getBoundingClientRect();
    const relX = clientX - sRect.left;
    const relY = clientY - sRect.top + scrollEl.scrollTop;
    const draggedName = byId.get(draggedId)?.name || "";

    let hoverEl = null;
    for (const el of rowEls) {
      const top = el.offsetTop;
      const bottom = top + el.offsetHeight;
      if (relY >= top && relY <= bottom) {
        hoverEl = el;
        break;
      }
    }

    // 悬停在底部空白区域：落入根目录末尾
    if (!hoverEl) {
      const rootRow = rows[0];
      if (!rootRow) return null;
      const lastEl = rowEls[rowEls.length - 1];
      const topY = lastEl ? lastEl.offsetTop + lastEl.offsetHeight + 2 : 8;
      return {
        mode: parentMap.get(draggedId) === rootRow.id ? "reorder" : "outdent",
        targetParentId: rootRow.id,
        insertIndex: -1,
        highlightEl: null,
        blockTop: topY,
        blockLeft: 10 + INDENT_PX,
        label: en ? `Move to ${rootRow.name}` : `移至「${rootRow.name}」`,
      };
    }

    const hoverId = hoverEl.dataset.id;
    const hoverDepth = parseInt(hoverEl.dataset.depth, 10) || 0;
    const sameHover = prevPlan && prevPlan.hoverId === hoverId;

    // 水平向左拖入上级缩进列时（带滞回防抖），计算目标祖先层级并显示虚拟块预览
    const outdentThreshold = sameHover && prevPlan.mode === "outdent"
      ? hoverDepth * INDENT_PX + 12
      : hoverDepth * INDENT_PX + 2;

    if (hoverDepth >= 1 && relX < outdentThreshold) {
      let targetDepth = Math.max(0, Math.floor((relX - 6) / INDENT_PX));
      if (targetDepth >= hoverDepth) targetDepth = hoverDepth - 1;

      // 沿着祖先链上溯到 targetDepth 对应的分组
      let ancId = hoverId;
      let curD = hoverDepth;
      while (curD > targetDepth && parentMap.has(ancId)) {
        ancId = parentMap.get(ancId);
        curD--;
      }
      if (!isDescendantOrSelf(ancId, draggedId)) {
        const ancName = byId.get(ancId)?.name || "";
        return {
          mode: "outdent",
          hoverId,
          targetParentId: ancId,
          insertIndex: -1,
          highlightEl: rowEls.find((e) => e.dataset.id === ancId) || null,
          blockTop: hoverEl.offsetTop + hoverEl.offsetHeight - 10,
          blockLeft: 10 + (targetDepth + 1) * INDENT_PX,
          label: en ? `Promote "${draggedName}" → ${ancName}` : `升至「${ancName}」层级`,
        };
      }
    }

    if (isDescendantOrSelf(hoverId, draggedId)) {
      return null;
    }

    const localY = relY - hoverEl.offsetTop;
    const h = hoverEl.offsetHeight || 34;
    const hoverParentId = parentMap.get(hoverId);

    // 顶部/底部 28% 区域为同级插槽排序，中间 44% 为移入子目录
    if (hoverParentId && localY < h * 0.28) {
      const siblingIdx = rows
        .filter((x) => parentMap.get(x.id) === hoverParentId)
        .findIndex((x) => x.id === hoverId);
      const pName = byId.get(hoverParentId)?.name || "";
      return {
        mode: "reorder",
        hoverId,
        targetParentId: hoverParentId,
        insertIndex: Math.max(0, siblingIdx),
        highlightEl: null,
        blockTop: hoverEl.offsetTop - 13,
        blockLeft: 10 + hoverDepth * INDENT_PX,
        label: en ? `Place before in ${pName}` : `移至「${pName}」此处`,
      };
    }
    if (hoverParentId && localY > h * 0.72) {
      const siblingIdx = rows
        .filter((x) => parentMap.get(x.id) === hoverParentId)
        .findIndex((x) => x.id === hoverId);
      const pName = byId.get(hoverParentId)?.name || "";
      return {
        mode: "reorder",
        hoverId,
        targetParentId: hoverParentId,
        insertIndex: siblingIdx + 1,
        highlightEl: null,
        blockTop: hoverEl.offsetTop + h - 14,
        blockLeft: 10 + hoverDepth * INDENT_PX,
        label: en ? `Place after in ${pName}` : `移至「${pName}」此处`,
      };
    }

    const targetName = byId.get(hoverId)?.name || "";
    return {
      mode: "into",
      hoverId,
      targetParentId: hoverId,
      insertIndex: -1,
      highlightEl: hoverEl,
      blockTop: hoverEl.offsetTop + h - 2,
      blockLeft: 10 + (hoverDepth + 1) * INDENT_PX,
      label: en ? `Move into ${targetName}` : `移入「${targetName}」`,
    };
  }

  function clearDragVisuals() {
    for (const el of rowEls) {
      el.classList.remove("dragging-source", "drop-into-target");
    }
    virtualBlock.classList.add("hidden");
    if (ghost) ghost.classList.add("hidden");
    document.body.classList.remove("is-dragging");
    prevPlan = null;
  }

  for (const el of rowEls) {
    const id = el.dataset.id;
    const isRoot = el.dataset.isRoot === "1";

    // 点击箭头仅切换展开/收起
    const arrowBtn = el.querySelector(".tree-arrow");
    arrowBtn?.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (el.dataset.hasChildren !== "1") return;
      state.workspace = await invoke("toggle_expand", { id });
      callbacks.onWorkspaceUpdated();
    });

    // 鼠标拖拽移动与水平外拖（根节点不允许拖拽）
    el.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest(".tree-arrow")) return;
      const startX = e.clientX;
      const startY = e.clientY;
      let dragging = false;

      const onMove = (me) => {
        if (isRoot) return;
        const dist = Math.hypot(me.clientX - startX, me.clientY - startY);
        if (!dragging && dist >= 6) {
          dragging = true;
          el.classList.add("dragging-source");
          document.body.classList.add("is-dragging");
          try { el.setPointerCapture(e.pointerId); } catch {}
        }
        if (!dragging) return;

        // 轻量浮动幽灵标签跟随鼠标，配合 grabbing 手型光标使拖拽更跟手
        if (ghost) {
          const dragName = byId.get(id)?.name || "";
          ghost.classList.remove("forbidden", "hidden");
          ghost.style.left = `${Math.max(8, Math.min(window.innerWidth - 200, me.clientX + 14))}px`;
          ghost.style.top = `${Math.max(8, Math.min(window.innerHeight - 40, me.clientY + 12))}px`;
          ghost.innerHTML = `${icon("folder", "sm")}<span>${esc(dragName)}</span>`;
        }

        const plan = computePlan(id, me.clientX, me.clientY);
        for (const r of rowEls) r.classList.remove("drop-into-target");
        if (!plan) {
          virtualBlock.classList.add("hidden");
          prevPlan = null;
          return;
        }
        prevPlan = plan;
        if (plan.highlightEl && plan.mode === "into") {
          plan.highlightEl.classList.add("drop-into-target");
        }
        const availW = Math.max(96, scrollEl.clientWidth - plan.blockLeft - 10);
        virtualBlock.style.top = `${plan.blockTop}px`;
        virtualBlock.style.left = `${plan.blockLeft}px`;
        virtualBlock.style.width = `${availW}px`;
        virtualBlock.innerHTML = `${icon(plan.mode === "outdent" ? "back" : "folder", "sm")}<span>${esc(plan.label)}</span>`;
        virtualBlock.classList.remove("hidden");
      };

      const onCancel = () => {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onCancel);
        if (dragging) clearDragVisuals();
      };

      const onUp = async (ue) => {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onCancel);
        if (dragging) {
          const plan = prevPlan;
          clearDragVisuals();
          if (plan) {
            try {
              state.workspace = await invoke("tree_drop_move", {
                node_id: id,
                target_parent_id: plan.targetParentId,
                insert_index: plan.insertIndex,
              });
              callbacks.onWorkspaceUpdated();
            } catch (err) {
              showToast(err.message, "error");
            }
          }
          return;
        }
        // 未达到拖动阈值：视为普通点击选中该目录
        try {
          state.workspace = await invoke("select_node", { id });
          callbacks.onWorkspaceUpdated();
        } catch (err) {
          showToast(err.message, "error");
        }
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onCancel);
    });
  }
}
