// 全部业务弹窗：分离式使用说明、字段编辑、分组新建、重命名、密码生成器、
// 应急恢复码展示与找回、重新设计的安全与设置弹窗、以及拖出覆盖/合并确认框。
import { invoke } from "./bridge.js";
import { icon } from "./icons.js";
import { applyTheme, esc, isEn, showToast, state, t } from "./state.js";

function modalRoot() {
  return document.getElementById("modal-root");
}

export function closeModal() {
  const root = modalRoot();
  if (root) root.innerHTML = "";
}

function mountModal({ title, body, footer, wide = false, onClose = null, modalId = "" }) {
  const root = modalRoot();
  root.innerHTML = `
    <div class="modal-backdrop" id="active-modal-backdrop" data-modal-id="${esc(modalId)}">
      <div class="modal-dialog ${wide ? "wide" : ""}" role="dialog" aria-modal="true">
        <div class="modal-header">
          <h3 class="modal-title">${esc(title)}</h3>
          <button class="btn sm icon-only ghost" id="modal-btn-x" aria-label="close">${icon("close")}</button>
        </div>
        <div class="modal-body">${body}</div>
        <div class="modal-footer">${footer}</div>
      </div>
    </div>
  `;
  const close = () => {
    closeModal();
    if (onClose) onClose();
  };
  document.getElementById("modal-btn-x")?.addEventListener("click", close);
  return close;
}

export async function openHelpModal(isUnlock) {
  const data = await invoke("get_help", { is_unlock: !!isUnlock });
  const body = (data.sections || []).map((s) => `
    <div class="help-section">
      <h4 class="help-section-title">${esc(s.heading)}</h4>
      <p class="help-section-desc">${esc(s.desc)}</p>
      ${(s.items || []).map((it) => `
        <div class="help-item selectable-text">
          <span class="help-dot">•</span>
          <span><strong>${esc(it.title)}：</strong>${esc(it.body)}</span>
        </div>
      `).join("")}
    </div>
  `).join("");
  const close = mountModal({
    title: data.title,
    body,
    footer: `<button id="help-ack-btn" class="btn primary">${esc(data.ack)}</button>`,
    wide: true,
    modalId: isUnlock ? "help_unlock" : "help_workspace",
  });
  document.getElementById("help-ack-btn")?.addEventListener("click", close);
}

export function openNewGroupModal(onDone) {
  const en = isEn();
  const close = mountModal({
    title: en ? "New Group" : "新建分组",
    modalId: "group_create",
    body: `
      <div class="field-group">
        <label class="field-label">${en ? "Template" : "模板类型"}</label>
        <select id="gc-tpl" class="select">
          <option value="login">${en ? "Website Login" : "网站账号"}</option>
          <option value="server">${en ? "Server / SSH" : "服务器 / SSH"}</option>
          <option value="card">${en ? "Bank Card" : "银行卡"}</option>
          <option value="note">${en ? "Secure Note" : "安全笔记"}</option>
          <option value="empty" selected>${en ? "Empty Folder" : "空白分组"}</option>
        </select>
      </div>
      <div class="field-group">
        <label class="field-label">${en ? "Group Name" : "分组名称"}</label>
        <input id="gc-name" class="input" type="text" placeholder="${en ? "e.g. Work Accounts" : "例如：工作账号"}" />
      </div>
    `,
    footer: `
      <button class="btn" id="gc-cancel">${esc(t("common.cancel"))}</button>
      <button class="btn primary" id="gc-save">${esc(t("common.create"))}</button>
    `,
  });
  document.getElementById("gc-cancel")?.addEventListener("click", close);
  const save = async () => {
    const name = document.getElementById("gc-name")?.value?.trim() || "";
    const template = document.getElementById("gc-tpl")?.value || "empty";
    try {
      state.workspace = await invoke("create_group", { name, template, enter: true });
      close();
      onDone();
    } catch (err) {
      showToast(err.message, "warn");
    }
  };
  document.getElementById("gc-save")?.addEventListener("click", save);
  document.getElementById("gc-name")?.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
  setTimeout(() => document.getElementById("gc-name")?.focus(), 20);
}

export function openRenameModal(nodeId, currentName, onDone) {
  const en = isEn();
  const close = mountModal({
    title: t("common.rename"),
    modalId: "rename",
    body: `
      <div class="field-group">
        <label class="field-label">${en ? "New Name" : "新名称"}</label>
        <input id="rn-name" class="input" type="text" value="${esc(currentName)}" />
      </div>
    `,
    footer: `
      <button class="btn" id="rn-cancel">${esc(t("common.cancel"))}</button>
      <button class="btn primary" id="rn-save">${esc(t("common.save"))}</button>
    `,
  });
  document.getElementById("rn-cancel")?.addEventListener("click", close);
  const save = async () => {
    const name = document.getElementById("rn-name")?.value?.trim() || "";
    try {
      state.workspace = await invoke("rename_node", { id: nodeId, name });
      close();
      onDone();
    } catch (err) {
      showToast(err.message, "warn");
    }
  };
  document.getElementById("rn-save")?.addEventListener("click", save);
  setTimeout(() => document.getElementById("rn-name")?.select(), 20);
}

export async function openFieldEditModal({ fieldId = null, defaultKind = "text", onDone, onOpenPgen }) {
  const en = isEn();
  let initial = { name: "", kind: defaultKind, value: "", tags: "", note: "" };
  if (fieldId) {
    initial = await invoke("get_field_for_edit", { id: fieldId });
  }
  let showSec = false;

  const close = mountModal({
    title: fieldId ? (en ? "Edit Field" : "编辑字段") : (en ? "New Field" : "新建字段"),
    modalId: "field_edit",
    body: `
      <div class="field-group">
        <label class="field-label">${en ? "Field Name" : "字段名称"}</label>
        <input id="fe-name" class="input" type="text" value="${esc(initial.name)}" />
      </div>
      <div class="field-group">
        <label class="field-label">${en ? "Type" : "字段类型"}</label>
        <select id="fe-kind" class="select">
          <option value="text" ${initial.kind === "text" ? "selected" : ""}>${en ? "Text" : "普通文本"}</option>
          <option value="secret" ${initial.kind === "secret" ? "selected" : ""}>${en ? "Password / Secret" : "密码 / 机密"}</option>
          <option value="url" ${initial.kind === "url" ? "selected" : ""}>${en ? "Website URL" : "网址 URL"}</option>
          <option value="note" ${initial.kind === "note" ? "selected" : ""}>${en ? "Long Note" : "多行笔记"}</option>
        </select>
      </div>
      <div class="field-group">
        <div style="display:flex;align-items:center;justify-content:space-between;">
          <label class="field-label">${en ? "Value" : "字段值"}</label>
          <button id="fe-gen-btn" class="btn sm ghost">${icon("sparkles", "sm")}<span>${esc(t("ws.pgen_btn"))}</span></button>
        </div>
        <div id="fe-val-slot" class="input-row"></div>
      </div>
      <div class="field-group">
        <label class="field-label muted">${en ? "Tags (comma-separated)" : "标签（逗号分隔）"}</label>
        <input id="fe-tags" class="input" type="text" value="${esc(initial.tags)}" />
      </div>
      <div class="field-group">
        <label class="field-label muted">${en ? "Notes" : "备注"}</label>
        <textarea id="fe-note" class="textarea">${esc(initial.note)}</textarea>
      </div>
    `,
    footer: `
      <button class="btn" id="fe-cancel">${esc(t("common.cancel"))}</button>
      <button class="btn primary" id="fe-save">${esc(t("common.save"))}</button>
    `,
  });

  const renderValControl = (kind, val) => {
    const slot = document.getElementById("fe-val-slot");
    if (!slot) return;
    if (kind === "note") {
      slot.innerHTML = `<textarea id="fe-val" class="textarea" style="flex:1;">${esc(val)}</textarea>`;
    } else if (kind === "secret") {
      slot.innerHTML = `
        <input id="fe-val" class="input pwd-input" type="${showSec ? "text" : "password"}" value="${esc(val)}" />
        <button id="fe-eye" class="btn icon-only" title="${esc(t(showSec ? "ws.hide_btn" : "ws.reveal_btn"))}">${icon(showSec ? "eyeOff" : "eye")}</button>
      `;
      document.getElementById("fe-eye")?.addEventListener("click", () => {
        const cur = document.getElementById("fe-val")?.value ?? "";
        showSec = !showSec;
        renderValControl("secret", cur);
      });
    } else {
      slot.innerHTML = `<input id="fe-val" class="input" type="text" value="${esc(val)}" />`;
    }
  };
  renderValControl(initial.kind, initial.value);

  document.getElementById("fe-kind")?.addEventListener("change", (e) => {
    const cur = document.getElementById("fe-val")?.value ?? "";
    renderValControl(e.target.value, cur);
  });
  document.getElementById("fe-gen-btn")?.addEventListener("click", () => {
    const snapshot = {
      name: document.getElementById("fe-name")?.value || "",
      kind: document.getElementById("fe-kind")?.value || "secret",
      tags: document.getElementById("fe-tags")?.value || "",
      note: document.getElementById("fe-note")?.value || "",
    };
    onOpenPgen((pwd) => {
      openFieldEditModal({ fieldId, defaultKind: snapshot.kind, onDone, onOpenPgen }).then(() => {
        document.getElementById("fe-name").value = snapshot.name;
        document.getElementById("fe-kind").value = snapshot.kind;
        document.getElementById("fe-tags").value = snapshot.tags;
        document.getElementById("fe-note").value = snapshot.note;
        const vEl = document.getElementById("fe-val");
        if (vEl) vEl.value = pwd;
      });
    });
  });

  document.getElementById("fe-cancel")?.addEventListener("click", close);
  document.getElementById("fe-save")?.addEventListener("click", async () => {
    const payload = {
      id: fieldId,
      name: document.getElementById("fe-name")?.value?.trim() || "",
      kind: document.getElementById("fe-kind")?.value || "text",
      value: document.getElementById("fe-val")?.value ?? "",
      tags: document.getElementById("fe-tags")?.value || "",
      note: document.getElementById("fe-note")?.value || "",
    };
    try {
      state.workspace = await invoke(fieldId ? "update_field" : "create_field", payload);
      close();
      onDone();
    } catch (err) {
      showToast(err.message, "warn");
    }
  });
}

export async function openPasswordGeneratorModal(onUsePassword = null) {
  const en = isEn();
  let opts = { length: 20, upper: true, lower: true, digits: true, symbols: true, no_ambig: true };
  let curPwd = "";

  const close = mountModal({
    title: t("pgen.title"),
    modalId: "pgen",
    body: `
      <div id="pg-output" class="mono-badge selectable-text"></div>
      <div class="strength-row">
        <div class="strength-bar"><div id="pg-bar" class="strength-fill" style="width:100%;background:var(--ok-text);"></div></div>
        <span id="pg-label" class="strength-text"></span>
      </div>
      <div class="field-group">
        <label class="field-label">${esc(t("pgen.length"))}: <span id="pg-len-val">${opts.length}</span></label>
        <input id="pg-len" type="range" min="8" max="64" value="${opts.length}" style="accent-color:var(--accent);" />
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:12px;">
        <label class="check-label"><input id="pg-up" type="checkbox" checked /><span>A-Z</span></label>
        <label class="check-label"><input id="pg-lo" type="checkbox" checked /><span>a-z</span></label>
        <label class="check-label"><input id="pg-dg" type="checkbox" checked /><span>0-9</span></label>
        <label class="check-label"><input id="pg-sy" type="checkbox" checked /><span>!@#$%</span></label>
        <label class="check-label"><input id="pg-na" type="checkbox" checked /><span>${en ? "No Ambiguous (0O1l)" : "排除易混淆字符"}</span></label>
      </div>
    `,
    footer: `
      <button id="pg-regen" class="btn">${icon("sync", "sm")}<span>${esc(t("pgen.regen_btn"))}</span></button>
      <button id="pg-copy" class="btn">${icon("copy", "sm")}<span>${esc(t("common.copy"))}</span></button>
      ${onUsePassword ? `<button id="pg-use" class="btn primary">${esc(t("pgen.use_btn"))}</button>` : `<button id="pg-close" class="btn primary">${esc(t("common.close"))}</button>`}
    `,
  });

  const regen = async () => {
    const res = await invoke("generate_password", opts);
    curPwd = res.password;
    document.getElementById("pg-output").textContent = curPwd;
    const bar = document.getElementById("pg-bar");
    bar.style.width = `${res.score}%`;
    bar.style.background = res.score >= 70 ? "var(--ok-text)" : res.score >= 40 ? "#F59E0B" : "#EF4444";
    document.getElementById("pg-label").textContent = `${res.label} · ${res.entropy_bits.toFixed(1)} bits`;
  };
  await regen();

  document.getElementById("pg-len")?.addEventListener("input", (e) => {
    opts.length = parseInt(e.target.value, 10) || 20;
    document.getElementById("pg-len-val").textContent = String(opts.length);
    regen();
  });
  ["pg-up:upper", "pg-lo:lower", "pg-dg:digits", "pg-sy:symbols", "pg-na:no_ambig"].forEach((pair) => {
    const [id, key] = pair.split(":");
    document.getElementById(id)?.addEventListener("change", (e) => {
      opts[key] = e.target.checked;
      regen();
    });
  });
  document.getElementById("pg-regen")?.addEventListener("click", regen);
  document.getElementById("pg-copy")?.addEventListener("click", async () => {
    const res = await invoke("copy_secret_raw", { text: curPwd });
    showToast(res.message, "success");
  });
  document.getElementById("pg-use")?.addEventListener("click", () => {
    close();
    if (onUsePassword) onUsePassword(curPwd);
  });
  document.getElementById("pg-close")?.addEventListener("click", close);
}

export function openRecoveryDisplayModal(recoveryKey, onConfirmed = null) {
  const en = isEn();
  const close = mountModal({
    title: t("rec.card_title"),
    modalId: "recovery_display",
    body: `
      <div class="warn-banner">${icon("warning")}<span>${esc(t("rec.card_desc"))}</span></div>
      <div id="rd-key-text" class="mono-badge selectable-text">${esc(recoveryKey)}</div>
      <div style="display:flex;gap:8px;justify-content:center;">
        <button id="rd-copy" class="btn sm">${icon("copy", "sm")}<span>${esc(t("common.copy"))}</span></button>
        <button id="rd-html" class="btn sm">${icon("download", "sm")}<span>${esc(t("rec.export_html"))}</span></button>
        <button id="rd-txt" class="btn sm">${icon("file", "sm")}<span>${esc(t("rec.export_txt"))}</span></button>
      </div>
      <label class="check-label" style="margin-top:4px;">
        <input id="rd-confirm" type="checkbox" />
        <span>${esc(t("rec.confirm_chk"))}</span>
      </label>
    `,
    footer: `<button id="rd-done" class="btn primary" disabled>${esc(t("common.done"))}</button>`,
  });
  document.getElementById("rd-copy")?.addEventListener("click", async () => {
    const res = await invoke("copy_secret_raw", { text: recoveryKey });
    showToast(res.message, "success");
  });
  document.getElementById("rd-html")?.addEventListener("click", async () => {
    const res = await invoke("export_recovery_html", { recovery_key: recoveryKey });
    if (res.saved) showToast(en ? "Recovery card saved." : "恢复卡已导出。", "success");
  });
  document.getElementById("rd-txt")?.addEventListener("click", async () => {
    const res = await invoke("export_recovery_txt", { recovery_key: recoveryKey });
    if (res.saved) showToast(en ? "Text recovery kit saved." : "纯文本恢复卡已导出。", "success");
  });
  const chk = document.getElementById("rd-confirm");
  const doneBtn = document.getElementById("rd-done");
  chk?.addEventListener("change", () => {
    if (doneBtn) doneBtn.disabled = !chk.checked;
  });
  doneBtn?.addEventListener("click", () => {
    close();
    if (onConfirmed) onConfirmed();
  });
}

export function openRecoveryUnlockModal(defaultPath, onRecovered) {
  const en = isEn();
  let step = 0;
  let path = defaultPath || "";

  const renderStep = () => {
    const close = mountModal({
      title: t("rec.unlock_title"),
      modalId: "recovery_unlock",
      body: step === 0 ? `
        <div class="field-group">
          <label class="field-label">${esc(t("unlock.file_label"))}</label>
          <input id="ru-path" class="input" type="text" value="${esc(path)}" />
        </div>
        <div class="field-group">
          <label class="field-label">${en ? "Emergency Recovery Key" : "应急恢复码"}</label>
          <input id="ru-key" class="input pwd-input" type="text" placeholder="XXXX-XXXX-XXXX-..." />
        </div>
      ` : `
        <div class="field-group">
          <label class="field-label">${esc(t("unlock.create_mode_label"))}</label>
          <select id="ru-mode" class="select">
            <option value="0">${esc(t("auth.password"))}</option>
            <option value="1">${esc(t("auth.keyfile"))}</option>
            <option value="2">${esc(t("auth.password_and_keyfile"))}</option>
          </select>
        </div>
        <div class="field-group">
          <label class="field-label">${en ? "New Master Password" : "新主密码"}</label>
          <input id="ru-pwd" class="input pwd-input" type="password" />
          <input id="ru-confirm" class="input pwd-input" type="password" placeholder="${esc(t("unlock.create_confirm_ph"))}" />
        </div>
        <div class="field-group">
          <label class="field-label">${esc(t("unlock.kf_label"))}</label>
          <div class="input-row">
            <input id="ru-kf" class="input" type="text" />
            <button id="ru-gen-kf" class="btn sm">${en ? "Generate" : "生成"}</button>
          </div>
        </div>
      `,
      footer: step === 0
        ? `<button id="ru-cancel" class="btn">${esc(t("common.cancel"))}</button><button id="ru-verify" class="btn primary">${esc(t("rec.verify_btn"))}</button>`
        : `<button id="ru-cancel" class="btn">${esc(t("common.cancel"))}</button><button id="ru-finish" class="btn primary">${esc(t("rec.finish_btn"))}</button>`,
    });
    document.getElementById("ru-cancel")?.addEventListener("click", close);
    if (step === 0) {
      document.getElementById("ru-verify")?.addEventListener("click", async () => {
        path = document.getElementById("ru-path")?.value?.trim() || "";
        const key = document.getElementById("ru-key")?.value?.trim() || "";
        try {
          await invoke("recovery_verify", { path, recovery_key: key });
          step = 1;
          renderStep();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    } else {
      document.getElementById("ru-gen-kf")?.addEventListener("click", async () => {
        const res = await invoke("generate_keyfile_dialog");
        const el = document.getElementById("ru-kf");
        if (res.path && el) el.value = res.path;
      });
      document.getElementById("ru-finish")?.addEventListener("click", async () => {
        const mode = parseInt(document.getElementById("ru-mode")?.value || "0", 10);
        const password = document.getElementById("ru-pwd")?.value || "";
        const confirm = document.getElementById("ru-confirm")?.value || "";
        const keyfile_path = document.getElementById("ru-kf")?.value?.trim() || "";
        try {
          const res = await invoke("recovery_finish", { mode, password, confirm, keyfile_path });
          close();
          state.unlocked = true;
          state.workspace = res.workspace;
          onRecovered();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }
  };
  renderStep();
}

export async function openSecuritySettingsModal({ initialTab = 0, onUpdated, onToggleLanguage, onToggleTheme }) {
  const en = isEn();
  let sec = await invoke("get_security_state");
  let tab = initialTab;
  let stagedDelPwd = false;
  let stagedDelKf = false;
  let updPwd = false;
  let updKf = false;
  let oldPwd = "";
  let oldPwdStatus = "";
  let oldPwdOk = false;

  const render = () => {
    const effPwd = sec.has_password && !stagedDelPwd;
    const effKf = sec.has_keyfile && !stagedDelKf;
    const canDelPwd = sec.has_password && (effKf || stagedDelPwd);
    const canDelKf = sec.has_keyfile && (effPwd || stagedDelKf);

    const tabsHtml = `
      <div class="segmented" style="margin-bottom:4px;">
        <button data-stab="0" class="${tab === 0 ? "active" : ""}">${esc(t("sec.tab.general"))}</button>
        <button data-stab="1" class="${tab === 1 ? "active" : ""}">${esc(t("sec.tab.credentials"))}</button>
        <button data-stab="2" class="${tab === 2 ? "active" : ""}">${esc(t("sec.tab.recovery"))}</button>
        <button data-stab="3" class="${tab === 3 ? "active" : ""}">${esc(t("sec.tab.client"))}</button>
      </div>
    `;

    let panel = "";
    if (tab === 0) {
      panel = `
        <div class="field-group">
          <label class="field-label">${esc(t("unlock.create_name_label"))}</label>
          <input id="sec-vname" class="input" type="text" value="${esc(sec.vault_name)}" />
        </div>
        <div class="field-group">
          <label class="field-label muted">${esc(t("unlock.create_hint_label"))}</label>
          <input id="sec-hint" class="input" type="text" value="${esc(sec.hint)}" />
        </div>
        <div class="field-group">
          <label class="field-label muted">${en ? "Vault File Path" : "保险库文件路径"}</label>
          <input class="input" type="text" value="${esc(sec.vault_path)}" readonly />
        </div>
        <button id="sec-save-general" class="btn primary" style="align-self:flex-start;">${esc(t("common.save"))}</button>
      `;
    } else if (tab === 1) {
      panel = `
        <div style="font-weight:700;font-size:13.5px;">${esc(t("sec.current_auth_line"))}${esc(sec.auth_mode_label)}</div>
        <div class="sec-row">
          <label class="check-label" style="flex:1;">
            <input id="sec-chk-pwd" type="checkbox" ${updPwd ? "checked" : ""} />
            <span style="font-weight:600;">${esc(t(effPwd ? "sec.pwd_update" : "sec.pwd_add"))}</span>
          </label>
          <button id="sec-del-pwd" class="btn sm danger" ${canDelPwd ? "" : "disabled"}>
            ${esc(t(stagedDelPwd ? "sec.undo_delete" : "common.delete"))}
          </button>
        </div>
        <div class="sec-row">
          <label class="check-label" style="flex:1;">
            <input id="sec-chk-kf" type="checkbox" ${updKf ? "checked" : ""} />
            <span style="font-weight:600;">${esc(t(effKf ? "sec.kf_update" : "sec.kf_add"))}</span>
          </label>
          <button id="sec-del-kf" class="btn sm danger" ${canDelKf ? "" : "disabled"}>
            ${esc(t(stagedDelKf ? "sec.undo_delete" : "common.delete"))}
          </button>
        </div>
        ${stagedDelPwd || stagedDelKf ? `<div style="font-size:12px;color:var(--warn-text);font-weight:600;">${esc(t("sec.staged_delete_note"))}</div>` : ""}
        ${sec.need_old_password ? `
          <div class="field-group">
            <label class="field-label">${esc(t("sec.old_pwd_label"))}</label>
            <input id="sec-old-pwd" class="input pwd-input" type="password" value="${esc(oldPwd)}" />
            <div id="sec-old-status" class="${oldPwdOk ? "sec-status-ok" : "sec-status-bad"}">${esc(oldPwdStatus)}</div>
          </div>
        ` : ""}
        ${updPwd ? `
          <div class="field-group">
            <label class="field-label">${en ? "New Master Password" : "新主密码"}</label>
            <input id="sec-new-pwd" class="input pwd-input" type="password" />
            <input id="sec-conf-pwd" class="input pwd-input" type="password" placeholder="${esc(t("unlock.create_confirm_ph"))}" />
          </div>
        ` : ""}
        ${updKf ? `
          <div class="field-group">
            <label class="field-label">${esc(t("unlock.kf_label"))}</label>
            <div class="input-row">
              <input id="sec-kf-path" class="input" type="text" />
              <button id="sec-browse-kf" class="btn sm">${esc(t("common.browse"))}</button>
              <button id="sec-gen-kf" class="btn sm">${en ? "Generate" : "生成"}</button>
            </div>
          </div>
        ` : ""}
        <div style="border-top:1px solid var(--border);padding-top:10px;display:flex;flex-direction:column;gap:6px;">
          <label class="check-label">
            <input id="sec-rot-secret" type="checkbox" />
            <span style="font-weight:600;">${esc(t("sec.rotate_secret_chk"))}</span>
          </label>
          <div style="font-size:12px;color:var(--text-muted);line-height:1.45;">${esc(t("sec.rotate_secret_desc"))}</div>
          <label class="check-label">
            <input id="sec-shred-bak" type="checkbox" checked />
            <span>${esc(t("sec.clean_bak_chk"))}</span>
          </label>
        </div>
        <button id="sec-apply-creds" class="btn primary" style="align-self:flex-start;">${esc(t("sec.apply_cred_btn"))}</button>
      `;
    } else if (tab === 2) {
      panel = `
        <div class="${sec.has_recovery ? "hint-banner" : "warn-banner"}">
          ${icon(sec.has_recovery ? "shield" : "warning", "sm")}
          <span>${esc(t(sec.has_recovery ? "sec.rec_status_on" : "sec.rec_status_off"))}</span>
        </div>
        <div style="font-size:13px;color:var(--text-secondary);line-height:1.55;">${esc(t("sec.rec_desc"))}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button id="sec-rot-rec" class="btn primary">${esc(t(sec.has_recovery ? "sec.rotate_rec_btn" : "sec.rotate_rec_btn_inactive"))}</button>
          ${sec.has_recovery ? `<button id="sec-dis-rec" class="btn danger">${esc(t("sec.disable_rec_btn"))}</button>` : ""}
        </div>
      `;
    } else {
      panel = `
        <div class="field-group">
          <label class="field-label">${esc(t("sec.auto_lock_label"))}</label>
          <input id="sec-auto-lock" class="input" type="number" min="0" max="240" value="${sec.auto_lock_minutes}" style="width:140px;" />
        </div>
        <label class="check-label">
          <input id="sec-bak-save" type="checkbox" ${sec.backup_on_save ? "checked" : ""} />
          <span>${esc(t("sec.backup_label"))}</span>
        </label>
        <label class="check-label">
          <input id="sec-anti-shot" type="checkbox" ${sec.anti_screenshot ? "checked" : ""} />
          <span>${esc(t("sec.anti_screenshot_label"))}</span>
        </label>
        <label class="check-label">
          <input id="sec-sleep-lock" type="checkbox" ${sec.lock_on_system_sleep ? "checked" : ""} />
          <span>${esc(t("sec.lock_on_sleep_label"))}</span>
        </label>
        <div style="display:flex;gap:8px;margin-top:6px;">
          <button id="sec-lang-btn" class="btn sm">${icon("lang", "sm")}<span>${esc(t("sec.language_label"))} (${esc(t("common.lang_toggle_btn"))})</span></button>
          <button id="sec-theme-btn" class="btn sm">${icon(state.theme === "dark" ? "sun" : "moon", "sm")}<span>${esc(t("common.theme_toggle_tip"))}</span></button>
        </div>
        <button id="sec-save-prefs" class="btn primary" style="align-self:flex-start;margin-top:4px;">${esc(t("common.save"))}</button>
      `;
    }

    const close = mountModal({
      title: t("sec.title"),
      wide: true,
      modalId: "security",
      body: `${tabsHtml}<div style="display:flex;flex-direction:column;gap:12px;">${panel}</div>`,
      footer: `<button id="sec-close" class="btn">${esc(t("common.close"))}</button>`,
    });

    document.getElementById("sec-close")?.addEventListener("click", close);
    document.querySelectorAll("[data-stab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        tab = parseInt(btn.dataset.stab, 10);
        render();
      });
    });

    if (tab === 0) {
      document.getElementById("sec-save-general")?.addEventListener("click", async () => {
        try {
          const res = await invoke("save_general_settings", {
            vault_name: document.getElementById("sec-vname")?.value?.trim() || "",
            hint: document.getElementById("sec-hint")?.value?.trim() || "",
          });
          sec = res.security;
          state.workspace = res.workspace;
          onUpdated();
          showToast(en ? "Saved." : "基本信息已保存。", "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    } else if (tab === 1) {
      document.getElementById("sec-chk-pwd")?.addEventListener("change", (e) => {
        updPwd = e.target.checked;
        if (updPwd) stagedDelPwd = false;
        render();
      });
      document.getElementById("sec-chk-kf")?.addEventListener("change", (e) => {
        updKf = e.target.checked;
        if (updKf) stagedDelKf = false;
        render();
      });
      document.getElementById("sec-del-pwd")?.addEventListener("click", () => {
        stagedDelPwd = !stagedDelPwd;
        if (stagedDelPwd) updPwd = false;
        render();
      });
      document.getElementById("sec-del-kf")?.addEventListener("click", () => {
        stagedDelKf = !stagedDelKf;
        if (stagedDelKf) updKf = false;
        render();
      });
      document.getElementById("sec-old-pwd")?.addEventListener("input", async (e) => {
        oldPwd = e.target.value;
        if (!oldPwd) {
          oldPwdStatus = "";
          oldPwdOk = false;
          document.getElementById("sec-old-status").textContent = "";
          return;
        }
        const res = await invoke("verify_old_password", { password: oldPwd });
        oldPwdOk = res.ok;
        oldPwdStatus = res.status;
        const stEl = document.getElementById("sec-old-status");
        if (stEl) {
          stEl.className = oldPwdOk ? "sec-status-ok" : "sec-status-bad";
          stEl.textContent = oldPwdStatus;
        }
      });
      document.getElementById("sec-browse-kf")?.addEventListener("click", async () => {
        const res = await invoke("browse_create_keyfile");
        const el = document.getElementById("sec-kf-path");
        if (res.path && el) el.value = res.path;
      });
      document.getElementById("sec-gen-kf")?.addEventListener("click", async () => {
        const res = await invoke("generate_keyfile_dialog");
        const el = document.getElementById("sec-kf-path");
        if (res.path && el) el.value = res.path;
      });
      document.getElementById("sec-apply-creds")?.addEventListener("click", async () => {
        try {
          const res = await invoke("apply_credentials", {
            update_password: updPwd,
            update_keyfile: updKf,
            delete_password: stagedDelPwd,
            delete_keyfile: stagedDelKf,
            old_password: oldPwd,
            new_password: document.getElementById("sec-new-pwd")?.value || "",
            confirm_password: document.getElementById("sec-conf-pwd")?.value || "",
            keyfile_path: document.getElementById("sec-kf-path")?.value?.trim() || "",
            rotate_secret: !!document.getElementById("sec-rot-secret")?.checked,
            shred_backups: !!document.getElementById("sec-shred-bak")?.checked,
          });
          sec = res.security;
          stagedDelPwd = false;
          stagedDelKf = false;
          updPwd = false;
          updKf = false;
          oldPwd = "";
          oldPwdStatus = "";
          oldPwdOk = false;
          if (res.new_recovery_key) {
            openRecoveryDisplayModal(res.new_recovery_key);
          } else {
            showToast(en ? "Credentials updated." : "主凭据已更新并生效。", "success");
            render();
          }
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    } else if (tab === 2) {
      document.getElementById("sec-rot-rec")?.addEventListener("click", async () => {
        const res = await invoke("rotate_recovery_key");
        sec = res.security;
        openRecoveryDisplayModal(res.recovery_key);
      });
      document.getElementById("sec-dis-rec")?.addEventListener("click", async () => {
        const res = await invoke("disable_recovery_key");
        sec = res.security;
        showToast(en ? "Recovery disabled." : "应急恢复入口已关闭。", "info");
        render();
      });
    } else {
      document.getElementById("sec-lang-btn")?.addEventListener("click", async () => {
        await onToggleLanguage();
        sec = await invoke("get_security_state");
        render();
      });
      document.getElementById("sec-theme-btn")?.addEventListener("click", async () => {
        await onToggleTheme();
        sec = await invoke("get_security_state");
        applyTheme(state.theme);
        render();
      });
      document.getElementById("sec-save-prefs")?.addEventListener("click", async () => {
        const res = await invoke("save_general_settings", {
          auto_lock_minutes: parseInt(document.getElementById("sec-auto-lock")?.value || "10", 10),
          backup_on_save: !!document.getElementById("sec-bak-save")?.checked,
          anti_screenshot: !!document.getElementById("sec-anti-shot")?.checked,
          lock_on_system_sleep: !!document.getElementById("sec-sleep-lock")?.checked,
        });
        sec = res.security;
        state.workspace = res.workspace;
        onUpdated();
        showToast(en ? "Preferences saved." : "设置已保存并立即生效。", "success");
      });
    }
  };
  render();
}

export function openDragOutConflictModal(plan, onExecute) {
  const en = isEn();
  const listHtml = plan.conflicts.map((c, i) => `
    <label class="conflict-item">
      <input type="checkbox" class="cf-chk" data-rel="${esc(c.relative_path)}" checked />
      <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(c.relative_path)}</span>
      <span style="color:var(--text-muted);font-size:11.5px;">${c.existing_size}B → ${c.source_size}B</span>
    </label>
  `).join("");

  const close = mountModal({
    title: en ? "File Conflict During Export" : "导出时发现同名文件",
    modalId: "drag_conflict",
    body: `
      <div class="hint-banner">${esc(en
        ? `${plan.conflicts.length} existing file(s) found inside ${plan.destination_root}.`
        : `目标目录「${plan.destination_root}」中已存在 ${plan.conflicts.length} 个同名文件，请选择是否覆盖。`)}</div>
      <div class="conflict-list">${listHtml}</div>
      <label class="check-label">
        <input id="cf-all" type="checkbox" />
        <span style="font-weight:600;">${en ? "Overwrite all conflicting files without asking again" : "全部覆盖（合并文件夹并覆盖全部同名文件）"}</span>
      </label>
    `,
    footer: `
      <button id="cf-cancel" class="btn">${esc(t("common.cancel"))}</button>
      <button id="cf-skip" class="btn">${en ? "Skip Conflicts" : "跳过同名"}</button>
      <button id="cf-apply" class="btn primary">${en ? "Overwrite Selected" : "确认覆盖"}</button>
    `,
  });

  document.getElementById("cf-cancel")?.addEventListener("click", close);
  document.getElementById("cf-skip")?.addEventListener("click", () => {
    close();
    onExecute("skip_all", []);
  });
  document.getElementById("cf-apply")?.addEventListener("click", () => {
    const all = !!document.getElementById("cf-all")?.checked;
    const paths = Array.from(document.querySelectorAll(".cf-chk:checked")).map((el) => el.dataset.rel);
    close();
    onExecute(all ? "overwrite_all" : "per_file", paths);
  });
}
