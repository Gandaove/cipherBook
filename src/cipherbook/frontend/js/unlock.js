// 入口页（打开保险库 / 新建保险库），顶部醒目红字凭证提醒与自动模式识别。
import { invoke } from "./bridge.js";
import { icon } from "./icons.js";
import { esc, isEn, showToast, state, t } from "./state.js";

let _recentOutsideBound = false;

export function renderUnlockView(container, callbacks) {
  const en = isEn();
  const isOpen = state.unlockTab === "open";
  const inspect = state.openInspect;
  const needPwd = inspect ? !!inspect.need_password : true;
  const needKf = inspect ? !!inspect.need_keyfile : false;

  const recentItemsHtml = state.recentFiles
    .map(
      (p) => `
      <div class="recent-option ${p === state.openPath ? "selected" : ""}">
        <button type="button" class="recent-option-path" data-recent-path="${esc(p)}" title="${esc(p)}">${esc(p)}</button>
        <button type="button" class="recent-del-btn" data-recent-del="${esc(p)}" title="${en ? "Remove record" : "删除此记录"}" aria-label="${en ? "Remove record" : "删除此记录"}">
          ${icon("trash", "sm")}
        </button>
      </div>`
    )
    .join("");
  const recentTriggerText =
    state.openPath && state.recentFiles.includes(state.openPath)
      ? state.openPath
      : en
        ? "-- Select recent vault --"
        : "-- 选择最近打开的保险库 --";

  container.innerHTML = `
    <div class="unlock-shell">
      <div class="unlock-topbar">
        <button id="btn-unlock-lang" class="btn sm" title="Language">
          ${icon("lang", "sm")}<span>${esc(t("common.lang_toggle_btn"))}</span>
        </button>
        <button id="btn-unlock-help" class="btn sm icon-only" title="${esc(t("common.help_tip"))}">
          ${icon("help")}
        </button>
        <button id="btn-unlock-theme" class="btn sm icon-only" title="${esc(t("common.theme_toggle_tip"))}">
          ${icon(state.theme === "dark" ? "sun" : "moon")}
        </button>
      </div>

      <div class="unlock-center">
        <div class="unlock-card">
          <div class="warn-banner" id="lbl-warning-banner">
            ${icon("warning")}
            <span>${esc(t("common.credential_warning"))}</span>
          </div>

          <div class="brand-row">
            <img src="assets/app_icon.svg" alt="Cipher Book" class="brand-logo" />
            <div>
              <h1 class="brand-title">Cipher Book</h1>
              <p class="brand-subtitle">${esc(t("unlock.subtitle"))}</p>
            </div>
          </div>

          <div class="segmented" role="tablist">
            <button id="tab-open" class="${isOpen ? "active" : ""}" role="tab">${esc(t("unlock.tab.open"))}</button>
            <button id="tab-create" class="${!isOpen ? "active" : ""}" role="tab">${esc(t("unlock.tab.create"))}</button>
          </div>

          ${isOpen ? `
            <div id="unlock-open-panel" class="field-group" style="gap: 12px;">
              ${state.recentFiles.length ? `
                <div class="field-group">
                  <label class="field-label muted">${esc(t("unlock.recent_label"))}</label>
                  <div id="recent-combo" class="recent-combo">
                    <button type="button" id="btn-recent-toggle" class="recent-trigger" aria-expanded="${state.recentDropdownOpen ? "true" : "false"}">
                      <span class="recent-trigger-text">${esc(recentTriggerText)}</span>
                      ${icon("chevronDown", "sm")}
                    </button>
                    <div id="recent-menu" class="recent-menu ${state.recentDropdownOpen ? "" : "hidden"}">
                      ${recentItemsHtml}
                    </div>
                  </div>
                </div>
              ` : ""}

              <div class="field-group">
                <label class="field-label">${esc(t("unlock.file_label"))}</label>
                <div class="input-row">
                  <input id="open-path-input" class="input" type="text" value="${esc(state.openPath)}" placeholder="${esc(t("unlock.file_ph"))}" />
                  <button id="btn-browse-open-vault" class="btn">${esc(t("common.browse"))}</button>
                </div>
              </div>

              ${inspect && inspect.valid && inspect.hint ? `
                <div class="hint-banner">
                  <div style="color: var(--text);">${esc(t("unlock.hint_prefix"))}${esc(inspect.hint)}</div>
                </div>
              ` : ""}

              ${needPwd ? `
                <div class="field-group">
                  <label class="field-label">${esc(t("unlock.pwd_label"))}</label>
                  <div class="input-row">
                    <input id="open-pwd-input" class="input pwd-input" type="${state.openShowPwd ? "text" : "password"}" placeholder="${esc(t("unlock.pwd_ph"))}" />
                    <button id="btn-toggle-open-pwd" class="btn icon-only" title="${esc(t(state.openShowPwd ? "ws.hide_btn" : "ws.reveal_btn"))}">
                      ${icon(state.openShowPwd ? "eyeOff" : "eye")}
                    </button>
                  </div>
                </div>
              ` : ""}

              ${needKf ? `
                <div class="field-group">
                  <label class="field-label">${esc(t("unlock.kf_label"))}</label>
                  <div class="input-row">
                    <input id="open-kf-input" class="input" type="text" placeholder="${esc(t("unlock.kf_ph"))}" />
                    <button id="btn-browse-open-kf" class="btn">${esc(t("common.browse"))}</button>
                  </div>
                </div>
              ` : ""}

              <button id="btn-unlock-submit" class="btn primary lg" style="margin-top: 4px;">
                ${icon("lock", "sm")}<span>${esc(t("unlock.open_btn"))}</span>
              </button>

              <button id="btn-recovery-link" class="link-btn">${esc(t("unlock.recovery_link"))}</button>
            </div>
          ` : `
            <div id="unlock-create-panel" class="field-group" style="gap: 10px;">
              <div class="field-group">
                <label class="field-label">${esc(t("unlock.create_name_label"))}</label>
                <input id="create-name-input" class="input" type="text" value="${esc(t("model.default_vault"))}" />
              </div>

              <div class="field-group">
                <label class="field-label">${esc(t("unlock.create_path_label"))}</label>
                <div class="input-row">
                  <input id="create-path-input" class="input" type="text" placeholder="D:\\Vaults\\my-vault.cbk" />
                  <button id="btn-browse-create-vault" class="btn">${en ? "Choose" : "选择位置"}</button>
                </div>
              </div>

              <div class="field-group">
                <label class="field-label">${esc(t("unlock.create_mode_label"))}</label>
                <select id="create-mode-select" class="select">
                  <option value="0" ${state.createMode === 0 ? "selected" : ""}>${esc(t("auth.password"))}</option>
                  <option value="1" ${state.createMode === 1 ? "selected" : ""}>${esc(t("auth.keyfile"))}</option>
                  <option value="2" ${state.createMode === 2 ? "selected" : ""}>${esc(t("auth.password_and_keyfile"))}</option>
                </select>
              </div>

              ${state.createMode === 0 || state.createMode === 2 ? `
                <div class="field-group">
                  <div style="display:flex;align-items:center;justify-content:space-between;">
                    <label class="field-label">${esc(t("unlock.pwd_label"))}</label>
                    <button id="btn-create-pgen" class="btn sm ghost">${icon("sparkles", "sm")}<span>${esc(t("ws.pgen_btn"))}</span></button>
                  </div>
                  <div class="input-row">
                    <input id="create-pwd-input" class="input pwd-input" type="${state.createShowPwd ? "text" : "password"}" placeholder="${esc(t("unlock.pwd_ph"))}" />
                    <button id="btn-toggle-create-pwd" class="btn icon-only" title="${esc(t(state.createShowPwd ? "ws.hide_btn" : "ws.reveal_btn"))}">
                      ${icon(state.createShowPwd ? "eyeOff" : "eye")}
                    </button>
                  </div>
                  <input id="create-confirm-input" class="input pwd-input" type="${state.createShowPwd ? "text" : "password"}" placeholder="${esc(t("unlock.create_confirm_ph"))}" />
                  <div class="strength-row">
                    <div class="strength-bar">
                      <div id="create-strength-fill" class="strength-fill" style="width:${state.createStrength.score}%;background:${state.createStrength.score >= 70 ? "var(--ok-text)" : state.createStrength.score >= 40 ? "#F59E0B" : "#EF4444"};"></div>
                    </div>
                    <span id="create-strength-text" class="strength-text">${esc(state.createStrength.label)}</span>
                  </div>
                </div>
              ` : ""}

              ${state.createMode === 1 || state.createMode === 2 ? `
                <div class="field-group">
                  <label class="field-label">${esc(t("unlock.kf_label"))}</label>
                  <div class="input-row">
                    <input id="create-kf-input" class="input" type="text" placeholder="${esc(t("unlock.kf_ph"))}" />
                    <button id="btn-browse-create-kf" class="btn">${en ? "Browse" : "浏览"}</button>
                    <button id="btn-gen-create-kf" class="btn">${en ? "Generate" : "生成"}</button>
                  </div>
                </div>
              ` : ""}

              <div class="field-group">
                <label class="field-label muted">${esc(t("unlock.create_hint_label"))}</label>
                <input id="create-hint-input" class="input" type="text" />
              </div>

              <label class="check-label">
                <input id="create-enable-rec" type="checkbox" checked />
                <span>${esc(t("unlock.create_rec_check"))}</span>
              </label>

              <button id="btn-create-submit" class="btn primary lg" style="margin-top: 4px;">
                ${icon("shield", "sm")}<span>${esc(t("unlock.create_btn"))}</span>
              </button>
            </div>
          `}
        </div>
      </div>
    </div>
  `;

  // Wire top-right utility controls
  document.getElementById("btn-unlock-lang")?.addEventListener("click", callbacks.onToggleLanguage);
  document.getElementById("btn-unlock-help")?.addEventListener("click", () => callbacks.onOpenHelp(true));
  document.getElementById("btn-unlock-theme")?.addEventListener("click", callbacks.onToggleTheme);

  document.getElementById("tab-open")?.addEventListener("click", () => {
    state.unlockTab = "open";
    renderUnlockView(container, callbacks);
  });
  document.getElementById("tab-create")?.addEventListener("click", () => {
    state.unlockTab = "create";
    renderUnlockView(container, callbacks);
  });

  if (isOpen) {
    const pathInput = document.getElementById("open-path-input");
    const runInspect = async (p) => {
      state.openPath = p;
      if (!p.trim()) {
        state.openInspect = null;
        renderUnlockView(container, callbacks);
        return;
      }
      try {
        const res = await invoke("inspect_vault", { path: p });
        state.openInspect = res.valid ? res : null;
        renderUnlockView(container, callbacks);
      } catch (err) {
        state.openInspect = null;
        showToast(err.message || t("err.invalid_format"), "error");
      }
    };

    const comboEl = document.getElementById("recent-combo");
    const menuEl = document.getElementById("recent-menu");
    document.getElementById("btn-recent-toggle")?.addEventListener("click", (e) => {
      e.stopPropagation();
      state.recentDropdownOpen = !state.recentDropdownOpen;
      menuEl?.classList.toggle("hidden", !state.recentDropdownOpen);
    });
    comboEl?.querySelectorAll("[data-recent-path]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.recentDropdownOpen = false;
        runInspect(btn.dataset.recentPath);
      });
    });
    comboEl?.querySelectorAll("[data-recent-del]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const target = btn.dataset.recentDel;
        const res = await invoke("remove_recent_file", { path: target });
        state.recentFiles = res.recent_files || [];
        if (state.recentFiles.length === 0) {
          state.recentDropdownOpen = false;
        }
        renderUnlockView(container, callbacks);
      });
    });
    // 点击下拉框外部自动收起最近打开菜单（全局仅绑定一次）
    if (!_recentOutsideBound) {
      _recentOutsideBound = true;
      document.addEventListener("pointerdown", (ev) => {
        const curCombo = document.getElementById("recent-combo");
        if (state.recentDropdownOpen && curCombo && !curCombo.contains(ev.target)) {
          state.recentDropdownOpen = false;
          document.getElementById("recent-menu")?.classList.add("hidden");
        }
      });
    }
    pathInput?.addEventListener("change", (e) => runInspect(e.target.value));
    document.getElementById("btn-browse-open-vault")?.addEventListener("click", async () => {
      const res = await invoke("browse_open_vault");
      if (res.path) {
        state.openPath = res.path;
        state.openInspect = res.inspect?.valid ? res.inspect : null;
        renderUnlockView(container, callbacks);
      }
    });
    document.getElementById("btn-toggle-open-pwd")?.addEventListener("click", () => {
      const pwdEl = document.getElementById("open-pwd-input");
      const curVal = pwdEl ? pwdEl.value : "";
      state.openShowPwd = !state.openShowPwd;
      renderUnlockView(container, callbacks);
      const nextEl = document.getElementById("open-pwd-input");
      if (nextEl) nextEl.value = curVal;
    });
    document.getElementById("btn-browse-open-kf")?.addEventListener("click", async () => {
      const res = await invoke("browse_open_keyfile");
      const el = document.getElementById("open-kf-input");
      if (res.path && el) el.value = res.path;
    });

    const submitUnlock = async () => {
      const p = document.getElementById("open-path-input")?.value?.trim() || "";
      const pwd = document.getElementById("open-pwd-input")?.value || "";
      const kf = document.getElementById("open-kf-input")?.value?.trim() || "";
      try {
        const res = await invoke("unlock_vault", { path: p, password: pwd, keyfile_path: kf });
        state.unlocked = true;
        state.workspace = res.workspace;
        state.recentFiles = res.recent_files || state.recentFiles;
        callbacks.onUnlocked();
      } catch (err) {
        showToast(err.message || t("err.auth_failed"), "error");
      }
    };
    document.getElementById("btn-unlock-submit")?.addEventListener("click", submitUnlock);
    document.getElementById("open-pwd-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") submitUnlock();
    });

    // 底部找回入口始终可点击：若保险库未开启恢复功能则友好提示
    document.getElementById("btn-recovery-link")?.addEventListener("click", () => {
      if (state.openInspect && state.openInspect.valid && !state.openInspect.has_recovery) {
        showToast(t("unlock.no_recovery_msg"), "warn");
        return;
      }
      callbacks.onOpenRecoveryUnlock(document.getElementById("open-path-input")?.value?.trim() || "");
    });
  } else {
    document.getElementById("create-mode-select")?.addEventListener("change", (e) => {
      state.createMode = parseInt(e.target.value, 10) || 0;
      renderUnlockView(container, callbacks);
    });
    document.getElementById("btn-browse-create-vault")?.addEventListener("click", async () => {
      const res = await invoke("browse_create_vault");
      const el = document.getElementById("create-path-input");
      if (res.path && el) el.value = res.path;
    });
    document.getElementById("btn-browse-create-kf")?.addEventListener("click", async () => {
      const res = await invoke("browse_create_keyfile");
      const el = document.getElementById("create-kf-input");
      if (res.path && el) el.value = res.path;
    });
    document.getElementById("btn-gen-create-kf")?.addEventListener("click", async () => {
      try {
        const res = await invoke("generate_keyfile_dialog");
        const el = document.getElementById("create-kf-input");
        if (res.path && el) {
          el.value = res.path;
          showToast(en ? "Keyfile generated successfully." : "专属密钥文件已生成。", "success");
        }
      } catch (err) {
        showToast(err.message, "error");
      }
    });
    document.getElementById("btn-toggle-create-pwd")?.addEventListener("click", () => {
      const pVal = document.getElementById("create-pwd-input")?.value || "";
      const cVal = document.getElementById("create-confirm-input")?.value || "";
      state.createShowPwd = !state.createShowPwd;
      renderUnlockView(container, callbacks);
      const pEl = document.getElementById("create-pwd-input");
      const cEl = document.getElementById("create-confirm-input");
      if (pEl) pEl.value = pVal;
      if (cEl) cEl.value = cVal;
    });
    document.getElementById("create-pwd-input")?.addEventListener("input", async (e) => {
      const res = await invoke("evaluate_password", { password: e.target.value });
      state.createStrength = res;
      const fill = document.getElementById("create-strength-fill");
      const txt = document.getElementById("create-strength-text");
      if (fill) {
        fill.style.width = `${res.score}%`;
        fill.style.background = res.score >= 70 ? "var(--ok-text)" : res.score >= 40 ? "#F59E0B" : "#EF4444";
      }
      if (txt) txt.textContent = res.label;
    });
    document.getElementById("btn-create-pgen")?.addEventListener("click", () => {
      callbacks.onOpenPgen((pwd) => {
        const pEl = document.getElementById("create-pwd-input");
        const cEl = document.getElementById("create-confirm-input");
        if (pEl) {
          pEl.value = pwd;
          pEl.dispatchEvent(new Event("input"));
        }
        if (cEl) cEl.value = pwd;
      });
    });
    document.getElementById("btn-create-submit")?.addEventListener("click", async () => {
      const name = document.getElementById("create-name-input")?.value?.trim() || "";
      const path = document.getElementById("create-path-input")?.value?.trim() || "";
      const pwd = document.getElementById("create-pwd-input")?.value || "";
      const confirm = document.getElementById("create-confirm-input")?.value || "";
      const kf = document.getElementById("create-kf-input")?.value?.trim() || "";
      const hint = document.getElementById("create-hint-input")?.value?.trim() || "";
      const enableRec = !!document.getElementById("create-enable-rec")?.checked;
      try {
        const res = await invoke("create_vault", {
          name,
          path,
          mode: state.createMode,
          password: pwd,
          confirm,
          keyfile_path: kf,
          hint,
          enable_recovery: enableRec,
        });
        state.unlocked = true;
        state.workspace = res.workspace;
        state.recentFiles = res.recent_files || state.recentFiles;
        callbacks.onUnlocked(res.recovery_key || null);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }
}
