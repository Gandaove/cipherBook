// 集中前端状态与辅助工具函数。
export const state = {
  language: "zh",
  theme: "light",
  i18n: {},
  capabilities: {
    platform_name: "windows-webview2",
    desktop_drag_out: true,
    anti_screenshot: true,
    sleep_lock: true,
    file_pickers: true,
  },
  recentFiles: [],
  recentDropdownOpen: false,
  unlocked: false,
  workspace: null,
  sidebarCollapsed: false,
  sidebarWidth: 272,

  // Unlock view transient state
  unlockTab: "open", // "open" | "create"
  openPath: "",
  openInspect: null, // { valid, hint, auth_mode, need_password, need_keyfile, has_recovery }
  openShowPwd: false,
  createMode: 0,
  createShowPwd: false,
  createStrength: { score: 0, label: "" },

  // Search transient state
  searchQuery: "",
  searchSecrets: false,
  searchHits: [],
  searchOpen: false,

  // Active toast timer
  toastTimer: null,
};

export function t(key, fallback = "") {
  return state.i18n[key] || fallback || key;
}

export function esc(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function isEn() {
  return state.language === "en";
}

export function showToast(msg, kind = "info", durationMs = 3200) {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 180ms ease";
    setTimeout(() => el.remove(), 200);
  }, durationMs);
}

export function applyTheme(themeName) {
  state.theme = themeName === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", state.theme);
}
