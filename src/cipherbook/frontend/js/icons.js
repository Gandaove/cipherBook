// 全套 Fluent 线性/面性矢量 SVG 图标库（零 Emoji、零字体缺字乱码）。
const ICONS = {
  folder: `<svg viewBox="0 0 20 20" fill="currentColor" fill-opacity="0.14" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round"><path d="M2.5 5.5a1.5 1.5 0 0 1 1.5-1.5h4l1.7 1.8h6.3a1.5 1.5 0 0 1 1.5 1.5v7.2a1.5 1.5 0 0 1-1.5 1.5H4a1.5 1.5 0 0 1-1.5-1.5V5.5z"/></svg>`,
  folderOpen: `<svg viewBox="0 0 20 20" fill="currentColor" fill-opacity="0.16" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round"><path d="M2.5 6a1.5 1.5 0 0 1 1.5-1.5h3.8l1.6 1.6h6.1a1.5 1.5 0 0 1 1.5 1.5V8H4.6l-2.1 7.2V6z"/><path d="M4.6 8h13l-1.9 6.6a1.2 1.2 0 0 1-1.15.9H3.5a1 1 0 0 1-.96-1.28L4.6 8z"/></svg>`,
  folderAdd: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 5.5a1.5 1.5 0 0 1 1.5-1.5h4l1.7 1.8h6.3a1.5 1.5 0 0 1 1.5 1.5v3.2"/><path d="M10.5 16H4a1.5 1.5 0 0 1-1.5-1.5v-9"/><path d="M14.5 11.5v5.5M11.75 14.25h5.5"/></svg>`,
  file: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M5 2.5h6.5L15.5 6.5V16a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 16V4A1.5 1.5 0 0 1 5 2.5z"/><path d="M11 2.5V7h4.5"/></svg>`,
  image: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><rect x="2.5" y="3.5" width="15" height="13" rx="2"/><circle cx="7" cy="8" r="1.4"/><path d="M3.5 14.5l4-4 3 3 2.5-2.5 3.5 3.5"/></svg>`,
  key: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="7" cy="11" r="3.5"/><path d="M9.6 8.6L16.5 3.5M14.2 5.2l2 2.2M12.2 6.8l1.6 1.8"/></svg>`,
  lock: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><rect x="4" y="9" width="12" height="8.5" rx="2"/><path d="M6.8 9V6.5a3.2 3.2 0 0 1 6.4 0V9"/></svg>`,
  shield: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M10 2.2L16.5 4.8v4.8c0 4-2.8 6.8-6.5 8.2-3.7-1.4-6.5-4.2-6.5-8.2V4.8L10 2.2z"/><path d="M7.5 10l1.8 1.8 3.5-3.6" stroke-linecap="round"/></svg>`,
  globe: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="10" cy="10" r="7.2"/><ellipse cx="10" cy="10" rx="3.2" ry="7.2"/><path d="M3 10h14"/></svg>`,
  tag: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M3.2 3.5h6l7.2 7.2a1.4 1.4 0 0 1 0 2l-3.7 3.7a1.4 1.4 0 0 1-2 0L3.5 9.2V3.5z"/><circle cx="7" cy="7" r="1"/></svg>`,
  note: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="2.8" width="13" height="14.4" rx="2"/><path d="M6.8 7h6.4M6.8 10h6.4M6.8 13h4"/></svg>`,
  eye: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M2 10s3-5.2 8-5.2S18 10 18 10s-3 5.2-8 5.2S2 10 2 10z"/><circle cx="10" cy="10" r="2.3"/></svg>`,
  eyeOff: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l14 14"/><path d="M8.2 5.1A8 8 0 0 1 10 4.8c5 0 8 5.2 8 5.2a13 13 0 0 1-2.5 3M5.3 6.5A12.8 12.8 0 0 0 2 10s3 5.2 8 5.2a8 8 0 0 0 2.8-.5"/></svg>`,
  copy: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><rect x="6.5" y="6.5" width="9.5" height="10.5" rx="1.6"/><path d="M13.5 6.5V4.8A1.8 1.8 0 0 0 11.7 3H5.8A1.8 1.8 0 0 0 4 4.8v8.4A1.8 1.8 0 0 0 5.8 15h.7"/></svg>`,
  edit: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12.8 3.6l3.6 3.6L7.2 16.4H3.6v-3.6l9.2-9.2z"/><path d="M11 5.4l3.6 3.6"/></svg>`,
  trash: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 5.5h13M7.5 5.5V4a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v1.5M5.5 5.5l.8 10.6a1.4 1.4 0 0 0 1.4 1.4h4.6a1.4 1.4 0 0 0 1.4-1.4l.8-10.6"/></svg>`,
  sync: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M15.8 8.2A6 6 0 0 0 5.2 6.2L3.5 8"/><path d="M3.5 4.2V8h3.8"/><path d="M4.2 11.8a6 6 0 0 0 10.6 2l1.7-1.8"/><path d="M16.5 15.8V12h-3.8"/></svg>`,
  save: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M3.5 4A1.5 1.5 0 0 1 5 2.5h8.2L16.5 5.8V16a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 16V4z"/><path d="M6.5 2.5v4.5h6V2.5M6.5 17.5v-5.5h7v5.5"/></svg>`,
  download: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3.2v9.5M6.5 9.5L10 13l3.5-3.5M3.5 15.5v1a1 1 0 0 0 1 1h11a1 1 0 0 0 1-1v-1"/></svg>`,
  plus: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M10 4v12M4 10h12"/></svg>`,
  search: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="9" cy="9" r="5.5"/><path d="M13.2 13.2L17 17"/></svg>`,
  undo: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M7 5L3.5 8.5 7 12"/><path d="M4 8.5h8.2a4.3 4.3 0 0 1 0 8.6H9"/></svg>`,
  redo: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M13 5l3.5 3.5L13 12"/><path d="M16 8.5H7.8a4.3 4.3 0 0 0 0 8.6H11"/></svg>`,
  back: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12.5 4.5L7 10l5.5 5.5"/></svg>`,
  chevronRight: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.5 5L12.5 10l-5 5"/></svg>`,
  chevronLeft: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12.5 5L7.5 10l5 5"/></svg>`,
  chevronDown: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 7.5L10 12.5l5-5"/></svg>`,
  expandAll: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 8.5L10 5l3.5 3.5M6.5 11.5L10 15l3.5-3.5"/></svg>`,
  collapseAll: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3.5L10 7.5 14 3.5M6 16.5L10 12.5 14 16.5"/></svg>`,
  settings: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><circle cx="10" cy="10" r="2.6"/><path d="M10 2.5l.8 2a5.8 5.8 0 0 1 1.7.7l2-.8 1.5 1.5-.8 2c.3.5.5 1.1.7 1.7l2 .8v2.2l-2 .8a5.8 5.8 0 0 1-.7 1.7l.8 2-1.5 1.5-2-.8a5.8 5.8 0 0 1-1.7.7l-.8 2H8.8l-.8-2a5.8 5.8 0 0 1-1.7-.7l-2 .8-1.5-1.5.8-2a5.8 5.8 0 0 1-.7-1.7l-2-.8V8.8l2-.8c.2-.6.4-1.2.7-1.7l-.8-2L4.3 2.8l2 .8c.5-.3 1.1-.5 1.7-.7l.8-2h1.2z" transform="translate(0.5 0.5) scale(0.95)"/></svg>`,
  help: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="7.2"/><path d="M7.8 7.8a2.2 2.2 0 1 1 3.2 2c-.7.4-1 .9-1 1.7v.3"/><circle cx="10" cy="14.2" r="0.6" fill="currentColor" stroke="none"/></svg>`,
  sun: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="10" cy="10" r="3.4"/><path d="M10 2.5v1.8M10 15.7v1.8M2.5 10h1.8M15.7 10h1.8M4.7 4.7l1.3 1.3M14 14l1.3 1.3M15.3 4.7L14 6M6 14l-1.3 1.3"/></svg>`,
  moon: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M15.8 12.6A6.5 6.5 0 0 1 7.4 4.2a6.5 6.5 0 1 0 8.4 8.4z"/></svg>`,
  lang: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 5.5h7M6.5 3.5v2M4.5 5.5c.4 3 2.2 5.4 4.5 6.8M8.8 5.5c-.5 3.2-2.4 5.6-4.8 7"/><path d="M11 16.5l3-8 3 8M12 14h4"/></svg>`,
  sparkles: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M10 2.5l1.5 4.2L15.8 8l-4.3 1.4L10 13.6 8.5 9.4 4.2 8l4.3-1.3L10 2.5z"/><path d="M15 13l.7 1.8L17.5 15.5l-1.8.7L15 18l-.7-1.8-1.8-.7 1.8-.7L15 13z"/></svg>`,
  warning: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3l7.6 13.5H2.4L10 3z"/><path d="M10 8.2v3.6"/><circle cx="10" cy="14.2" r="0.6" fill="currentColor" stroke="none"/></svg>`,
  close: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M5 5l10 10M15 5L5 15"/></svg>`,
  arrowRight: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 10h11M11.5 6l4 4-4 4"/></svg>`,
  check: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4.2 10.5l3.8 3.8 7.8-8.2"/></svg>`,
  ban: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="10" cy="10" r="7"/><path d="M5.2 5.2l9.6 9.6"/></svg>`,
  upload: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13.2V3.8M6.5 7L10 3.5 13.5 7M3.5 15.5v1a1 1 0 0 0 1 1h11a1 1 0 0 0 1-1v-1"/></svg>`,
};

export function icon(name, cls = "") {
  const svg = ICONS[name] || ICONS.file;
  return `<span class="ico ${cls}" aria-hidden="true">${svg}</span>`;
}

export function hasIcon(name) {
  return Object.prototype.hasOwnProperty.call(ICONS, name);
}
