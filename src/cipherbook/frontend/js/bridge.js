// 跨平台 RPC 通信桥：桌面端走 WebView2 window.ipc，未来 Android/iOS 可无缝替换为原生桥接。
let _nextId = 1;
const _pending = new Map();

window.__cbkResolve = function (msg) {
  const entry = _pending.get(msg.id);
  if (!entry) return;
  _pending.delete(msg.id);
  if (msg.ok) {
    entry.resolve(msg.data);
  } else {
    entry.reject(msg.error || { code: "unknown", message: "Operation failed" });
  }
};

export function invoke(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = _nextId++;
    _pending.set(id, { resolve, reject });
    const payload = JSON.stringify({ id, method, params });
    if (window.ipc && typeof window.ipc.postMessage === "function") {
      window.ipc.postMessage(payload);
    } else if (window.CipherBookNative && typeof window.CipherBookNative.postMessage === "function") {
      // 预留移动端（Android WebView / iOS WKWebView）原生桥入口
      window.CipherBookNative.postMessage(payload);
    } else {
      _pending.delete(id);
      reject({ code: "no_bridge", message: "Native IPC bridge unavailable" });
    }
  });
}
