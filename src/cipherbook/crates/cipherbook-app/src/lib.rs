//! Cipher Book 桌面客户端壳：tao 原生窗口 + wry WebView2 + 自定义内存协议 cbk:// + IPC 桥。

pub mod desktop_host;
pub mod embedded_assets;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use cipherbook_core_api::{AppService, PlatformHost};
use cipherbook_crypto::KdfParams;
use cipherbook_platform::{
    harden_process, install_panic_hook, register_panic_zeroizer, SecureClipboard, SessionMonitor,
    SettingsManager,
};
use http::Response;
use serde::Deserialize;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::run_return::EventLoopExtRunReturn;
use tao::platform::windows::{EventLoopBuilderExtWindows, WindowExtWindows};
use tao::window::{Icon, WindowBuilder};
use wry::{DragDropEvent, WebContext, WebViewBuilder};

use crate::desktop_host::DesktopHost;
use crate::embedded_assets::get_asset;

pub static APP_ICON_ICO: &[u8] = include_bytes!("../assets/app_icon.ico");

#[derive(Debug)]
pub enum UserEvent {
    IpcRequest(String),
    DragDropJson(String),
    TestEval(String),
    Quit,
}

#[derive(Debug, Deserialize)]
struct IpcEnvelope {
    id: u64,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

pub type TestHandler = Box<
    dyn FnMut(&str, &serde_json::Value, isize) -> Option<serde_json::Value> + 'static,
>;

pub struct AppLaunchOptions {
    pub settings_path: Option<PathBuf>,
    pub webview_data_dir: Option<PathBuf>,
    pub test_kdf_override: Option<KdfParams>,
    pub hidden_in_tests: bool,
    pub any_thread: bool,
    pub initial_script: Option<String>,
    pub test_handler: Option<TestHandler>,
    pub width: f64,
    pub height: f64,
}

impl Default for AppLaunchOptions {
    fn default() -> Self {
        Self {
            settings_path: None,
            webview_data_dir: None,
            test_kdf_override: None,
            hidden_in_tests: false,
            any_thread: false,
            initial_script: None,
            test_handler: None,
            width: 1240.0,
            height: 800.0,
        }
    }
}

pub fn load_window_icon() -> Option<Icon> {
    let img = image::load_from_memory_with_format(APP_ICON_ICO, image::ImageFormat::Ico).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    Icon::from_rgba(rgba.into_raw(), w, h).ok()
}

fn default_webview_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("CipherBook").join("webview2")
}

/// 组装主进程并运行 tao + WebView2 事件循环。
pub fn run_app(opts: AppLaunchOptions) -> Result<(), Box<dyn std::error::Error>> {
    // 1. 进程级主动安全加固（不启用 DynamicCodePolicy，确保 WebView2 GPU 渲染与 JIT 稳定）
    let _report = harden_process();
    install_panic_hook();

    let clipboard = SecureClipboard::new();
    let clip_for_panic = clipboard.clone();
    register_panic_zeroizer(Arc::new(move || {
        clip_for_panic.clear_if_owned();
    }));

    // 2. 启动 Windows 系统锁屏 (Win+L) / 休眠瞬锁监听
    let pending_sys_lock = Arc::new(Mutex::new(false));
    let lock_flag = pending_sys_lock.clone();
    let _session_monitor = SessionMonitor::start(Arc::new(move || {
        if let Ok(mut g) = lock_flag.lock() {
            *g = true;
        }
    }));

    let settings = SettingsManager::load(opts.settings_path.clone());
    let mut service = AppService::new(settings);
    service.test_kdf_override = opts.test_kdf_override;
    let anti_shot = service.settings.settings.anti_screenshot;
    let is_dark = service.is_dark();

    let mut el_builder = EventLoopBuilder::<UserEvent>::with_user_event();
    if opts.any_thread {
        el_builder.with_any_thread(true);
    }
    let mut event_loop = el_builder.build();
    let proxy = event_loop.create_proxy();

    let mut wb = WindowBuilder::new()
        .with_title("Cipher Book")
        .with_inner_size(LogicalSize::new(opts.width, opts.height))
        .with_min_inner_size(LogicalSize::new(920.0, 620.0))
        .with_visible(!opts.hidden_in_tests);
    if let Some(icon) = load_window_icon() {
        wb = wb.with_window_icon(Some(icon));
    }
    let window = wb.build(&event_loop)?;

    // tao 在 Windows 上建窗即持有同步 HWND，立即开启防截屏保护与深浅标题栏同步
    let hwnd = window.hwnd() as isize;
    let host = DesktopHost::new(hwnd, clipboard.clone(), pending_sys_lock);
    host.apply_window_defense(anti_shot, is_dark);

    let data_dir = opts.webview_data_dir.unwrap_or_else(default_webview_dir);
    let _ = std::fs::create_dir_all(&data_dir);
    let mut web_context = WebContext::new(Some(data_dir));

    let ipc_proxy = proxy.clone();
    let dnd_proxy = proxy.clone();
    let mut builder = WebViewBuilder::new_with_web_context(&mut web_context)
        // 所有前端静态资源通过内存自定义协议 cbk:// 提供，零网络端口暴露
        .with_custom_protocol("cbk".into(), move |_webview_id, request| {
            let path = request.uri().path();
            if let Some((bytes, mime)) = get_asset(path) {
                Response::builder()
                    .status(200)
                    .header("Content-Type", mime)
                    .header("Cache-Control", "no-store")
                    .header("X-Content-Type-Options", "nosniff")
                    .body(bytes.into())
                    .unwrap()
            } else {
                Response::builder()
                    .status(404)
                    .body(Vec::<u8>::new().into())
                    .unwrap()
            }
        })
        // 严格锁定导航范围，阻止跳出本地应用协议
        .with_navigation_handler(|uri| {
            uri.starts_with("http://cbk.localhost")
                || uri.starts_with("https://cbk.localhost")
                || uri.starts_with("cbk://")
                || uri == "about:blank"
        })
        .with_back_forward_navigation_gestures(false)
        .with_background_color(if is_dark { (28, 30, 34, 255) } else { (244, 246, 249, 255) })
        .with_devtools(cfg!(debug_assertions))
        .with_ipc_handler(move |req| {
            let body = req.into_body();
            let _ = ipc_proxy.send_event(UserEvent::IpcRequest(body));
        })
        // 原生操作系统拖入事件透传给前端做精确落点校验（仅右侧主面板允许拖入，左侧目录拒绝）
        .with_drag_drop_handler(move |ev| {
            let payload = match ev {
                DragDropEvent::Enter { paths, position } => serde_json::json!({
                    "kind": "enter",
                    "x": position.0,
                    "y": position.1,
                    "paths": paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                }),
                DragDropEvent::Over { position } => serde_json::json!({
                    "kind": "over",
                    "x": position.0,
                    "y": position.1,
                }),
                DragDropEvent::Drop { paths, position } => serde_json::json!({
                    "kind": "drop",
                    "x": position.0,
                    "y": position.1,
                    "paths": paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                }),
                DragDropEvent::Leave => serde_json::json!({ "kind": "leave" }),
                _ => return false,
            };
            let _ = dnd_proxy.send_event(UserEvent::DragDropJson(payload.to_string()));
            true
        })
        .with_url("http://cbk.localhost/index.html");

    if let Some(script) = opts.initial_script {
        builder = builder.with_initialization_script(&script);
    }

    let webview = builder.build(&window)?;
    let svc_cell = Rc::new(RefCell::new(service));
    let clip_cleanup = clipboard.clone();
    let mut test_handler = opts.test_handler;

    event_loop.run_return(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::IpcRequest(raw)) => {
                let parsed: Result<IpcEnvelope, _> = serde_json::from_str(&raw);
                if let Ok(env) = parsed {
                    if env.method == "__test_quit" {
                        if let Some(ref mut sess) = svc_cell.borrow_mut().session {
                            sess.lock();
                        }
                        clip_cleanup.shutdown();
                        *control_flow = ControlFlow::Exit;
                        return;
                    }
                    if env.method.starts_with("__test_") {
                        let resp_json = if let Some(ref mut h) = test_handler {
                            match h(&env.method, &env.params, hwnd) {
                                Some(data) => serde_json::json!({ "id": env.id, "ok": true, "data": data }),
                                None => serde_json::json!({ "id": env.id, "ok": false, "error": { "code": "unhandled", "message": "unhandled test hook" } }),
                            }
                        } else {
                            serde_json::json!({ "id": env.id, "ok": false, "error": { "code": "disabled", "message": "test hook disabled" } })
                        };
                        let js = format!("window.__cbkResolve({});", resp_json);
                        let _ = webview.evaluate_script(&js);
                        return;
                    }
                    let resp_json = match svc_cell.borrow_mut().dispatch(&host, &env.method, env.params) {
                        Ok(data) => serde_json::json!({ "id": env.id, "ok": true, "data": data }),
                        Err(err) => serde_json::json!({ "id": env.id, "ok": false, "error": err }),
                    };
                    let js = format!("window.__cbkResolve({});", resp_json);
                    let _ = webview.evaluate_script(&js);
                }
            }
            Event::UserEvent(UserEvent::DragDropJson(json_str)) => {
                let js = format!("window.__cbkOsDrag && window.__cbkOsDrag({});", json_str);
                let _ = webview.evaluate_script(&js);
            }
            Event::UserEvent(UserEvent::TestEval(js)) => {
                let _ = webview.evaluate_script(&js);
            }
            Event::UserEvent(UserEvent::Quit)
            | Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if let Some(ref mut sess) = svc_cell.borrow_mut().session {
                    sess.lock();
                }
                clip_cleanup.shutdown();
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
    Ok(())
}
