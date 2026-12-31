//! Windows 桌面宿主实现：接入原生文件对话框、延迟渲染一次性剪贴板、
//! 系统防截屏/标题栏深浅色同步、锁屏/休眠瞬锁以及桌面/资源管理器拖出判定。

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use cipherbook_core_api::{HostCapabilities, PlatformHost};
use cipherbook_platform::{
    is_window_capture_protected, set_window_capture_protection, set_window_dark_titlebar,
    DropTargetResult, SecureClipboard, WindowsDropTargetResolver,
};

pub struct DesktopHost {
    pub hwnd: isize,
    pub clipboard: SecureClipboard,
    pub pending_sys_lock: Arc<Mutex<bool>>,
    resolver: RefCell<WindowsDropTargetResolver>,
}

impl DesktopHost {
    pub fn new(
        hwnd: isize,
        clipboard: SecureClipboard,
        pending_sys_lock: Arc<Mutex<bool>>,
    ) -> Self {
        Self {
            hwnd,
            clipboard,
            pending_sys_lock,
            resolver: RefCell::new(WindowsDropTargetResolver::new()),
        }
    }
}

impl PlatformHost for DesktopHost {
    fn capabilities(&self) -> HostCapabilities {
        HostCapabilities {
            platform_name: "windows-webview2".into(),
            desktop_drag_out: cfg!(windows),
            anti_screenshot: cfg!(windows),
            sleep_lock: cfg!(windows),
            file_pickers: true,
        }
    }

    fn copy_secret(&self, text: &str, timeout_secs: u32) {
        self.clipboard.copy_secret(text, timeout_secs);
    }

    fn copy_plain(&self, text: &str) {
        self.clipboard.copy_plain(text);
    }

    fn clear_clipboard_if_owned(&self) {
        self.clipboard.clear_if_owned();
    }

    fn pick_open_file(&self, title: &str, filters: &[(&str, &[&str])]) -> Option<PathBuf> {
        let mut dlg = rfd::FileDialog::new().set_title(title);
        for (name, exts) in filters {
            dlg = dlg.add_filter(*name, exts);
        }
        dlg.pick_file()
    }

    fn pick_open_files(&self, title: &str) -> Vec<PathBuf> {
        rfd::FileDialog::new()
            .set_title(title)
            .pick_files()
            .unwrap_or_default()
    }

    fn pick_open_folder(&self, title: &str) -> Option<PathBuf> {
        rfd::FileDialog::new().set_title(title).pick_folder()
    }

    fn pick_save_file(
        &self,
        title: &str,
        default_name: &str,
        filters: &[(&str, &[&str])],
    ) -> Option<PathBuf> {
        let mut dlg = rfd::FileDialog::new()
            .set_title(title)
            .set_file_name(default_name);
        for (name, exts) in filters {
            dlg = dlg.add_filter(*name, exts);
        }
        dlg.save_file()
    }

    fn open_external_url(&self, url: &str) -> bool {
        opener::open(url).is_ok()
    }

    fn apply_window_defense(&self, anti_screenshot: bool, dark_theme: bool) {
        if self.hwnd != 0 {
            set_window_dark_titlebar(self.hwnd, dark_theme);
            set_window_capture_protection(self.hwnd, anti_screenshot);
        }
    }

    fn is_window_capture_protected(&self) -> bool {
        is_window_capture_protected(self.hwnd)
    }

    fn probe_os_drop_target(&self) -> DropTargetResult {
        self.resolver.borrow_mut().resolve_at_cursor(false)
    }

    fn take_pending_system_lock(&self) -> bool {
        if let Ok(mut g) = self.pending_sys_lock.lock() {
            let v = *g;
            *g = false;
            v
        } else {
            false
        }
    }
}
