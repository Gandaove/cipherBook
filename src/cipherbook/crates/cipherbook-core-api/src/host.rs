//! 跨平台宿主抽象接口：桌面 WebView2、未来 Android/iOS 原生壳与单元测试共用同一套业务引擎。

use std::path::PathBuf;

use cipherbook_platform::DropTargetResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub platform_name: String,
    pub desktop_drag_out: bool,
    pub anti_screenshot: bool,
    pub sleep_lock: bool,
    pub file_pickers: bool,
}

impl Default for HostCapabilities {
    fn default() -> Self {
        Self {
            platform_name: "unknown".into(),
            desktop_drag_out: false,
            anti_screenshot: false,
            sleep_lock: false,
            file_pickers: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// 平台宿主 trait：将剪贴板、系统文件选择器、浏览器跳转、防截屏与拖出目标探测彻底从核心业务解耦。
pub trait PlatformHost {
    fn capabilities(&self) -> HostCapabilities;

    fn copy_secret(&self, text: &str, timeout_secs: u32);
    fn copy_plain(&self, text: &str);
    fn clear_clipboard_if_owned(&self);

    fn pick_open_file(&self, title: &str, filters: &[(&str, &[&str])]) -> Option<PathBuf>;
    fn pick_open_files(&self, title: &str) -> Vec<PathBuf>;
    fn pick_open_folder(&self, title: &str) -> Option<PathBuf>;
    fn pick_save_file(&self, title: &str, default_name: &str, filters: &[(&str, &[&str])]) -> Option<PathBuf>;

    fn open_external_url(&self, url: &str) -> bool;

    fn apply_window_defense(&self, anti_screenshot: bool, dark_theme: bool);
    fn is_window_capture_protected(&self) -> bool;

    fn probe_os_drop_target(&self) -> DropTargetResult {
        DropTargetResult::forbidden("unsupported_platform", 0, 0)
    }

    fn take_pending_system_lock(&self) -> bool {
        false
    }
}
