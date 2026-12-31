//! 平台偏好设置持久化（%APPDATA%\CipherBook\settings.json）。

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const SETTINGS_VERSION: u32 = 2;
pub const MAX_RECENT_FILES: usize = 10;
pub const DEFAULT_CLIPBOARD_CLEAR_SECONDS: u32 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_lang")]
    pub language: String,
    #[serde(default)]
    pub recent_files: Vec<String>,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_minutes: u32,
    #[serde(default = "default_clip_clear")]
    pub clipboard_clear_seconds: u32,
    #[serde(default = "default_true")]
    pub backup_on_save: bool,
    #[serde(default = "default_true")]
    pub anti_screenshot: bool,
    #[serde(default = "default_true")]
    pub lock_on_system_sleep: bool,
    #[serde(default = "default_version")]
    pub settings_version: u32,
}

fn default_theme() -> String {
    "light".to_string()
}
fn default_lang() -> String {
    "zh".to_string()
}
fn default_auto_lock() -> u32 {
    10
}
fn default_clip_clear() -> u32 {
    DEFAULT_CLIPBOARD_CLEAR_SECONDS
}
fn default_true() -> bool {
    true
}
fn default_version() -> u32 {
    1
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            language: default_lang(),
            recent_files: Vec::new(),
            auto_lock_minutes: default_auto_lock(),
            clipboard_clear_seconds: DEFAULT_CLIPBOARD_CLEAR_SECONDS,
            backup_on_save: true,
            anti_screenshot: true,
            lock_on_system_sleep: true,
            settings_version: SETTINGS_VERSION,
        }
    }
}

pub fn default_settings_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("CipherBook").join("settings.json")
}

#[derive(Debug, Clone)]
pub struct SettingsManager {
    pub path: PathBuf,
    pub settings: AppSettings,
}

impl SettingsManager {
    pub fn load(path: Option<PathBuf>) -> Self {
        let target = path.unwrap_or_else(default_settings_path);
        let mut settings = if target.is_file() {
            fs::read_to_string(&target)
                .ok()
                .and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
                .unwrap_or_default()
        } else {
            AppSettings::default()
        };

        let mut migrated = false;
        if settings.settings_version < SETTINGS_VERSION {
            // 将旧配置中遗留的短剪贴板超时统一迁移至 5 分钟（300 秒）
            settings.clipboard_clear_seconds = DEFAULT_CLIPBOARD_CLEAR_SECONDS;
            settings.settings_version = SETTINGS_VERSION;
            migrated = true;
        }
        if !matches!(settings.theme.as_str(), "light" | "dark" | "auto") {
            settings.theme = "light".to_string();
        }
        if !matches!(settings.language.as_str(), "zh" | "en") {
            settings.language = "zh".to_string();
        }
        settings.auto_lock_minutes = settings.auto_lock_minutes.min(240);
        settings.clipboard_clear_seconds = settings.clipboard_clear_seconds.min(600);
        settings.recent_files.truncate(MAX_RECENT_FILES);

        let mgr = Self {
            path: target,
            settings,
        };
        if migrated {
            mgr.save();
        }
        mgr
    }

    pub fn save(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&self.settings) {
            let _ = fs::write(&self.path, json);
        }
    }

    pub fn add_recent_file(&mut self, file_path: &Path) {
        let resolved = fs::canonicalize(file_path)
            .unwrap_or_else(|_| file_path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        // 去掉 Windows extended-length 前缀 \\?\ 便于界面显示
        let clean = resolved.strip_prefix(r"\\?\").unwrap_or(&resolved).to_string();
        self.settings.recent_files.retain(|p| p != &clean);
        self.settings.recent_files.insert(0, clean);
        self.settings.recent_files.truncate(MAX_RECENT_FILES);
        self.save();
    }

    pub fn remove_recent_file(&mut self, target: &str) {
        self.settings.recent_files.retain(|p| p != target);
        self.save();
    }
}
