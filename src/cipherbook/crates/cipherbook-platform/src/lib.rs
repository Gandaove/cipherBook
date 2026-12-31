//! 跨平台系统防护与桌面集成层。
//! Windows 实现集中位于 `src/windows/`；非 Windows 目标提供安全降级存根，便于后续 Android/iOS 扩展。

pub mod settings;

#[path = "windows/clipboard.rs"]
pub mod clipboard;
#[path = "windows/os_drop_target.rs"]
pub mod os_drop_target;
#[path = "windows/security.rs"]
pub mod security;
#[path = "windows/session_monitor.rs"]
pub mod session_monitor;

pub use clipboard::*;
pub use os_drop_target::*;
pub use security::*;
pub use session_monitor::*;
pub use settings::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn settings_migrates_legacy_short_clipboard_timeout() {
        let dir = std::env::temp_dir().join(format!("cb_set_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("settings.json");
        fs::write(&p, r#"{"theme":"dark","language":"zh","clipboard_clear_seconds":15,"auto_lock_minutes":20}"#).unwrap();
        let mgr = SettingsManager::load(Some(p.clone()));
        assert_eq!(mgr.settings.clipboard_clear_seconds, 300);
        assert_eq!(mgr.settings.auto_lock_minutes, 20);
        assert_eq!(mgr.settings.settings_version, SETTINGS_VERSION);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_url_to_path_handles_local_cjk_unc_and_rejects_virtual() {
        assert_eq!(
            file_url_to_path("file:///C:/Users/Test/%E6%96%87%E6%A1%A3"),
            Some(PathBuf::from(r"C:\Users\Test\文档"))
        );
        assert_eq!(
            file_url_to_path("file://server/share/folder%201"),
            Some(PathBuf::from(r"\\server\share\folder 1"))
        );
        assert_eq!(file_url_to_path("shell:RecycleBinFolder"), None);
        assert_eq!(file_url_to_path("https://example.com"), None);
    }

    #[test]
    fn classify_shell_item_target_allows_only_real_directories() {
        let dir = std::env::temp_dir().join(format!("cb_drop_{}", std::process::id()));
        let sub = dir.join("sub");
        let file = dir.join("note.txt");
        let _ = fs::create_dir_all(&sub);
        fs::write(&file, b"hi").unwrap();

        assert_eq!(
            classify_shell_item_target(&dir, None, 10, 20).kind,
            DropTargetKind::Directory
        );
        assert_eq!(
            classify_shell_item_target(&dir, Some("sub"), 10, 20).path,
            Some(sub.clone())
        );
        assert_eq!(
            classify_shell_item_target(&dir, Some("note.txt"), 10, 20).kind,
            DropTargetKind::Forbidden
        );
        assert_eq!(
            classify_shell_item_target(&dir, Some(".."), 10, 20).kind,
            DropTargetKind::Forbidden
        );
        assert_eq!(
            classify_shell_item_target(&dir, Some("回收站"), 10, 20).kind,
            DropTargetKind::Forbidden
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_memory_lock_and_protect_memory() {
        let mut buf = vec![0x42u8; 64]; // 16 的整数倍
        let _ = lock_memory(&buf);
        assert!(protect_memory_in_place(&mut buf));
        assert_ne!(buf, vec![0x42u8; 64]);
        assert!(unprotect_memory_in_place(&mut buf));
        assert_eq!(buf, vec![0x42u8; 64]);
        let _ = unlock_memory(&buf);
    }

    #[cfg(windows)]
    #[test]
    fn win32_delayed_clipboard_pastes_once_to_external_edit() {
        use std::process::Command;

        let cb = SecureClipboard::new();
        let secret = "RustPasteOnce#2026!";
        cb.copy_secret(secret, 300);
        std::thread::sleep(Duration::from_millis(120));

        let helper = r#"
import ctypes
from ctypes import wintypes
u32 = ctypes.windll.user32; k32 = ctypes.windll.kernel32
u32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
u32.CreateWindowExW.restype = ctypes.c_void_p
u32.SendMessageW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
u32.SendMessageW.restype = ctypes.c_ssize_t
u32.DestroyWindow.argtypes = [ctypes.c_void_p]
k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]; k32.GetModuleHandleW.restype = ctypes.c_void_p
hinst = k32.GetModuleHandleW(None)
host = u32.CreateWindowExW(0, "STATIC", "h", 0x00CF0000, 0, 0, 100, 100, None, None, hinst, None)
edit = u32.CreateWindowExW(0, "EDIT", "", 0x40000080, 0, 0, 400, 40, host, None, hinst, None)
u32.SendMessageW(edit, 0x0302, 0, 0)
buf = ctypes.create_unicode_buffer(512)
u32.SendMessageW(edit, 0x000D, 512, ctypes.addressof(buf))
print("PASTE:" + buf.value)
u32.DestroyWindow(host)
"#;
        let run_paste = || -> String {
            let out = Command::new(r"C:\ENV\miniconda\envs\cipherbook\python.exe")
                .args(["-c", helper])
                .output()
                .expect("spawn external edit paste helper");
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout
                .lines()
                .find_map(|l| l.strip_prefix("PASTE:"))
                .unwrap_or("")
                .to_string()
        };

        assert_eq!(run_paste(), secret);
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(run_paste(), "");

        let secret2 = "SecondRustSecret!99";
        cb.copy_secret(secret2, 300);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(run_paste(), secret2);
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(run_paste(), "");

        cb.shutdown();
    }
}
