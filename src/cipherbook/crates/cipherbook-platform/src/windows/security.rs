//! Windows 主动与被动进程/内存安全防护层：
//! - VirtualLock / CryptProtectMemory 防止密钥换出到页面文件
//! - 禁用崩溃转储（WER）、收紧进程缓解策略（阻止远程/低完整性 DLL 注入与扩展点注入）
//! - panic 钩子主动触发敏感内存擦除
//! - SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) 防截屏/防录屏
//! - DWM 深浅色标题栏同步

use std::sync::{Arc, Mutex, OnceLock};

type ZeroizeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

static PANIC_ZEROIZERS: OnceLock<Mutex<Vec<ZeroizeCallback>>> = OnceLock::new();
static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();

#[derive(Debug, Clone, Default)]
pub struct ProcessHardeningReport {
    pub error_mode_set: bool,
    pub wer_disabled: bool,
    pub mitigation_extension_disabled: bool,
    pub mitigation_image_load_restricted: bool,
}

/// 注册 panic 应急清零回调（进程异常崩溃前立即擦除 DEK 与剪贴板）。
pub fn register_panic_zeroizer(cb: ZeroizeCallback) {
    let list = PANIC_ZEROIZERS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = list.lock() {
        guard.push(cb);
    }
}

pub fn install_panic_hook() {
    PANIC_HOOK_INSTALLED.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(list) = PANIC_ZEROIZERS.get() {
                if let Ok(guard) = list.lock() {
                    for cb in guard.iter() {
                        cb();
                    }
                }
            }
            prev(info);
        }));
    });
}

#[cfg(windows)]
mod win_impl {
    use super::ProcessHardeningReport;
    use std::ffi::c_void;
    use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows_sys::Win32::System::ErrorReporting::{
        WerSetFlags, WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH,
        WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG, WER_FAULT_REPORTING_NO_UI,
    };
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    use windows_sys::Win32::System::Threading::{
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_BLOCK_SIZE,
        CRYPTPROTECTMEMORY_SAME_PROCESS,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowDisplayAffinity, SetWindowDisplayAffinity, SetWindowPos, SWP_FRAMECHANGED,
        SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
    };

    pub fn harden_process() -> ProcessHardeningReport {
        let mut report = ProcessHardeningReport::default();
        unsafe {
            // 关闭系统崩溃弹窗，减少内存转储提示与调试暴露
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            report.error_mode_set = true;

            // 禁止 Windows Error Reporting 收集进程快照/Dump 文件
            let wer_flags = WER_FAULT_REPORTING_NO_UI
                | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
                | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG;
            report.wer_disabled = WerSetFlags(wer_flags) == 0;

            // 禁用旧版扩展点 DLL 注入（AppInit_DLLs 等）
            let ext_flags: u32 = 1; // DisableExtensionPoints
            report.mitigation_extension_disabled = SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                &ext_flags as *const u32 as *const c_void,
                std::mem::size_of::<u32>(),
            ) != 0;

            // 阻止从远程网络路径或低完整性目录加载 DLL
            let img_flags: u32 = 0x1 | 0x2; // NoRemoteImages | NoLowMandatoryLabelImages
            report.mitigation_image_load_restricted = SetProcessMitigationPolicy(
                ProcessImageLoadPolicy,
                &img_flags as *const u32 as *const c_void,
                std::mem::size_of::<u32>(),
            ) != 0;
        }
        report
    }

    pub fn lock_memory(buf: &[u8]) -> bool {
        if buf.is_empty() {
            return false;
        }
        unsafe { VirtualLock(buf.as_ptr() as *const c_void, buf.len()) != 0 }
    }

    pub fn unlock_memory(buf: &[u8]) -> bool {
        if buf.is_empty() {
            return false;
        }
        unsafe { VirtualUnlock(buf.as_ptr() as *const c_void, buf.len()) != 0 }
    }

    pub fn protect_memory_in_place(buf: &mut [u8]) -> bool {
        if buf.is_empty() || buf.len() % (CRYPTPROTECTMEMORY_BLOCK_SIZE as usize) != 0 {
            return false;
        }
        unsafe {
            CryptProtectMemory(
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            ) != 0
        }
    }

    pub fn unprotect_memory_in_place(buf: &mut [u8]) -> bool {
        if buf.is_empty() || buf.len() % (CRYPTPROTECTMEMORY_BLOCK_SIZE as usize) != 0 {
            return false;
        }
        unsafe {
            CryptUnprotectMemory(
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            ) != 0
        }
    }

    pub fn set_window_capture_protection(hwnd: isize, enabled: bool) -> bool {
        if hwnd == 0 {
            return false;
        }
        let affinity = if enabled { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE };
        unsafe { SetWindowDisplayAffinity(hwnd as *mut c_void, affinity) != 0 }
    }

    pub fn is_window_capture_protected(hwnd: isize) -> bool {
        if hwnd == 0 {
            return false;
        }
        let mut affinity: u32 = 0;
        let ok = unsafe { GetWindowDisplayAffinity(hwnd as *mut c_void, &mut affinity) != 0 };
        ok && affinity == WDA_EXCLUDEFROMCAPTURE
    }

    pub fn set_window_dark_titlebar(hwnd: isize, dark: bool) {
        if hwnd == 0 {
            return;
        }
        let val: i32 = if dark { 1 } else { 0 };
        unsafe {
            DwmSetWindowAttribute(
                hwnd as *mut c_void,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                &val as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            );
            // 强制非客户区立即重绘，确保切换深浅主题时原生标题栏颜色同步生效
            SetWindowPos(
                hwnd as *mut c_void,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
            );
        }
    }
}

#[cfg(windows)]
pub use win_impl::*;

#[cfg(not(windows))]
pub fn harden_process() -> ProcessHardeningReport {
    ProcessHardeningReport::default()
}
#[cfg(not(windows))]
pub fn lock_memory(_buf: &[u8]) -> bool {
    false
}
#[cfg(not(windows))]
pub fn unlock_memory(_buf: &[u8]) -> bool {
    false
}
#[cfg(not(windows))]
pub fn protect_memory_in_place(_buf: &mut [u8]) -> bool {
    false
}
#[cfg(not(windows))]
pub fn unprotect_memory_in_place(_buf: &mut [u8]) -> bool {
    false
}
#[cfg(not(windows))]
pub fn set_window_capture_protection(_hwnd: isize, _enabled: bool) -> bool {
    false
}
#[cfg(not(windows))]
pub fn is_window_capture_protected(_hwnd: isize) -> bool {
    false
}
#[cfg(not(windows))]
pub fn set_window_dark_titlebar(_hwnd: isize, _dark: bool) {}
