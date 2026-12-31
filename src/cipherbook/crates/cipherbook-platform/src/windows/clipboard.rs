//! 原生 Win32 延迟渲染安全剪贴板：
//! - 写入系统历史/云同步屏蔽标记（不进 Win+V 与云端剪贴板）
//! - 首次粘贴触发 WM_RENDERFORMAT 后 25ms 自动清空（带 15ms 占用快速重试），拦截连按 Ctrl+V
//! - 忽略自身 EmptyClipboard() 导致的同步重入 WM_DESTROYCLIPBOARD
//! - 未发生粘贴时默认 5 分钟（300 秒）兜底清空

use std::sync::mpsc::{self, Sender};

pub const DEFAULT_SECRET_CLIPBOARD_SECONDS: u32 = 300;
pub const PASTE_CLEAR_DELAY_MS: u32 = 25;
pub const PASTE_CLEAR_RETRY_MS: u32 = 15;
pub const PASTE_CLEAR_MAX_RETRIES: u32 = 10;

pub const WIN_CLIP_EXCLUSION_FORMATS: &[&str] = &[
    "ExcludeClipboardContentFromMonitorProcessing",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
];

#[derive(Debug)]
enum ClipCommand {
    CopySecret { text: String, timeout_secs: u32 },
    CopyPlain { text: String },
    ClearIfOwned,
    Shutdown,
}

#[derive(Clone)]
pub struct SecureClipboard {
    tx: Sender<ClipCommand>,
}

impl SecureClipboard {
    pub fn new() -> Self {
        Self::start()
    }

    #[cfg(windows)]
    fn start() -> Self {
        let (tx, rx) = mpsc::channel();
        win_impl::spawn_clipboard_thread(rx);
        Self { tx }
    }

    #[cfg(not(windows))]
    fn start() -> Self {
        let (tx, _rx) = mpsc::channel();
        Self { tx }
    }

    pub fn copy_secret(&self, text: impl Into<String>, timeout_secs: u32) {
        let _ = self.tx.send(ClipCommand::CopySecret {
            text: text.into(),
            timeout_secs,
        });
    }

    pub fn copy_plain(&self, text: impl Into<String>) {
        let _ = self.tx.send(ClipCommand::CopyPlain { text: text.into() });
    }

    pub fn clear_if_owned(&self) {
        let _ = self.tx.send(ClipCommand::ClearIfOwned);
    }

    pub fn shutdown(&self) {
        let _ = self.tx.send(ClipCommand::Shutdown);
    }
}

impl Default for SecureClipboard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
mod win_impl {
    use super::{
        ClipCommand, PASTE_CLEAR_DELAY_MS, PASTE_CLEAR_MAX_RETRIES, PASTE_CLEAR_RETRY_MS,
        WIN_CLIP_EXCLUSION_FORMATS,
    };
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::sync::mpsc::Receiver;
    use std::thread;
    use windows_sys::Win32::Foundation::{GlobalFree, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardOwner, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, KillTimer, PeekMessageW,
        PostQuitMessage, RegisterClassW, SetTimer, TranslateMessage, HWND_MESSAGE, MSG, PM_REMOVE,
        WM_DESTROYCLIPBOARD, WM_RENDERALLFORMATS, WM_RENDERFORMAT, WM_TIMER, WNDCLASSW,
    };
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;
    const TIMER_FALLBACK: usize = 1;
    const TIMER_PASTE_CLEAR: usize = 2;

    struct BridgeState {
        hwnd: HWND,
        pending_utf16: Vec<u16>,
        has_secret: bool,
        emptying_self: bool,
        paste_retries: u32,
        exclusion_ids: Vec<u32>,
    }

    impl BridgeState {
        fn wipe_pending(&mut self) {
            self.pending_utf16.zeroize();
            self.pending_utf16.clear();
        }

        fn is_owner(&self) -> bool {
            unsafe { GetClipboardOwner() == self.hwnd }
        }

        fn open_with_retry(&self, attempts: u32) -> bool {
            for _ in 0..attempts {
                if unsafe { OpenClipboard(self.hwnd) } != 0 {
                    return true;
                }
                thread::sleep(std::time::Duration::from_millis(5));
            }
            false
        }

        unsafe fn alloc_global(bytes: &[u8]) -> *mut c_void {
            let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
            if hmem.is_null() {
                return std::ptr::null_mut();
            }
            let ptr = unsafe { GlobalLock(hmem) };
            if ptr.is_null() {
                unsafe { GlobalFree(hmem) };
                return std::ptr::null_mut();
            }
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
                GlobalUnlock(hmem);
            }
            hmem
        }

        fn set_delayed_secret(&mut self, text: &str, timeout_secs: u32) {
            unsafe {
                KillTimer(self.hwnd, TIMER_FALLBACK);
                KillTimer(self.hwnd, TIMER_PASTE_CLEAR);
            }
            self.wipe_pending();
            self.has_secret = false;
            self.paste_retries = 0;
            if text.is_empty() {
                return;
            }
            if !self.open_with_retry(4) {
                return;
            }
            // 自身执行 EmptyClipboard() 会同步重入 WM_DESTROYCLIPBOARD，先置保护标志再清空
            self.emptying_self = true;
            let emptied = unsafe { EmptyClipboard() != 0 };
            self.emptying_self = false;
            if !emptied {
                unsafe { CloseClipboard() };
                return;
            }

            let mut utf16: Vec<u16> = text.encode_utf16().collect();
            utf16.push(0);
            self.pending_utf16 = utf16;
            self.has_secret = true;

            unsafe {
                // 写入 4 字节 0 屏蔽 Windows 剪贴板历史、云同步与监视工具
                let zero_dword = [0u8; 4];
                for &fmt_id in &self.exclusion_ids {
                    if fmt_id != 0 {
                        let hflag = Self::alloc_global(&zero_dword);
                        if !hflag.is_null() {
                            if SetClipboardData(fmt_id, hflag).is_null() {
                                GlobalFree(hflag);
                            }
                        }
                    }
                }
                // 延迟渲染：仅在用户实际粘贴时由系统回调 WM_RENDERFORMAT
                SetClipboardData(CF_UNICODETEXT, std::ptr::null_mut());
                CloseClipboard();
                if timeout_secs > 0 {
                    SetTimer(self.hwnd, TIMER_FALLBACK, timeout_secs * 1000, None);
                }
            }
        }

        fn set_plain(&mut self, text: &str) {
            unsafe {
                KillTimer(self.hwnd, TIMER_FALLBACK);
                KillTimer(self.hwnd, TIMER_PASTE_CLEAR);
            }
            self.wipe_pending();
            self.has_secret = false;
            self.paste_retries = 0;
            if !self.open_with_retry(4) {
                return;
            }
            self.emptying_self = true;
            let _ = unsafe { EmptyClipboard() };
            self.emptying_self = false;
            let mut utf16: Vec<u16> = text.encode_utf16().collect();
            utf16.push(0);
            let bytes = unsafe {
                std::slice::from_raw_parts(utf16.as_ptr() as *const u8, utf16.len() * 2)
            };
            unsafe {
                let hmem = Self::alloc_global(bytes);
                if !hmem.is_null() && SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                    GlobalFree(hmem);
                }
                CloseClipboard();
            }
        }

        fn clear_if_owner(&mut self) -> bool {
            self.wipe_pending();
            if !self.has_secret || !self.is_owner() {
                return false;
            }
            if !self.open_with_retry(1) {
                return false;
            }
            self.emptying_self = true;
            let ok = unsafe { EmptyClipboard() != 0 };
            self.emptying_self = false;
            unsafe {
                CloseClipboard();
                if ok {
                    KillTimer(self.hwnd, TIMER_FALLBACK);
                    KillTimer(self.hwnd, TIMER_PASTE_CLEAR);
                }
            }
            if ok {
                self.has_secret = false;
                self.paste_retries = 0;
            }
            ok
        }
    }

    thread_local! {
        static STATE: RefCell<Option<BridgeState>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn clip_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_RENDERFORMAT if wparam as u32 == CF_UNICODETEXT => {
                STATE.with(|cell| {
                    if let Some(ref mut st) = *cell.borrow_mut() {
                        if !st.pending_utf16.is_empty() {
                            let bytes = unsafe {
                                std::slice::from_raw_parts(
                                    st.pending_utf16.as_ptr() as *const u8,
                                    st.pending_utf16.len() * 2,
                                )
                            };
                            let hmem = unsafe { BridgeState::alloc_global(bytes) };
                            st.wipe_pending();
                            if !hmem.is_null() {
                                if unsafe { SetClipboardData(CF_UNICODETEXT, hmem) }.is_null() {
                                    unsafe { GlobalFree(hmem) };
                                } else {
                                    st.paste_retries = 0;
                                    // 首次粘贴后 25ms 立刻清空剪贴板，阻止连按 Ctrl+V 二次粘贴
                                    unsafe {
                                        SetTimer(hwnd, TIMER_PASTE_CLEAR, PASTE_CLEAR_DELAY_MS, None);
                                    }
                                }
                            }
                        }
                    }
                });
                0
            }
            WM_RENDERALLFORMATS => {
                STATE.with(|cell| {
                    if let Some(ref mut st) = *cell.borrow_mut() {
                        st.clear_if_owner();
                    }
                });
                0
            }
            WM_DESTROYCLIPBOARD => {
                STATE.with(|cell| {
                    // 若正在本线程自身执行 EmptyClipboard()，try_borrow_mut 会自然返回 Err 并安全跳过重入
                    if let Ok(mut guard) = cell.try_borrow_mut() {
                        if let Some(ref mut st) = *guard {
                            if !st.emptying_self {
                                st.wipe_pending();
                                st.has_secret = false;
                                st.paste_retries = 0;
                                unsafe {
                                    KillTimer(hwnd, TIMER_FALLBACK);
                                    KillTimer(hwnd, TIMER_PASTE_CLEAR);
                                }
                            }
                        }
                    }
                });
                0
            }
            WM_TIMER => {
                STATE.with(|cell| {
                    if let Some(ref mut st) = *cell.borrow_mut() {
                        if wparam == TIMER_FALLBACK {
                            st.clear_if_owner();
                        } else if wparam == TIMER_PASTE_CLEAR {
                            if !st.clear_if_owner()
                                && st.has_secret
                                && st.is_owner()
                                && st.paste_retries < PASTE_CLEAR_MAX_RETRIES
                            {
                                st.paste_retries += 1;
                                unsafe {
                                    SetTimer(hwnd, TIMER_PASTE_CLEAR, PASTE_CLEAR_RETRY_MS, None);
                                }
                            }
                        }
                    }
                });
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn spawn_clipboard_thread(rx: Receiver<ClipCommand>) {
        thread::spawn(move || unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let class_name: Vec<u16> = "CipherBookSecureClipboard\0".encode_utf16().collect();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(clip_wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name.as_ptr(),
                ..std::mem::zeroed()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            let exclusion_ids: Vec<u32> = WIN_CLIP_EXCLUSION_FORMATS
                .iter()
                .map(|name| {
                    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                    RegisterClipboardFormatW(wide.as_ptr())
                })
                .collect();

            STATE.with(|cell| {
                *cell.borrow_mut() = Some(BridgeState {
                    hwnd,
                    pending_utf16: Vec::new(),
                    has_secret: false,
                    emptying_self: false,
                    paste_retries: 0,
                    exclusion_ids,
                });
            });

            let mut msg: MSG = std::mem::zeroed();
            let mut running = true;
            while running {
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                while let Ok(cmd) = rx.try_recv() {
                    match cmd {
                        ClipCommand::CopySecret { text, timeout_secs } => {
                            STATE.with(|cell| {
                                if let Some(ref mut st) = *cell.borrow_mut() {
                                    st.set_delayed_secret(&text, timeout_secs);
                                }
                            });
                        }
                        ClipCommand::CopyPlain { text } => {
                            STATE.with(|cell| {
                                if let Some(ref mut st) = *cell.borrow_mut() {
                                    st.set_plain(&text);
                                }
                            });
                        }
                        ClipCommand::ClearIfOwned => {
                            STATE.with(|cell| {
                                if let Some(ref mut st) = *cell.borrow_mut() {
                                    st.clear_if_owner();
                                }
                            });
                        }
                        ClipCommand::Shutdown => {
                            STATE.with(|cell| {
                                if let Some(ref mut st) = *cell.borrow_mut() {
                                    st.clear_if_owner();
                                }
                            });
                            PostQuitMessage(0);
                            running = false;
                            break;
                        }
                    }
                }
                if running {
                    thread::sleep(std::time::Duration::from_millis(8));
                }
            }
            STATE.with(|cell| {
                *cell.borrow_mut() = None;
            });
        });
    }
}
