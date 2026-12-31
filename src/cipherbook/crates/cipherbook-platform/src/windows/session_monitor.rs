//! 监听 Windows 系统锁屏（Win+L）与休眠/睡眠（PBT_APMSUSPEND），瞬间触发自动保存并锁定保险库。

use std::sync::Arc;

pub type LockEventCallback = Arc<dyn Fn() + Send + Sync + 'static>;

#[cfg(windows)]
mod win_impl {
    use super::LockEventCallback;
    use std::ffi::c_void;
    use std::sync::Mutex;
    use std::thread::{self, JoinHandle};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        PostMessageW, RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, WM_CLOSE,
        WM_POWERBROADCAST, WM_QUIT, WM_WTSSESSION_CHANGE, WNDCLASSW,
    };

    const WTS_SESSION_LOCK: usize = 0x7;
    const PBT_APMSUSPEND: usize = 0x4;

    static CALLBACK: Mutex<Option<LockEventCallback>> = Mutex::new(None);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let should_lock = (msg == WM_WTSSESSION_CHANGE && wparam == WTS_SESSION_LOCK)
            || (msg == WM_POWERBROADCAST && wparam == PBT_APMSUSPEND);
        if should_lock {
            if let Ok(guard) = CALLBACK.lock() {
                if let Some(ref cb) = *guard {
                    cb();
                }
            }
            return 0;
        }
        if msg == WM_CLOSE {
            unsafe {
                let _ = WTSUnRegisterSessionNotification(hwnd);
                DestroyWindow(hwnd);
            }
            return 0;
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub struct SessionMonitor {
        hwnd: isize,
        thread: Option<JoinHandle<()>>,
    }

    impl SessionMonitor {
        pub fn start(on_lock: LockEventCallback) -> Self {
            if let Ok(mut guard) = CALLBACK.lock() {
                *guard = Some(on_lock);
            }
            let (tx, rx) = std::sync::mpsc::channel::<isize>();
            let handle = thread::spawn(move || unsafe {
                let hinst = GetModuleHandleW(std::ptr::null());
                let class_name: Vec<u16> = "CipherBookSessionMonitor\0".encode_utf16().collect();
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wnd_proc),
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
                if !hwnd.is_null() {
                    let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                }
                let _ = tx.send(hwnd as isize);
                if hwnd.is_null() {
                    return;
                }
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    if msg.message == WM_QUIT {
                        break;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
            let hwnd = rx.recv().unwrap_or(0);
            Self {
                hwnd,
                thread: Some(handle),
            }
        }
    }

    impl Drop for SessionMonitor {
        fn drop(&mut self) {
            if self.hwnd != 0 {
                unsafe {
                    PostMessageW(self.hwnd as *mut c_void, WM_CLOSE, 0, 0);
                }
            }
            if let Ok(mut guard) = CALLBACK.lock() {
                *guard = None;
            }
            let _ = self.thread.take();
        }
    }
}

#[cfg(windows)]
pub use win_impl::SessionMonitor;

#[cfg(not(windows))]
pub struct SessionMonitor;

#[cfg(not(windows))]
impl SessionMonitor {
    pub fn start(_on_lock: LockEventCallback) -> Self {
        Self
    }
}
