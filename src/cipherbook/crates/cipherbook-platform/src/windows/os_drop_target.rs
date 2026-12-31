//! Windows 桌面 / 资源管理器拖拽导出目标判定（Win32 + COM + UIA）。
//! 将附件或文件夹拖出窗口时，精确识别鼠标下的真实文件系统目录，
//! 严格拦截回收站、已有文件、虚拟壳文件夹以及无关应用窗口。

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropTargetKind {
    Internal,
    Directory,
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropTargetResult {
    pub kind: DropTargetKind,
    pub path: Option<PathBuf>,
    pub reason: String,
    pub screen_x: i32,
    pub screen_y: i32,
}

impl DropTargetResult {
    pub fn internal(x: i32, y: i32) -> Self {
        Self {
            kind: DropTargetKind::Internal,
            path: None,
            reason: String::new(),
            screen_x: x,
            screen_y: y,
        }
    }

    pub fn directory(path: PathBuf, x: i32, y: i32) -> Self {
        Self {
            kind: DropTargetKind::Directory,
            path: Some(path),
            reason: String::new(),
            screen_x: x,
            screen_y: y,
        }
    }

    pub fn forbidden(reason: impl Into<String>, x: i32, y: i32) -> Self {
        Self {
            kind: DropTargetKind::Forbidden,
            path: None,
            reason: reason.into(),
            screen_x: x,
            screen_y: y,
        }
    }
}

/// 轻量 UTF-8 百分号解码（避免额外依赖）。
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 将资源管理器的 `LocationURL`（`file:///...` 或 `file://server/...`）转为本地/UNC 路径。
pub fn file_url_to_path(url: &str) -> Option<PathBuf> {
    let raw = url.trim();
    if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("file://") {
        return None;
    }
    let rest = &raw[7..];
    if let Some(after_slash) = rest.strip_prefix('/') {
        let trimmed = after_slash.trim_start_matches('/');
        let decoded = percent_decode(trimmed).replace('/', "\\");
        let bytes = decoded.as_bytes();
        // 本地盘符必须形如 C:\... 或 C:
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some(PathBuf::from(decoded));
        }
        return None;
    }
    let decoded = percent_decode(rest).replace('/', "\\");
    if decoded.is_empty() {
        None
    } else {
        Some(PathBuf::from(format!(r"\\{decoded}")))
    }
}

/// 判定某目录视图下悬停的条目是否为允许导出的真实子目录。
pub fn classify_shell_item_target(
    base_dir: &Path,
    item_name: Option<&str>,
    x: i32,
    y: i32,
) -> DropTargetResult {
    if !base_dir.is_dir() {
        return DropTargetResult::forbidden("invalid_base_dir", x, y);
    }
    let Some(raw_name) = item_name else {
        return DropTargetResult::directory(base_dir.to_path_buf(), x, y);
    };
    let name = raw_name.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
    {
        return DropTargetResult::forbidden("invalid_item_name", x, y);
    }
    let candidate = base_dir.join(name);
    if candidate.is_dir() {
        DropTargetResult::directory(candidate, x, y)
    } else {
        DropTargetResult::forbidden("not_a_directory", x, y)
    }
}

#[cfg(windows)]
mod win_impl {
    use super::{classify_shell_item_target, file_url_to_path, DropTargetResult};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HWND, POINT};
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitialize, CoTaskMemFree, CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER,
    };
    use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetAncestor, GetClassNameW, GetCursorPos, GetParent, GetWindowThreadProcessId,
        WindowFromPoint, GA_ROOT,
    };

    #[repr(C)]
    struct Variant {
        vt: u16,
        r1: u16,
        r2: u16,
        r3: u16,
        val: i64,
        pad: i64,
    }

    impl Default for Variant {
        fn default() -> Self {
            Self {
                vt: 0,
                r1: 0,
                r2: 0,
                r3: 0,
                val: 0,
                pad: 0,
            }
        }
    }

    #[link(name = "oleaut32")]
    unsafe extern "system" {
        fn SysFreeString(bstr: *mut u16);
        fn VariantClear(pvarg: *mut Variant) -> i32;
    }

    const UIA_PROPERTY_CONTROL_TYPE: i32 = 30003;
    const UIA_PROPERTY_NAME: i32 = 30005;
    const UIA_LIST_ITEM: i32 = 50007;
    const UIA_LIST: i32 = 50008;
    const UIA_GROUP: i32 = 50026;
    const UIA_DATA_GRID: i32 = 50028;
    const UIA_DATA_ITEM: i32 = 50029;
    const UIA_WINDOW: i32 = 50032;
    const UIA_PANE: i32 = 50033;

    const CLSID_SHELL_WINDOWS: GUID = GUID::from_u128(0x9BA05972_F6A8_11CF_A442_00A0C90A8F39);
    const IID_SHELL_WINDOWS: GUID = GUID::from_u128(0x85CB6900_4D95_11CF_960C_0080C7F4EE85);
    const IID_WEB_BROWSER_APP: GUID = GUID::from_u128(0x0002DF05_0000_0000_C000_000000000046);
    const IID_SERVICE_PROVIDER: GUID = GUID::from_u128(0x6D5140C1_7436_11CE_8034_00AA006009FA);
    const SID_TOP_LEVEL_BROWSER: GUID = GUID::from_u128(0x4C96BE40_915C_11CF_99D3_00AA004AE837);
    const IID_SHELL_BROWSER: GUID = GUID::from_u128(0x000214E2_0000_0000_C000_000000000046);
    const CLSID_UIA: GUID = GUID::from_u128(0xFF48DBA4_60EF_4201_AA87_54103EEF594E);
    const IID_UIA: GUID = GUID::from_u128(0x30CBE57D_D9D0_452A_AB13_7AC5AC4825EE);

    #[inline]
    unsafe fn vtbl_entry(ptr: *mut c_void, idx: usize) -> *const c_void {
        unsafe {
            let vtbl = *(ptr as *const *const *const c_void);
            *vtbl.add(idx)
        }
    }

    #[inline]
    unsafe fn com_release(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe {
                let f: extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(vtbl_entry(ptr, 2));
                f(ptr);
            }
        }
    }

    unsafe fn bstr_to_string(bstr: *mut u16) -> String {
        if bstr.is_null() {
            return String::new();
        }
        unsafe {
            // BSTR 前 4 字节存储字节长度
            let byte_len = *(bstr.cast::<u8>().sub(4).cast::<u32>()) as usize;
            let slice = std::slice::from_raw_parts(bstr, byte_len / 2);
            String::from_utf16_lossy(slice)
        }
    }

    fn get_desktop_dir() -> PathBuf {
        unsafe {
            let mut p_path: *mut u16 = std::ptr::null_mut();
            let hr = SHGetKnownFolderPath(&FOLDERID_Desktop, 0, std::ptr::null_mut(), &mut p_path);
            if hr == 0 && !p_path.is_null() {
                let mut len = 0usize;
                while *p_path.add(len) != 0 {
                    len += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(p_path, len));
                CoTaskMemFree(p_path as *const c_void);
                let pb = PathBuf::from(s);
                if pb.is_dir() {
                    return pb;
                }
            }
        }
        std::env::var_os("USERPROFILE")
            .map(|p| PathBuf::from(p).join("Desktop"))
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn get_class_name(hwnd: HWND) -> String {
        let mut buf = [0u16; 256];
        let n = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if n > 0 {
            String::from_utf16_lossy(&buf[..n as usize])
        } else {
            String::new()
        }
    }

    pub struct WindowsDropTargetResolver {
        own_pid: u32,
        com_ready: bool,
        shell_cache_ts: Option<Instant>,
        shell_cache: HashMap<isize, PathBuf>,
        uia_ptr: *mut c_void,
        walker_ptr: *mut c_void,
    }

    impl Default for WindowsDropTargetResolver {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for WindowsDropTargetResolver {
        fn drop(&mut self) {
            unsafe {
                if !self.walker_ptr.is_null() {
                    com_release(self.walker_ptr);
                    self.walker_ptr = std::ptr::null_mut();
                }
                if !self.uia_ptr.is_null() {
                    com_release(self.uia_ptr);
                    self.uia_ptr = std::ptr::null_mut();
                }
            }
        }
    }

    impl WindowsDropTargetResolver {
        pub fn new() -> Self {
            Self {
                own_pid: std::process::id(),
                com_ready: false,
                shell_cache_ts: None,
                shell_cache: HashMap::new(),
                uia_ptr: std::ptr::null_mut(),
                walker_ptr: std::ptr::null_mut(),
            }
        }

        fn ensure_com(&mut self) {
            if !self.com_ready {
                unsafe {
                    let _ = CoInitialize(std::ptr::null());
                }
                self.com_ready = true;
            }
        }

        fn enumerate_explorer_windows(&mut self, fresh: bool) -> &HashMap<isize, PathBuf> {
            let now = Instant::now();
            if !fresh {
                if let Some(ts) = self.shell_cache_ts {
                    if now.duration_since(ts) < Duration::from_millis(250) && !self.shell_cache.is_empty() {
                        return &self.shell_cache;
                    }
                }
            }

            self.ensure_com();
            let mut map = HashMap::new();
            unsafe {
                let mut sw: *mut c_void = std::ptr::null_mut();
                let hr = CoCreateInstance(
                    &CLSID_SHELL_WINDOWS,
                    std::ptr::null_mut(),
                    CLSCTX_LOCAL_SERVER,
                    &IID_SHELL_WINDOWS,
                    &mut sw,
                );
                if hr == 0 && !sw.is_null() {
                    let get_count: extern "system" fn(*mut c_void, *mut i32) -> i32 =
                        std::mem::transmute(vtbl_entry(sw, 7));
                    let get_item: extern "system" fn(*mut c_void, Variant, *mut *mut c_void) -> i32 =
                        std::mem::transmute(vtbl_entry(sw, 8));
                    let mut count: i32 = 0;
                    if get_count(sw, &mut count) == 0 {
                        for i in 0..count {
                            let var = Variant {
                                vt: 3, // VT_I4
                                val: i as i64,
                                ..Default::default()
                            };
                            let mut disp: *mut c_void = std::ptr::null_mut();
                            if get_item(sw, var, &mut disp) != 0 || disp.is_null() {
                                continue;
                            }
                            let qi: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
                                std::mem::transmute(vtbl_entry(disp, 0));
                            let mut wba: *mut c_void = std::ptr::null_mut();
                            if qi(disp, &IID_WEB_BROWSER_APP, &mut wba) == 0 && !wba.is_null() {
                                let get_url: extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                                    std::mem::transmute(vtbl_entry(wba, 30));
                                let mut bstr_url: *mut u16 = std::ptr::null_mut();
                                let url = if get_url(wba, &mut bstr_url) == 0 && !bstr_url.is_null() {
                                    let s = bstr_to_string(bstr_url);
                                    SysFreeString(bstr_url);
                                    s
                                } else {
                                    String::new()
                                };
                                if let Some(dir) = file_url_to_path(&url).filter(|p| p.is_dir()) {
                                    let get_hwnd: extern "system" fn(*mut c_void, *mut i64) -> i32 =
                                        std::mem::transmute(vtbl_entry(wba, 37));
                                    let mut hw: i64 = 0;
                                    if get_hwnd(wba, &mut hw) == 0 && hw != 0 {
                                        map.entry(hw as isize).or_insert_with(|| dir.clone());
                                    }
                                    // 兼容 Windows 11 多标签资源管理器的 ShellTabWindowClass 句柄
                                    let qi_wba: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
                                        std::mem::transmute(vtbl_entry(wba, 0));
                                    let mut sp: *mut c_void = std::ptr::null_mut();
                                    if qi_wba(wba, &IID_SERVICE_PROVIDER, &mut sp) == 0 && !sp.is_null() {
                                        let qs: extern "system" fn(*mut c_void, *const GUID, *const GUID, *mut *mut c_void) -> i32 =
                                            std::mem::transmute(vtbl_entry(sp, 3));
                                        let mut sb: *mut c_void = std::ptr::null_mut();
                                        if qs(sp, &SID_TOP_LEVEL_BROWSER, &IID_SHELL_BROWSER, &mut sb) == 0 && !sb.is_null() {
                                            let get_win: extern "system" fn(*mut c_void, *mut HWND) -> i32 =
                                                std::mem::transmute(vtbl_entry(sb, 3));
                                            let mut tab_hwnd: HWND = std::ptr::null_mut();
                                            if get_win(sb, &mut tab_hwnd) == 0 && !tab_hwnd.is_null() {
                                                map.insert(tab_hwnd as isize, dir);
                                            }
                                            com_release(sb);
                                        }
                                        com_release(sp);
                                    }
                                }
                                com_release(wba);
                            }
                            com_release(disp);
                        }
                    }
                    com_release(sw);
                }
            }
            self.shell_cache_ts = Some(now);
            self.shell_cache = map;
            &self.shell_cache
        }

        fn ensure_uia(&mut self) -> (*mut c_void, *mut c_void) {
            self.ensure_com();
            unsafe {
                if self.uia_ptr.is_null() {
                    let mut uia: *mut c_void = std::ptr::null_mut();
                    let hr = CoCreateInstance(
                        &CLSID_UIA,
                        std::ptr::null_mut(),
                        CLSCTX_INPROC_SERVER,
                        &IID_UIA,
                        &mut uia,
                    );
                    if hr == 0 && !uia.is_null() {
                        self.uia_ptr = uia;
                    }
                }
                if self.walker_ptr.is_null() && !self.uia_ptr.is_null() {
                    let get_walker: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                        std::mem::transmute(vtbl_entry(self.uia_ptr, 14));
                    let mut walker: *mut c_void = std::ptr::null_mut();
                    if get_walker(self.uia_ptr, &mut walker) == 0 && !walker.is_null() {
                        self.walker_ptr = walker;
                    }
                }
            }
            (self.uia_ptr, self.walker_ptr)
        }

        unsafe fn uia_prop_int(elem: *mut c_void, prop_id: i32) -> Option<i32> {
            unsafe {
                let get_prop: extern "system" fn(*mut c_void, i32, *mut Variant) -> i32 =
                    std::mem::transmute(vtbl_entry(elem, 10));
                let mut v = Variant::default();
                if get_prop(elem, prop_id, &mut v) != 0 {
                    return None;
                }
                let out = if v.vt == 3 {
                    Some((v.val & 0xFFFF_FFFF) as i32)
                } else {
                    None
                };
                VariantClear(&mut v);
                out
            }
        }

        unsafe fn uia_prop_str(elem: *mut c_void, prop_id: i32) -> String {
            unsafe {
                let get_prop: extern "system" fn(*mut c_void, i32, *mut Variant) -> i32 =
                    std::mem::transmute(vtbl_entry(elem, 10));
                let mut v = Variant::default();
                if get_prop(elem, prop_id, &mut v) != 0 {
                    return String::new();
                }
                let out = if v.vt == 8 && v.val != 0 {
                    bstr_to_string(v.val as *mut u16)
                } else {
                    String::new()
                };
                VariantClear(&mut v);
                out
            }
        }

        fn inspect_shell_view(&mut self, pt: POINT, base_dir: &PathBuf) -> DropTargetResult {
            let (uia, walker) = self.ensure_uia();
            if uia.is_null() {
                return DropTargetResult::forbidden("uia_unavailable", pt.x, pt.y);
            }
            unsafe {
                let from_pt: extern "system" fn(*mut c_void, POINT, *mut *mut c_void) -> i32 =
                    std::mem::transmute(vtbl_entry(uia, 7));
                let mut el: *mut c_void = std::ptr::null_mut();
                if from_pt(uia, pt, &mut el) != 0 || el.is_null() {
                    return DropTargetResult::forbidden("uia_hit_failed", pt.x, pt.y);
                }

                let mut cur = el;
                let mut res = None;
                for _ in 0..4 {
                    if cur.is_null() {
                        break;
                    }
                    let ctype = Self::uia_prop_int(cur, UIA_PROPERTY_CONTROL_TYPE);
                    if matches!(ctype, Some(UIA_LIST_ITEM) | Some(UIA_DATA_ITEM)) {
                        let name = Self::uia_prop_str(cur, UIA_PROPERTY_NAME);
                        res = Some(classify_shell_item_target(base_dir, Some(&name), pt.x, pt.y));
                        break;
                    }
                    if matches!(ctype, Some(UIA_LIST) | Some(UIA_DATA_GRID) | Some(UIA_WINDOW)) {
                        res = Some(classify_shell_item_target(base_dir, None, pt.x, pt.y));
                        break;
                    }
                    if walker.is_null() {
                        break;
                    }
                    let get_parent: extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
                        std::mem::transmute(vtbl_entry(walker, 3));
                    let mut nxt: *mut c_void = std::ptr::null_mut();
                    let hr = get_parent(walker, cur, &mut nxt);
                    if cur != el {
                        com_release(cur);
                    }
                    cur = if hr == 0 { nxt } else { std::ptr::null_mut() };
                    if cur.is_null() && matches!(ctype, Some(UIA_PANE) | Some(UIA_GROUP)) {
                        res = Some(classify_shell_item_target(base_dir, None, pt.x, pt.y));
                        break;
                    }
                }

                let final_res = if let Some(r) = res {
                    r
                } else {
                    let root_ctype = Self::uia_prop_int(el, UIA_PROPERTY_CONTROL_TYPE);
                    if matches!(root_ctype, Some(UIA_PANE) | Some(UIA_GROUP)) {
                        classify_shell_item_target(base_dir, None, pt.x, pt.y)
                    } else {
                        DropTargetResult::forbidden("unrecognized_shell_element", pt.x, pt.y)
                    }
                };
                if !cur.is_null() && cur != el {
                    com_release(cur);
                }
                com_release(el);
                final_res
            }
        }

        pub fn resolve_at_cursor(&mut self, fresh: bool) -> DropTargetResult {
            unsafe {
                let mut pt = POINT { x: 0, y: 0 };
                if GetCursorPos(&mut pt) == 0 {
                    return DropTargetResult::forbidden("cursor_pos_failed", 0, 0);
                }
                let hwnd = WindowFromPoint(pt);
                if hwnd.is_null() {
                    return DropTargetResult::forbidden("no_window", pt.x, pt.y);
                }
                let mut pid: u32 = 0;
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid == self.own_pid {
                    return DropTargetResult::internal(pt.x, pt.y);
                }
                let mut top = GetAncestor(hwnd, GA_ROOT);
                if top.is_null() {
                    top = hwnd;
                }
                let top_class = get_class_name(top);

                let mut in_shell_view = false;
                let mut tab_hwnd: isize = 0;
                let mut walk = hwnd;
                for _ in 0..16 {
                    if walk.is_null() {
                        break;
                    }
                    let cls = get_class_name(walk);
                    if cls == "SHELLDLL_DefView" {
                        in_shell_view = true;
                    } else if cls == "ShellTabWindowClass" && tab_hwnd == 0 {
                        tab_hwnd = walk as isize;
                    }
                    if walk == top {
                        break;
                    }
                    walk = GetParent(walk);
                }

                // 1. Windows 桌面视图
                if (top_class == "Progman" || top_class == "WorkerW") && in_shell_view {
                    let desk = get_desktop_dir();
                    return self.inspect_shell_view(pt, &desk);
                }

                // 2. Windows 资源管理器视图
                if (top_class == "CabinetWClass" || top_class == "ExploreWClass") && in_shell_view {
                    let map = self.enumerate_explorer_windows(fresh);
                    let base = map
                        .get(&tab_hwnd)
                        .or_else(|| map.get(&(top as isize)))
                        .cloned();
                    return match base {
                        Some(dir) if dir.is_dir() => self.inspect_shell_view(pt, &dir),
                        _ => DropTargetResult::forbidden("virtual_or_non_fs_explorer_folder", pt.x, pt.y),
                    };
                }

                DropTargetResult::forbidden(format!("unsupported_window:{top_class}"), pt.x, pt.y)
            }
        }
    }
}

#[cfg(windows)]
pub use win_impl::WindowsDropTargetResolver;

#[cfg(not(windows))]
#[derive(Default)]
pub struct WindowsDropTargetResolver;

#[cfg(not(windows))]
impl WindowsDropTargetResolver {
    pub fn new() -> Self {
        Self
    }
    pub fn resolve_at_cursor(&mut self, _fresh: bool) -> DropTargetResult {
        DropTargetResult::forbidden("unsupported_os", 0, 0)
    }
}
