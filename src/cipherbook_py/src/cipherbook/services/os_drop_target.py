"""Windows OS Explorer / Desktop drop-target resolution via pure ctypes Win32 + COM + UIA.

Used when dragging an encrypted attachment out of Cipher Book to save directly into a real
filesystem directory (Desktop or File Explorer view), while strictly rejecting Recycle Bin,
existing files, virtual shell folders, and unrelated applications.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote


@dataclass(frozen=True, slots=True)
class DropTargetResult:
    """Resolved OS drop destination under the current mouse cursor."""

    kind: str  # "internal" | "directory" | "forbidden"
    path: Path | None = None
    reason: str = ""


def file_url_to_path(url: str) -> Path | None:
    """Convert an Explorer LocationURL (file:///... or file://server/...) to a local directory Path."""
    raw = (url or "").strip()
    if not raw or not raw.lower().startswith("file://"):
        return None
    rest = raw[7:]
    if rest.startswith("/"):
        # Local drive URL: file:///C:/Users/... -> C:/Users/...
        decoded = unquote(rest.lstrip("/"))
        decoded = decoded.replace("/", "\\")
        p = Path(decoded)
        return p if p.drive else None
    # UNC network URL: file://server/share/... -> \\server\share\...
    decoded = unquote(rest).replace("/", "\\")
    return Path("\\\\" + decoded) if decoded else None


def classify_shell_item_target(base_dir: Path, item_name: str | None) -> DropTargetResult:
    """Classify whether a hovered shell view item under base_dir is a valid real subdirectory."""
    if not base_dir.is_dir():
        return DropTargetResult("forbidden", reason="invalid_base_dir")
    if item_name is None:
        return DropTargetResult("directory", path=base_dir)
    name = item_name.strip()
    if not name or name in {".", ".."} or any(sep in name for sep in ("/", "\\", ":")):
        return DropTargetResult("forbidden", reason="invalid_item_name")

    candidate = base_dir / name
    if candidate.is_dir():
        return DropTargetResult("directory", path=candidate)
    return DropTargetResult("forbidden", reason="not_a_directory")


def get_desktop_dir() -> Path:
    """Return the user's Windows Desktop folder path cleanly."""
    if sys.platform == "win32":
        try:
            ole32 = ctypes.oledll.ole32
            shell32 = ctypes.windll.shell32
            guid = ctypes.create_string_buffer(16)
            ole32.IIDFromString("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", guid)
            p_path = ctypes.c_wchar_p()
            hr = shell32.SHGetKnownFolderPath(guid, 0, None, ctypes.byref(p_path))
            val = p_path.value if hr == 0 else None
            if p_path.value:
                ole32.CoTaskMemFree(p_path)
            if val:
                p = Path(val)
                if p.is_dir():
                    return p
        except Exception:
            pass
    return Path.home() / "Desktop"


class _VARIANT(ctypes.Structure):
    _fields_ = [
        ("vt", wt.WORD),
        ("r1", wt.WORD),
        ("r2", wt.WORD),
        ("r3", wt.WORD),
        ("val", ctypes.c_longlong),
        ("pad", ctypes.c_longlong),
    ]


# UIA constants (ControlTypes and PropertyIds)
_UIA_PROPERTY_CONTROL_TYPE = 30003
_UIA_PROPERTY_NAME = 30005
_UIA_LIST_ITEM = 50007
_UIA_LIST = 50008
_UIA_GROUP = 50026
_UIA_DATA_GRID = 50028
_UIA_DATA_ITEM = 50029
_UIA_WINDOW = 50032
_UIA_PANE = 50033


class WindowsDropTargetResolver:
    """Pure-ctypes Win32 + COM resolver determining safe folder targets under cursor."""

    def __init__(self, own_pid: int | None = None) -> None:
        self._own_pid = own_pid if own_pid is not None else os.getpid()
        self._shell_cache_ts: float = 0.0
        self._shell_cache_map: dict[int, Path] = {}
        self._uia_ptr: ctypes.c_void_p | None = None
        self._walker_ptr: ctypes.c_void_p | None = None
        if sys.platform == "win32":
            self._ole32 = ctypes.oledll.ole32
            self._oleaut32 = ctypes.windll.oleaut32
            self._user32 = ctypes.windll.user32
            self._guids_ready = False
        else:
            self._guids_ready = False

    def _ensure_com(self) -> None:
        if self._guids_ready or sys.platform != "win32":
            return
        try:
            self._ole32.CoInitialize(None)
        except Exception:
            pass
        self._clsid_shell_windows = self._guid("{9BA05972-F6A8-11CF-A442-00A0C90A8F39}", is_clsid=True)
        self._iid_shell_windows = self._guid("{85CB6900-4D95-11CF-960C-0080C7F4EE85}")
        self._iid_web_browser_app = self._guid("{0002DF05-0000-0000-C000-000000000046}")
        self._iid_service_provider = self._guid("{6D5140C1-7436-11CE-8034-00AA006009FA}")
        self._sid_top_level_browser = self._guid("{4C96BE40-915C-11CF-99D3-00AA004AE837}")
        self._iid_shell_browser = self._guid("{000214E2-0000-0000-C000-000000000046}")
        self._clsid_uia = self._guid("{ff48dba4-60ef-4201-aa87-54103eef594e}", is_clsid=True)
        self._iid_uia = self._guid("{30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}")
        self._guids_ready = True

    def _guid(self, text: str, *, is_clsid: bool = False):
        buf = ctypes.create_string_buffer(16)
        (self._ole32.CLSIDFromString if is_clsid else self._ole32.IIDFromString)(text, buf)
        return buf

    @staticmethod
    def _vtbl(ptr: ctypes.c_void_p, idx: int, restype, *argtypes):
        table = ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
        return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(table[idx])

    @classmethod
    def _release(cls, ptr: ctypes.c_void_p | None) -> None:
        if ptr and ptr.value:
            cls._vtbl(ptr, 2, ctypes.c_ulong)(ptr)

    def _get_class_name(self, hwnd: int) -> str:
        buf = ctypes.create_unicode_buffer(256)
        self._user32.GetClassNameW(wt.HWND(hwnd), buf, 256)
        return buf.value

    def _enumerate_explorer_windows(self, *, fresh: bool) -> dict[int, Path]:
        now = time.monotonic()
        if not fresh and (now - self._shell_cache_ts) < 0.25 and self._shell_cache_map:
            return self._shell_cache_map

        self._ensure_com()
        mapping: dict[int, Path] = {}
        sw = ctypes.c_void_p()
        hr = self._ole32.CoCreateInstance(
            self._clsid_shell_windows,
            None,
            4,  # CLSCTX_LOCAL_SERVER
            self._iid_shell_windows,
            ctypes.byref(sw),
        )
        if hr != 0 or not sw.value:
            self._shell_cache_ts = now
            self._shell_cache_map = mapping
            return mapping

        try:
            count = wt.LONG()
            if self._vtbl(sw, 7, ctypes.c_long, ctypes.POINTER(wt.LONG))(sw, ctypes.byref(count)) != 0:
                return mapping
            for i in range(count.value):
                idx_var = _VARIANT(vt=3, val=i)
                disp = ctypes.c_void_p()
                hr_item = self._vtbl(
                    sw, 8, ctypes.c_long, _VARIANT, ctypes.POINTER(ctypes.c_void_p)
                )(sw, idx_var, ctypes.byref(disp))
                if hr_item != 0 or not disp.value:
                    continue
                try:
                    wba = ctypes.c_void_p()
                    if (
                        self._vtbl(
                            disp, 0, ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
                        )(disp, self._iid_web_browser_app, ctypes.byref(wba))
                        != 0
                        or not wba.value
                    ):
                        continue
                    try:
                        bstr_url = ctypes.c_void_p()
                        hr_u = self._vtbl(
                            wba, 30, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p)
                        )(wba, ctypes.byref(bstr_url))
                        url_str = (
                            ctypes.wstring_at(bstr_url.value) if (hr_u == 0 and bstr_url.value) else ""
                        )
                        if bstr_url.value:
                            self._oleaut32.SysFreeString(bstr_url)

                        dir_path = file_url_to_path(url_str)
                        if dir_path is None or not dir_path.is_dir():
                            continue

                        hwnd_val = ctypes.c_longlong()
                        if (
                            self._vtbl(wba, 37, ctypes.c_long, ctypes.POINTER(ctypes.c_longlong))(
                                wba, ctypes.byref(hwnd_val)
                            )
                            == 0
                            and hwnd_val.value
                        ):
                            mapping.setdefault(int(hwnd_val.value), dir_path)

                        # Map active ShellTabWindowClass HWND as well (Windows 11 multi-tab Explorer)
                        sp = ctypes.c_void_p()
                        if (
                            self._vtbl(
                                wba,
                                0,
                                ctypes.c_long,
                                ctypes.c_void_p,
                                ctypes.POINTER(ctypes.c_void_p),
                            )(wba, self._iid_service_provider, ctypes.byref(sp))
                            == 0
                            and sp.value
                        ):
                            try:
                                sb = ctypes.c_void_p()
                                if (
                                    self._vtbl(
                                        sp,
                                        3,
                                        ctypes.c_long,
                                        ctypes.c_void_p,
                                        ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_void_p),
                                    )(sp, self._sid_top_level_browser, self._iid_shell_browser, ctypes.byref(sb))
                                    == 0
                                    and sb.value
                                ):
                                    try:
                                        tab_hwnd = wt.HWND()
                                        if (
                                            self._vtbl(
                                                sb, 3, ctypes.c_long, ctypes.POINTER(wt.HWND)
                                            )(sb, ctypes.byref(tab_hwnd))
                                            == 0
                                            and tab_hwnd.value
                                        ):
                                            mapping[int(tab_hwnd.value)] = dir_path
                                    finally:
                                        self._release(sb)
                            finally:
                                self._release(sp)
                    finally:
                        self._release(wba)
                finally:
                    self._release(disp)
        finally:
            self._release(sw)

        self._shell_cache_ts = now
        self._shell_cache_map = mapping
        return mapping

    def _get_uia(self) -> tuple[ctypes.c_void_p | None, ctypes.c_void_p | None]:
        self._ensure_com()
        if self._uia_ptr is None:
            uia = ctypes.c_void_p()
            hr = self._ole32.CoCreateInstance(
                self._clsid_uia,
                None,
                1,  # CLSCTX_INPROC_SERVER
                self._iid_uia,
                ctypes.byref(uia),
            )
            if hr == 0 and uia.value:
                self._uia_ptr = uia
            else:
                return None, None
        if self._walker_ptr is None and self._uia_ptr is not None:
            walker = ctypes.c_void_p()
            if (
                self._vtbl(self._uia_ptr, 14, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p))(
                    self._uia_ptr, ctypes.byref(walker)
                )
                == 0
                and walker.value
            ):
                self._walker_ptr = walker
        return self._uia_ptr, self._walker_ptr

    def _uia_prop_int(self, elem: ctypes.c_void_p, prop_id: int) -> int | None:
        v = _VARIANT()
        if (
            self._vtbl(elem, 10, ctypes.c_long, ctypes.c_int, ctypes.POINTER(_VARIANT))(
                elem, prop_id, ctypes.byref(v)
            )
            != 0
        ):
            return None
        val = int(v.val & 0xFFFFFFFF) if v.vt == 3 else None
        self._oleaut32.VariantClear(ctypes.byref(v))
        return val

    def _uia_prop_str(self, elem: ctypes.c_void_p, prop_id: int) -> str:
        v = _VARIANT()
        if (
            self._vtbl(elem, 10, ctypes.c_long, ctypes.c_int, ctypes.POINTER(_VARIANT))(
                elem, prop_id, ctypes.byref(v)
            )
            != 0
        ):
            return ""
        text = ctypes.wstring_at(v.val) if (v.vt == 8 and v.val) else ""
        self._oleaut32.VariantClear(ctypes.byref(v))
        return text

    def _inspect_shell_view_target(self, pt: wt.POINT, base_dir: Path) -> DropTargetResult:
        """Inspect hovered UIA element inside Desktop or Explorer folder view."""
        uia, walker = self._get_uia()
        if uia is None:
            return DropTargetResult("forbidden", reason="uia_unavailable")

        el = ctypes.c_void_p()
        if (
            self._vtbl(uia, 7, ctypes.c_long, wt.POINT, ctypes.POINTER(ctypes.c_void_p))(
                uia, pt, ctypes.byref(el)
            )
            != 0
            or not el.value
        ):
            return DropTargetResult("forbidden", reason="uia_hit_failed")

        cur: ctypes.c_void_p | None = el
        try:
            for _ in range(4):
                if cur is None or not cur.value:
                    break
                ctype = self._uia_prop_int(cur, _UIA_PROPERTY_CONTROL_TYPE)
                if ctype in (_UIA_LIST_ITEM, _UIA_DATA_ITEM):
                    item_name = self._uia_prop_str(cur, _UIA_PROPERTY_NAME)
                    return classify_shell_item_target(base_dir, item_name)
                if ctype in (_UIA_LIST, _UIA_DATA_GRID, _UIA_WINDOW):
                    return classify_shell_item_target(base_dir, None)
                if walker is None:
                    break
                nxt = ctypes.c_void_p()
                hr_p = self._vtbl(
                    walker, 3, ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
                )(walker, cur, ctypes.byref(nxt))
                if cur is not el:
                    self._release(cur)
                cur = nxt if (hr_p == 0 and nxt.value) else None
                if cur is None and ctype in (_UIA_PANE, _UIA_GROUP):
                    return classify_shell_item_target(base_dir, None)
            # If element was a Pane/Group inside the shell view list without hitting a ListItem, allow base_dir
            root_ctype = self._uia_prop_int(el, _UIA_PROPERTY_CONTROL_TYPE)
            if root_ctype in (_UIA_PANE, _UIA_GROUP):
                return classify_shell_item_target(base_dir, None)
            return DropTargetResult("forbidden", reason="unrecognized_shell_element")
        finally:
            if cur is not None and cur is not el:
                self._release(cur)
            self._release(el)

    def resolve_at_cursor(self, *, fresh: bool = False) -> DropTargetResult:
        """Resolve whether the physical cursor currently sits over Cipher Book, a valid folder, or forbidden target."""
        if sys.platform != "win32":
            return DropTargetResult("forbidden", reason="unsupported_os")

        pt = wt.POINT()
        if not self._user32.GetCursorPos(ctypes.byref(pt)):
            return DropTargetResult("forbidden", reason="cursor_pos_failed")

        hwnd = self._user32.WindowFromPoint(pt)
        if not hwnd:
            return DropTargetResult("forbidden", reason="no_window")

        pid = wt.DWORD()
        self._user32.GetWindowThreadProcessId(wt.HWND(hwnd), ctypes.byref(pid))
        if int(pid.value) == self._own_pid:
            return DropTargetResult("internal")

        top_hwnd = self._user32.GetAncestor(wt.HWND(hwnd), 2)  # GA_ROOT = 2
        if not top_hwnd:
            top_hwnd = hwnd
        top_class = self._get_class_name(int(top_hwnd))

        # Walk parent chain up to top_hwnd to verify cursor sits strictly in a folder view
        in_shell_view = False
        tab_hwnd = 0
        walk = int(hwnd)
        for _ in range(16):
            if not walk:
                break
            cls_name = self._get_class_name(walk)
            if cls_name == "SHELLDLL_DefView":
                in_shell_view = True
            elif cls_name == "ShellTabWindowClass" and not tab_hwnd:
                tab_hwnd = walk
            if walk == int(top_hwnd):
                break
            walk = int(self._user32.GetParent(wt.HWND(walk)))

        # 1. Windows Desktop icons / background
        if top_class in ("Progman", "WorkerW") and in_shell_view:
            return self._inspect_shell_view_target(pt, get_desktop_dir())

        # 2. Windows File Explorer folder pane (DirectUIHWND / SysListView32 inside SHELLDLL_DefView)
        if top_class in ("CabinetWClass", "ExploreWClass") and in_shell_view:
            win_map = self._enumerate_explorer_windows(fresh=fresh)
            base_dir = win_map.get(tab_hwnd) or win_map.get(int(top_hwnd))
            if base_dir is None or not base_dir.is_dir():
                return DropTargetResult("forbidden", reason="virtual_or_non_fs_explorer_folder")
            return self._inspect_shell_view_target(pt, base_dir)

        return DropTargetResult("forbidden", reason=f"unsupported_window:{top_class}")
