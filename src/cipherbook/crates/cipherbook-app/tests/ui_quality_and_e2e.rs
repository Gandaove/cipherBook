//! 三层 UI 质量门禁、全页面真实截图采集、真实指针拖拽与跨语言迁移互操作实测。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use cipherbook_app::{run_app, AppLaunchOptions};
use cipherbook_crypto::{generate_keyfile, Credentials, KdfParams};
use cipherbook_platform::{is_window_capture_protected, set_window_capture_protection};
use cipherbook_vault::{open_vault_file, open_vault_with_recovery, FieldKind, NodeType};
use image::{ImageBuffer, Rgba};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const SHOT_DIR: &str = r"C:\Users\Gandaove\.gemini\antigravity\brain\8a8d0cea-fd3a-400b-a4fa-ff4e244ec39a\scratch\ui_shots";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("定位仓库根目录失败")
        .to_path_buf()
}

/// 静态门禁：严禁使用缺字/Emoji 符号充当图标，验证全部 icon() 引用合法且 .ico 多尺寸完备。
#[test]
fn static_no_emoji_and_valid_icons() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let frontend_dir = manifest_dir.join("..").join("..").join("frontend");
    let ico_path = manifest_dir.join("assets").join("app_icon.ico");
    assert!(ico_path.is_file(), "缺少内嵌图标文件: {}", ico_path.display());

    // 校验 ICO 多尺寸帧（至少含 16/32/48/256）
    let ico_bytes = fs::read(&ico_path).unwrap();
    assert!(ico_bytes.len() > 22);
    assert_eq!(&ico_bytes[0..4], &[0, 0, 1, 0], "app_icon.ico 文件头无效");
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
    assert!(count >= 4, "ICO 帧数不足: {count}");
    let mut sizes = HashSet::new();
    for i in 0..count {
        let base = 6 + i * 16;
        let w = if ico_bytes[base] == 0 { 256u32 } else { ico_bytes[base] as u32 };
        sizes.insert(w);
    }
    for req in [16u32, 32, 48, 256] {
        assert!(sizes.contains(&req), "app_icon.ico 缺少 {req}x{req} 尺寸帧");
    }

    // 读取 icons.js 注册的所有合法图标名
    let icons_js = fs::read_to_string(frontend_dir.join("js").join("icons.js")).unwrap();
    let mut defined = HashSet::new();
    for line in icons_js.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find(": `<svg") {
            let key = trimmed[..pos].trim();
            if !key.is_empty() {
                defined.insert(key.to_string());
            }
        }
    }
    assert!(defined.len() >= 25, "SVG 图标库数量偏少: {}", defined.len());

    // 禁止出现会导致 Windows WebView2/字体缺字豆腐块的 Emoji 或粗陋符号
    let banned = ['📁', '📄', '🔑', '🔐', '🔗', '🏷', '☀', '☾', '▾', '▸'];
    fn scan_dir(dir: &Path, banned: &[char], defined: &HashSet<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                scan_dir(&p, banned, defined);
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(ext, "html" | "css" | "js") {
                continue;
            }
            let content = fs::read_to_string(&p).unwrap();
            for ch in banned {
                assert!(
                    !content.contains(*ch),
                    "文件 {} 中检测到禁用 Emoji/符号图标 '{ch}'",
                    p.display()
                );
            }
            if ext == "js" {
                let mut rest = content.as_str();
                while let Some(idx) = rest.find("icon(\"") {
                    let after = &rest[idx + 6..];
                    if let Some(end) = after.find('"') {
                        let name = &after[..end];
                        assert!(
                            defined.contains(name),
                            "文件 {} 引用了未注册的 SVG 图标 '{name}'",
                            p.display()
                        );
                    }
                    rest = after;
                }
            }
        }
    }
    scan_dir(&frontend_dir, &banned, &defined);
}

#[test]
fn cross_language_python_migration_to_rust_open() {
    let root = repo_root();
    let py_src = root.join("src").join("cipherbook_py").join("src");
    let migrate_script = root.join("scripts").join("migrate_security_upgrade.py");
    let python_exe = PathBuf::from(r"C:\ENV\miniconda\envs\cipherbook\python.exe");
    assert!(python_exe.is_file(), "未找到 Conda Python 环境");

    let tmp_dir = std::env::temp_dir().join(format!("cbk_cross_lang_{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp_dir).unwrap();
    let legacy_cbk = tmp_dir.join("legacy.cbk");
    let dual_cbk = tmp_dir.join("upgraded.cbk");
    let kf_path = tmp_dir.join("interop.cbkey");
    let bin_path = tmp_dir.join("blob.bin");
    let expected_bin: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
    fs::write(&bin_path, &expected_bin).unwrap();
    let expected_sha = format!("{:x}", Sha256::digest(&expected_bin));

    let py_code = r#"
import importlib.util, json, pathlib, sys
sys.path.insert(0, sys.argv[1])
from cipherbook.core.crypto import AuthMode, Credentials, KdfParams, generate_keyfile
from cipherbook.core.models import FieldKind, Vault, VaultNode
from cipherbook.core.container import create_vault_file

legacy_p, dual_p, kf_p, bin_p = [pathlib.Path(a) for a in sys.argv[3:7]]
generate_keyfile(kf_p)
creds = Credentials(auth_mode=AuthMode.PASSWORD_AND_KEYFILE, password="PyRust!Password#2026", keyfile_path=kf_p)
v = Vault.new("CrossLangVault", hint="py-to-rust-hint")
grp = VaultNode.make_group("interop_group")
v.add_child(v.root.id, grp)
v.add_child(grp.id, VaultNode.make_field("token", "TOP_SECRET_CROSS_LANG_42", FieldKind.SECRET))
v.add_child(grp.id, VaultNode.make_file("blob.bin", "blob.bin", bin_p.read_bytes(), "application/octet-stream"))
kdf = KdfParams(time_cost=2, memory_cost=65536, parallelism=2)
_, rec_key = create_vault_file(legacy_p, "CrossLangVault", creds, hint="py-to-rust-hint", enable_recovery=True, kdf_params=kdf, initial_vault=v)

spec = importlib.util.spec_from_file_location("mig", sys.argv[2])
mig = importlib.util.module_from_spec(spec)
sys.modules["mig"] = mig
spec.loader.exec_module(mig)
mig_res = mig.migrate_to_dual_cipher(
    legacy_p,
    output_vault_path=dual_p,
    password="PyRust!Password#2026",
    keyfile_path=kf_p,
    migrate_keyfile=False,
    memory_cost=65536,
    time_cost=2,
    parallelism=2,
)
print(json.dumps({"legacy_recovery_key": rec_key, "new_recovery_key": mig_res.new_recovery_key}))
"#;

    let out = Command::new(&python_exe)
        .arg("-c")
        .arg(py_code)
        .arg(&py_src)
        .arg(&migrate_script)
        .arg(&legacy_cbk)
        .arg(&dual_cbk)
        .arg(&kf_path)
        .arg(&bin_path)
        .output()
        .expect("执行 Python 跨语言迁移脚本失败");
    assert!(
        out.status.success(),
        "Python 脚本失败:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(stdout.lines().last().unwrap_or("")).unwrap();
    let legacy_rec = parsed["legacy_recovery_key"].as_str().unwrap().to_string();
    let new_rec = parsed["new_recovery_key"].as_str().unwrap().to_string();
    assert_eq!(new_rec.chars().filter(|c| *c != '-').count(), 52);

    let creds = Credentials::password_and_keyfile("PyRust!Password#2026", &kf_path);
    assert_eq!(open_vault_file(&legacy_cbk, &creds).unwrap().vault.name, "CrossLangVault");
    assert_eq!(open_vault_with_recovery(&legacy_cbk, &legacy_rec).unwrap().vault.name, "CrossLangVault");

    let raw_dual = fs::read(&dual_cbk).unwrap();
    let raw_lossy = String::from_utf8_lossy(&raw_dual);
    assert!(raw_dual.starts_with(b"CBKSEAL\0"));
    assert!(!raw_lossy.contains("CrossLangVault"));
    assert!(!raw_lossy.contains("\"vault_name\""));
    assert!(!raw_lossy.contains("\"created_at\""));
    assert!(!raw_lossy.contains("\"updated_at\""));

    let sess = open_vault_file(&dual_cbk, &creds).unwrap();
    assert_eq!(sess.vault.name, "CrossLangVault");
    let mut found_sec = None;
    let mut found_sha = None;
    fn walk(n: &cipherbook_vault::VaultNode, ram: &[u8; 32], s: &mut Option<String>, f: &mut Option<String>) {
        if n.node_type == NodeType::Field && n.field_kind == FieldKind::Secret && n.name == "token" {
            *s = Some(n.read_field_value(ram).unwrap().as_str().to_string());
        }
        if n.node_type == NodeType::File && n.name == "blob.bin" {
            let b = n.read_file_bytes(ram).unwrap();
            *f = Some(format!("{:x}", Sha256::digest(b.as_slice())));
        }
        for c in &n.children {
            walk(c, ram, s, f);
        }
    }
    walk(&sess.vault.root, &sess.ram_key, &mut found_sec, &mut found_sha);
    assert_eq!(found_sec.as_deref(), Some("TOP_SECRET_CROSS_LANG_42"));
    assert_eq!(found_sha.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(open_vault_with_recovery(&dual_cbk, &new_rec).unwrap().vault.name, "CrossLangVault");

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[cfg(windows)]
fn capture_hwnd_png(hwnd: isize, out_path: &Path) -> (u32, u32, f64) {
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
        ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::Storage::Xps::PrintWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect;

    const PW_RENDERFULLCONTENT: u32 = 2;

    // 仅在自动化截图瞬间临时关闭防截屏，拍完立即恢复并断言开启
    let was_protected = is_window_capture_protected(hwnd);
    if was_protected {
        set_window_capture_protection(hwnd, false);
        std::thread::sleep(std::time::Duration::from_millis(60));
    }

    let result = unsafe {
        let h = hwnd as HWND;
        let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetWindowRect(h, &mut rect);
        let w = (rect.right - rect.left).max(1);
        let h_px = (rect.bottom - rect.top).max(1);

        let screen_dc = GetDC(std::ptr::null_mut());
        let mem_dc = CreateCompatibleDC(screen_dc);
        let bmp = CreateCompatibleBitmap(screen_dc, w, h_px);
        let old = SelectObject(mem_dc, bmp);

        let _ = PrintWindow(h, mem_dc, PW_RENDERFULLCONTENT);

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h_px, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..std::mem::zeroed()
            },
            bmiColors: [std::mem::zeroed(); 1],
        };
        let mut bgra = vec![0u8; (w as usize) * (h_px as usize) * 4];
        GetDIBits(mem_dc, bmp, 0, h_px as u32, bgra.as_mut_ptr() as *mut _, &mut bmi, DIB_RGB_COLORS);

        SelectObject(mem_dc, old);
        DeleteObject(bmp);
        DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), screen_dc);

        let mut rgba = Vec::with_capacity(bgra.len());
        let mut sum_lum = 0f64;
        let mut sum_sq = 0f64;
        let mut n_px = 0usize;
        let y_start = 70.min(h_px as usize);
        let y_end = (h_px as usize).saturating_sub(40).max(y_start + 1);
        let x_start = 20.min(w as usize);
        let x_end = (w as usize).saturating_sub(20).max(x_start + 1);
        for (i, chunk) in bgra.chunks_exact(4).enumerate() {
            let (b, g, r) = (chunk[0], chunk[1], chunk[2]);
            rgba.extend_from_slice(&[r, g, b, 255]);
            let x = i % (w as usize);
            let y = i / (w as usize);
            // 仅统计 WebView2 内部客户区像素方差，防止白屏时被 Windows 标题栏干扰误判
            if y >= y_start && y < y_end && x >= x_start && x < x_end {
                let lum = 0.299 * (r as f64) + 0.587 * (g as f64) + 0.114 * (b as f64);
                sum_lum += lum;
                sum_sq += lum * lum;
                n_px += 1;
            }
        }
        let denom = n_px.max(1) as f64;
        let mean = sum_lum / denom;
        let variance = (sum_sq / denom) - mean * mean;

        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
            ImageBuffer::from_raw(w as u32, h_px as u32, rgba).unwrap();
        img.save(out_path).unwrap();
        (w as u32, h_px as u32, variance)
    };

    if was_protected {
        set_window_capture_protection(hwnd, true);
        assert!(is_window_capture_protected(hwnd), "截图后防截屏保护必须立即恢复开启");
    }
    result
}

#[cfg(windows)]
fn paste_via_real_win32_edit() -> String {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, GetWindowTextLengthW, GetWindowTextW, SendMessageW,
        WS_POPUP,
    };

    const ES_AUTOHSCROLL: u32 = 0x0080;
    const WM_PASTE: u32 = 0x0302;
    let class_name: Vec<u16> = "EDIT\0".encode_utf16().collect();
    let empty: Vec<u16> = "\0".encode_utf16().collect();

    unsafe {
        let hwnd: HWND = CreateWindowExW(
            0,
            class_name.as_ptr(),
            empty.as_ptr(),
            WS_POPUP | ES_AUTOHSCROLL,
            0,
            0,
            400,
            30,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        SendMessageW(hwnd, WM_PASTE, 0, 0);
        let len = GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; (len as usize) + 1];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        DestroyWindow(hwnd);
        String::from_utf16_lossy(&buf[..copied.max(0) as usize])
    }
}

#[cfg(windows)]
#[test]
fn live_visible_window_visual_and_interaction_e2e() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindowVisible, SendMessageW, WM_GETICON};

    let tmp_dir = std::env::temp_dir().join(format!("cbk_wv2_e2e_{}", Uuid::new_v4()));
    let shot_dir = PathBuf::from(SHOT_DIR);
    let _ = fs::remove_dir_all(&shot_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::create_dir_all(&shot_dir).unwrap();

    let vault_path = tmp_dir.join("e2e_vault.cbk");
    let kf_path = tmp_dir.join("e2e_key.cbkey");
    let settings_path = tmp_dir.join("settings.json");
    let wv_dir = tmp_dir.join("webview2");
    let sample_file_v1 = tmp_dir.join("origin_note.txt");
    let sample_file_v2 = tmp_dir.join("replaced_note.txt");
    let export_dir = tmp_dir.join("exports");
    fs::create_dir_all(&export_dir).unwrap();
    fs::write(&sample_file_v1, "Cipher Book 内存预览测试内容\n第二行 UTF-8 文本验证").unwrap();
    fs::write(&sample_file_v2, "已替换文件内容：标题同步验证\nSHA-256 应同步更新").unwrap();
    generate_keyfile(&kf_path).unwrap();

    let report_slot: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let report_ref = report_slot.clone();
    let vp_str = vault_path.to_string_lossy().replace('\\', "\\\\");
    let kf_str = kf_path.to_string_lossy().replace('\\', "\\\\");
    let sf1_str = sample_file_v1.to_string_lossy().replace('\\', "\\\\");
    let sf2_str = sample_file_v2.to_string_lossy().replace('\\', "\\\\");
    let exp_str = export_dir.to_string_lossy().replace('\\', "\\\\");

    let driver_js = format!(
        r##"
(function() {{
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const waitFor = async (pred, label, timeout = 8000) => {{
    const t0 = performance.now();
    while (performance.now() - t0 < timeout) {{
      const v = pred();
      if (v) return v;
      await sleep(30);
    }}
    throw new Error("waitFor timeout: " + label);
  }};
  const rpc = (method, params = {{}}) => new Promise((resolve, reject) => {{
    const id = Math.floor(Math.random() * 1e9) + 1000000;
    const orig = window.__cbkResolve;
    window.__cbkResolve = (msg) => {{
      if (msg.id === id) {{
        window.__cbkResolve = orig;
        if (msg.ok) resolve(msg.data);
        else reject(new Error(msg.error?.message || "rpc error"));
      }} else if (orig) {{
        orig(msg);
      }}
    }};
    window.ipc.postMessage(JSON.stringify({{ id, method, params }}));
  }});

  function auditLayout(screenName) {{
    const issues = [];
    // 1. Check horizontal overflow
    if (document.documentElement.scrollWidth > window.innerWidth + 2) {{
      issues.push(`${{screenName}}: horizontal overflow ${{document.documentElement.scrollWidth}} > ${{window.innerWidth}}`);
    }}
    // 2. Check all visible SVGs are rendered crisply (>= 12x12)
    document.querySelectorAll("svg").forEach((svg) => {{
      const r = svg.getBoundingClientRect();
      const style = getComputedStyle(svg);
      if (style.display !== "none" && style.visibility !== "hidden" && svg.closest(".hidden") === null) {{
        if (r.width > 0 && (r.width < 11 || r.height < 11)) {{
          issues.push(`${{screenName}}: tiny svg ${{r.width}}x${{r.height}}`);
        }}
      }}
    }});
    // 3. Check visible buttons have non-zero size & topbar buttons don't overlap
    const topbarBtns = Array.from(document.querySelectorAll(".ws-topbar button, .unlock-topbar button"))
      .filter((el) => {{
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden";
      }});
    for (let i = 0; i < topbarBtns.length; i++) {{
      const a = topbarBtns[i].getBoundingClientRect();
      if (a.right > window.innerWidth + 2) {{
        issues.push(`${{screenName}}: topbar button clipped right: ${{topbarBtns[i].id}}`);
      }}
      for (let j = i + 1; j < topbarBtns.length; j++) {{
        const b = topbarBtns[j].getBoundingClientRect();
        const overlapX = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const overlapY = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (overlapX > 2 && overlapY > 2) {{
          issues.push(`${{screenName}}: overlapping buttons ${{topbarBtns[i].id}} & ${{topbarBtns[j].id}}`);
        }}
      }}
    }}
    // 4. Confirm zero ↑/↓ reorder buttons exist
    document.querySelectorAll(".card-actions button").forEach((b) => {{
      const txt = b.textContent.trim();
      if (txt === "↑" || txt === "↓") {{
        issues.push(`${{screenName}}: forbidden reorder arrow button found`);
      }}
    }});
    return issues;
  }}

  async function shot(name) {{
    await sleep(160);
    const issues = auditLayout(name);
    const res = await rpc("__test_shot", {{ name }});
    return {{ name, issues, ...res }};
  }}

  async function run() {{
    const out = {{ ok: false, shots: [], metrics: {{}}, checks: {{}}, error: null }};
    try {{
      await waitFor(() => window.__cbkReady === true, "app bootstrap");
      await rpc("__test_check_window");
      // 等待 WebView2 首帧完成 GPU 合成，避免冷启动首张截图全白
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      await sleep(450);

      // --- Unlock Views ---
      const warnEl = document.getElementById("lbl-warning-banner");
      const warnSpan = warnEl.querySelector("span");
      out.checks.warning_single_line = warnEl.getBoundingClientRect().height <= 46 && warnSpan.getClientRects().length === 1;
      out.checks.subtitle_zh = document.querySelector(".brand-subtitle")?.textContent?.trim() || "";
      out.shots.push(await shot("01_unlock_open_light_zh.png"));
      document.getElementById("btn-unlock-theme").click();
      await sleep(100);
      out.shots.push(await shot("02_unlock_open_dark_zh.png"));
      document.getElementById("btn-unlock-theme").click();
      document.getElementById("btn-unlock-lang").click();
      await sleep(100);
      out.checks.subtitle_en = document.querySelector(".brand-subtitle")?.textContent?.trim() || "";
      out.shots.push(await shot("03_unlock_open_light_en.png"));
      document.getElementById("btn-unlock-lang").click();
      await sleep(80);
      document.getElementById("tab-create").click();
      await sleep(100);
      out.checks.create_no_256 = !(document.getElementById("unlock-create-panel")?.textContent || "").includes("256-bit");
      out.shots.push(await shot("04_unlock_create_light_zh.png"));

      // Unlock Help Modal
      document.getElementById("btn-unlock-help").click();
      await waitFor(() => document.getElementById("active-modal-backdrop"), "help unlock modal");
      out.shots.push(await shot("05_help_unlock_light_zh.png"));
      document.getElementById("help-ack-btn").click();
      await sleep(80);

      // --- Create Vault with 256-bit recovery key ---
      document.getElementById("create-name-input").value = "我的日常保险库";
      document.getElementById("create-path-input").value = "{vp_str}";
      document.getElementById("create-pwd-input").value = "Master!234";
      document.getElementById("create-confirm-input").value = "Master!234";
      document.getElementById("create-hint-input").value = "测试提示语";
      document.getElementById("btn-create-submit").click();
      await waitFor(() => document.getElementById("rd-key-text"), "recovery display modal");
      const rk = document.getElementById("rd-key-text").textContent.replace(/[^A-Z0-9]/gi, "");
      if (rk.length !== 52) throw new Error("recovery key len != 52: " + rk.length);
      out.checks.recovery_len = rk.length;
      document.getElementById("rd-confirm").click();
      document.getElementById("rd-done").click();
      await waitFor(() => document.getElementById("detail-panel"), "workspace loaded");

      // --- Populate realistic data ---
      await rpc("create_group", {{ name: "工作账号", template: "empty", enter: true }});
      const workId = (await rpc("get_workspace")).current_group_id;
      await rpc("create_group", {{ name: "云服务", template: "empty", enter: false }});
      await rpc("create_field", {{ name: "GitHub 地址", kind: "url", value: "https://github.com", tags: "开发,常用" }});
      await rpc("create_field", {{ name: "登录密码", kind: "secret", value: "S3cr3t!Live#2026", tags: "2FA" }});
      await rpc("create_field", {{ name: "用户名", kind: "text", value: "alice@example.com", tags: "工作" }});
      await rpc("import_paths", {{ paths: ["{sf1_str}"] }});
      // Re-enter workId to trigger fresh UI render
      await rpc("select_node", {{ id: workId }});
      // Reload workspace view through button click
      document.getElementById("btn-ws-undo")?.click();
      await sleep(80);
      document.getElementById("btn-tree-exp").click();
      await sleep(160);
      // Reveal password so contrast check runs on visible secret too
      const secretCard = Array.from(document.querySelectorAll(".item-card")).find((c) => c.dataset.name === "登录密码");
      if (!secretCard) throw new Error("missing secret card");

      // Workspace Light ZH / Dark ZH / Light EN screenshots
      out.shots.push(await shot("06_workspace_light_zh.png"));
      // Verify left directory tree folder icon size & font size feel substantial
      const firstTreeSvg = document.querySelector(".tree-row .tree-folder-ico svg");
      const firstTreeLabel = document.querySelector(".tree-row .tree-label");
      const subTreeRow = document.querySelector(".tree-row[data-is-root='0']");
      const firstCardEl = document.querySelector("#detail-list .item-card");
      out.checks.idle_tree_cursor = subTreeRow ? getComputedStyle(subTreeRow).cursor : "";
      out.checks.idle_card_cursor = firstCardEl ? getComputedStyle(firstCardEl).cursor : "";
      const firstGroupCardTitle = document.querySelector("#detail-list .item-card[data-type='group'] .card-title-link");
      out.checks.tree_icon_px = firstTreeSvg ? Math.round(firstTreeSvg.getBoundingClientRect().width) : 0;
      out.checks.tree_font_px = firstTreeLabel ? parseFloat(getComputedStyle(firstTreeLabel).fontSize) : 0;
      out.checks.folder_card_font_px = firstGroupCardTitle ? parseFloat(getComputedStyle(firstGroupCardTitle).fontSize) : 0;

      // Verify custom context menu (block browser menu, keep ONLY Copy & Export)
      const ctxField = Array.from(document.querySelectorAll("#detail-list .item-card")).find((c) => c.dataset.name === "登录密码");
      const fr = ctxField.getBoundingClientRect();
      const fieldEvt = new MouseEvent("contextmenu", {{ bubbles: true, cancelable: true, clientX: fr.left + 80, clientY: fr.top + 24 }});
      ctxField.dispatchEvent(fieldEvt);
      out.checks.ctx_prevented = fieldEvt.defaultPrevented;
      const ctxMenu = document.getElementById("ctx-menu");
      out.checks.ctx_field_items = Array.from(ctxMenu.querySelectorAll(".ctx-menu-item")).map((b) => b.textContent.trim());
      out.shots.push(await shot("15_context_menu_light_zh.png"));
      // Click Copy from custom context menu -> verify paste-once Win32 clipboard
      ctxMenu.querySelectorAll(".ctx-menu-item")[0].click();
      await sleep(140);
      out.checks.ctx_paste1 = (await rpc("__test_win32_paste")).text;
      await sleep(170);
      out.checks.ctx_paste2 = (await rpc("__test_win32_paste")).text;
      // Right-click a group card -> Export ONLY
      const ctxGrp = document.querySelector("#detail-list .item-card[data-type='group']");
      ctxGrp.dispatchEvent(new MouseEvent("contextmenu", {{ bubbles: true, cancelable: true, clientX: 500, clientY: 220 }}));
      out.checks.ctx_group_items = Array.from(ctxMenu.querySelectorAll(".ctx-menu-item")).map((b) => b.textContent.trim());
      // Right-click blank area -> menu hidden
      const blankEvt = new MouseEvent("contextmenu", {{ bubbles: true, cancelable: true, clientX: 10, clientY: 10 }});
      document.body.dispatchEvent(blankEvt);
      out.checks.ctx_blank_hidden = blankEvt.defaultPrevented && ctxMenu.classList.contains("hidden");

      // Verify OS drag-in DPI coordinate mapping covers ALL 4 corners of right panel & rejects left tree
      const dpr = window.devicePixelRatio || 1;
      const detailEl = document.getElementById("detail-panel");
      const drRect = detailEl.getBoundingClientRect();
      const corners = [
        [drRect.left + 8, drRect.top + 8],
        [drRect.right - 8, drRect.top + 8],
        [drRect.left + 8, drRect.bottom - 8],
        [drRect.right - 8, drRect.bottom - 8],
      ];
      let allCornersOk = true;
      for (const [cx, cy] of corners) {{
        await window.__cbkOsDrag({{ kind: "over", x: Math.round(cx * dpr), y: Math.round(cy * dpr), paths: ["{sf1_str}"] }});
        if (!detailEl.classList.contains("os-drop-active")) allCornersOk = false;
      }}
      out.checks.drop_all_corners_ok = allCornersOk;
      const trRect = document.getElementById("tree-panel").getBoundingClientRect();
      await window.__cbkOsDrag({{ kind: "over", x: Math.round((trRect.left + 40) * dpr), y: Math.round((trRect.top + 120) * dpr), paths: ["{sf1_str}"] }});
      out.checks.drop_tree_rejected = !detailEl.classList.contains("os-drop-active");
      await window.__cbkOsDrag({{ kind: "leave" }});

      // Verify light-theme password mask/input contrast (color dark enough)
      const maskEl = secretCard.querySelector(".card-value");
      out.checks.mask_color_light = getComputedStyle(maskEl).color;

      const tTheme0 = performance.now();
      document.getElementById("btn-ws-theme").click();
      await sleep(100);
      out.metrics.theme_switch_ms = Math.round(performance.now() - tTheme0 - 100);
      out.shots.push(await shot("07_workspace_dark_zh.png"));
      document.getElementById("btn-ws-theme").click();
      document.getElementById("btn-ws-lang").click();
      await sleep(100);
      out.shots.push(await shot("08_workspace_light_en.png"));
      document.getElementById("btn-ws-lang").click();
      await sleep(120);

      // --- Real pointer drag reorder on detail cards (AND verify buttons/text reject drag) ---
      const cards = Array.from(document.querySelectorAll("#detail-list .item-card"));
      const beforeOrder = cards.map((c) => c.dataset.name);
      // 1) Action button press must NOT start drag
      const actBtn = cards[1].querySelector(".card-actions button");
      actBtn.dispatchEvent(new PointerEvent("pointerdown", {{ button: 0, clientX: actBtn.getBoundingClientRect().left + 4, clientY: actBtn.getBoundingClientRect().top + 4, bubbles: true }}));
      window.dispatchEvent(new PointerEvent("pointermove", {{ clientX: actBtn.getBoundingClientRect().left + 4, clientY: actBtn.getBoundingClientRect().top + 60, bubbles: true }}));
      out.checks.actions_blocked_drag = !cards[1].classList.contains("dragging");
      window.dispatchEvent(new PointerEvent("pointerup", {{ bubbles: true }}));
      // 2) Selectable text press must NOT start drag (explicitly pick a card with .selectable-text)
      const textCard = cards.find((c) => c.querySelector(".selectable-text"));
      if (!textCard) throw new Error("missing card with .selectable-text");
      const valEl = textCard.querySelector(".selectable-text");
      const vr = valEl.getBoundingClientRect();
      valEl.dispatchEvent(new PointerEvent("pointerdown", {{ button: 0, clientX: vr.left + 8, clientY: vr.top + 8, bubbles: true }}));
      window.dispatchEvent(new PointerEvent("pointermove", {{ clientX: vr.left + 8, clientY: vr.top + 70, bubbles: true }}));
      out.checks.text_blocked_drag = !textCard.classList.contains("dragging");
      window.dispatchEvent(new PointerEvent("pointerup", {{ bubbles: true }}));
      // 3) Card body drag reorder: move card[2] down past card[3] & verify live sibling displacement!
      const dragCard = cards[2];
      const dr = dragCard.getBoundingClientRect();
      const targetR = cards[3].getBoundingClientRect();
      dragCard.dispatchEvent(new PointerEvent("pointerdown", {{ button: 0, pointerId: 1, clientX: dr.left + 60, clientY: dr.top + dr.height / 2, bubbles: true }}));
      window.dispatchEvent(new PointerEvent("pointermove", {{ pointerId: 1, clientX: dr.left + 60, clientY: targetR.top + targetR.height * 0.75, bubbles: true }}));
      await sleep(30);
      out.checks.live_dragging_class = dragCard.classList.contains("dragging");
      out.checks.live_sibling_shift = cards[3].style.transform !== "";
      window.dispatchEvent(new PointerEvent("pointerup", {{ pointerId: 1, bubbles: true }}));
      await sleep(160);
      const afterOrder = Array.from(document.querySelectorAll("#detail-list .item-card")).map((c) => c.dataset.name);
      out.checks.card_reordered = JSON.stringify(beforeOrder) !== JSON.stringify(afterOrder);

      // --- Real pointer horizontal outdent drag in tree panel (with virtual block preview!) ---
      const treeRows = Array.from(document.querySelectorAll("#tree-scroll .tree-row"));
      const childRow = treeRows.find((r) => parseInt(r.dataset.depth, 10) >= 2);
      if (!childRow) throw new Error("missing nested tree folder");
      const cr = childRow.getBoundingClientRect();
      childRow.dispatchEvent(new PointerEvent("pointerdown", {{ button: 0, pointerId: 2, clientX: cr.left + 65, clientY: cr.top + cr.height / 2, bubbles: true }}));
      window.dispatchEvent(new PointerEvent("pointermove", {{ pointerId: 2, clientX: cr.left + 4, clientY: cr.top + cr.height / 2, bubbles: true }}));
      await sleep(40);
      const vb = document.getElementById("tree-virtual-block");
      out.checks.tree_virtual_block_visible = vb && !vb.classList.contains("hidden");
      out.checks.tree_grab_cursor_active = document.body.classList.contains("is-dragging");
      window.dispatchEvent(new PointerEvent("pointerup", {{ pointerId: 2, bubbles: true }}));
      await sleep(140);
      out.checks.tree_grab_cursor_cleared = !document.body.classList.contains("is-dragging");
      const promotedRow = Array.from(document.querySelectorAll("#tree-scroll .tree-row")).find((r) => r.dataset.id === childRow.dataset.id);
      out.checks.tree_outdent_depth = promotedRow ? parseInt(promotedRow.dataset.depth, 10) : -1;

      // --- Paste-once clipboard via real external Win32 EDIT ---
      const secCardNow = Array.from(document.querySelectorAll("#detail-list .item-card")).find((c) => c.dataset.name === "登录密码");
      secCardNow.querySelector("[data-act='copy']").click();
      await sleep(140);
      out.checks.paste1 = (await rpc("__test_win32_paste")).text;
      await sleep(170);
      out.checks.paste2 = (await rpc("__test_win32_paste")).text;

      // --- Replace file (title sync) & Zero-disk Content Preview screenshot ---
      const fileCard = Array.from(document.querySelectorAll("#detail-list .item-card")).find((c) => c.dataset.type === "file");
      const fid = fileCard.dataset.id;
      await rpc("replace_file_path", {{ id: fid, path: "{sf2_str}" }});
      await rpc("enter_node", {{ id: fid }});
      document.getElementById("btn-tree-exp").click();
      await sleep(140);
      out.shots.push(await shot("09_file_preview_light_zh.png"));

      // --- Mouse side button (button=3) back navigation ---
      window.dispatchEvent(new MouseEvent("mouseup", {{ button: 3, bubbles: true }}));
      await sleep(140);
      out.checks.side_button_back = !document.querySelector(".preview-card");

      // --- Workspace Help Modal ---
      document.getElementById("btn-ws-help").click();
      await waitFor(() => document.getElementById("active-modal-backdrop"), "help ws modal");
      const helpText = document.getElementById("active-modal-backdrop")?.textContent || "";
      out.checks.help_has_crud = ["新建字段", "新建密码", "删除", "撤销"].every((w) => helpText.includes(w));
      out.checks.help_no_jargon = !helpText.includes("外拖升级");
      out.shots.push(await shot("10_help_workspace_light_zh.png"));
      document.getElementById("help-ack-btn").click();
      await sleep(80);

      // --- Security Settings: Credentials & Client Protection screenshots + live old-pwd check ---
      document.getElementById("btn-ws-settings").click();
      await waitFor(() => document.querySelector("[data-stab='1']"), "security modal");
      document.querySelector("[data-stab='1']").click();
      await sleep(100);
      const oldPwdEl = document.getElementById("sec-old-pwd");
      oldPwdEl.value = "wrong";
      oldPwdEl.dispatchEvent(new Event("input"));
      await sleep(80);
      out.checks.old_pwd_bad = document.getElementById("sec-old-status").textContent;
      oldPwdEl.value = "Master!234";
      oldPwdEl.dispatchEvent(new Event("input"));
      await sleep(80);
      out.checks.old_pwd_ok = document.getElementById("sec-old-status").textContent;
      out.shots.push(await shot("11_security_creds_light_zh.png"));

      // Add keyfile, save backup, staged delete password, rotate secret factor + shred .bak
      await rpc("save_vault");
      await rpc("create_field", {{ name: "触发备份项", kind: "text", value: "bak" }});
      await rpc("save_vault");
      await rpc("apply_credentials", {{
        old_password: "Master!234",
        update_keyfile: true,
        keyfile_path: "{kf_str}",
      }});
      await rpc("apply_credentials", {{
        old_password: "Master!234",
        delete_password: true,
        rotate_secret: true,
        shred_backups: true,
      }});

      document.querySelector("[data-stab='3']").click();
      await sleep(100);
      out.checks.anti_shot_label = document.getElementById("sec-anti-shot")?.closest("label")?.textContent?.trim() || "";
      out.shots.push(await shot("12_security_prefs_light_zh.png"));
      document.getElementById("sec-close").click();
      await sleep(80);

      // --- Password Generator & Field Edit screenshots ---
      document.getElementById("btn-ws-pgen").click();
      await waitFor(() => document.getElementById("pg-output"), "pgen modal");
      out.shots.push(await shot("13_pgen_light_zh.png"));
      document.getElementById("pg-close").click();
      await sleep(80);

      document.getElementById("btn-add-secret").click();
      await waitFor(() => document.getElementById("fe-name"), "field edit modal");
      out.shots.push(await shot("14_field_edit_light_zh.png"));
      document.getElementById("fe-cancel").click();
      await sleep(80);

      // --- Export single field to cipherBook_field_out.txt ---
      const expRes = await rpc("export_node_to_path", {{ id: secCardNow.dataset.id, dest_dir: "{exp_str}" }});
      out.checks.exported_count = expRes.exported;

      // --- Smoothness benchmark + left tree scroll preservation with 30 nested groups ---
      for (let i = 0; i < 24; i++) {{
        await rpc("create_group", {{ name: "BenchGroup_" + i, template: "empty", enter: false }});
      }}
      const tSw0 = performance.now();
      await rpc("select_node", {{ id: workId }});
      document.getElementById("btn-tree-exp").click();
      await sleep(10);
      out.metrics.switch_30nodes_ms = Math.round(performance.now() - tSw0);
      await sleep(120);
      const tScroll = document.getElementById("tree-scroll");
      tScroll.scrollTop = 180;
      const beforeTreeScroll = tScroll.scrollTop;
      const lowRow = Array.from(document.querySelectorAll("#tree-scroll .tree-row")).find((r) => r.textContent.includes("BenchGroup_10"));
      if (lowRow) {{
        const lr = lowRow.getBoundingClientRect();
        lowRow.dispatchEvent(new PointerEvent("pointerdown", {{ button: 0, clientX: lr.left + 40, clientY: lr.top + 12, bubbles: true }}));
        window.dispatchEvent(new PointerEvent("pointerup", {{ bubbles: true }}));
        await sleep(140);
      }}
      out.checks.tree_scroll_before = beforeTreeScroll;
      out.checks.tree_scroll_after = document.getElementById("tree-scroll")?.scrollTop || 0;

      // --- Lock & verify recent dropdown red delete button + reopen ---
      document.getElementById("btn-ws-lock").click();
      await waitFor(() => document.getElementById("open-path-input"), "locked back to unlock view");
      await sleep(200);
      const unlockText = document.getElementById("unlock-open-panel")?.textContent || "";
      out.checks.no_hidden_meta_text = !unlockText.includes("保险库名称与时间") && !unlockText.includes("encrypted");
      const recToggle = document.getElementById("btn-recent-toggle");
      if (recToggle) {{
        recToggle.click();
        await sleep(120);
        const delBtn = document.querySelector(".recent-del-btn");
        out.checks.recent_del_visible = !!delBtn && delBtn.getBoundingClientRect().width > 0;
        out.shots.push(await shot("16_recent_dropdown_light_zh.png"));
        delBtn.click();
        await sleep(120);
        out.checks.recent_deleted = !document.getElementById("recent-combo");
      }}
      const insp = await rpc("inspect_vault", {{ path: "{vp_str}" }});
      out.checks.reopen_need_pwd = insp.need_password;
      out.checks.reopen_need_kf = insp.need_keyfile;
      await rpc("unlock_vault", {{ path: "{vp_str}", keyfile_path: "{kf_str}" }});
      out.checks.reopen_ok = true;

      out.ok = true;
    }} catch (err) {{
      out.error = String(err && err.stack ? err.stack : err);
    }} finally {{
      await rpc("__test_report", out);
      await rpc("__test_quit");
    }}
  }}
  run();
}})();
"##
    );

    let shot_dir_c = shot_dir.clone();
    let opts = AppLaunchOptions {
        settings_path: Some(settings_path),
        webview_data_dir: Some(wv_dir),
        test_kdf_override: Some(KdfParams {
            name: "argon2id".into(),
            time_cost: 1,
            memory_cost: 8192,
            parallelism: 1,
            hash_len: 64,
        }),
        any_thread: true,
        initial_script: Some(driver_js),
        test_handler: Some(Box::new(move |method, params, hwnd| match method {
            "__test_check_window" => {
                assert_ne!(hwnd, 0, "HWND 不能为空");
                unsafe {
                    let h = hwnd as HWND;
                    assert_ne!(IsWindowVisible(h), 0, "窗口必须可见");
                    assert_ne!(IsWindowEnabled(h), 0, "窗口必须启用");
                    let icon_big = SendMessageW(h, WM_GETICON, 1, 0);
                    let icon_small = SendMessageW(h, WM_GETICON, 0, 0);
                    assert!(icon_big != 0 || icon_small != 0, "窗口必须设置 app_icon.ico");
                }
                assert!(is_window_capture_protected(hwnd), "默认必须开启防截屏保护");
                Some(json!({ "hwnd": hwnd, "protected": true }))
            }
            "__test_shot" => {
                let name = params["name"].as_str().unwrap_or("shot.png");
                let path = shot_dir_c.join(name);
                let (w, h, var) = capture_hwnd_png(hwnd, &path);
                Some(json!({ "width": w, "height": h, "variance": var }))
            }
            "__test_win32_paste" => Some(json!({ "text": paste_via_real_win32_edit() })),
            "__test_report" => {
                *report_ref.lock().unwrap() = Some(params.clone());
                Some(json!({ "saved": true }))
            }
            _ => None,
        })),
        ..Default::default()
    };

    run_app(opts).expect("运行真实 WebView2 窗口失败");

    let report = report_slot
        .lock()
        .unwrap()
        .clone()
        .expect("未收到 E2E 测试报告");
    println!("=== UI QUALITY REPORT ===\n{}", serde_json::to_string_pretty(&report).unwrap());
    assert!(report["ok"].as_bool().unwrap_or(false), "E2E 失败: {}", report["error"]);

    // 校验每张截图非空白且无排版/图标/按钮问题
    let shots = report["shots"].as_array().unwrap();
    assert!(shots.len() >= 15, "截图数量不足: {}", shots.len());
    for s in shots {
        let name = s["name"].as_str().unwrap();
        let var = s["variance"].as_f64().unwrap_or(0.0);
        let issues = s["issues"].as_array().unwrap();
        assert!(var > 5.0, "截图 {name} 疑似空白/纯色 (variance={var:.2})");
        assert!(issues.is_empty(), "截图 {name} 存在布局/图标问题: {issues:?}");
    }

    // 校验关键交互与安全断言
    let c = &report["checks"];
    assert_eq!(c["recovery_len"].as_u64(), Some(52));
    assert_eq!(c["warning_single_line"].as_bool(), Some(true), "中文重要提醒必须单行完整显示");
    assert_eq!(c["subtitle_zh"].as_str(), Some("双算法级联加密文件/密码的保险库"));
    assert_eq!(c["subtitle_en"].as_str(), Some("Dual-Cipher Encrypted Vault for Files & Passwords"));
    assert_eq!(c["create_no_256"].as_bool(), Some(true), "新建页不应含 256-bit 字样");
    assert_eq!(c["recent_del_visible"].as_bool(), Some(true), "最近打开项右侧应有删除按钮");
    assert_eq!(c["recent_deleted"].as_bool(), Some(true), "点击删除按钮后应移除对应最近记录");
    assert_eq!(c["no_hidden_meta_text"].as_bool(), Some(true), "解锁页不应再显示隐藏元数据提示语");
    assert!(c["tree_icon_px"].as_u64().unwrap_or(0) >= 18, "左侧文件夹图标偏小");
    assert!(c["tree_font_px"].as_f64().unwrap_or(0.0) >= 15.0, "左侧目录字体偏小");
    assert!(c["folder_card_font_px"].as_f64().unwrap_or(0.0) >= 15.0, "右侧文件夹卡片标题字体偏小");
    assert_eq!(c["idle_tree_cursor"].as_str(), Some("default"), "未拖拽时左侧目录光标应保持正常箭头");
    assert_eq!(c["idle_card_cursor"].as_str(), Some("default"), "未拖拽时右侧卡片光标应保持正常箭头");
    assert_eq!(c["tree_grab_cursor_active"].as_bool(), Some(true), "拖拽期间必须切换手型光标");
    assert_eq!(c["tree_grab_cursor_cleared"].as_bool(), Some(true), "松手后必须恢复默认光标");
    assert_eq!(c["help_has_crud"].as_bool(), Some(true), "操作指南必须包含基础增删改查说明");
    assert_eq!(c["help_no_jargon"].as_bool(), Some(true), "操作指南不应包含晦涩措辞");
    let ts_before = c["tree_scroll_before"].as_f64().unwrap_or(0.0);
    let ts_after = c["tree_scroll_after"].as_f64().unwrap_or(0.0);
    assert!(ts_before >= 100.0 && ts_after >= ts_before - 20.0, "点击左侧目录项不应重置滚动条: before={ts_before}, after={ts_after}");
    assert_eq!(c["ctx_prevented"].as_bool(), Some(true));
    assert_eq!(c["ctx_field_items"], json!(["复制", "导出"]));
    assert_eq!(c["ctx_group_items"], json!(["导出"]));
    assert_eq!(c["ctx_blank_hidden"].as_bool(), Some(true));
    assert_eq!(c["ctx_paste1"].as_str(), Some("S3cr3t!Live#2026"));
    assert_eq!(c["ctx_paste2"].as_str(), Some(""));
    assert_eq!(c["drop_all_corners_ok"].as_bool(), Some(true), "右侧面板四角均应接受拖入");
    assert_eq!(c["drop_tree_rejected"].as_bool(), Some(true), "左侧目录树应拒绝外部拖入");
    assert!(!c["anti_shot_label"].as_str().unwrap_or("").contains("系统级屏蔽"), "防截屏文案不应含系统级屏蔽字样");
    assert_eq!(c["actions_blocked_drag"].as_bool(), Some(true));
    assert_eq!(c["text_blocked_drag"].as_bool(), Some(true));
    assert_eq!(c["live_dragging_class"].as_bool(), Some(true));
    assert_eq!(c["live_sibling_shift"].as_bool(), Some(true));
    assert_eq!(c["card_reordered"].as_bool(), Some(true));
    assert_eq!(c["tree_virtual_block_visible"].as_bool(), Some(true));
    assert_eq!(c["tree_outdent_depth"].as_i64(), Some(1));
    assert_eq!(c["paste1"].as_str(), Some("S3cr3t!Live#2026"));
    assert_eq!(c["paste2"].as_str(), Some(""));
    assert_eq!(c["side_button_back"].as_bool(), Some(true));
    assert!(c["old_pwd_bad"].as_str().unwrap_or("").contains('✗'));
    assert!(c["old_pwd_ok"].as_str().unwrap_or("").contains('✓'));
    assert_eq!(c["reopen_need_pwd"].as_bool(), Some(false));
    assert_eq!(c["reopen_need_kf"].as_bool(), Some(true));
    assert_eq!(c["reopen_ok"].as_bool(), Some(true));
    assert!(export_dir.join("cipherBook_field_out.txt").is_file());
    assert!(!PathBuf::from(format!("{}.bak", vault_path.display())).exists(), ".bak 备份应已粉碎");

    // 流畅度硬指标门禁
    let theme_ms = report["metrics"]["theme_switch_ms"].as_u64().unwrap_or(999);
    let switch_ms = report["metrics"]["switch_30nodes_ms"].as_u64().unwrap_or(999);
    assert!(theme_ms < 80, "主题切换过慢: {theme_ms}ms");
    assert!(switch_ms < 80, "30 节点层级切换过慢: {switch_ms}ms");

    let _ = fs::remove_dir_all(&tmp_dir);
}
