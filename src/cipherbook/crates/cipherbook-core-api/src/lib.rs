//! 跨平台应用核心服务层（无任何 Win32 / WebView2 / UI 框架依赖）。
//! 桌面 WebView2、未来 Android / iOS 原生壳均通过统一的 JSON RPC 协议调用 `AppService`。

pub mod help;
pub mod host;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cipherbook_crypto::{
    generate_keyfile, generate_recovery_key, is_valid_any_recovery_key, wrap_dek_dual, AuthMode,
    Credentials, KdfParams, SlotType,
};
use cipherbook_platform::{DropTargetKind, SettingsManager};
use cipherbook_vault::i18n::{format_crypto_error, get_language, set_language, t, Language};
use cipherbook_vault::{
    create_template_group, create_vault_file, evaluate_password_strength, export_node_to_dir,
    format_local_time, format_size, generate_password, import_directory_node, import_file_node,
    inspect_vault_header, open_vault_file, open_vault_with_recovery, render_recovery_card_html,
    render_recovery_card_text, rotate_secret_factor_and_save, sanitize_filename, save_vault_session,
    search_vault, update_vault_slots, ContainerError, FieldKind, FieldSnapshot, HistoryAction,
    HistoryManager, NodeType, PasswordOptions, VaultHeaderInfo, VaultNode, VaultSession,
    FIELD_EXPORT_FILENAME,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub use help::{build_help_sections, HelpBullet, HelpSection};
pub use host::{HostCapabilities, PlatformHost, RpcError};

#[derive(Debug, Clone, Serialize)]
pub struct DragOutConflict {
    pub relative_path: String,
    pub target_path: String,
    pub existing_size: u64,
    pub source_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DragOutPlan {
    pub node_id: String,
    pub node_name: String,
    pub is_folder: bool,
    pub target_dir: String,
    pub destination_root: String,
    pub total_files: usize,
    pub conflicts: Vec<DragOutConflict>,
}

#[derive(Debug, Clone, Deserialize)]
struct DragOutPlannedFile {
    is_field_summary: bool,
    node_id: String,
    rel_path: String,
    source_size: usize,
}

pub struct AppService {
    pub settings: SettingsManager,
    pub session: Option<VaultSession>,
    pub history: HistoryManager,
    pub current_node_id: Option<String>,
    pub expanded_ids: HashSet<String>,
    pub revealed_ids: HashSet<String>,
    pub inspected_header: Option<VaultHeaderInfo>,
    pub inspected_path: Option<PathBuf>,
    pub recovered_session: Option<VaultSession>,
    pub pending_recovery_after_create: bool,
    pub failed_attempts: u32,
    pub cooldown_until: Option<Instant>,
    pub last_activity: Instant,
    /// 可选测试覆盖：仅用于加速单元测试，生产环境始终为 None（使用 128 MiB 默认 KDF）。
    pub test_kdf_override: Option<KdfParams>,
}

impl AppService {
    pub fn new(settings: SettingsManager) -> Self {
        let lang = Language::from_code(&settings.settings.language);
        set_language(lang);
        Self {
            settings,
            session: None,
            history: HistoryManager::new(),
            current_node_id: None,
            expanded_ids: HashSet::new(),
            revealed_ids: HashSet::new(),
            inspected_header: None,
            inspected_path: None,
            recovered_session: None,
            pending_recovery_after_create: false,
            failed_attempts: 0,
            cooldown_until: None,
            last_activity: Instant::now(),
            test_kdf_override: None,
        }
    }

    pub fn is_dark(&self) -> bool {
        self.settings.settings.theme == "dark"
    }

    pub fn lock_now(&mut self, host: &dyn PlatformHost, auto_save_dirty: bool) {
        if let Some(ref mut sess) = self.session {
            if auto_save_dirty && sess.dirty {
                let _ = save_vault_session(sess, self.settings.settings.backup_on_save);
            }
            sess.lock();
        }
        self.session = None;
        self.history.clear();
        self.current_node_id = None;
        self.expanded_ids.clear();
        self.revealed_ids.clear();
        self.pending_recovery_after_create = false;
        host.clear_clipboard_if_owned();
    }

    fn effective_kdf(&self) -> KdfParams {
        self.test_kdf_override.clone().unwrap_or_default()
    }

    fn format_err(err: &ContainerError, is_recovery: bool) -> String {
        if let Some(ce) = err.as_crypto_error() {
            format_crypto_error(ce, is_recovery).to_string()
        } else if matches!(err, ContainerError::SlotNotFound) {
            t(if is_recovery {
                "unlock.no_recovery_msg"
            } else {
                "err.invalid_format"
            })
            .to_string()
        } else if matches!(err, ContainerError::Io(e) if e.kind() == std::io::ErrorKind::NotFound) {
            t("err.file_not_found").to_string()
        } else {
            t("err.vault_corrupted").to_string()
        }
    }

    fn auth_mode_code(mode: AuthMode) -> &'static str {
        match mode {
            AuthMode::Password => "password",
            AuthMode::Keyfile => "keyfile",
            AuthMode::PasswordAndKeyfile => "password_and_keyfile",
            AuthMode::RecoveryKey => "recovery_key",
        }
    }

    fn auth_mode_label(mode: AuthMode) -> &'static str {
        match mode {
            AuthMode::Password => t("auth.password"),
            AuthMode::Keyfile => t("auth.keyfile"),
            AuthMode::PasswordAndKeyfile => t("auth.password_and_keyfile"),
            AuthMode::RecoveryKey => "Recovery Key",
        }
    }

    fn current_group_id(&self) -> Option<String> {
        let sess = self.session.as_ref()?;
        let cur_id = self.current_node_id.as_deref().unwrap_or(&sess.vault.root.id);
        if let Some(node) = sess.vault.find_by_id(cur_id) {
            if node.node_type == NodeType::Group {
                return Some(node.id.clone());
            }
            if let Some(pid) = sess.vault.find_parent_id(cur_id) {
                return Some(pid);
            }
        }
        Some(sess.vault.root.id.clone())
    }

    fn parse_field_kind(raw: &str) -> FieldKind {
        match raw.trim().to_ascii_lowercase().as_str() {
            "secret" => FieldKind::Secret,
            "url" => FieldKind::Url,
            "note" => FieldKind::Note,
            _ => FieldKind::Text,
        }
    }

    fn field_kind_str(kind: FieldKind) -> &'static str {
        match kind {
            FieldKind::Text => "text",
            FieldKind::Secret => "secret",
            FieldKind::Url => "url",
            FieldKind::Note => "note",
        }
    }

    fn node_type_str(nt: NodeType) -> &'static str {
        match nt {
            NodeType::Group => "group",
            NodeType::Field => "field",
            NodeType::File => "file",
        }
    }

    fn build_i18n_bundle(&self) -> Value {
        let lang = get_language();
        let table = match lang {
            Language::Zh => cipherbook_vault::i18n::ZH_TABLE,
            Language::En => cipherbook_vault::i18n::EN_TABLE,
        };
        let mut map = serde_json::Map::new();
        for (k, v) in table {
            map.insert((*k).to_string(), Value::String((*v).to_string()));
        }
        Value::Object(map)
    }

    fn build_bootstrap_payload(&self, host: &dyn PlatformHost) -> Value {
        json!({
            "language": get_language().code(),
            "theme": self.settings.settings.theme,
            "unlocked": self.session.is_some(),
            "recent_files": self.settings.settings.recent_files,
            "capabilities": host.capabilities(),
            "i18n": self.build_i18n_bundle(),
            "settings": {
                "auto_lock_minutes": self.settings.settings.auto_lock_minutes,
                "backup_on_save": self.settings.settings.backup_on_save,
                "anti_screenshot": self.settings.settings.anti_screenshot,
                "lock_on_system_sleep": self.settings.settings.lock_on_system_sleep,
                "clipboard_clear_seconds": self.settings.settings.clipboard_clear_seconds,
            },
            "defense_active": host.is_window_capture_protected(),
        })
    }

    fn build_workspace_payload(&self) -> Value {
        let Some(ref sess) = self.session else {
            return json!({ "unlocked": false });
        };
        let root_id = sess.vault.root.id.clone();
        let cur_id = self
            .current_node_id
            .clone()
            .filter(|id| sess.vault.find_by_id(id).is_some())
            .unwrap_or_else(|| root_id.clone());

        // 递归构建目录树（仅分组节点出现在左侧目录树，与 Python Qt 版保持一致）
        let mut tree_rows = Vec::new();
        fn walk_tree(
            node: &VaultNode,
            depth: usize,
            selected_id: &str,
            expanded: &HashSet<String>,
            out: &mut Vec<Value>,
        ) {
            let child_groups: Vec<&VaultNode> = node
                .children
                .iter()
                .filter(|c| c.node_type == NodeType::Group)
                .collect();
            let has_group_children = !child_groups.is_empty();
            let is_expanded = depth == 0 || expanded.contains(&node.id);
            let child_count = node.children.len();
            out.push(json!({
                "id": node.id,
                "name": node.name,
                "depth": depth,
                "has_children": has_group_children,
                "expanded": is_expanded,
                "selected": node.id == selected_id,
                "is_root": depth == 0,
                "child_count": child_count,
            }));
            if is_expanded {
                for cg in child_groups {
                    walk_tree(cg, depth + 1, selected_id, expanded, out);
                }
            }
        }
        walk_tree(&sess.vault.root, 0, &cur_id, &self.expanded_ids, &mut tree_rows);

        let breadcrumbs: Vec<Value> = sess
            .vault
            .get_path(&cur_id)
            .into_iter()
            .map(|(id, name)| json!({ "id": id, "name": name }))
            .collect();

        let cur_node = sess.vault.find_by_id(&cur_id).unwrap_or(&sess.vault.root);
        let is_file_preview = cur_node.node_type == NodeType::File;
        let can_go_back = cur_id != root_id;

        let mut detail_items = Vec::new();
        let mut preview = Value::Null;

        if is_file_preview {
            let bytes_res = cur_node.read_file_bytes(&sess.ram_key);
            let (text_content, image_data_uri, is_binary, raw_len) = match bytes_res {
                Ok(bytes) => {
                    let len = bytes.len();
                    let mime = cur_node.mime_type.as_str();
                    if mime.starts_with("image/") {
                        let uri = format!("data:{mime};base64,{}", B64.encode(bytes.as_slice()));
                        (String::new(), Some(uri), false, len)
                    } else if let Ok(txt) = std::str::from_utf8(bytes.as_slice()) {
                        let clipped = if txt.len() > 256 * 1024 {
                            format!("{}\n\n...(preview truncated)", &txt[..256 * 1024])
                        } else {
                            txt.to_string()
                        };
                        (clipped, None, false, len)
                    } else {
                        (String::new(), None, true, len)
                    }
                }
                Err(_) => (String::new(), None, true, cur_node.size),
            };
            preview = json!({
                "id": cur_node.id,
                "name": cur_node.name,
                "filename": cur_node.filename,
                "size_text": format_size(raw_len),
                "sha256": cur_node.sha256,
                "updated_at": format_local_time(&cur_node.updated_at),
                "text": text_content,
                "image_data_uri": image_data_uri,
                "is_binary": is_binary,
            });
        } else {
            let container = if cur_node.node_type == NodeType::Group {
                cur_node
            } else {
                let pid = sess.vault.find_parent_id(&cur_id).unwrap_or(root_id.clone());
                sess.vault.find_by_id(&pid).unwrap_or(&sess.vault.root)
            };
            for child in &container.children {
                match child.node_type {
                    NodeType::Group => {
                        detail_items.push(json!({
                            "id": child.id,
                            "name": child.name,
                            "node_type": "group",
                            "child_count": child.children.len(),
                            "tags": child.tags,
                            "note": child.note,
                            "updated_at": format_local_time(&child.updated_at),
                            "highlighted": child.id == cur_id,
                        }));
                    }
                    NodeType::Field => {
                        let is_secret = child.field_kind == FieldKind::Secret;
                        let has_secret = child.has_secret_value();
                        let revealed = self.revealed_ids.contains(&child.id);
                        let display_value = if is_secret {
                            if !has_secret {
                                String::new()
                            } else if revealed {
                                child
                                    .read_field_value(&sess.ram_key)
                                    .map(|z| z.as_str().to_string())
                                    .unwrap_or_default()
                            } else {
                                "••••••••••••".to_string()
                            }
                        } else {
                            child.plain_value.clone()
                        };
                        detail_items.push(json!({
                            "id": child.id,
                            "name": child.name,
                            "node_type": "field",
                            "field_kind": Self::field_kind_str(child.field_kind),
                            "display_value": display_value,
                            "is_secret": is_secret,
                            "has_secret": has_secret,
                            "revealed": revealed,
                            "is_url": child.field_kind == FieldKind::Url,
                            "tags": child.tags,
                            "note": child.note,
                            "updated_at": format_local_time(&child.updated_at),
                            "highlighted": child.id == cur_id,
                        }));
                    }
                    NodeType::File => {
                        detail_items.push(json!({
                            "id": child.id,
                            "name": child.name,
                            "node_type": "file",
                            "filename": child.filename,
                            "size_text": format_size(child.size),
                            "is_image": child.mime_type.starts_with("image/"),
                            "tags": child.tags,
                            "note": child.note,
                            "updated_at": format_local_time(&child.updated_at),
                            "highlighted": child.id == cur_id,
                        }));
                    }
                }
            }
        }

        let cur_group_id = self.current_group_id().unwrap_or_else(|| root_id.clone());
        let cur_group = sess.vault.find_by_id(&cur_group_id).unwrap_or(&sess.vault.root);

        json!({
            "unlocked": true,
            "vault_name": sess.vault.name,
            "vault_path": sess.path.to_string_lossy(),
            "dirty": sess.dirty,
            "can_undo": self.history.can_undo(),
            "can_redo": self.history.can_redo(),
            "can_go_back": can_go_back,
            "current_node_id": cur_id,
            "current_group_id": cur_group_id,
            "current_group_name": cur_group.name,
            "is_root": cur_group_id == root_id,
            "is_file_preview": is_file_preview,
            "tree_rows": tree_rows,
            "breadcrumbs": breadcrumbs,
            "detail_items": detail_items,
            "preview": preview,
            "updated_at": format_local_time(&cur_group.updated_at),
        })
    }

    fn build_security_state(&self) -> Result<Value, RpcError> {
        let sess = self
            .session
            .as_ref()
            .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
        let mode = sess
            .primary_slot()
            .map(|s| s.auth_mode)
            .unwrap_or(AuthMode::Password);
        let has_pwd = matches!(mode, AuthMode::Password | AuthMode::PasswordAndKeyfile);
        let has_kf = matches!(mode, AuthMode::Keyfile | AuthMode::PasswordAndKeyfile);
        Ok(json!({
            "vault_name": sess.vault.name,
            "hint": sess.vault.hint,
            "vault_id": sess.vault.vault_id,
            "vault_path": sess.path.to_string_lossy(),
            "auth_mode": Self::auth_mode_code(mode),
            "auth_mode_label": Self::auth_mode_label(mode),
            "has_password": has_pwd,
            "has_keyfile": has_kf,
            "need_old_password": has_pwd && sess.has_session_password_verifier(),
            "has_recovery": sess.has_recovery_slot(),
            "auto_lock_minutes": self.settings.settings.auto_lock_minutes,
            "backup_on_save": self.settings.settings.backup_on_save,
            "anti_screenshot": self.settings.settings.anti_screenshot,
            "lock_on_system_sleep": self.settings.settings.lock_on_system_sleep,
            "clipboard_clear_seconds": self.settings.settings.clipboard_clear_seconds,
            "language": get_language().code(),
            "theme": self.settings.settings.theme,
        }))
    }

    fn collect_drag_out_files(
        &self,
        node: &VaultNode,
        ram_key: &[u8; 32],
        prefix: &str,
        out: &mut Vec<DragOutPlannedFile>,
    ) {
        match node.node_type {
            NodeType::File => {
                let raw_name = if node.filename.is_empty() {
                    &node.name
                } else {
                    &node.filename
                };
                let fname = sanitize_filename(raw_name, "file.bin");
                let rel = if prefix.is_empty() {
                    fname
                } else {
                    format!("{prefix}/{fname}")
                };
                out.push(DragOutPlannedFile {
                    is_field_summary: false,
                    node_id: node.id.clone(),
                    rel_path: rel,
                    source_size: node.size,
                });
            }
            NodeType::Field => {
                let rel = if prefix.is_empty() {
                    FIELD_EXPORT_FILENAME.to_string()
                } else {
                    format!("{prefix}/{FIELD_EXPORT_FILENAME}")
                };
                let sz = node
                    .read_field_value(ram_key)
                    .map(|z| z.len())
                    .unwrap_or(0);
                out.push(DragOutPlannedFile {
                    is_field_summary: true,
                    node_id: node.id.clone(),
                    rel_path: rel,
                    source_size: sz,
                });
            }
            NodeType::Group => {
                let folder = sanitize_filename(&node.name, "group");
                let next_prefix = if prefix.is_empty() {
                    folder
                } else {
                    format!("{prefix}/{folder}")
                };
                let has_direct_fields = node.children.iter().any(|c| c.node_type == NodeType::Field);
                if has_direct_fields || !node.note.is_empty() {
                    out.push(DragOutPlannedFile {
                        is_field_summary: true,
                        node_id: node.id.clone(),
                        rel_path: format!("{next_prefix}/{FIELD_EXPORT_FILENAME}"),
                        source_size: 0,
                    });
                }
                for child in &node.children {
                    if matches!(child.node_type, NodeType::Group | NodeType::File) {
                        self.collect_drag_out_files(child, ram_key, &next_prefix, out);
                    }
                }
            }
        }
    }

    fn format_group_summary_bytes(group: &VaultNode, ram_key: &[u8; 32]) -> Zeroizing<Vec<u8>> {
        let mut lines = vec![format!("# {}", group.name)];
        if !group.note.is_empty() {
            lines.push(format!("备注: {}", group.note));
        }
        if !group.tags.is_empty() {
            lines.push(format!("标签: {}", group.tags.join(", ")));
        }
        lines.push(String::new());
        for fld in group.children.iter().filter(|c| c.node_type == NodeType::Field) {
            let val = fld
                .read_field_value(ram_key)
                .map(|z| z.as_str().to_string())
                .unwrap_or_default();
            lines.push(format!("[{}] ({:?})", fld.name, fld.field_kind));
            lines.push(val);
            if !fld.note.is_empty() {
                lines.push(format!("  备注: {}", fld.note));
            }
            lines.push(String::new());
        }
        Zeroizing::new(lines.join("\n").into_bytes())
    }

    fn format_field_summary_bytes(fld: &VaultNode, ram_key: &[u8; 32]) -> Zeroizing<Vec<u8>> {
        let val = fld
            .read_field_value(ram_key)
            .map(|z| z.as_str().to_string())
            .unwrap_or_default();
        let mut lines = vec![
            format!("字段名称: {}", fld.name),
            format!("字段类型: {:?}", fld.field_kind).to_lowercase(),
            format!("内容:\n{val}"),
        ];
        if !fld.note.is_empty() {
            lines.push(format!("备注:\n{}", fld.note));
        }
        Zeroizing::new(lines.join("\n\n").into_bytes())
    }

    fn check_cooldown(&mut self) -> Result<(), RpcError> {
        if let Some(until) = self.cooldown_until {
            if Instant::now() < until {
                let left = (until - Instant::now()).as_secs().max(1);
                return Err(RpcError::new(
                    "cooldown",
                    format!("尝试次数过多，请等待 {left} 秒后再试。"),
                ));
            }
            self.cooldown_until = None;
        }
        Ok(())
    }

    fn record_auth_failure(&mut self) {
        self.failed_attempts += 1;
        if self.failed_attempts >= 5 {
            self.cooldown_until = Some(Instant::now() + Duration::from_secs(5));
        }
    }

    pub fn dispatch(
        &mut self,
        host: &dyn PlatformHost,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        let touch_activity = !matches!(method, "poll_housekeeping" | "get_defense_status");
        if touch_activity {
            self.last_activity = Instant::now();
        }

        let str_arg = |k: &str| params.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let bool_arg = |k: &str, d: bool| params.get(k).and_then(|v| v.as_bool()).unwrap_or(d);
        let i64_arg = |k: &str, d: i64| params.get(k).and_then(|v| v.as_i64()).unwrap_or(d);

        match method {
            "bootstrap" => Ok(self.build_bootstrap_payload(host)),

            "set_theme" => {
                let dark = bool_arg("dark", self.settings.settings.theme != "dark");
                self.settings.settings.theme = if dark { "dark" } else { "light" }.into();
                self.settings.save();
                host.apply_window_defense(self.settings.settings.anti_screenshot, dark);
                Ok(json!({ "theme": self.settings.settings.theme }))
            }

            "set_language" => {
                let code = str_arg("language");
                let target = if code.is_empty() {
                    match get_language() {
                        Language::Zh => Language::En,
                        Language::En => Language::Zh,
                    }
                } else {
                    Language::from_code(code)
                };
                set_language(target);
                self.settings.settings.language = target.code().into();
                self.settings.save();
                Ok(json!({
                    "language": target.code(),
                    "i18n": self.build_i18n_bundle(),
                }))
            }

            "get_help" => {
                let is_unlock = bool_arg("is_unlock", self.session.is_none());
                Ok(json!({
                    "title": t(if is_unlock { "help.unlock.title" } else { "help.ws.title" }),
                    "ack": t("help.ack"),
                    "is_unlock": is_unlock,
                    "sections": build_help_sections(is_unlock),
                }))
            }

            "browse_open_vault" => {
                let picked = host.pick_open_file("选择保险库文件", &[("Cipher Book", &["cbk"])]);
                if let Some(p) = picked {
                    let s = p.to_string_lossy().into_owned();
                    let inspect = self.dispatch(host, "inspect_vault", json!({ "path": s }))?;
                    return Ok(json!({ "path": s, "inspect": inspect }));
                }
                Ok(json!({ "path": Value::Null }))
            }

            "remove_recent_file" => {
                let path = str_arg("path");
                if !path.is_empty() {
                    self.settings.remove_recent_file(path);
                }
                Ok(json!({ "recent_files": self.settings.settings.recent_files }))
            }

            "browse_open_keyfile" => {
                let picked = host.pick_open_file(
                    "选择密钥文件",
                    &[("Keyfile", &["cbkey"]), ("All Files", &["*"])],
                );
                Ok(json!({ "path": picked.map(|p| p.to_string_lossy().into_owned()) }))
            }

            "browse_create_vault" => {
                let picked = host.pick_save_file(
                    "选择保险库保存位置",
                    "my-vault.cbk",
                    &[("Cipher Book", &["cbk"])],
                );
                Ok(json!({ "path": picked.map(|p| p.to_string_lossy().into_owned()) }))
            }

            "browse_create_keyfile" => {
                let picked = host.pick_open_file(
                    "选择已有文件作为密钥",
                    &[("Keyfile", &["cbkey"]), ("All Files", &["*"])],
                );
                Ok(json!({ "path": picked.map(|p| p.to_string_lossy().into_owned()) }))
            }

            "generate_keyfile_dialog" => {
                let picked = host.pick_save_file(
                    "生成专属密钥文件",
                    "master-key.cbkey",
                    &[("Cipher Book Key", &["cbkey"])],
                );
                if let Some(p) = picked {
                    generate_keyfile(&p).map_err(|e| RpcError::new("io", e.to_string()))?;
                    return Ok(json!({ "path": p.to_string_lossy().into_owned() }));
                }
                Ok(json!({ "path": Value::Null }))
            }

            "inspect_vault" => {
                let raw = str_arg("path").trim();
                let p = PathBuf::from(raw);
                if raw.is_empty() || !p.is_file() {
                    self.inspected_header = None;
                    self.inspected_path = None;
                    return Ok(json!({ "valid": false }));
                }
                match inspect_vault_header(&p) {
                    Ok(info) => {
                        let mode = info.primary_auth_mode;
                        let need_pwd = matches!(mode, AuthMode::Password | AuthMode::PasswordAndKeyfile);
                        let need_kf = matches!(mode, AuthMode::Keyfile | AuthMode::PasswordAndKeyfile);
                        let hint = info.hint.clone();
                        let has_rec = info.has_recovery_slot;
                        self.inspected_header = Some(info);
                        self.inspected_path = Some(p);
                        Ok(json!({
                            "valid": true,
                            "hint": hint,
                            "auth_mode": Self::auth_mode_code(mode),
                            "need_password": need_pwd,
                            "need_keyfile": need_kf,
                            "has_recovery": has_rec,
                        }))
                    }
                    Err(e) => {
                        self.inspected_header = None;
                        self.inspected_path = None;
                        Err(RpcError::new("invalid_vault", Self::format_err(&e, false)))
                    }
                }
            }

            "unlock_vault" => {
                self.check_cooldown()?;
                let path = PathBuf::from(str_arg("path").trim());
                if !path.is_file() {
                    return Err(RpcError::new("not_found", t("err.file_not_found")));
                }
                let info = inspect_vault_header(&path)
                    .map_err(|e| RpcError::new("invalid_vault", Self::format_err(&e, false)))?;
                let mode = info.primary_auth_mode;
                let pwd = str_arg("password");
                let kf = str_arg("keyfile_path").trim();
                let creds = match mode {
                    AuthMode::Password => Credentials::password_only(pwd),
                    AuthMode::Keyfile => Credentials::keyfile_path(kf),
                    AuthMode::PasswordAndKeyfile => Credentials::password_and_keyfile(pwd, kf),
                    AuthMode::RecoveryKey => Credentials::recovery_key(pwd),
                };
                match open_vault_file(&path, &creds) {
                    Ok(sess) => {
                        self.failed_attempts = 0;
                        self.cooldown_until = None;
                        self.settings.add_recent_file(&path);
                        let root_id = sess.vault.root.id.clone();
                        self.expanded_ids.clear();
                        self.expanded_ids.insert(root_id.clone());
                        self.revealed_ids.clear();
                        self.history.clear();
                        self.current_node_id = Some(root_id);
                        self.session = Some(sess);
                        Ok(json!({
                            "workspace": self.build_workspace_payload(),
                            "recent_files": self.settings.settings.recent_files,
                        }))
                    }
                    Err(e) => {
                        self.record_auth_failure();
                        Err(RpcError::new("auth_failed", Self::format_err(&e, false)))
                    }
                }
            }

            "evaluate_password" => {
                let pwd = Zeroizing::new(str_arg("password").to_string());
                let st = evaluate_password_strength(&pwd);
                Ok(json!({
                    "score": st.score,
                    "label": st.label,
                    "entropy_bits": st.entropy_bits,
                }))
            }

            "create_vault" => {
                let name = str_arg("name").trim();
                let path_raw = str_arg("path").trim();
                if path_raw.is_empty() {
                    return Err(RpcError::new("invalid", "请选择保存路径。"));
                }
                let mut path = PathBuf::from(path_raw);
                if path.extension().is_none() {
                    path.set_extension("cbk");
                }
                let vault_name = if name.is_empty() {
                    t("model.default_vault")
                } else {
                    name
                };
                let mode_idx = i64_arg("mode", 0);
                let pwd = str_arg("password");
                let confirm = str_arg("confirm");
                let kf = str_arg("keyfile_path").trim();
                let hint = str_arg("hint").trim();
                let enable_rec = bool_arg("enable_recovery", true);

                let creds = match mode_idx {
                    0 => {
                        if pwd.is_empty() || pwd != confirm {
                            return Err(RpcError::new("invalid", "请核对两次输入的主密码。"));
                        }
                        Credentials::password_only(pwd)
                    }
                    1 => {
                        if !Path::new(kf).is_file() {
                            return Err(RpcError::new("invalid", "请选择有效的密钥文件。"));
                        }
                        Credentials::keyfile_path(kf)
                    }
                    _ => {
                        if pwd.is_empty() || pwd != confirm {
                            return Err(RpcError::new("invalid", "请核对两次输入的主密码。"));
                        }
                        if !Path::new(kf).is_file() {
                            return Err(RpcError::new("invalid", "请选择有效的密钥文件。"));
                        }
                        Credentials::password_and_keyfile(pwd, kf)
                    }
                };

                let (sess, rec_key) = create_vault_file(
                    &path,
                    vault_name,
                    &creds,
                    hint,
                    enable_rec,
                    Some(self.effective_kdf()),
                )
                .map_err(|e| RpcError::new("create_failed", Self::format_err(&e, false)))?;

                self.settings.add_recent_file(&path);
                let root_id = sess.vault.root.id.clone();
                self.expanded_ids.clear();
                self.expanded_ids.insert(root_id.clone());
                self.revealed_ids.clear();
                self.history.clear();
                self.current_node_id = Some(root_id);
                self.session = Some(sess);
                self.pending_recovery_after_create = rec_key.is_some();

                let rec_key_str = rec_key.as_ref().map(|z| z.as_str().to_string());
                Ok(json!({
                    "recovery_key": rec_key_str,
                    "workspace": self.build_workspace_payload(),
                    "recent_files": self.settings.settings.recent_files,
                }))
            }

            "recovery_verify" => {
                let path_raw = str_arg("path").trim();
                let path = PathBuf::from(path_raw);
                if !path.is_file() {
                    return Err(RpcError::new("not_found", t("err.file_not_found")));
                }
                let info = inspect_vault_header(&path)
                    .map_err(|e| RpcError::new("invalid_vault", Self::format_err(&e, true)))?;
                if !info.has_recovery_slot {
                    return Err(RpcError::new("no_recovery", t("unlock.no_recovery_msg")));
                }
                let rk = str_arg("recovery_key");
                if !is_valid_any_recovery_key(rk) {
                    return Err(RpcError::new("bad_recovery", t("err.recovery_auth_failed")));
                }
                let sess = open_vault_with_recovery(&path, rk)
                    .map_err(|e| RpcError::new("recovery_failed", Self::format_err(&e, true)))?;
                let name = sess.vault.name.clone();
                self.recovered_session = Some(sess);
                Ok(json!({ "vault_name": name }))
            }

            "recovery_finish" => {
                let mut sess = self
                    .recovered_session
                    .take()
                    .ok_or_else(|| RpcError::new("no_session", "请先验证恢复码。"))?;
                let mode_idx = i64_arg("mode", 0);
                let pwd = str_arg("password");
                let confirm = str_arg("confirm");
                let kf = str_arg("keyfile_path").trim();
                let creds = match mode_idx {
                    0 => {
                        if pwd.is_empty() || pwd != confirm {
                            self.recovered_session = Some(sess);
                            return Err(RpcError::new("invalid", "请核对两次输入的新密码。"));
                        }
                        Credentials::password_only(pwd)
                    }
                    1 => {
                        if !Path::new(kf).is_file() {
                            self.recovered_session = Some(sess);
                            return Err(RpcError::new("invalid", "请选择有效的密钥文件。"));
                        }
                        Credentials::keyfile_path(kf)
                    }
                    _ => {
                        if pwd.is_empty() || pwd != confirm {
                            self.recovered_session = Some(sess);
                            return Err(RpcError::new("invalid", "请核对两次输入的新密码。"));
                        }
                        if !Path::new(kf).is_file() {
                            self.recovered_session = Some(sess);
                            return Err(RpcError::new("invalid", "请选择有效的密钥文件。"));
                        }
                        Credentials::password_and_keyfile(pwd, kf)
                    }
                };
                let kdf = self.effective_kdf();
                let new_primary = wrap_dek_dual(&sess.dek, &sess.vault.vault_id, &creds, SlotType::Primary, &kdf)
                    .map_err(|e| RpcError::new("crypto", e.to_string()))?;
                let mut slots = vec![new_primary];
                if let Some(rec) = sess.recovery_slot().cloned() {
                    slots.push(rec);
                }
                sess.kdf_params = kdf;
                update_vault_slots(&mut sess, slots, self.settings.settings.backup_on_save)
                    .map_err(|e| RpcError::new("save", Self::format_err(&e, false)))?;
                sess.set_session_auth_material(Some(&creds));
                let root_id = sess.vault.root.id.clone();
                self.expanded_ids.clear();
                self.expanded_ids.insert(root_id.clone());
                self.revealed_ids.clear();
                self.history.clear();
                self.current_node_id = Some(root_id);
                self.settings.add_recent_file(&sess.path);
                self.session = Some(sess);
                Ok(json!({ "workspace": self.build_workspace_payload() }))
            }

            "get_workspace" => Ok(self.build_workspace_payload()),

            "save_vault" => {
                let bak = self.settings.settings.backup_on_save;
                let sess = self
                    .session
                    .as_mut()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                save_vault_session(sess, bak)
                    .map_err(|e| RpcError::new("save_failed", Self::format_err(&e, false)))?;
                Ok(json!({ "workspace": self.build_workspace_payload() }))
            }

            "lock_vault" => {
                self.lock_now(host, false);
                Ok(json!({ "unlocked": false }))
            }

            "poll_housekeeping" => {
                let mut auto_locked = false;
                let sys_lock = host.take_pending_system_lock();
                if self.session.is_some() {
                    if sys_lock && self.settings.settings.lock_on_system_sleep {
                        self.lock_now(host, true);
                        auto_locked = true;
                    } else {
                        let mins = self.settings.settings.auto_lock_minutes;
                        if mins > 0
                            && self.last_activity.elapsed() >= Duration::from_secs(u64::from(mins) * 60)
                        {
                            self.lock_now(host, true);
                            auto_locked = true;
                        }
                    }
                }
                Ok(json!({ "auto_locked": auto_locked }))
            }

            "select_node" | "enter_node" => {
                let id = str_arg("id").to_string();
                if let Some(ref sess) = self.session {
                    if let Some(node) = sess.vault.find_by_id(&id) {
                        if node.node_type == NodeType::Group {
                            self.expanded_ids.insert(id.clone());
                        }
                        self.current_node_id = Some(id);
                    }
                }
                Ok(self.build_workspace_payload())
            }

            "go_back" => {
                if let Some(ref sess) = self.session {
                    let root_id = &sess.vault.root.id;
                    let cur = self.current_node_id.as_deref().unwrap_or(root_id);
                    if cur != root_id {
                        if let Some(pid) = sess.vault.find_parent_id(cur) {
                            self.current_node_id = Some(pid);
                        }
                    }
                }
                Ok(self.build_workspace_payload())
            }

            "toggle_expand" => {
                let id = str_arg("id").to_string();
                if !self.expanded_ids.remove(&id) {
                    self.expanded_ids.insert(id);
                }
                Ok(self.build_workspace_payload())
            }

            "expand_all" => {
                let mut ids = Vec::new();
                fn collect(n: &VaultNode, out: &mut Vec<String>) {
                    if n.node_type == NodeType::Group {
                        out.push(n.id.clone());
                    }
                    for c in &n.children {
                        collect(c, out);
                    }
                }
                if let Some(ref sess) = self.session {
                    collect(&sess.vault.root, &mut ids);
                }
                for id in ids {
                    self.expanded_ids.insert(id);
                }
                Ok(self.build_workspace_payload())
            }

            "collapse_all" => {
                self.expanded_ids.clear();
                if let Some(ref sess) = self.session {
                    self.expanded_ids.insert(sess.vault.root.id.clone());
                }
                Ok(self.build_workspace_payload())
            }

            "tree_drop_move" => {
                let node_id = str_arg("node_id");
                let target_parent_id = str_arg("target_parent_id");
                let insert_index = params.get("insert_index").and_then(|v| v.as_i64()).unwrap_or(-1);
                let sess = self
                    .session
                    .as_mut()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                if node_id == sess.vault.root.id {
                    return Ok(self.build_workspace_payload());
                }
                if node_id == target_parent_id {
                    return Ok(self.build_workspace_payload());
                }
                let target_path = sess.vault.get_path(target_parent_id);
                if target_path.iter().any(|(pid, _)| pid == node_id) {
                    return Err(RpcError::new("cycle", "不能将分组移动到自身子目录内。"));
                }
                let old_parent = sess.vault.find_parent_id(node_id);
                let same_parent = old_parent.as_deref() == Some(target_parent_id);
                if same_parent {
                    let parent = sess
                        .vault
                        .find_by_id(target_parent_id)
                        .ok_or_else(|| RpcError::new("not_found", "目标分组不存在"))?;
                    let old_idx = parent
                        .children
                        .iter()
                        .position(|c| c.id == node_id)
                        .ok_or_else(|| RpcError::new("not_found", "节点不存在"))?;
                    let raw_target = if insert_index < 0 {
                        parent.children.len().saturating_sub(1)
                    } else {
                        insert_index as usize
                    };
                    let adjusted = if raw_target > old_idx {
                        raw_target.saturating_sub(1)
                    } else {
                        raw_target
                    };
                    if sess
                        .vault
                        .reorder_child(target_parent_id, node_id, adjusted)
                        .unwrap_or(false)
                    {
                        sess.dirty = true;
                    }
                } else {
                    let (_, _, node) = sess
                        .vault
                        .remove_node(node_id)
                        .map_err(|e| RpcError::new("move_failed", e.to_string()))?;
                    if insert_index < 0 {
                        sess.vault
                            .add_child(target_parent_id, node)
                            .map_err(|e| RpcError::new("move_failed", e.to_string()))?;
                    } else {
                        sess.vault
                            .insert_child_at(target_parent_id, insert_index as usize, node)
                            .map_err(|e| RpcError::new("move_failed", e.to_string()))?;
                    }
                    sess.dirty = true;
                    self.expanded_ids.insert(target_parent_id.to_string());
                }
                Ok(self.build_workspace_payload())
            }

            "detail_reorder" => {
                let node_id = str_arg("node_id");
                let new_index = i64_arg("new_index", 0).max(0) as usize;
                let parent_id = {
                    let p = str_arg("parent_id");
                    if !p.is_empty() {
                        p.to_string()
                    } else {
                        self.current_group_id()
                            .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?
                    }
                };
                let mut recorded = None;
                if let Some(ref mut sess) = self.session {
                    let old_idx = sess
                        .vault
                        .find_by_id(&parent_id)
                        .and_then(|p| p.children.iter().position(|c| c.id == node_id));
                    if let Some(old) = old_idx {
                        if sess.vault.reorder_child(&parent_id, node_id, new_index).unwrap_or(false) {
                            let actual_new = sess
                                .vault
                                .find_by_id(&parent_id)
                                .and_then(|p| p.children.iter().position(|c| c.id == node_id))
                                .unwrap_or(new_index);
                            sess.dirty = true;
                            recorded = Some(HistoryAction::ChildReorder {
                                parent_id,
                                node_id: node_id.to_string(),
                                old_index: old,
                                new_index: actual_new,
                            });
                        }
                    }
                }
                if let Some(act) = recorded {
                    self.history.push(act);
                }
                Ok(self.build_workspace_payload())
            }

            "create_group" => {
                let name = str_arg("name").trim();
                if name.is_empty() {
                    return Err(RpcError::new("invalid", "请输入分组名称。"));
                }
                let template = str_arg("template");
                let tpl = if template.is_empty() { "empty" } else { template };
                let gid = self
                    .current_group_id()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let enter = bool_arg("enter", true);
                if let Some(ref mut sess) = self.session {
                    let grp = create_template_group(&sess.ram_key, tpl, name);
                    let new_id = grp.id.clone();
                    sess.vault
                        .add_child(&gid, grp)
                        .map_err(|e| RpcError::new("create_failed", e.to_string()))?;
                    sess.dirty = true;
                    self.expanded_ids.insert(gid);
                    if enter {
                        self.current_node_id = Some(new_id);
                    }
                }
                Ok(self.build_workspace_payload())
            }

            "create_field" => {
                let name = str_arg("name").trim();
                if name.is_empty() {
                    return Err(RpcError::new("invalid", "字段名称不能为空。"));
                }
                let kind = Self::parse_field_kind(str_arg("kind"));
                let value = Zeroizing::new(str_arg("value").to_string());
                let tags: Vec<String> = params
                    .get("tags")
                    .and_then(|v| {
                        if let Some(s) = v.as_str() {
                            Some(
                                s.split([',', '，'])
                                    .map(|x| x.trim().to_string())
                                    .filter(|x| !x.is_empty())
                                    .collect::<Vec<_>>(),
                            )
                        } else {
                            v.as_array().map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                                    .filter(|s| !s.is_empty())
                                    .collect::<Vec<_>>()
                            })
                        }
                    })
                    .unwrap_or_default();
                let note = str_arg("note").trim();
                let gid = self
                    .current_group_id()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                if let Some(ref mut sess) = self.session {
                    let fld = VaultNode::make_field(&sess.ram_key, name, value.as_str(), kind, tags, note);
                    sess.vault
                        .add_child(&gid, fld)
                        .map_err(|e| RpcError::new("create_failed", e.to_string()))?;
                    sess.dirty = true;
                }
                Ok(self.build_workspace_payload())
            }

            "get_field_for_edit" => {
                let id = str_arg("id");
                let sess = self
                    .session
                    .as_ref()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let node = sess
                    .vault
                    .find_by_id(id)
                    .ok_or_else(|| RpcError::new("not_found", "节点不存在"))?;
                let val = node
                    .read_field_value(&sess.ram_key)
                    .map(|z| z.as_str().to_string())
                    .unwrap_or_default();
                Ok(json!({
                    "id": node.id,
                    "name": node.name,
                    "kind": Self::field_kind_str(node.field_kind),
                    "value": val,
                    "tags": node.tags.join(", "),
                    "note": node.note,
                }))
            }

            "update_field" => {
                let id = str_arg("id");
                let name = str_arg("name").trim();
                if name.is_empty() {
                    return Err(RpcError::new("invalid", "字段名称不能为空。"));
                }
                let kind = Self::parse_field_kind(str_arg("kind"));
                let value = Zeroizing::new(str_arg("value").to_string());
                let tags: Vec<String> = str_arg("tags")
                    .split([',', '，'])
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
                let note = str_arg("note").trim();
                let mut recorded = None;
                if let Some(ref mut sess) = self.session {
                    if let Some(parent_id) = sess.vault.find_parent_id(id) {
                        let idx = sess
                            .vault
                            .find_by_id(&parent_id)
                            .and_then(|p| p.children.iter().position(|c| c.id == id))
                            .unwrap_or(0);
                        let ram_key = *sess.ram_key;
                        if let Some(node) = sess.vault.find_by_id_mut(id) {
                            let before = FieldSnapshot::from_node(node, parent_id.clone(), idx);
                            node.name = name.to_string();
                            node.set_field_value(&ram_key, kind, &value);
                            node.tags = tags;
                            node.note = note.to_string();
                            let after = FieldSnapshot::from_node(node, parent_id, idx);
                            recorded = Some(HistoryAction::FieldEdit { before, after });
                            sess.vault.touch();
                            sess.dirty = true;
                        }
                    }
                }
                if let Some(act) = recorded {
                    self.history.push(act);
                }
                Ok(self.build_workspace_payload())
            }

            "rename_node" => {
                let id = str_arg("id");
                let name = str_arg("name").trim();
                if name.is_empty() {
                    return Err(RpcError::new("invalid", "名称不能为空。"));
                }
                if let Some(ref mut sess) = self.session {
                    let is_root = sess.vault.root.id == id;
                    if let Some(node) = sess.vault.find_by_id_mut(id) {
                        node.name = name.to_string();
                        node.touch();
                        if is_root {
                            sess.vault.name = name.to_string();
                        }
                        sess.vault.touch();
                        sess.dirty = true;
                    }
                }
                Ok(self.build_workspace_payload())
            }

            "delete_node" => {
                let id = str_arg("id");
                let mut recorded = None;
                if let Some(ref mut sess) = self.session {
                    if let Ok((parent_id, idx, mut removed)) = sess.vault.remove_node(id) {
                        if removed.node_type == NodeType::Field {
                            let snap = FieldSnapshot::from_node(&removed, parent_id, idx);
                            recorded = Some(HistoryAction::FieldDelete { snapshot: snap });
                        }
                        removed.scrub();
                        sess.dirty = true;
                        self.revealed_ids.remove(id);
                        if self.current_node_id.as_deref() == Some(id) {
                            self.current_node_id = Some(sess.vault.root.id.clone());
                        }
                    }
                }
                if let Some(act) = recorded {
                    self.history.push(act);
                }
                Ok(self.build_workspace_payload())
            }

            "undo" => {
                if let Some(ref mut sess) = self.session {
                    if self.history.undo(&mut sess.vault).unwrap_or(false) {
                        sess.dirty = true;
                    }
                }
                Ok(self.build_workspace_payload())
            }

            "redo" => {
                if let Some(ref mut sess) = self.session {
                    if self.history.redo(&mut sess.vault).unwrap_or(false) {
                        sess.dirty = true;
                    }
                }
                Ok(self.build_workspace_payload())
            }

            "toggle_reveal" => {
                let id = str_arg("id").to_string();
                if !self.revealed_ids.remove(&id) {
                    self.revealed_ids.insert(id);
                }
                Ok(self.build_workspace_payload())
            }

            "copy_field" => {
                let id = str_arg("id");
                let timeout = self.settings.settings.clipboard_clear_seconds;
                let (is_secret, val) = {
                    let sess = self
                        .session
                        .as_ref()
                        .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                    let node = sess
                        .vault
                        .find_by_id(id)
                        .ok_or_else(|| RpcError::new("not_found", "节点不存在"))?;
                    let v = node
                        .read_field_value(&sess.ram_key)
                        .map_err(|e| RpcError::new("read_failed", e.to_string()))?;
                    (node.field_kind == FieldKind::Secret, v)
                };
                if is_secret {
                    host.copy_secret(val.as_str(), timeout);
                    Ok(json!({ "secret": true, "message": t("common.copied_secret") }))
                } else {
                    host.copy_plain(val.as_str());
                    Ok(json!({ "secret": false, "message": t("common.copied_plain") }))
                }
            }

            "copy_secret_raw" => {
                let text = Zeroizing::new(str_arg("text").to_string());
                let timeout = self.settings.settings.clipboard_clear_seconds;
                host.copy_secret(text.as_str(), timeout);
                Ok(json!({ "secret": true, "message": t("common.copied_secret") }))
            }

            "copy_plain_raw" => {
                let text = str_arg("text");
                host.copy_plain(text);
                Ok(json!({ "secret": false, "message": t("common.copied_plain") }))
            }

            "open_url" => {
                let id = str_arg("id");
                let raw = if !id.is_empty() {
                    let sess = self
                        .session
                        .as_ref()
                        .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                    sess.vault
                        .find_by_id(id)
                        .map(|n| n.plain_value.trim().to_string())
                        .unwrap_or_default()
                } else {
                    str_arg("url").trim().to_string()
                };
                if raw.is_empty() {
                    return Ok(json!({ "opened": false }));
                }
                let url = if raw.contains("://") {
                    raw
                } else {
                    format!("https://{raw}")
                };
                // 仅允许 http/https，防止危险协议注入
                let lower = url.to_ascii_lowercase();
                if !lower.starts_with("http://") && !lower.starts_with("https://") {
                    return Err(RpcError::new("blocked_scheme", "仅支持打开 http/https 网址。"));
                }
                let ok = host.open_external_url(&url);
                Ok(json!({ "opened": ok }))
            }

            "import_files_dialog" => {
                let files = host.pick_open_files("选择要加密导入的文件");
                let paths: Vec<Value> = files
                    .into_iter()
                    .map(|p| Value::String(p.to_string_lossy().into_owned()))
                    .collect();
                if paths.is_empty() {
                    return Ok(json!({ "count": 0, "workspace": self.build_workspace_payload() }));
                }
                self.dispatch(host, "import_paths", json!({ "paths": paths }))
            }

            "import_folder_dialog" => {
                let Some(dir) = host.pick_open_folder("选择要递归导入的文件夹") else {
                    return Ok(json!({ "count": 0, "workspace": self.build_workspace_payload() }));
                };
                self.dispatch(
                    host,
                    "import_paths",
                    json!({ "paths": [dir.to_string_lossy().into_owned()] }),
                )
            }

            "import_paths" => {
                let gid = self
                    .current_group_id()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let mut count = 0usize;
                let mut errors = Vec::new();
                if let Some(arr) = params.get("paths").and_then(|v| v.as_array()) {
                    if let Some(ref mut sess) = self.session {
                        for item in arr {
                            let Some(raw) = item.as_str() else { continue };
                            let p = PathBuf::from(raw);
                            let res = if p.is_dir() {
                                import_directory_node(&sess.ram_key, &p)
                            } else if p.is_file() {
                                import_file_node(&sess.ram_key, &p)
                            } else {
                                continue;
                            };
                            match res {
                                Ok(node) => {
                                    if sess.vault.add_child(&gid, node).is_ok() {
                                        count += 1;
                                    }
                                }
                                Err(e) => errors.push(e.to_string()),
                            }
                        }
                        if count > 0 {
                            sess.dirty = true;
                        }
                    }
                }
                Ok(json!({
                    "count": count,
                    "errors": errors,
                    "workspace": self.build_workspace_payload(),
                }))
            }

            "replace_file_dialog" => {
                let id = str_arg("id");
                let Some(p) = host.pick_open_file("选择替换文件", &[("All Files", &["*"])]) else {
                    return Ok(json!({ "replaced": false, "workspace": self.build_workspace_payload() }));
                };
                self.dispatch(
                    host,
                    "replace_file_path",
                    json!({ "id": id, "path": p.to_string_lossy().into_owned() }),
                )
            }

            "replace_file_path" => {
                let id = str_arg("id");
                let p = PathBuf::from(str_arg("path"));
                let bytes = fs::read(&p).map_err(|e| RpcError::new("io", e.to_string()))?;
                let fname = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file.bin".into());
                if let Some(ref mut sess) = self.session {
                    let ram_key = *sess.ram_key;
                    let node = sess
                        .vault
                        .find_by_id_mut(id)
                        .ok_or_else(|| RpcError::new("not_found", "文件节点不存在"))?;
                    // 替换文件时同步更新节点标题与文件名，保持一致性
                    node.replace_file(&ram_key, &fname, &bytes);
                    sess.vault.touch();
                    sess.dirty = true;
                }
                Ok(json!({ "replaced": true, "workspace": self.build_workspace_payload() }))
            }

            "save_file_as_dialog" => {
                let id = str_arg("id");
                let (default_name, bytes) = {
                    let sess = self
                        .session
                        .as_ref()
                        .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                    let node = sess
                        .vault
                        .find_by_id(id)
                        .ok_or_else(|| RpcError::new("not_found", "文件不存在"))?;
                    let fname = if node.filename.is_empty() {
                        &node.name
                    } else {
                        &node.filename
                    };
                    let b = node
                        .read_file_bytes(&sess.ram_key)
                        .map_err(|e| RpcError::new("read_failed", e.to_string()))?;
                    (fname.to_string(), b)
                };
                if let Some(dest) =
                    host.pick_save_file("另存为", &default_name, &[("All Files", &["*"])])
                {
                    fs::write(&dest, bytes.as_slice())
                        .map_err(|e| RpcError::new("io", e.to_string()))?;
                    return Ok(json!({ "saved": true, "path": dest.to_string_lossy().into_owned() }));
                }
                Ok(json!({ "saved": false }))
            }

            "export_node_dialog" => {
                let id = str_arg("id");
                let Some(dest) = host.pick_open_folder("选择导出目录") else {
                    return Ok(json!({ "exported": 0 }));
                };
                self.dispatch(
                    host,
                    "export_node_to_path",
                    json!({ "id": id, "dest_dir": dest.to_string_lossy().into_owned() }),
                )
            }

            "export_node_to_path" => {
                let id = str_arg("id");
                let dest = PathBuf::from(str_arg("dest_dir"));
                let sess = self
                    .session
                    .as_ref()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let target_id = if id.is_empty() {
                    self.current_group_id().unwrap_or_else(|| sess.vault.root.id.clone())
                } else {
                    id.to_string()
                };
                let node = sess
                    .vault
                    .find_by_id(&target_id)
                    .ok_or_else(|| RpcError::new("not_found", "节点不存在"))?;
                let exported = export_node_to_dir(&sess.ram_key, node, &dest)
                    .map_err(|e| RpcError::new("export_failed", e.to_string()))?;
                Ok(json!({
                    "exported": exported.len(),
                    "paths": exported.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                }))
            }

            "probe_drag_out" => {
                let res = host.probe_os_drop_target();
                let kind = match res.kind {
                    DropTargetKind::Internal => "internal",
                    DropTargetKind::Directory => "directory",
                    DropTargetKind::Forbidden => "forbidden",
                };
                Ok(json!({
                    "kind": kind,
                    "path": res.path.map(|p| p.to_string_lossy().into_owned()),
                    "reason": res.reason,
                    "screen_x": res.screen_x,
                    "screen_y": res.screen_y,
                }))
            }

            "plan_drag_out" => {
                let node_id = str_arg("node_id");
                let target_dir = PathBuf::from(str_arg("target_dir"));
                if !target_dir.is_dir() {
                    return Err(RpcError::new("invalid_target", "目标目录无效或不存在。"));
                }
                let sess = self
                    .session
                    .as_ref()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let node = sess
                    .vault
                    .find_by_id(node_id)
                    .ok_or_else(|| RpcError::new("not_found", "节点不存在"))?;
                let mut planned = Vec::new();
                self.collect_drag_out_files(node, &sess.ram_key, "", &mut planned);
                let mut conflicts = Vec::new();
                for pf in &planned {
                    let full = target_dir.join(&pf.rel_path);
                    if full.is_file() {
                        let existing_size = fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
                        conflicts.push(DragOutConflict {
                            relative_path: pf.rel_path.clone(),
                            target_path: full.to_string_lossy().into_owned(),
                            existing_size,
                            source_size: pf.source_size,
                        });
                    }
                }
                let dest_root = if node.node_type == NodeType::Group {
                    target_dir
                        .join(sanitize_filename(&node.name, "group"))
                        .to_string_lossy()
                        .into_owned()
                } else {
                    target_dir.to_string_lossy().into_owned()
                };
                Ok(json!(DragOutPlan {
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    is_folder: node.node_type == NodeType::Group,
                    target_dir: target_dir.to_string_lossy().into_owned(),
                    destination_root: dest_root,
                    total_files: planned.len(),
                    conflicts,
                }))
            }

            "execute_drag_out" => {
                let node_id = str_arg("node_id");
                let target_dir = PathBuf::from(str_arg("target_dir"));
                if !target_dir.is_dir() {
                    return Err(RpcError::new("invalid_target", "目标目录无效或不存在。"));
                }
                let mode = str_arg("overwrite_mode");
                let overwrite_set: HashSet<String> = params
                    .get("overwrite_paths")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();

                let sess = self
                    .session
                    .as_ref()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let node = sess
                    .vault
                    .find_by_id(node_id)
                    .ok_or_else(|| RpcError::new("not_found", "节点不存在"))?;
                let mut planned = Vec::new();
                self.collect_drag_out_files(node, &sess.ram_key, "", &mut planned);

                let mut written = 0usize;
                let mut skipped = 0usize;
                for pf in planned {
                    let full = target_dir.join(&pf.rel_path);
                    if full.exists() {
                        let allow = match mode {
                            "overwrite_all" => true,
                            "per_file" => overwrite_set.contains(&pf.rel_path),
                            _ => false,
                        };
                        if !allow {
                            skipped += 1;
                            continue;
                        }
                    }
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| RpcError::new("io", e.to_string()))?;
                    }
                    let src_node = sess
                        .vault
                        .find_by_id(&pf.node_id)
                        .ok_or_else(|| RpcError::new("not_found", "源节点不存在"))?;
                    let bytes = if pf.is_field_summary {
                        if src_node.node_type == NodeType::Group {
                            Self::format_group_summary_bytes(src_node, &sess.ram_key)
                        } else {
                            Self::format_field_summary_bytes(src_node, &sess.ram_key)
                        }
                    } else {
                        src_node
                            .read_file_bytes(&sess.ram_key)
                            .map_err(|e| RpcError::new("read_failed", e.to_string()))?
                    };
                    fs::write(&full, bytes.as_slice())
                        .map_err(|e| RpcError::new("io", e.to_string()))?;
                    written += 1;
                }
                Ok(json!({ "written": written, "skipped": skipped }))
            }

            "search_vault" => {
                let query = str_arg("query");
                let include_secrets = bool_arg("include_secrets", false);
                let sess = self
                    .session
                    .as_ref()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let hits: Vec<Value> = search_vault(&sess.vault, &sess.ram_key, query, include_secrets)
                    .into_iter()
                    .map(|h| {
                        json!({
                            "id": h.node_id,
                            "name": h.node_name,
                            "node_type": Self::node_type_str(h.node_type),
                            "matched_in": h.matched_in,
                            "preview": h.preview,
                            "path_text": h.path_names.join(" / "),
                        })
                    })
                    .collect();
                Ok(json!({ "hits": hits }))
            }

            "generate_password" => {
                let opts = PasswordOptions {
                    length: i64_arg("length", 20).clamp(8, 64) as usize,
                    use_upper: bool_arg("upper", true),
                    use_lower: bool_arg("lower", true),
                    use_digits: bool_arg("digits", true),
                    use_symbols: bool_arg("symbols", true),
                    exclude_ambiguous: bool_arg("no_ambig", true),
                };
                let pwd = generate_password(&opts);
                let st = evaluate_password_strength(&pwd);
                Ok(json!({
                    "password": pwd.as_str(),
                    "score": st.score,
                    "label": st.label,
                    "entropy_bits": st.entropy_bits,
                }))
            }

            "get_security_state" => self.build_security_state(),

            "verify_old_password" => {
                let pwd = str_arg("password");
                let ok = self
                    .session
                    .as_ref()
                    .map(|s| s.verify_password(pwd))
                    .unwrap_or(false);
                Ok(json!({
                    "ok": ok,
                    "status": t(if ok { "sec.old_pwd_ok" } else { "sec.old_pwd_bad" }),
                }))
            }

            "apply_credentials" => {
                let pwd_chk = bool_arg("update_password", false);
                let kf_chk = bool_arg("update_keyfile", false);
                let del_pwd = bool_arg("delete_password", false);
                let del_kf = bool_arg("delete_keyfile", false);
                let rot = bool_arg("rotate_secret", false);
                let shred = bool_arg("shred_backups", true);
                let old_pwd = str_arg("old_password");
                let new_pwd = str_arg("new_password");
                let confirm_pwd = str_arg("confirm_password");
                let kf_path = str_arg("keyfile_path").trim();
                let bak = self.settings.settings.backup_on_save;

                let (cur_mode, has_verifier, existing_kf_hash, has_rec) = {
                    let sess = self
                        .session
                        .as_ref()
                        .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                    (
                        sess.primary_slot()
                            .map(|s| s.auth_mode)
                            .unwrap_or(AuthMode::Password),
                        sess.has_session_password_verifier(),
                        sess.session_keyfile_hash(),
                        sess.has_recovery_slot(),
                    )
                };
                let cur_pwd = matches!(cur_mode, AuthMode::Password | AuthMode::PasswordAndKeyfile);
                let cur_kf = matches!(cur_mode, AuthMode::Keyfile | AuthMode::PasswordAndKeyfile);
                let final_pwd = (cur_pwd && !del_pwd) || pwd_chk;
                let final_kf = (cur_kf && !del_kf) || kf_chk;

                if !pwd_chk && !kf_chk && !del_pwd && !del_kf && !rot {
                    return Err(RpcError::new("invalid", "请先选择要变更的项。"));
                }
                if !final_pwd && !final_kf {
                    return Err(RpcError::new("last_cred", t("sec.last_cred_tip")));
                }
                if cur_pwd && has_verifier {
                    let ok = self
                        .session
                        .as_ref()
                        .map(|s| s.verify_password(old_pwd))
                        .unwrap_or(false);
                    if !ok {
                        return Err(RpcError::new("bad_old_pwd", "请先输入正确的旧主密码。"));
                    }
                }
                let eff_pwd = if final_pwd {
                    if pwd_chk {
                        if new_pwd.is_empty() || new_pwd != confirm_pwd {
                            return Err(RpcError::new("invalid", "请核对两次输入的新主密码。"));
                        }
                        Some(new_pwd.to_string())
                    } else {
                        Some(old_pwd.to_string())
                    }
                } else {
                    None
                };

                let creds = if final_pwd && final_kf {
                    if kf_chk {
                        if !Path::new(kf_path).is_file() {
                            return Err(RpcError::new("invalid", "请选择有效的密钥文件。"));
                        }
                        Credentials::password_and_keyfile(eff_pwd.unwrap(), kf_path)
                    } else if let Some(kh) = existing_kf_hash {
                        Credentials::password_and_keyfile_hash(eff_pwd.unwrap(), kh)
                    } else {
                        return Err(RpcError::new("invalid", "请重新选择当前密钥文件。"));
                    }
                } else if final_pwd {
                    Credentials::password_only(eff_pwd.unwrap())
                } else if kf_chk {
                    if !Path::new(kf_path).is_file() {
                        return Err(RpcError::new("invalid", "请选择有效的密钥文件。"));
                    }
                    Credentials::keyfile_path(kf_path)
                } else if let Some(kh) = existing_kf_hash {
                    Credentials::keyfile_hash(kh)
                } else {
                    return Err(RpcError::new("invalid", "请重新选择当前密钥文件。"));
                };

                let kdf = self.effective_kdf();
                let mut issued_rec: Option<String> = None;
                let sess = self
                    .session
                    .as_mut()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                if rot {
                    let rk = if has_rec {
                        let k = generate_recovery_key();
                        issued_rec = Some(k.as_str().to_string());
                        Some(k)
                    } else {
                        None
                    };
                    rotate_secret_factor_and_save(
                        sess,
                        &creds,
                        rk.as_ref().map(|z| z.as_str()),
                        bak,
                        shred,
                        Some(kdf),
                    )
                    .map_err(|e| RpcError::new("rotate_failed", Self::format_err(&e, false)))?;
                } else {
                    let slot = wrap_dek_dual(&sess.dek, &sess.vault.vault_id, &creds, SlotType::Primary, &kdf)
                        .map_err(|e| RpcError::new("crypto", e.to_string()))?;
                    let mut slots = vec![slot];
                    if let Some(r) = sess.recovery_slot().cloned() {
                        slots.push(r);
                    }
                    sess.kdf_params = kdf;
                    update_vault_slots(sess, slots, bak)
                        .map_err(|e| RpcError::new("save_failed", Self::format_err(&e, false)))?;
                    sess.set_session_auth_material(Some(&creds));
                }

                Ok(json!({
                    "new_recovery_key": issued_rec,
                    "security": self.build_security_state()?,
                }))
            }

            "rotate_recovery_key" => {
                let bak = self.settings.settings.backup_on_save;
                let kdf = self.effective_kdf();
                let new_key = generate_recovery_key();
                let sess = self
                    .session
                    .as_mut()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let rc = Credentials::recovery_key(new_key.as_str());
                let rec_slot = wrap_dek_dual(&sess.dek, &sess.vault.vault_id, &rc, SlotType::Recovery, &kdf)
                    .map_err(|e| RpcError::new("crypto", e.to_string()))?;
                let mut slots: Vec<_> = sess
                    .key_slots
                    .iter()
                    .filter(|s| s.slot_type != SlotType::Recovery)
                    .cloned()
                    .collect();
                slots.push(rec_slot);
                update_vault_slots(sess, slots, bak)
                    .map_err(|e| RpcError::new("save_failed", Self::format_err(&e, false)))?;
                Ok(json!({
                    "recovery_key": new_key.as_str(),
                    "security": self.build_security_state()?,
                }))
            }

            "disable_recovery_key" => {
                let bak = self.settings.settings.backup_on_save;
                let sess = self
                    .session
                    .as_mut()
                    .ok_or_else(|| RpcError::new("locked", "Vault is locked"))?;
                let slots: Vec<_> = sess
                    .key_slots
                    .iter()
                    .filter(|s| s.slot_type != SlotType::Recovery)
                    .cloned()
                    .collect();
                update_vault_slots(sess, slots, bak)
                    .map_err(|e| RpcError::new("save_failed", Self::format_err(&e, false)))?;
                Ok(json!({ "security": self.build_security_state()? }))
            }

            "save_general_settings" => {
                let auto_lock = i64_arg("auto_lock_minutes", self.settings.settings.auto_lock_minutes as i64).clamp(0, 240) as u32;
                let backup = bool_arg("backup_on_save", self.settings.settings.backup_on_save);
                let anti_shot = bool_arg("anti_screenshot", self.settings.settings.anti_screenshot);
                let sleep_lock = bool_arg("lock_on_system_sleep", self.settings.settings.lock_on_system_sleep);
                self.settings.settings.auto_lock_minutes = auto_lock;
                self.settings.settings.backup_on_save = backup;
                self.settings.settings.anti_screenshot = anti_shot;
                self.settings.settings.lock_on_system_sleep = sleep_lock;
                self.settings.save();

                if let Some(ref mut sess) = self.session {
                    let new_name = params.get("vault_name").and_then(|v| v.as_str()).map(|s| s.trim());
                    let new_hint = params.get("hint").and_then(|v| v.as_str()).map(|s| s.trim());
                    let mut changed = false;
                    if let Some(n) = new_name {
                        if !n.is_empty() && n != sess.vault.name {
                            sess.vault.name = n.to_string();
                            sess.vault.root.name = n.to_string();
                            changed = true;
                        }
                    }
                    if let Some(h) = new_hint {
                        if h != sess.vault.hint {
                            sess.vault.hint = h.to_string();
                            changed = true;
                        }
                    }
                    if changed {
                        sess.dirty = true;
                        save_vault_session(sess, backup)
                            .map_err(|e| RpcError::new("save_failed", Self::format_err(&e, false)))?;
                    }
                }
                host.apply_window_defense(anti_shot, self.is_dark());
                Ok(json!({
                    "defense_active": host.is_window_capture_protected(),
                    "security": self.build_security_state()?,
                    "workspace": self.build_workspace_payload(),
                }))
            }

            "export_recovery_html" => {
                let rk = str_arg("recovery_key");
                let (vname, vid, ts) = self
                    .session
                    .as_ref()
                    .map(|s| (s.vault.name.clone(), s.vault.vault_id.clone(), s.vault.updated_at.clone()))
                    .unwrap_or_else(|| ("Cipher Book".into(), String::new(), cipherbook_vault::local_now_str()));
                let html = render_recovery_card_html(&vname, &vid, rk, &ts);
                if let Some(p) = host.pick_save_file(
                    "导出恢复卡 (HTML)",
                    "cipherbook-recovery-card.html",
                    &[("HTML", &["html"])],
                ) {
                    fs::write(&p, html.as_bytes()).map_err(|e| RpcError::new("io", e.to_string()))?;
                    return Ok(json!({ "saved": true, "path": p.to_string_lossy().into_owned() }));
                }
                Ok(json!({ "saved": false }))
            }

            "export_recovery_txt" => {
                let rk = str_arg("recovery_key");
                let (vname, vid, ts) = self
                    .session
                    .as_ref()
                    .map(|s| (s.vault.name.clone(), s.vault.vault_id.clone(), s.vault.updated_at.clone()))
                    .unwrap_or_else(|| ("Cipher Book".into(), String::new(), cipherbook_vault::local_now_str()));
                let txt = render_recovery_card_text(&vname, &vid, rk, &ts);
                if let Some(p) = host.pick_save_file(
                    "导出纯文本恢复卡 (TXT)",
                    "cipherbook-recovery-card.txt",
                    &[("Text", &["txt"])],
                ) {
                    fs::write(&p, txt.as_bytes()).map_err(|e| RpcError::new("io", e.to_string()))?;
                    return Ok(json!({ "saved": true, "path": p.to_string_lossy().into_owned() }));
                }
                Ok(json!({ "saved": false }))
            }

            "get_defense_status" => Ok(json!({
                "anti_screenshot": self.settings.settings.anti_screenshot,
                "defense_active": host.is_window_capture_protected(),
            })),

            _ => Err(RpcError::new("unknown_method", format!("Unsupported RPC method: {method}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use uuid::Uuid;

    #[derive(Default)]
    struct MockHost {
        last_secret: RefCell<String>,
        last_plain: RefCell<String>,
        capture_protected: RefCell<bool>,
    }

    impl PlatformHost for MockHost {
        fn capabilities(&self) -> HostCapabilities {
            HostCapabilities {
                platform_name: "test".into(),
                desktop_drag_out: true,
                anti_screenshot: true,
                sleep_lock: true,
                file_pickers: true,
            }
        }
        fn copy_secret(&self, text: &str, _timeout_secs: u32) {
            *self.last_secret.borrow_mut() = text.to_string();
        }
        fn copy_plain(&self, text: &str) {
            *self.last_plain.borrow_mut() = text.to_string();
        }
        fn clear_clipboard_if_owned(&self) {
            self.last_secret.borrow_mut().clear();
        }
        fn pick_open_file(&self, _t: &str, _f: &[(&str, &[&str])]) -> Option<PathBuf> {
            None
        }
        fn pick_open_files(&self, _t: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn pick_open_folder(&self, _t: &str) -> Option<PathBuf> {
            None
        }
        fn pick_save_file(&self, _t: &str, _d: &str, _f: &[(&str, &[&str])]) -> Option<PathBuf> {
            None
        }
        fn open_external_url(&self, _u: &str) -> bool {
            true
        }
        fn apply_window_defense(&self, anti_screenshot: bool, _dark: bool) {
            *self.capture_protected.borrow_mut() = anti_screenshot;
        }
        fn is_window_capture_protected(&self) -> bool {
            *self.capture_protected.borrow()
        }
    }

    fn fast_kdf() -> KdfParams {
        KdfParams {
            name: "argon2id".into(),
            time_cost: 1,
            memory_cost: 8192,
            parallelism: 1,
            hash_len: 64,
        }
    }

    #[test]
    fn rpc_full_workflow_drag_out_merge_and_credentials() {
        let tmp = std::env::temp_dir().join(format!("cb_core_api_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let vault_path = tmp.join("api.cbk");
        let kf_path = tmp.join("api.cbkey");
        let out_dir = tmp.join("export_out");
        let sample_v1 = tmp.join("alpha.txt");
        let sample_v2 = tmp.join("beta.txt");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(&sample_v1, b"v1-data").unwrap();
        fs::write(&sample_v2, b"v2-new-data").unwrap();
        generate_keyfile(&kf_path).unwrap();

        let host = MockHost::default();
        let settings = SettingsManager::load(Some(tmp.join("settings.json")));
        let mut svc = AppService::new(settings);
        svc.test_kdf_override = Some(fast_kdf());

        // 1. Create vault with 256-bit recovery key
        let created = svc
            .dispatch(
                &host,
                "create_vault",
                json!({
                    "name": "ApiVault",
                    "path": vault_path.to_string_lossy(),
                    "mode": 0,
                    "password": "Pass!123",
                    "confirm": "Pass!123",
                    "enable_recovery": true,
                }),
            )
            .unwrap();
        assert!(created["recovery_key"].as_str().unwrap().len() >= 52);

        // 2. Nested groups + tree_drop_move outdent
        let root_id = svc.session.as_ref().unwrap().vault.root.id.clone();
        svc.dispatch(&host, "create_group", json!({ "name": "Parent", "enter": true })).unwrap();
        let parent_id = svc.current_node_id.clone().unwrap();
        svc.dispatch(&host, "create_group", json!({ "name": "Child", "enter": false })).unwrap();
        let child_id = svc.session.as_ref().unwrap().vault.find_by_id(&parent_id).unwrap().children[0].id.clone();

        // Outdent Child back to root
        svc.dispatch(
            &host,
            "tree_drop_move",
            json!({ "node_id": child_id, "target_parent_id": root_id, "insert_index": 0 }),
        )
        .unwrap();
        let root_children = &svc.session.as_ref().unwrap().vault.root.children;
        assert_eq!(root_children.len(), 2);
        assert_eq!(root_children[0].name, "Child");

        // 3. Import file, replace file (title sync), drag-out conflict merge
        svc.dispatch(&host, "select_node", json!({ "id": parent_id })).unwrap();
        svc.dispatch(
            &host,
            "import_paths",
            json!({ "paths": [sample_v1.to_string_lossy()] }),
        )
        .unwrap();
        let file_id = svc.session.as_ref().unwrap().vault.find_by_id(&parent_id).unwrap().children[0].id.clone();
        svc.dispatch(
            &host,
            "replace_file_path",
            json!({ "id": file_id, "path": sample_v2.to_string_lossy() }),
        )
        .unwrap();
        assert_eq!(
            svc.session.as_ref().unwrap().vault.find_by_id(&file_id).unwrap().name,
            "beta.txt"
        );

        // Pre-seed conflicting file and verify plan + overwrite_all
        fs::create_dir_all(out_dir.join("Parent")).unwrap();
        fs::write(out_dir.join("Parent").join("beta.txt"), b"old-existing").unwrap();
        let plan = svc
            .dispatch(
                &host,
                "plan_drag_out",
                json!({ "node_id": parent_id, "target_dir": out_dir.to_string_lossy() }),
            )
            .unwrap();
        assert_eq!(plan["conflicts"].as_array().unwrap().len(), 1);
        svc.dispatch(
            &host,
            "execute_drag_out",
            json!({
                "node_id": parent_id,
                "target_dir": out_dir.to_string_lossy(),
                "overwrite_mode": "overwrite_all",
            }),
        )
        .unwrap();
        assert_eq!(fs::read(out_dir.join("Parent").join("beta.txt")).unwrap(), b"v2-new-data");

        // 4. Add keyfile, reject deleting last factor, staged delete password, rotate secret factor
        svc.dispatch(
            &host,
            "apply_credentials",
            json!({
                "old_password": "Pass!123",
                "update_keyfile": true,
                "keyfile_path": kf_path.to_string_lossy(),
            }),
        )
        .unwrap();
        let err = svc.dispatch(
            &host,
            "apply_credentials",
            json!({ "old_password": "Pass!123", "delete_password": true, "delete_keyfile": true }),
        );
        assert!(err.is_err());

        let rot = svc
            .dispatch(
                &host,
                "apply_credentials",
                json!({
                    "old_password": "Pass!123",
                    "delete_password": true,
                    "rotate_secret": true,
                    "shred_backups": true,
                }),
            )
            .unwrap();
        assert!(rot["new_recovery_key"].as_str().is_some());

        svc.dispatch(&host, "lock_vault", json!({})).unwrap();
        assert!(svc.session.is_none());

        // Reopen with keyfile only
        svc.dispatch(
            &host,
            "unlock_vault",
            json!({ "path": vault_path.to_string_lossy(), "keyfile_path": kf_path.to_string_lossy() }),
        )
        .unwrap();
        assert!(svc.session.is_some());

        let _ = fs::remove_dir_all(&tmp);
    }
}
