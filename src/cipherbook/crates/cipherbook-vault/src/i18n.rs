//! 中英文双语国际化与错误消息本地化映射。

use std::collections::HashSet;
use std::sync::RwLock;

use cipherbook_crypto::CryptoError;

static CURRENT_LANG: RwLock<&'static str> = RwLock::new("zh");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Zh,
    En,
}

impl Language {
    pub fn from_code(code: &str) -> Self {
        if code.trim().eq_ignore_ascii_case("en") {
            Language::En
        } else {
            Language::Zh
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Language::Zh => "zh",
            Language::En => "en",
        }
    }
}

pub fn get_language() -> Language {
    let guard = CURRENT_LANG.read().unwrap_or_else(|e| e.into_inner());
    Language::from_code(&guard)
}

pub fn set_language(lang: Language) -> Language {
    let mut guard = CURRENT_LANG.write().unwrap_or_else(|e| e.into_inner());
    *guard = lang.code();
    lang
}

pub const ZH_TABLE: &[(&str, &str)] = &[
    // Common
    ("common.browse", "浏览..."),
    ("common.save", "保存"),
    ("common.cancel", "取消"),
    ("common.confirm", "确定"),
    ("common.close", "关闭"),
    ("common.done", "完成"),
    ("common.delete", "删除"),
    ("common.rename", "重命名"),
    ("common.edit", "编辑"),
    ("common.copy", "复制"),
    ("common.create", "创建"),
    ("common.empty", "(空)"),
    ("common.lang_toggle_btn", "EN"),
    ("common.theme_toggle_tip", "切换深色 / 浅色主题"),
    ("common.help_tip", "使用说明"),
    ("common.copied_title", "已复制"),
    ("common.copied_plain", "已复制到剪贴板"),
    ("common.copied_secret", "机密已复制：粘贴一次后立即清除，未粘贴则在 5 分钟后清除"),
    ("common.credential_warning", "重要提醒：您需要注意保管好 Cipher Book 的密码凭证，一旦缺失将无法复原！"),
    // Auth modes
    ("auth.password", "仅主密码"),
    ("auth.keyfile", "仅密钥文件"),
    ("auth.password_and_keyfile", "主密码 + 密钥文件（双因子）"),
    // Strength & search
    ("strength.none", "未输入"),
    ("strength.very_weak", "极弱"),
    ("strength.weak", "弱"),
    ("strength.medium", "中"),
    ("strength.strong", "强"),
    ("strength.very_strong", "极强"),
    ("search.match.name", "名称"),
    ("search.match.tag", "标签"),
    ("search.match.note", "备注"),
    ("search.match.value", "字段值"),
    ("search.match.filename", "文件名"),
    // Models / templates
    ("model.default_vault", "我的保险库"),
    ("tpl.login.url", "网址"),
    ("tpl.login.user", "用户名 / 邮箱"),
    ("tpl.login.pwd", "密码"),
    ("tpl.login.note", "备注"),
    ("tpl.server.host", "主机地址"),
    ("tpl.server.port", "端口"),
    ("tpl.server.user", "用户名"),
    ("tpl.server.pwd", "密码"),
    ("tpl.server.note", "SSH 私钥 / 备注"),
    ("tpl.card.holder", "持卡人"),
    ("tpl.card.number", "卡号"),
    ("tpl.card.expiry", "有效期"),
    ("tpl.card.cvv", "安全码 (CVV)"),
    ("tpl.card.note", "备注"),
    ("tpl.note.content", "安全笔记"),
    // Unlock / Create
    ("unlock.subtitle", "双算法级联加密文件/密码的保险库"),
    ("unlock.tab.open", "打开保险库"),
    ("unlock.tab.create", "新建保险库"),
    ("unlock.recent_label", "最近打开"),
    ("unlock.file_label", "保险库文件 (.cbk)"),
    ("unlock.file_ph", "选择或输入 .cbk 文件路径..."),
    ("unlock.pwd_label", "主密码"),
    ("unlock.pwd_ph", "输入主密码解锁..."),
    ("unlock.kf_label", "密钥文件 (.cbkey)"),
    ("unlock.kf_ph", "选择配套密钥文件..."),
    ("unlock.open_btn", "解锁保险库"),
    ("unlock.recovery_link", "忘记密码或密钥文件？使用应急恢复码找回"),
    ("unlock.no_recovery_msg", "本保险库未支持恢复码找回"),
    ("unlock.hint_prefix", "密码提示："),
    ("unlock.create_name_label", "保险库名称"),
    ("unlock.create_path_label", "保存路径 (.cbk)"),
    ("unlock.create_mode_label", "解锁凭据模式"),
    ("unlock.create_confirm_ph", "再次确认主密码"),
    ("unlock.create_kf_gen", "一键生成密钥文件"),
    ("unlock.create_hint_label", "密码提示语（可选，明文存储，切勿填密码）"),
    ("unlock.create_rec_check", "启用应急恢复码（强烈推荐）"),
    ("unlock.create_btn", "创建并打开保险库"),
    // Workspace
    ("ws.dirty_badge", "未保存"),
    ("ws.search_ph", "全树搜索名称、标签、网址、文件名..."),
    ("ws.search_secrets", "搜密码值"),
    ("ws.save_btn", "保存"),
    ("ws.lock_btn", "锁定"),
    ("ws.undo_btn", "撤销"),
    ("ws.redo_btn", "重做"),
    ("ws.pgen_btn", "生成密码"),
    ("ws.settings_btn", "安全与设置"),
    ("ws.new_group_btn", "新建分组"),
    ("ws.new_field_btn", "新建字段"),
    ("ws.import_file_btn", "导入文件"),
    ("ws.import_dir_btn", "导入文件夹"),
    ("ws.export_group_btn", "导出分组"),
    ("ws.expand_all_btn", "展开全部"),
    ("ws.collapse_all_btn", "折叠全部"),
    ("ws.replace_file_btn", "替换文件"),
    ("ws.save_as_btn", "另存为"),
    ("ws.open_url_btn", "打开网址"),
    ("ws.preview_title", "内容预览"),
    ("ws.reveal_btn", "显示"),
    ("ws.hide_btn", "隐藏"),
    ("ws.up_btn", "上移"),
    ("ws.down_btn", "下移"),
    ("ws.promote_btn", "升至上级"),
    // Security & Settings
    ("sec.title", "安全与系统设置"),
    ("sec.tab.general", "基本信息"),
    ("sec.tab.credentials", "主凭据"),
    ("sec.tab.recovery", "应急恢复"),
    ("sec.tab.client", "偏好与安全"),
    ("sec.current_auth_line", "当前主认证方式："),
    ("sec.pwd_add", "添加主密码"),
    ("sec.pwd_update", "更新主密码"),
    ("sec.kf_add", "添加密钥文件"),
    ("sec.kf_update", "更新密钥文件"),
    ("sec.undo_delete", "撤销删除"),
    ("sec.staged_delete_note", "已标记待删除，点击下方「应用修改」后生效"),
    ("sec.last_cred_tip", "至少需保留 1 种加密凭据，无法删除最后一项。"),
    ("sec.old_pwd_label", "输入旧密码（实时验证身份）"),
    ("sec.old_pwd_ok", "✓ 旧密码正确"),
    ("sec.old_pwd_bad", "✗ 旧密码不正确"),
    ("sec.rotate_secret_chk", "更新秘密因子"),
    ("sec.rotate_secret_desc", "重新生成内部保护因子并彻底重加密整个保险库；如开启了应急恢复，也将一并生成新恢复码并作废旧码。若怀疑文件曾外泄，可同步安全销毁旧 .bak 备份。"),
    ("sec.clean_bak_chk", "同时安全销毁同目录旧 .bak 备份文件"),
    ("sec.apply_cred_btn", "应用修改"),
    ("sec.rec_desc", "应急恢复码可在您忘记主密码或丢失密钥文件时用于找回保险库。如果您需要新的应急恢复码，或怀疑旧码曾泄露，可随时轮换恢复码，旧恢复码将立即作废；也可彻底关闭该恢复入口。"),
    ("sec.rotate_rec_btn", "轮换恢复码并使旧码作废"),
    ("sec.rotate_rec_btn_inactive", "启用并生成应急恢复码"),
    ("sec.disable_rec_btn", "关闭恢复入口"),
    ("sec.rec_status_on", "当前状态：已启用应急恢复码"),
    ("sec.rec_status_off", "当前状态：未启用应急恢复码"),
    ("sec.auto_lock_label", "无操作自动锁定时间（分钟，0 表示关闭）"),
    ("sec.backup_label", "保存前自动创建 .bak 备份文件"),
    ("sec.anti_screenshot_label", "防截屏 / 防录屏保护"),
    ("sec.lock_on_sleep_label", "系统锁屏 (Win+L) 或休眠时自动保存并锁定"),
    ("sec.language_label", "界面语言 / Language"),
    // Recovery
    ("rec.card_title", "应急恢复码（请妥善离线备份）"),
    ("rec.card_desc", "当您遗忘主密码或丢失密钥文件时，凭此应急恢复码可无损找回整个保险库。"),
    ("rec.export_html", "导出恢复卡 (HTML)"),
    ("rec.export_txt", "导出纯文本 (TXT)"),
    ("rec.confirm_chk", "我已将应急恢复码抄写或导出至安全的离线位置"),
    ("rec.unlock_title", "通过应急恢复码找回保险库"),
    ("rec.verify_btn", "验证并解密保险库"),
    ("rec.finish_btn", "完成重设并进入"),
    // Password Generator
    ("pgen.title", "强密码生成器"),
    ("pgen.regen_btn", "重新生成"),
    ("pgen.use_btn", "使用此密码"),
    ("pgen.length", "密码长度"),
    // Help
    ("help.unlock.title", "Cipher Book 入门与解锁说明"),
    ("help.ws.title", "Cipher Book 操作指南"),
    ("help.ack", "我知道了"),
    // Errors
    ("err.auth_failed", "主密码或密钥文件不正确，请核对后重试。"),
    ("err.recovery_auth_failed", "应急恢复码不正确，请核对后重试。"),
    ("err.vault_corrupted", "保险库文件已损坏或被篡改，未通过完整性校验。"),
    ("err.invalid_format", "无效的 Cipher Book 保险库文件或文件格式不受支持。"),
    ("err.file_not_found", "找不到指定的文件，请检查路径是否存在。"),
    ("err.io_failed", "文件读写失败，请检查权限或磁盘空间。"),
];

pub const EN_TABLE: &[(&str, &str)] = &[
    // Common
    ("common.browse", "Browse..."),
    ("common.save", "Save"),
    ("common.cancel", "Cancel"),
    ("common.confirm", "OK"),
    ("common.close", "Close"),
    ("common.done", "Done"),
    ("common.delete", "Delete"),
    ("common.rename", "Rename"),
    ("common.edit", "Edit"),
    ("common.copy", "Copy"),
    ("common.create", "Create"),
    ("common.empty", "(Empty)"),
    ("common.lang_toggle_btn", "中文"),
    ("common.theme_toggle_tip", "Switch Light / Dark Theme"),
    ("common.help_tip", "User Guide"),
    ("common.copied_title", "Copied"),
    ("common.copied_plain", "Copied to clipboard"),
    ("common.copied_secret", "Secret copied: clears immediately after 1 paste, or in 5 min if unused"),
    ("common.credential_warning", "Important: Please keep your Cipher Book credentials safe — once lost, they cannot be recovered!"),
    // Auth modes
    ("auth.password", "Password Only"),
    ("auth.keyfile", "Keyfile Only"),
    ("auth.password_and_keyfile", "Password + Keyfile (2FA)"),
    // Strength & search
    ("strength.none", "Empty"),
    ("strength.very_weak", "Very Weak"),
    ("strength.weak", "Weak"),
    ("strength.medium", "Fair"),
    ("strength.strong", "Strong"),
    ("strength.very_strong", "Very Strong"),
    ("search.match.name", "Name"),
    ("search.match.tag", "Tag"),
    ("search.match.note", "Note"),
    ("search.match.value", "Value"),
    ("search.match.filename", "Filename"),
    // Models / templates
    ("model.default_vault", "My Vault"),
    ("tpl.login.url", "URL"),
    ("tpl.login.user", "Username / Email"),
    ("tpl.login.pwd", "Password"),
    ("tpl.login.note", "Notes"),
    ("tpl.server.host", "Host"),
    ("tpl.server.port", "Port"),
    ("tpl.server.user", "Username"),
    ("tpl.server.pwd", "Password"),
    ("tpl.server.note", "SSH Private Key / Notes"),
    ("tpl.card.holder", "Cardholder"),
    ("tpl.card.number", "Card Number"),
    ("tpl.card.expiry", "Expiry Date"),
    ("tpl.card.cvv", "Security Code (CVV)"),
    ("tpl.card.note", "Notes"),
    ("tpl.note.content", "Secure Note"),
    // Unlock / Create
    ("unlock.subtitle", "Dual-Cipher Encrypted Vault for Files & Passwords"),
    ("unlock.tab.open", "Open Vault"),
    ("unlock.tab.create", "Create Vault"),
    ("unlock.recent_label", "Recent Vaults"),
    ("unlock.file_label", "Vault File (.cbk)"),
    ("unlock.file_ph", "Choose or enter .cbk path..."),
    ("unlock.pwd_label", "Master Password"),
    ("unlock.pwd_ph", "Enter master password..."),
    ("unlock.kf_label", "Keyfile (.cbkey)"),
    ("unlock.kf_ph", "Choose companion keyfile..."),
    ("unlock.open_btn", "Unlock Vault"),
    ("unlock.recovery_link", "Forgot password or keyfile? Recover with emergency key"),
    ("unlock.no_recovery_msg", "This vault does not have recovery enabled"),
    ("unlock.hint_prefix", "Hint: "),
    ("unlock.create_name_label", "Vault Name"),
    ("unlock.create_path_label", "Save Path (.cbk)"),
    ("unlock.create_mode_label", "Unlock Mode"),
    ("unlock.create_confirm_ph", "Confirm master password"),
    ("unlock.create_kf_gen", "Generate Keyfile"),
    ("unlock.create_hint_label", "Hint (optional, stored unencrypted; never enter password)"),
    ("unlock.create_rec_check", "Enable Emergency Recovery Key (recommended)"),
    ("unlock.create_btn", "Create & Open Vault"),
    // Workspace
    ("ws.dirty_badge", "Unsaved"),
    ("ws.search_ph", "Search names, tags, URLs, filenames..."),
    ("ws.search_secrets", "Search Secrets"),
    ("ws.save_btn", "Save"),
    ("ws.lock_btn", "Lock"),
    ("ws.undo_btn", "Undo"),
    ("ws.redo_btn", "Redo"),
    ("ws.pgen_btn", "Generator"),
    ("ws.settings_btn", "Security"),
    ("ws.new_group_btn", "New Group"),
    ("ws.new_field_btn", "New Field"),
    ("ws.import_file_btn", "Import File"),
    ("ws.import_dir_btn", "Import Folder"),
    ("ws.export_group_btn", "Export Group"),
    ("ws.expand_all_btn", "Expand All"),
    ("ws.collapse_all_btn", "Collapse All"),
    ("ws.replace_file_btn", "Replace File"),
    ("ws.save_as_btn", "Save As"),
    ("ws.open_url_btn", "Open URL"),
    ("ws.preview_title", "Content Preview"),
    ("ws.reveal_btn", "Show"),
    ("ws.hide_btn", "Hide"),
    ("ws.up_btn", "Up"),
    ("ws.down_btn", "Down"),
    ("ws.promote_btn", "Move Up"),
    // Security & Settings
    ("sec.title", "Security & Settings"),
    ("sec.tab.general", "General"),
    ("sec.tab.credentials", "Credentials"),
    ("sec.tab.recovery", "Recovery"),
    ("sec.tab.client", "Preferences"),
    ("sec.current_auth_line", "Current Primary Auth: "),
    ("sec.pwd_add", "Add Master Password"),
    ("sec.pwd_update", "Update Master Password"),
    ("sec.kf_add", "Add Keyfile"),
    ("sec.kf_update", "Update Keyfile"),
    ("sec.undo_delete", "Undo Delete"),
    ("sec.staged_delete_note", "Marked for removal; takes effect on Apply Changes"),
    ("sec.last_cred_tip", "At least 1 credential factor must remain enabled."),
    ("sec.old_pwd_label", "Current Master Password (live check)"),
    ("sec.old_pwd_ok", "✓ Current password verified"),
    ("sec.old_pwd_bad", "✗ Incorrect current password"),
    ("sec.rotate_secret_chk", "Rotate Secret Factor"),
    ("sec.rotate_secret_desc", "Generates a fresh internal protection secret and re-encrypts the entire vault. If recovery is enabled, a new recovery key will also be issued and the old one revoked."),
    ("sec.clean_bak_chk", "Also securely shred old .bak backups"),
    ("sec.apply_cred_btn", "Apply Changes"),
    ("sec.rec_desc", "Use your emergency recovery key if you lose your primary password or keyfile. Rotate it anytime to revoke the previous key immediately, or disable recovery completely."),
    ("sec.rotate_rec_btn", "Rotate Recovery Key & Revoke Old One"),
    ("sec.rotate_rec_btn_inactive", "Enable & Generate Key"),
    ("sec.disable_rec_btn", "Disable Recovery"),
    ("sec.rec_status_on", "Status: Emergency Recovery Enabled"),
    ("sec.rec_status_off", "Status: Emergency Recovery Disabled"),
    ("sec.auto_lock_label", "Idle Auto-Lock Timeout (minutes, 0 = disabled)"),
    ("sec.backup_label", "Create .bak Backup Before Saving"),
    ("sec.anti_screenshot_label", "Block Screenshots & Screen Recording"),
    ("sec.lock_on_sleep_label", "Auto-Save & Lock on Win+L or System Sleep"),
    ("sec.language_label", "Language / 界面语言"),
    // Recovery
    ("rec.card_title", "Emergency Recovery Key (Back Up Offline)"),
    ("rec.card_desc", "Use this emergency recovery key to recover your vault if you forget your password or lose your keyfile."),
    ("rec.export_html", "Export Card (HTML)"),
    ("rec.export_txt", "Export Text (TXT)"),
    ("rec.confirm_chk", "I have stored this recovery key in a safe offline location"),
    ("rec.unlock_title", "Recover Vault with Emergency Key"),
    ("rec.verify_btn", "Verify & Decrypt Vault"),
    ("rec.finish_btn", "Apply & Enter Vault"),
    // Password Generator
    ("pgen.title", "Password Generator"),
    ("pgen.regen_btn", "Regenerate"),
    ("pgen.use_btn", "Use Password"),
    ("pgen.length", "Length"),
    // Help
    ("help.unlock.title", "Cipher Book Getting Started"),
    ("help.ws.title", "Cipher Book User Guide"),
    ("help.ack", "Got It"),
    // Errors
    ("err.auth_failed", "Incorrect master password or keyfile. Please check and try again."),
    ("err.recovery_auth_failed", "Incorrect emergency recovery key. Please check and try again."),
    ("err.vault_corrupted", "Vault file is corrupted or tampered with and failed integrity verification."),
    ("err.invalid_format", "Invalid Cipher Book vault file or unsupported format."),
    ("err.file_not_found", "The specified file could not be found. Please check the path."),
    ("err.io_failed", "File read/write error. Check permissions or available disk space."),
];

pub fn t(key: &str) -> &'static str {
    let table = match get_language() {
        Language::Zh => ZH_TABLE,
        Language::En => EN_TABLE,
    };
    for (k, v) in table {
        if *k == key {
            return v;
        }
    }
    for (k, v) in ZH_TABLE {
        if *k == key {
            return v;
        }
    }
    "?"
}

pub fn format_crypto_error(err: &CryptoError, is_recovery: bool) -> &'static str {
    match err {
        CryptoError::AuthenticationFailed(_) => {
            t(if is_recovery { "err.recovery_auth_failed" } else { "err.auth_failed" })
        }
        CryptoError::IntegrityFailed(_) => t("err.vault_corrupted"),
        CryptoError::InvalidFormat(_) => t("err.invalid_format"),
        CryptoError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            t("err.file_not_found")
        }
        CryptoError::Io(_) => t("err.io_failed"),
        CryptoError::InvalidInput(_) => t("err.invalid_format"),
    }
}

pub fn verify_translation_parity() -> bool {
    let zh_keys: HashSet<&str> = ZH_TABLE.iter().map(|(k, _)| *k).collect();
    let en_keys: HashSet<&str> = EN_TABLE.iter().map(|(k, _)| *k).collect();
    zh_keys == en_keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zh_and_en_keys_match_exactly() {
        assert!(verify_translation_parity(), "ZH and EN i18n key sets diverged!");
    }
}
