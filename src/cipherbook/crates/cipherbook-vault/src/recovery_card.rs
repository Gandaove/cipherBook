//! 应急恢复卡（TXT 与 HTML）生成工具。

use crate::i18n::{get_language, Language};
use crate::models::format_local_time;

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

pub fn render_recovery_card_text(
    vault_name: &str,
    vault_id: &str,
    recovery_key: &str,
    created_at: &str,
) -> String {
    let ts = format_local_time(created_at);
    match get_language() {
        Language::Zh => format!(
            "============================================================\n\
                          Cipher Book 应急恢复卡\n\
             ============================================================\n\
             保险库名称 : {vault_name}\n\
             保险库 ID  : {vault_id}\n\
             生成时间   : {ts}\n\
             ------------------------------------------------------------\n\
             应急恢复码:\n\n\
                 {recovery_key}\n\n\
             ------------------------------------------------------------\n\
             重要安全提示:\n\
             1. 持有此恢复码即可解锁对应保险库并重设主密码或密钥文件。\n\
             2. 请打印后锁入物理安全位置，或离线备份在与密码本分离的介质中。\n\
             3. 在设置中轮换或关闭恢复码后，本卡片立即作废。\n\
             ============================================================\n"
        ),
        Language::En => format!(
            "============================================================\n\
                       Cipher Book Emergency Recovery Kit\n\
             ============================================================\n\
             Vault Name : {vault_name}\n\
             Vault ID   : {vault_id}\n\
             Created At : {ts}\n\
             ------------------------------------------------------------\n\
             Emergency Recovery Key:\n\n\
                 {recovery_key}\n\n\
             ------------------------------------------------------------\n\
             Important Security Notes:\n\
             1. Anyone holding this key can unlock the vault and reset credentials.\n\
             2. Print and store physically or back up separately from the .cbk file.\n\
             3. Rotating or disabling recovery immediately invalidates this card.\n\
             ============================================================\n"
        ),
    }
}

pub fn render_recovery_card_html(
    vault_name: &str,
    vault_id: &str,
    recovery_key: &str,
    created_at: &str,
) -> String {
    let ts = html_escape(&format_local_time(created_at));
    let name = html_escape(vault_name);
    let vid = html_escape(vault_id);
    let key = html_escape(recovery_key);
    let (lang, title, badge, lbl_name, lbl_id, lbl_time, tip_hdr, t1, t2, t3) = match get_language() {
        Language::Zh => (
            "zh-CN",
            "Cipher Book 应急恢复卡",
            "Cipher Book · 应急恢复卡",
            "保险库名称",
            "保险库 ID",
            "生成时间",
            "安全保管说明：",
            "1. 忘记主密码或丢失密钥文件时，可凭此恢复码找回并重设主凭据。",
            "2. 建议打印或存入物理隔离介质，切勿与 .cbk 文件放在同一公开目录。",
            "3. 在设置中轮换或关闭恢复码后，本卡片立即作废。",
        ),
        Language::En => (
            "en",
            "Cipher Book Recovery Kit",
            "Cipher Book · Emergency Recovery Kit",
            "Vault Name",
            "Vault ID",
            "Created At",
            "Security Instructions:",
            "1. Use this key to unlock the vault and reset credentials if you lose access.",
            "2. Print or store offline on separate media away from your .cbk file.",
            "3. Rotating or disabling recovery immediately invalidates this card.",
        ),
    };
    format!(
        "<!DOCTYPE html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
         <title>{title} - {name}</title>\
         <style>body{{font-family:'Microsoft YaHei UI','Segoe UI',sans-serif;background:#F3F4F6;color:#111827;padding:36px;}}\
         .card{{max-width:820px;margin:0 auto;background:#fff;border:1px solid #D1D5DB;border-radius:12px;padding:28px 32px;}}\
         .badge{{display:inline-block;background:#EFF6FF;color:#0F6CBD;padding:4px 10px;border-radius:6px;font-weight:600;font-size:13px;}}\
         .key{{font-family:Consolas,'Cascadia Mono',monospace;font-size:clamp(12.5px,1.8vw,15.5px);font-weight:700;letter-spacing:0.4px;background:#F8FAFC;border:2px dashed #0F6CBD;border-radius:8px;padding:18px 16px;text-align:center;margin:20px 0;white-space:nowrap;overflow-x:auto;}}\
         .meta{{font-size:13px;color:#4B5563;line-height:1.8;}} .tips{{background:#FEF2F2;border:1px solid #FCA5A5;border-radius:8px;padding:12px 16px;font-size:13px;color:#991B1B;line-height:1.7;}}\
         @media print{{body{{padding:12px;background:#fff;}}.card{{max-width:100%;border-color:#9CA3AF;}}.key{{font-size:13px;letter-spacing:0.3px;white-space:nowrap;overflow:visible;}}}}</style>\
         </head><body><div class=\"card\"><span class=\"badge\">{badge}</span>\
         <h2>{name}</h2><div class=\"meta\"><div>{lbl_name}: {name}</div><div>{lbl_id}: {vid}</div><div>{lbl_time}: {ts}</div></div>\
         <div class=\"key\">{key}</div>\
         <div class=\"tips\"><strong>{tip_hdr}</strong><br>{t1}<br>{t2}<br>{t3}</div></div></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_recovery_card_keeps_key_single_line() {
        let key = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-IIII-JJJJ-KKKK-LLLL-MMMM";
        let html = render_recovery_card_html("TestVault", "id-123", key, "2026-12-31 12:00:00");
        assert!(html.contains("white-space:nowrap"));
        assert!(!html.contains("word-break:break-all"));
        assert!(html.contains("max-width:820px"));
        assert!(html.contains("@media print"));
        assert!(html.contains(key));
    }
}
