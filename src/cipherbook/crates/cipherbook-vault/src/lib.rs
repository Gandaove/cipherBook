//! Cipher Book 保险库引擎：受保护内存模型、隐藏元数据双算法容器、搜索、撤销栈与国际化。

pub mod container;
pub mod history;
pub mod i18n;
pub mod models;
pub mod password_gen;
pub mod recovery_card;
pub mod search;

pub use container::*;
pub use history::*;
pub use models::*;
pub use password_gen::*;
pub use recovery_card::*;
pub use search::*;

#[cfg(test)]
mod tests {
    use std::fs;

    use cipherbook_crypto::{generate_keyfile, generate_recovery_key, Credentials, KdfParams};
    use uuid::Uuid;

    use super::*;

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
    fn hidden_metadata_and_ram_encryption_and_rotation() {
        let dir = std::env::temp_dir().join(format!("cb_vault_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("secret.cbk");
        let kf = dir.join("master.cbkey");
        generate_keyfile(&kf).unwrap();

        let secret_vault_name = "UltraPrivateVaultTitleXYZ";
        let creds = Credentials::password_and_keyfile("MyStrongPwd!1", &kf);
        let (mut sess, rec1) = create_vault_file(
            &vault_path,
            secret_vault_name,
            &creds,
            "仅提示语可见",
            true,
            Some(fast_kdf()),
        )
        .unwrap();
        let rec1 = rec1.unwrap();

        // 运行态 RAM 加密：Secret 字段 plain_value 必须为空，只能经 read_field_value 解包
        let grp = VaultNode::make_group("账号分组");
        let sec = VaultNode::make_field(
            &sess.ram_key,
            "GitHub Token",
            "ghp_SuperSecretToken999",
            FieldKind::Secret,
            vec!["work".into()],
            "API",
        );
        let sec_id = sec.id.clone();
        assert!(sec.plain_value.is_empty());
        assert_eq!(sec.read_field_value(&sess.ram_key).unwrap().as_str(), "ghp_SuperSecretToken999");

        let file_node = VaultNode::make_file(&sess.ram_key, "doc.txt", "doc.txt", b"hello encrypted ram file");
        let grp_id = grp.id.clone();
        sess.vault.add_child(&sess.vault.root.id.clone(), grp).unwrap();
        sess.vault.add_child(&grp_id, sec).unwrap();
        sess.vault.add_child(&grp_id, file_node).unwrap();
        sess.dirty = true;
        save_vault_session(&mut sess, true).unwrap();

        // 磁盘原始字节绝不包含保险库名称、创建时间/修改时间键名或明文密码
        let raw_bytes = fs::read(&vault_path).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_lossy.contains(secret_vault_name));
        assert!(!raw_lossy.contains("vault_name"));
        assert!(!raw_lossy.contains("created_at"));
        assert!(!raw_lossy.contains("updated_at"));
        assert!(!raw_lossy.contains("ghp_SuperSecretToken999"));
        assert!(raw_lossy.contains("仅提示语可见"));

        // 实时密码校验
        assert!(sess.verify_password("MyStrongPwd!1"));
        assert!(!sess.verify_password("Wrong!"));

        // 全局搜索：默认不匹配机密值，开启 include_secrets 后才匹配
        assert!(search_vault(&sess.vault, &sess.ram_key, "SuperSecretToken", false).is_empty());
        let hits = search_vault(&sess.vault, &sess.ram_key, "SuperSecretToken", true);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].node_id, sec_id);
        assert_eq!(hits[0].preview, "••••••••");

        // 导出字段汇总文件名为 cipherBook_field_out.txt
        let out_dir = dir.join("exported");
        let grp_ref = sess.vault.find_by_id(&grp_id).unwrap();
        export_node_to_dir(&sess.ram_key, grp_ref, &out_dir).unwrap();
        assert!(out_dir.join("账号分组").join(FIELD_EXPORT_FILENAME).is_file());
        assert!(out_dir.join("账号分组").join("doc.txt").is_file());

        // 轮换秘密因子并销毁旧 .bak 备份
        assert!(dir.join("secret.cbk.bak").is_file());
        let rec2 = generate_recovery_key();
        let old_dek = *sess.dek;
        let new_creds = Credentials::password_only("NewPwd!2");
        rotate_secret_factor_and_save(
            &mut sess,
            &new_creds,
            Some(rec2.as_str()),
            false,
            true,
            Some(fast_kdf()),
        )
        .unwrap();
        assert_ne!(*sess.dek, old_dek);
        assert!(!dir.join("secret.cbk.bak").is_file());
        sess.lock();
        assert!(sess.dek.iter().all(|&b| b == 0));

        // 旧凭据与旧恢复码失效；新凭据与新恢复码可用
        assert!(open_vault_file(&vault_path, &creds).is_err());
        assert!(open_vault_with_recovery(&vault_path, &rec1).is_err());

        let mut reopened = open_vault_file(&vault_path, &new_creds).unwrap();
        assert_eq!(reopened.vault.name, secret_vault_name);
        let tok = reopened
            .vault
            .find_by_id(&sec_id)
            .unwrap()
            .read_field_value(&reopened.ram_key)
            .unwrap();
        assert_eq!(tok.as_str(), "ghp_SuperSecretToken999");
        reopened.lock();

        let mut recovered = open_vault_with_recovery(&vault_path, &rec2).unwrap();
        assert_eq!(recovered.vault.name, secret_vault_name);
        recovered.lock();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_50_step_limit_and_cycle_guard() {
        let ram_key = [7u8; 32];
        let mut vault = Vault::new("HistVault", "");
        let g1 = VaultNode::make_group("G1");
        let g2 = VaultNode::make_group("G2");
        let g1_id = g1.id.clone();
        let g2_id = g2.id.clone();
        let root_id = vault.root.id.clone();
        vault.add_child(&root_id, g1).unwrap();
        vault.add_child(&g1_id, g2).unwrap();
        assert!(vault.move_node(&g1_id, &g2_id).is_err());

        let f = VaultNode::make_field(&ram_key, "Pass", "v0", FieldKind::Secret, vec![], "");
        let fid = f.id.clone();
        vault.add_child(&root_id, f).unwrap();

        let mut hist = HistoryManager::new();
        for i in 1..=60 {
            let parent_id = vault.find_parent_id(&fid).unwrap();
            let before = FieldSnapshot::from_node(vault.find_by_id(&fid).unwrap(), parent_id.clone(), 1);
            vault.find_by_id_mut(&fid).unwrap().set_field_value(&ram_key, FieldKind::Secret, &format!("v{i}"));
            let after = FieldSnapshot::from_node(vault.find_by_id(&fid).unwrap(), parent_id, 1);
            hist.push(HistoryAction::FieldEdit { before, after });
        }
        assert_eq!(hist.undo_count(), MAX_HISTORY_STEPS);
        assert!(hist.undo(&mut vault).unwrap());
        assert_eq!(vault.find_by_id(&fid).unwrap().read_field_value(&ram_key).unwrap().as_str(), "v59");
        assert!(hist.redo(&mut vault).unwrap());
        assert_eq!(vault.find_by_id(&fid).unwrap().read_field_value(&ram_key).unwrap().as_str(), "v60");
    }

    #[test]
    fn sanitize_filename_blocks_traversal_and_reserved() {
        assert_eq!(sanitize_filename("../../evil.txt", "f"), "evil.txt");
        assert_eq!(sanitize_filename("CON", "f"), "_CON");
        assert_eq!(sanitize_filename("a<b>c:d.txt", "f"), "abcd.txt");
    }
}
