//! 隐藏元数据双算法级联容器序列化、Zstd 压缩、原子写入与旧版兼容读取。
//! 容器文件头仅保留可选明文提示语 hint，绝不包含 vault_name / created_at / updated_at。

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cipherbook_crypto::{
    compute_header_mac_sha512, decrypt_dual_payload, decrypt_payload_legacy, encrypt_dual_payload,
    generate_dek, generate_recovery_key, resolve_keyfile_hash, unwrap_dek_dual, unwrap_dek_legacy,
    verify_header_mac_legacy, verify_header_mac_sha512, wrap_dek_dual, AuthMode, Credentials,
    CryptoError, KdfParams, KeySlot, LegacyKeySlot, SlotType, CIPHER_SUITE_NAME, DEK_SIZE,
};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{Map, Value};
use sha2::Sha512;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::models::{RawVaultDto, Vault, VaultModelError};

pub const CONTAINER_MAGIC: &[u8; 8] = b"CBKSEAL\x00";
pub const CONTAINER_FORMAT_CODE: u16 = 3;
pub const LEGACY_MAGIC: &[u8; 8] = b"CBKV2\x00\x00\x00";
pub const LEGACY_FORMAT_CODE: u16 = 2;
pub const HEADER_PREFIX_SIZE: usize = 8 + 2 + 4;
pub const DEFAULT_COMPRESSION: &str = "zstd";
pub const ZSTD_LEVEL: i32 = 6;
pub const MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Error)]
pub enum ContainerError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Model(#[from] VaultModelError),
    #[error("未找到对应的密钥槽位")]
    SlotNotFound,
    #[error("保险库已锁定，无法执行保存")]
    SessionLocked,
    #[error("序列化或压缩失败: {0}")]
    Codec(String),
    #[error("文件 IO 错误: {0}")]
    Io(#[from] std::io::Error),
}

impl ContainerError {
    pub fn as_crypto_error(&self) -> Option<&CryptoError> {
        match self {
            ContainerError::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

/// 解锁前从文件头读取的公开信息（不含保险库名称、创建时间、修改时间）。
#[derive(Debug, Clone)]
pub struct VaultHeaderInfo {
    pub vault_id: String,
    pub hint: String,
    pub primary_auth_mode: AuthMode,
    pub has_recovery_slot: bool,
    pub is_legacy_format: bool,
    pub compression: String,
}

/// 已解锁的保险库会话：所有敏感密钥与密码校验摘要均受 Zeroizing 保护并在 lock 时擦除。
pub struct VaultSession {
    pub path: PathBuf,
    pub vault: Vault,
    pub dek: Zeroizing<[u8; DEK_SIZE]>,
    pub ram_key: Zeroizing<[u8; 32]>,
    pub key_slots: Vec<KeySlot>,
    pub compression: String,
    pub dirty: bool,
    pub kdf_params: KdfParams,
    pub upgraded_from_legacy: bool,
    pwd_hmac_salt: Option<Zeroizing<[u8; 32]>>,
    pwd_hmac: Option<Zeroizing<[u8; 64]>>,
    keyfile_hash: Option<Zeroizing<Vec<u8>>>,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.lock();
    }
}

impl VaultSession {
    pub fn primary_slot(&self) -> Option<&KeySlot> {
        self.key_slots.iter().find(|s| s.slot_type == SlotType::Primary)
    }

    pub fn recovery_slot(&self) -> Option<&KeySlot> {
        self.key_slots.iter().find(|s| s.slot_type == SlotType::Recovery)
    }

    pub fn has_recovery_slot(&self) -> bool {
        self.recovery_slot().is_some()
    }

    pub fn has_session_password_verifier(&self) -> bool {
        self.pwd_hmac_salt.is_some() && self.pwd_hmac.is_some()
    }

    pub fn session_keyfile_hash(&self) -> Option<Vec<u8>> {
        self.keyfile_hash.as_ref().map(|h| h.as_slice().to_vec())
    }

    /// 仅在内存中保存加盐 HMAC-SHA512 校验摘要与密钥文件哈希，绝不驻留明文主密码。
    pub fn set_session_auth_material(&mut self, creds: Option<&Credentials>) {
        self.pwd_hmac_salt = None;
        self.pwd_hmac = None;
        self.keyfile_hash = None;
        let Some(c) = creds else { return };
        if matches!(c.auth_mode, AuthMode::Password | AuthMode::PasswordAndKeyfile) {
            if let Some(ref pwd) = c.password {
                if !pwd.is_empty() {
                    let mut salt = Zeroizing::new([0u8; 32]);
                    OsRng.fill_bytes(&mut *salt);
                    let mut mac = HmacSha512::new_from_slice(&*salt).expect("hmac key");
                    mac.update(pwd.as_bytes());
                    let mut out = Zeroizing::new([0u8; 64]);
                    out.copy_from_slice(&mac.finalize().into_bytes());
                    self.pwd_hmac_salt = Some(salt);
                    self.pwd_hmac = Some(out);
                }
            }
        }
        if matches!(c.auth_mode, AuthMode::Keyfile | AuthMode::PasswordAndKeyfile) {
            if let Ok(h) = resolve_keyfile_hash(c, true) {
                self.keyfile_hash = Some(h);
            }
        }
    }

    /// 常量时间实时校验当前主密码（毫秒级无 Argon2id 卡顿）。
    pub fn verify_password(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let (Some(salt), Some(expected)) = (&self.pwd_hmac_salt, &self.pwd_hmac) else {
            return false;
        };
        let mut mac = HmacSha512::new_from_slice(&**salt).expect("hmac key");
        mac.update(candidate.as_bytes());
        mac.verify_slice(&**expected).is_ok()
    }

    /// 彻底擦除 DEK、运行态内存密钥、会话校验材料与整棵树内容。
    pub fn lock(&mut self) {
        self.dek = Zeroizing::new([0u8; DEK_SIZE]);
        self.ram_key = Zeroizing::new([0u8; 32]);
        self.pwd_hmac_salt = None;
        self.pwd_hmac = None;
        self.keyfile_hash = None;
        self.vault.scrub_all();
        self.dirty = false;
    }

    fn ensure_unlocked(&self) -> Result<(), ContainerError> {
        if self.dek.iter().all(|&b| b == 0) {
            return Err(ContainerError::SessionLocked);
        }
        Ok(())
    }
}

fn new_ram_key() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *k);
    k
}

enum ParsedContainer {
    DualCipher { header: Map<String, Value>, ciphertext: Vec<u8> },
    Legacy { header: Map<String, Value>, ciphertext: Vec<u8> },
}

fn parse_container_bytes(raw: &[u8]) -> Result<ParsedContainer, ContainerError> {
    if raw.len() < HEADER_PREFIX_SIZE {
        return Err(CryptoError::InvalidFormat("file too small".into()).into());
    }
    let magic = &raw[..8];
    let format_code = u16::from_be_bytes([raw[8], raw[9]]);
    let header_len = u32::from_be_bytes([raw[10], raw[11], raw[12], raw[13]]) as usize;
    let header_end = HEADER_PREFIX_SIZE
        .checked_add(header_len)
        .ok_or_else(|| CryptoError::InvalidFormat("header length overflow".into()))?;
    if header_len == 0 || header_len > MAX_HEADER_BYTES || header_end > raw.len() {
        return Err(CryptoError::InvalidFormat("invalid header length".into()).into());
    }
    let header_val: Value = serde_json::from_slice(&raw[HEADER_PREFIX_SIZE..header_end])
        .map_err(|_| CryptoError::InvalidFormat("corrupted header json".into()))?;
    let header = header_val
        .as_object()
        .cloned()
        .ok_or_else(|| CryptoError::InvalidFormat("header must be object".into()))?;
    let ciphertext = raw[header_end..].to_vec();

    if magic == CONTAINER_MAGIC && format_code == CONTAINER_FORMAT_CODE {
        Ok(ParsedContainer::DualCipher { header, ciphertext })
    } else if magic == LEGACY_MAGIC && format_code == LEGACY_FORMAT_CODE {
        Ok(ParsedContainer::Legacy { header, ciphertext })
    } else {
        Err(CryptoError::InvalidFormat("unrecognized file signature".into()).into())
    }
}

fn build_container_bytes(header: &Map<String, Value>, ciphertext: &[u8]) -> Vec<u8> {
    let header_bytes = cipherbook_crypto::canonical_json_with_mac(header);
    let mut out = Vec::with_capacity(HEADER_PREFIX_SIZE + header_bytes.len() + ciphertext.len());
    out.extend_from_slice(CONTAINER_MAGIC);
    out.extend_from_slice(&CONTAINER_FORMAT_CODE.to_be_bytes());
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(ciphertext);
    out
}

fn build_hidden_header(
    vault: &Vault,
    slots: &[KeySlot],
    compression: &str,
    nonce_aes_b64: &str,
    nonce_x_b64: &str,
    dek: &[u8; DEK_SIZE],
) -> Map<String, Value> {
    // 文件头绝不写入 vault_name / created_at / updated_at，仅保留可选明文提示语 hint
    let mut header = Map::new();
    header.insert("cipher".into(), Value::String(CIPHER_SUITE_NAME.into()));
    header.insert("compression".into(), Value::String(compression.into()));
    header.insert("hint".into(), Value::String(vault.hint.clone()));
    header.insert(
        "key_slots".into(),
        serde_json::to_value(slots).expect("serialize key slots"),
    );
    header.insert("payload_nonce_aes".into(), Value::String(nonce_aes_b64.into()));
    header.insert("payload_nonce_xchacha".into(), Value::String(nonce_x_b64.into()));
    header.insert("vault_id".into(), Value::String(vault.vault_id.clone()));
    let mac = compute_header_mac_sha512(dek, &vault.vault_id, &header);
    header.insert("header_mac".into(), Value::String(mac));
    header
}

fn compress_vault(vault: &Vault, ram_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    let dto = vault.to_raw_dto(ram_key)?;
    let packed = Zeroizing::new(
        rmp_serde::to_vec_named(&dto).map_err(|e| ContainerError::Codec(e.to_string()))?,
    );
    let compressed = zstd::bulk::compress(&packed, ZSTD_LEVEL)
        .map_err(|e| ContainerError::Codec(e.to_string()))?;
    Ok(Zeroizing::new(compressed))
}

fn decompress_vault(
    compressed: &[u8],
    compression: &str,
    ram_key: &[u8; 32],
) -> Result<Vault, ContainerError> {
    if compression != DEFAULT_COMPRESSION {
        return Err(CryptoError::InvalidFormat(format!("unsupported compression: {compression}")).into());
    }
    // 流式解压并严格限制上限，防御 Zstd 解压炸弹耗尽内存
    let mut decoder = zstd::stream::Decoder::new(compressed)
        .map_err(|e| CryptoError::IntegrityFailed(format!("zstd init: {e}")))?;
    let mut out = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new(vec![0u8; 65536]);
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|e| CryptoError::IntegrityFailed(format!("zstd decode: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_DECOMPRESSED_BYTES {
            return Err(CryptoError::IntegrityFailed("decompressed payload too large".into()).into());
        }
        out.extend_from_slice(&chunk[..n]);
    }
    let dto: RawVaultDto = rmp_serde::from_slice(&out)
        .map_err(|e| CryptoError::IntegrityFailed(format!("msgpack decode: {e}")))?;
    Ok(Vault::from_raw_dto(ram_key, dto))
}

/// 原子写入容器文件（同目录临时文件 -> fsync -> 可选备份旧文件 -> 原子替换）。
fn atomic_write(path: &Path, data: &[u8], create_backup: bool) -> Result<(), ContainerError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.cbk".into());
    let tmp_path = path.with_file_name(format!(".{fname}.{}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), ContainerError> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);

        if create_backup && path.exists() {
            let bak_path = path.with_file_name(format!("{fname}.bak"));
            fs::copy(path, &bak_path)?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// 用随机字节覆写并安全删除同目录的旧 `.bak` 备份文件（轮换秘密因子后推荐使用）。
pub fn secure_shred_backups(vault_path: &Path) -> usize {
    let Some(parent) = vault_path.parent() else {
        return 0;
    };
    let Some(fname) = vault_path.file_name().and_then(|s| s.to_str()) else {
        return 0;
    };
    let prefix = format!("{fname}.");
    let mut removed = 0usize;
    let Ok(entries) = fs::read_dir(parent) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if p.is_file() && name.starts_with(&prefix) && name.ends_with(".bak") {
            if shred_single_file(&p).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

fn shred_single_file(path: &Path) -> Result<(), std::io::Error> {
    let len = fs::metadata(path)?.len() as usize;
    if len > 0 {
        let mut f = OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; 65536.min(len)];
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(buf.len());
            OsRng.fill_bytes(&mut buf[..n]);
            f.write_all(&buf[..n])?;
            remaining -= n;
        }
        f.sync_all()?;
    }
    fs::remove_file(path)
}

pub fn inspect_vault_header(path: &Path) -> Result<VaultHeaderInfo, ContainerError> {
    let raw = fs::read(path)?;
    match parse_container_bytes(&raw)? {
        ParsedContainer::DualCipher { header, .. } => {
            let vault_id = header
                .get("vault_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing vault_id".into()))?
                .to_string();
            let hint = header
                .get("hint")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let compression = header
                .get("compression")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_COMPRESSION)
                .to_string();
            let slots: Vec<KeySlot> = serde_json::from_value(
                header
                    .get("key_slots")
                    .cloned()
                    .ok_or_else(|| CryptoError::InvalidFormat("missing key_slots".into()))?,
            )
            .map_err(|_| CryptoError::InvalidFormat("malformed key_slots".into()))?;
            for s in &slots {
                s.validate()?;
            }
            let primary = slots
                .iter()
                .find(|s| s.slot_type == SlotType::Primary)
                .ok_or(ContainerError::SlotNotFound)?;
            let has_recovery = slots.iter().any(|s| s.slot_type == SlotType::Recovery);
            Ok(VaultHeaderInfo {
                vault_id,
                hint,
                primary_auth_mode: primary.auth_mode,
                has_recovery_slot: has_recovery,
                is_legacy_format: false,
                compression,
            })
        }
        ParsedContainer::Legacy { header, .. } => {
            let vault_id = header
                .get("vault_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing legacy vault_id".into()))?
                .to_string();
            let hint = header
                .get("hint")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let compression = header
                .get("compression")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_COMPRESSION)
                .to_string();
            let slots: Vec<LegacyKeySlot> = serde_json::from_value(
                header
                    .get("key_slots")
                    .cloned()
                    .ok_or_else(|| CryptoError::InvalidFormat("missing legacy key_slots".into()))?,
            )
            .map_err(|_| CryptoError::InvalidFormat("malformed legacy key_slots".into()))?;
            for s in &slots {
                s.validate()?;
            }
            let primary = slots
                .iter()
                .find(|s| s.slot_type == SlotType::Primary)
                .ok_or(ContainerError::SlotNotFound)?;
            let has_recovery = slots.iter().any(|s| s.slot_type == SlotType::Recovery);
            Ok(VaultHeaderInfo {
                vault_id,
                hint,
                primary_auth_mode: primary.auth_mode,
                has_recovery_slot: has_recovery,
                is_legacy_format: true,
                compression,
            })
        }
    }
}

pub fn create_vault_file(
    path: &Path,
    vault_name: &str,
    primary_creds: &Credentials,
    hint: &str,
    enable_recovery: bool,
    kdf_params: Option<KdfParams>,
) -> Result<(VaultSession, Option<Zeroizing<String>>), ContainerError> {
    let kdf = kdf_params.unwrap_or_default();
    let ram_key = new_ram_key();
    let vault = Vault::new(vault_name, hint);
    let dek = generate_dek();

    let mut slots = vec![wrap_dek_dual(&dek, &vault.vault_id, primary_creds, SlotType::Primary, &kdf)?];
    let mut recovery_key = None;
    if enable_recovery {
        let rk = generate_recovery_key();
        let rc = Credentials::recovery_key(rk.as_str());
        slots.push(wrap_dek_dual(&dek, &vault.vault_id, &rc, SlotType::Recovery, &kdf)?);
        recovery_key = Some(rk);
    }

    let compressed = compress_vault(&vault, &ram_key)?;
    let (nonce_aes, nonce_x, ct) =
        encrypt_dual_payload(&dek, &compressed, &vault.vault_id, DEFAULT_COMPRESSION)?;
    let header = build_hidden_header(&vault, &slots, DEFAULT_COMPRESSION, &nonce_aes, &nonce_x, &dek);
    let bytes = build_container_bytes(&header, &ct);
    atomic_write(path, &bytes, false)?;

    let mut session = VaultSession {
        path: path.to_path_buf(),
        vault,
        dek,
        ram_key,
        key_slots: slots,
        compression: DEFAULT_COMPRESSION.to_string(),
        dirty: false,
        kdf_params: kdf,
        upgraded_from_legacy: false,
        pwd_hmac_salt: None,
        pwd_hmac: None,
        keyfile_hash: None,
    };
    session.set_session_auth_material(Some(primary_creds));
    Ok((session, recovery_key))
}

fn open_with_slot(path: &Path, creds: &Credentials, slot_type: SlotType) -> Result<VaultSession, ContainerError> {
    let raw = fs::read(path)?;
    match parse_container_bytes(&raw)? {
        ParsedContainer::DualCipher { header, ciphertext } => {
            let vault_id = header
                .get("vault_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing vault_id".into()))?
                .to_string();
            let compression = header
                .get("compression")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_COMPRESSION)
                .to_string();
            let nonce_aes = header
                .get("payload_nonce_aes")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing payload_nonce_aes".into()))?;
            let nonce_x = header
                .get("payload_nonce_xchacha")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing payload_nonce_xchacha".into()))?;
            let slots: Vec<KeySlot> = serde_json::from_value(
                header
                    .get("key_slots")
                    .cloned()
                    .ok_or_else(|| CryptoError::InvalidFormat("missing key_slots".into()))?,
            )
            .map_err(|_| CryptoError::InvalidFormat("malformed key_slots".into()))?;
            let target = slots
                .iter()
                .find(|s| s.slot_type == slot_type)
                .ok_or(ContainerError::SlotNotFound)?;

            let dek = unwrap_dek_dual(target, &vault_id, creds)?;
            // 先校验文件头 HMAC-SHA512，再执行正文双重解密，防任何头篡改
            if !verify_header_mac_sha512(&dek, &vault_id, &header) {
                return Err(CryptoError::IntegrityFailed("header HMAC verification failed".into()).into());
            }
            let compressed = decrypt_dual_payload(&dek, nonce_aes, nonce_x, &ciphertext, &vault_id, &compression)?;
            let ram_key = new_ram_key();
            let vault = decompress_vault(&compressed, &compression, &ram_key)?;
            let kdf_params = target.kdf.clone();

            let mut session = VaultSession {
                path: path.to_path_buf(),
                vault,
                dek,
                ram_key,
                key_slots: slots,
                compression,
                dirty: false,
                kdf_params,
                upgraded_from_legacy: false,
                pwd_hmac_salt: None,
                pwd_hmac: None,
                keyfile_hash: None,
            };
            if slot_type == SlotType::Primary {
                session.set_session_auth_material(Some(creds));
            }
            Ok(session)
        }
        ParsedContainer::Legacy { header, ciphertext } => {
            let vault_id = header
                .get("vault_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing legacy vault_id".into()))?
                .to_string();
            let compression = header
                .get("compression")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_COMPRESSION)
                .to_string();
            let nonce = header
                .get("payload_nonce")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing legacy payload_nonce".into()))?;
            let slots: Vec<LegacyKeySlot> = serde_json::from_value(
                header
                    .get("key_slots")
                    .cloned()
                    .ok_or_else(|| CryptoError::InvalidFormat("missing legacy key_slots".into()))?,
            )
            .map_err(|_| CryptoError::InvalidFormat("malformed legacy key_slots".into()))?;
            let target = slots
                .iter()
                .find(|s| s.slot_type == slot_type)
                .ok_or(ContainerError::SlotNotFound)?;

            let dek = unwrap_dek_legacy(target, &vault_id, creds)?;
            if !verify_header_mac_legacy(&dek, &header) {
                return Err(CryptoError::IntegrityFailed("legacy header MAC failed".into()).into());
            }
            let compressed = decrypt_payload_legacy(&dek, nonce, &ciphertext, &vault_id, &compression)?;
            let ram_key = new_ram_key();
            let vault = decompress_vault(&compressed, &compression, &ram_key)?;
            // 兼容打开旧容器后，立即以新 128MiB + 双算法槽位重封装主键槽位，确保后续保存无缝升级
            let upgraded_kdf = KdfParams::default();
            let upgraded_slots = if slot_type == SlotType::Primary {
                vec![wrap_dek_dual(&dek, &vault_id, creds, SlotType::Primary, &upgraded_kdf)?]
            } else {
                Vec::new()
            };
            let mut session = VaultSession {
                path: path.to_path_buf(),
                vault,
                dek,
                ram_key,
                key_slots: upgraded_slots,
                compression,
                dirty: false,
                kdf_params: upgraded_kdf,
                upgraded_from_legacy: true,
                pwd_hmac_salt: None,
                pwd_hmac: None,
                keyfile_hash: None,
            };
            if slot_type == SlotType::Primary {
                session.set_session_auth_material(Some(creds));
            }
            Ok(session)
        }
    }
}

pub fn open_vault_file(path: &Path, creds: &Credentials) -> Result<VaultSession, ContainerError> {
    open_with_slot(path, creds, SlotType::Primary)
}

pub fn open_vault_with_recovery(path: &Path, recovery_key: &str) -> Result<VaultSession, ContainerError> {
    let creds = Credentials::recovery_key(recovery_key);
    open_with_slot(path, &creds, SlotType::Recovery)
}

pub fn save_vault_session(session: &mut VaultSession, create_backup: bool) -> Result<(), ContainerError> {
    session.ensure_unlocked()?;
    session.vault.touch();
    let compressed = compress_vault(&session.vault, &session.ram_key)?;
    let (nonce_aes, nonce_x, ct) = encrypt_dual_payload(
        &session.dek,
        &compressed,
        &session.vault.vault_id,
        &session.compression,
    )?;
    let header = build_hidden_header(
        &session.vault,
        &session.key_slots,
        &session.compression,
        &nonce_aes,
        &nonce_x,
        &session.dek,
    );
    let bytes = build_container_bytes(&header, &ct);
    atomic_write(&session.path, &bytes, create_backup)?;
    session.dirty = false;
    session.upgraded_from_legacy = false;
    Ok(())
}

/// 更新密钥槽位：若正文未脏且已经是新容器格式，仅重封装隐藏元数据文件头与 HMAC-SHA512。
pub fn update_vault_slots(
    session: &mut VaultSession,
    new_slots: Vec<KeySlot>,
    create_backup: bool,
) -> Result<(), ContainerError> {
    session.ensure_unlocked()?;
    session.key_slots = new_slots;
    if session.dirty || session.upgraded_from_legacy || !session.path.is_file() {
        return save_vault_session(session, create_backup);
    }
    let raw = fs::read(&session.path)?;
    match parse_container_bytes(&raw)? {
        ParsedContainer::DualCipher { header, ciphertext } => {
            let nonce_aes = header
                .get("payload_nonce_aes")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing payload_nonce_aes".into()))?
                .to_string();
            let nonce_x = header
                .get("payload_nonce_xchacha")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CryptoError::InvalidFormat("missing payload_nonce_xchacha".into()))?
                .to_string();
            let new_header = build_hidden_header(
                &session.vault,
                &session.key_slots,
                &session.compression,
                &nonce_aes,
                &nonce_x,
                &session.dek,
            );
            let bytes = build_container_bytes(&new_header, &ciphertext);
            atomic_write(&session.path, &bytes, create_backup)?;
            Ok(())
        }
        ParsedContainer::Legacy { .. } => save_vault_session(session, create_backup),
    }
}

/// 轮换秘密因子（DEK）：重生成全新 256-bit DEK、重封装全部槽位、全库重加密，并可选安全销毁旧 .bak 备份。
pub fn rotate_secret_factor_and_save(
    session: &mut VaultSession,
    new_primary_creds: &Credentials,
    new_recovery_key: Option<&str>,
    create_backup: bool,
    shred_old_backups: bool,
    kdf_params: Option<KdfParams>,
) -> Result<(), ContainerError> {
    session.ensure_unlocked()?;
    let kdf = kdf_params.unwrap_or_default();
    let new_dek = generate_dek();
    let mut new_slots = vec![wrap_dek_dual(
        &new_dek,
        &session.vault.vault_id,
        new_primary_creds,
        SlotType::Primary,
        &kdf,
    )?];
    if let Some(rk) = new_recovery_key {
        let rc = Credentials::recovery_key(rk);
        new_slots.push(wrap_dek_dual(
            &new_dek,
            &session.vault.vault_id,
            &rc,
            SlotType::Recovery,
            &kdf,
        )?);
    }

    let old_dek = std::mem::replace(&mut session.dek, new_dek);
    let old_slots = std::mem::replace(&mut session.key_slots, new_slots);
    let old_kdf = std::mem::replace(&mut session.kdf_params, kdf);
    if let Err(err) = save_vault_session(session, create_backup) {
        session.dek = old_dek;
        session.key_slots = old_slots;
        session.kdf_params = old_kdf;
        return Err(err);
    }
    drop(old_dek); // Zeroizing 自动原地擦除旧 DEK
    session.set_session_auth_material(Some(new_primary_creds));
    if shred_old_backups {
        secure_shred_backups(&session.path);
    }
    Ok(())
}
