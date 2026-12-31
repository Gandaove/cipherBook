//! 密码学核心模块：Argon2id (128 MiB) + SHA-512 / HKDF-SHA512 / HMAC-SHA512
//! + AES-256-GCM & XChaCha20-Poly1305 双算法级联加密 + 256-bit 应急恢复码。

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const DEK_SIZE: usize = 32;
pub const SALT_SIZE: usize = 32;
pub const AES_NONCE_SIZE: usize = 12;
pub const XCHACHA_NONCE_SIZE: usize = 24;
pub const KEYFILE_RAW_SIZE: usize = 64;
pub const KEYFILE_CHUNK_SIZE: usize = 65536;
pub const RECOVERY_ENTROPY_BYTES: usize = 32; // 256-bit 熵，抗 Grover 量子减半后仍保持 128-bit
pub const RECOVERY_B32_LEN: usize = 52;
pub const LEGACY_RECOVERY_B32_LEN: usize = 32;
pub const CIPHER_SUITE_NAME: &str = "aes256gcm+xchacha20poly1305";

// 防止恶意篡改文件头 KDF 参数触发内存耗尽攻击
pub const MIN_KDF_TIME_COST: u32 = 1;
pub const MAX_KDF_TIME_COST: u32 = 32;
pub const MIN_KDF_MEMORY_COST: u32 = 8192;
pub const MAX_KDF_MEMORY_COST: u32 = 1_048_576;
pub const MIN_KDF_PARALLELISM: u32 = 1;
pub const MAX_KDF_PARALLELISM: u32 = 16;

type HmacSha512 = Hmac<Sha512>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("无效的保险库格式: {0}")]
    InvalidFormat(String),
    #[error("认证失败: {0}")]
    AuthenticationFailed(String),
    #[error("密文或文件头完整性校验失败: {0}")]
    IntegrityFailed(String),
    #[error("文件 IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("参数无效: {0}")]
    InvalidInput(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    Password,
    Keyfile,
    PasswordAndKeyfile,
    RecoveryKey,
}

impl AuthMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthMode::Password => "password",
            AuthMode::Keyfile => "keyfile",
            AuthMode::PasswordAndKeyfile => "password_and_keyfile",
            AuthMode::RecoveryKey => "recovery_key",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotType {
    Primary,
    Recovery,
}

impl SlotType {
    pub fn as_str(&self) -> &'static str {
        match self {
            SlotType::Primary => "primary",
            SlotType::Recovery => "recovery",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub name: String,
    pub time_cost: u32,
    pub memory_cost: u32,
    pub parallelism: u32,
    pub hash_len: usize,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            name: "argon2id".to_string(),
            time_cost: 3,
            memory_cost: 131_072, // 默认 128 MiB 内存困难成本
            parallelism: 2,
            hash_len: 64, // 默认派生 512-bit KEK 种子
        }
    }
}

impl KdfParams {
    /// 校验 KDF 参数范围，拒绝恶意构造的超大内存/耗时参数。
    pub fn validate(&self, allow_legacy_hash_len: bool) -> Result<(), CryptoError> {
        if self.name != "argon2id" {
            return Err(CryptoError::InvalidFormat(format!("unsupported KDF: {}", self.name)));
        }
        if !(MIN_KDF_TIME_COST..=MAX_KDF_TIME_COST).contains(&self.time_cost) {
            return Err(CryptoError::InvalidFormat(format!("out-of-bounds time_cost: {}", self.time_cost)));
        }
        if !(MIN_KDF_MEMORY_COST..=MAX_KDF_MEMORY_COST).contains(&self.memory_cost) {
            return Err(CryptoError::InvalidFormat(format!("out-of-bounds memory_cost: {}", self.memory_cost)));
        }
        if !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&self.parallelism) {
            return Err(CryptoError::InvalidFormat(format!("out-of-bounds parallelism: {}", self.parallelism)));
        }
        let hash_ok = self.hash_len == 64 || (allow_legacy_hash_len && self.hash_len == 32);
        if !hash_ok {
            return Err(CryptoError::InvalidFormat(format!("unsupported hash_len: {}", self.hash_len)));
        }
        Ok(())
    }
}

/// 用户提供的认证凭据；敏感字段使用 Zeroizing 包裹，离开作用域自动原地清零。
pub struct Credentials {
    pub auth_mode: AuthMode,
    pub password: Option<Zeroizing<String>>,
    pub keyfile_path: Option<PathBuf>,
    pub keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
    pub keyfile_hash: Option<Zeroizing<Vec<u8>>>,
    pub recovery_key: Option<Zeroizing<String>>,
}

impl Credentials {
    pub fn password_only(password: impl Into<String>) -> Self {
        Self {
            auth_mode: AuthMode::Password,
            password: Some(Zeroizing::new(password.into())),
            keyfile_path: None,
            keyfile_bytes: None,
            keyfile_hash: None,
            recovery_key: None,
        }
    }

    pub fn keyfile_path(path: impl Into<PathBuf>) -> Self {
        Self {
            auth_mode: AuthMode::Keyfile,
            password: None,
            keyfile_path: Some(path.into()),
            keyfile_bytes: None,
            keyfile_hash: None,
            recovery_key: None,
        }
    }

    pub fn password_and_keyfile(password: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            auth_mode: AuthMode::PasswordAndKeyfile,
            password: Some(Zeroizing::new(password.into())),
            keyfile_path: Some(path.into()),
            keyfile_bytes: None,
            keyfile_hash: None,
            recovery_key: None,
        }
    }

    pub fn password_and_keyfile_hash(password: impl Into<String>, hash: Vec<u8>) -> Self {
        Self {
            auth_mode: AuthMode::PasswordAndKeyfile,
            password: Some(Zeroizing::new(password.into())),
            keyfile_path: None,
            keyfile_bytes: None,
            keyfile_hash: Some(Zeroizing::new(hash)),
            recovery_key: None,
        }
    }

    pub fn keyfile_hash(hash: Vec<u8>) -> Self {
        Self {
            auth_mode: AuthMode::Keyfile,
            password: None,
            keyfile_path: None,
            keyfile_bytes: None,
            keyfile_hash: Some(Zeroizing::new(hash)),
            recovery_key: None,
        }
    }

    pub fn recovery_key(key: impl Into<String>) -> Self {
        Self {
            auth_mode: AuthMode::RecoveryKey,
            password: None,
            keyfile_path: None,
            keyfile_bytes: None,
            keyfile_hash: None,
            recovery_key: Some(Zeroizing::new(key.into())),
        }
    }
}

/// 双算法级联容器使用的密钥槽位。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySlot {
    pub slot_id: String,
    pub slot_type: SlotType,
    pub auth_mode: AuthMode,
    pub kdf: KdfParams,
    pub salt: String,
    pub wrap_nonce_aes: String,
    pub wrap_nonce_xchacha: String,
    pub wrapped_dek: String,
}

impl KeySlot {
    pub fn validate(&self) -> Result<(), CryptoError> {
        self.kdf.validate(false)?;
        let salt = b64_decode(&self.salt, "slot.salt")?;
        let nonce_aes = b64_decode(&self.wrap_nonce_aes, "slot.wrap_nonce_aes")?;
        let nonce_x = b64_decode(&self.wrap_nonce_xchacha, "slot.wrap_nonce_xchacha")?;
        let wrapped = b64_decode(&self.wrapped_dek, "slot.wrapped_dek")?;
        if salt.len() != SALT_SIZE
            || nonce_aes.len() != AES_NONCE_SIZE
            || nonce_x.len() != XCHACHA_NONCE_SIZE
            || wrapped.len() < DEK_SIZE + 32
        {
            return Err(CryptoError::InvalidFormat("invalid key slot field lengths".into()));
        }
        Ok(())
    }
}

/// 旧版兼容只读容器密钥槽位（单层 AES-256-GCM）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyKeySlot {
    pub slot_id: String,
    pub slot_type: SlotType,
    pub auth_mode: AuthMode,
    pub kdf: KdfParams,
    pub salt: String,
    pub wrap_nonce: String,
    pub wrapped_dek: String,
}

impl LegacyKeySlot {
    pub fn validate(&self) -> Result<(), CryptoError> {
        self.kdf.validate(true)?;
        let salt = b64_decode(&self.salt, "legacy_slot.salt")?;
        let nonce = b64_decode(&self.wrap_nonce, "legacy_slot.wrap_nonce")?;
        let wrapped = b64_decode(&self.wrapped_dek, "legacy_slot.wrapped_dek")?;
        if salt.len() != SALT_SIZE || nonce.len() != AES_NONCE_SIZE || wrapped.len() < DEK_SIZE + 16 {
            return Err(CryptoError::InvalidFormat("invalid legacy key slot lengths".into()));
        }
        Ok(())
    }
}

/// 生成 256-bit 随机数据加密密钥 DEK（返回 Zeroizing 以便自动擦除）。
pub fn generate_dek() -> Zeroizing<[u8; DEK_SIZE]> {
    let mut dek = Zeroizing::new([0u8; DEK_SIZE]);
    OsRng.fill_bytes(&mut *dek);
    dek
}

/// 生成 64 字节纯随机二进制 .cbkey 文件（不含任何明文头特征）。
pub fn generate_keyfile(target_path: &Path) -> Result<Zeroizing<[u8; KEYFILE_RAW_SIZE]>, CryptoError> {
    let mut raw = Zeroizing::new([0u8; KEYFILE_RAW_SIZE]);
    OsRng.fill_bytes(&mut *raw);
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(target_path, &*raw)?;
    Ok(raw)
}

/// 流式计算密钥文件 SHA-512 摘要，避免将超大文件整块读入内存。
pub fn hash_keyfile_sha512(path: &Path) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha512::new();
    let mut buf = Zeroizing::new(vec![0u8; KEYFILE_CHUNK_SIZE]);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    Ok(out)
}

pub fn hash_bytes_sha512(data: &[u8]) -> Zeroizing<[u8; 64]> {
    let digest = Sha512::digest(data);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    out
}

pub fn hash_keyfile_sha256(path: &Path) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; KEYFILE_CHUNK_SIZE]);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

pub fn hash_bytes_sha256(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let digest = Sha256::digest(data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// 生成 256-bit 应急恢复码（52 位 Base32，按 4 位分组显示为 13 组）。
pub fn generate_recovery_key() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; RECOVERY_ENTROPY_BYTES]);
    OsRng.fill_bytes(&mut *raw);
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&*raw));
    let mut grouped = String::with_capacity(RECOVERY_B32_LEN + 12);
    for (idx, ch) in encoded.chars().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    Zeroizing::new(grouped)
}

pub fn normalize_recovery_key(input: &str) -> Zeroizing<String> {
    let mut out = String::with_capacity(input.len());
    for ch in input.trim().chars() {
        if !matches!(ch, '-' | ' ' | '\t' | '\r' | '\n') {
            out.push(ch.to_ascii_uppercase());
        }
    }
    Zeroizing::new(out)
}

pub fn is_valid_recovery_key(input: &str) -> bool {
    let norm = normalize_recovery_key(input);
    norm.len() == RECOVERY_B32_LEN
        && norm.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}

pub fn is_valid_any_recovery_key(input: &str) -> bool {
    let norm = normalize_recovery_key(input);
    (norm.len() == RECOVERY_B32_LEN || norm.len() == LEGACY_RECOVERY_B32_LEN)
        && norm.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}

/// 从凭据解析密钥文件哈希（现代槽位使用 SHA-512，旧版兼容使用 SHA-256）。
pub fn resolve_keyfile_hash(creds: &Credentials, use_sha512: bool) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if let Some(ref h) = creds.keyfile_hash {
        let expected = if use_sha512 { 64 } else { 32 };
        if h.len() != expected {
            return Err(CryptoError::InvalidInput(format!(
                "keyfile_hash length mismatch: expected {expected}, got {}",
                h.len()
            )));
        }
        return Ok(Zeroizing::new(h.as_slice().to_vec()));
    }
    if let Some(ref raw) = creds.keyfile_bytes {
        if use_sha512 {
            let d = hash_bytes_sha512(raw);
            return Ok(Zeroizing::new(d.as_slice().to_vec()));
        }
        let d = hash_bytes_sha256(raw);
        return Ok(Zeroizing::new(d.as_slice().to_vec()));
    }
    if let Some(ref path) = creds.keyfile_path {
        if use_sha512 {
            let d = hash_keyfile_sha512(path)?;
            return Ok(Zeroizing::new(d.as_slice().to_vec()));
        }
        let d = hash_keyfile_sha256(path)?;
        return Ok(Zeroizing::new(d.as_slice().to_vec()));
    }
    Err(CryptoError::InvalidInput("missing keyfile in credentials".into()))
}

fn build_secret_material(creds: &Credentials, use_sha512: bool) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(Vec::with_capacity(128));
    match creds.auth_mode {
        AuthMode::Password => {
            let pwd = creds
                .password
                .as_ref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| CryptoError::InvalidInput("password required".into()))?;
            // 使用固定域分离前缀避免跨认证模式碰撞
            out.extend_from_slice(b"pwd:");
            out.extend_from_slice(pwd.as_bytes());
        }
        AuthMode::Keyfile => {
            let kf_hash = resolve_keyfile_hash(creds, use_sha512)?;
            out.extend_from_slice(b"kf:");
            out.extend_from_slice(&kf_hash);
        }
        AuthMode::PasswordAndKeyfile => {
            let pwd = creds
                .password
                .as_ref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| CryptoError::InvalidInput("password required".into()))?;
            let kf_hash = resolve_keyfile_hash(creds, use_sha512)?;
            // 显式写入密码字节长度，消除“密码+密钥文件”拼接边界歧义
            out.extend_from_slice(b"pwd+kf:");
            out.extend_from_slice(&(pwd.len() as u32).to_be_bytes());
            out.extend_from_slice(pwd.as_bytes());
            out.extend_from_slice(&kf_hash);
        }
        AuthMode::RecoveryKey => {
            let raw = creds
                .recovery_key
                .as_ref()
                .ok_or_else(|| CryptoError::InvalidInput("recovery key required".into()))?;
            let norm = normalize_recovery_key(raw);
            let valid = if use_sha512 {
                is_valid_recovery_key(&norm)
            } else {
                is_valid_any_recovery_key(&norm)
            };
            if !valid {
                return Err(CryptoError::AuthenticationFailed("invalid recovery key format".into()));
            }
            out.extend_from_slice(b"rec:");
            out.extend_from_slice(norm.as_bytes());
        }
    }
    Ok(out)
}

fn derive_argon2id(secret: &[u8], salt: &[u8], kdf: &KdfParams) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let params = Params::new(kdf.memory_cost, kdf.time_cost, kdf.parallelism, Some(kdf.hash_len))
        .map_err(|e| CryptoError::InvalidFormat(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; kdf.hash_len]);
    argon2
        .hash_password_into(secret, salt, &mut out)
        .map_err(|e| CryptoError::InvalidFormat(format!("argon2 derive: {e}")))?;
    Ok(out)
}

pub struct PayloadKeys {
    pub aes_key: Zeroizing<[u8; 32]>,
    pub xchacha_key: Zeroizing<[u8; 32]>,
    pub mac_key: Zeroizing<[u8; 64]>,
}

/// 通过 HKDF-SHA512 从 DEK 派生完全独立的内层 AES、外层 XChaCha20 与文件头 HMAC 子密钥。
pub fn derive_payload_keys(dek: &[u8; DEK_SIZE], vault_id: &str) -> PayloadKeys {
    let hk = Hkdf::<Sha512>::new(Some(vault_id.as_bytes()), dek);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut xchacha_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 64]);
    hk.expand(b"cipherbook:payload:aes256gcm", &mut *aes_key)
        .expect("valid HKDF output len");
    hk.expand(b"cipherbook:payload:xchacha20poly1305", &mut *xchacha_key)
        .expect("valid HKDF output len");
    hk.expand(b"cipherbook:header:hmac-sha512", &mut *mac_key)
        .expect("valid HKDF output len");
    PayloadKeys {
        aes_key,
        xchacha_key,
        mac_key,
    }
}

fn derive_slot_keys(kek_seed: &[u8], salt: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha512>::new(Some(salt), kek_seed);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut xchacha_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"cipherbook:slot:aes256gcm", &mut *aes_key)
        .expect("valid HKDF output len");
    hk.expand(b"cipherbook:slot:xchacha20poly1305", &mut *xchacha_key)
        .expect("valid HKDF output len");
    (aes_key, xchacha_key)
}

fn dual_encrypt(
    aes_key: &[u8; 32],
    xchacha_key: &[u8; 32],
    plaintext: &[u8],
    aad_inner: &[u8],
    aad_outer: &[u8],
) -> Result<([u8; AES_NONCE_SIZE], [u8; XCHACHA_NONCE_SIZE], Vec<u8>), CryptoError> {
    let mut nonce_aes = [0u8; AES_NONCE_SIZE];
    let mut nonce_x = [0u8; XCHACHA_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_aes);
    OsRng.fill_bytes(&mut nonce_x);

    // 内层 AES-256-GCM 认证加密
    let aes_cipher = Aes256Gcm::new_from_slice(aes_key)
        .map_err(|_| CryptoError::InvalidFormat("bad aes key".into()))?;
    let mut inner_ct = Zeroizing::new(
        aes_cipher
            .encrypt(
                AesNonce::from_slice(&nonce_aes),
                Payload {
                    msg: plaintext,
                    aad: aad_inner,
                },
            )
            .map_err(|_| CryptoError::IntegrityFailed("inner aes-gcm encrypt failed".into()))?,
    );

    // 外层 XChaCha20-Poly1305 独立密钥二次认证加密（双算法级联防护）
    let x_cipher = XChaCha20Poly1305::new_from_slice(xchacha_key)
        .map_err(|_| CryptoError::InvalidFormat("bad xchacha key".into()))?;
    let outer_ct = x_cipher
        .encrypt(
            XNonce::from_slice(&nonce_x),
            Payload {
                msg: inner_ct.as_slice(),
                aad: aad_outer,
            },
        )
        .map_err(|_| CryptoError::IntegrityFailed("outer xchacha encrypt failed".into()))?;
    inner_ct.zeroize();

    Ok((nonce_aes, nonce_x, outer_ct))
}

fn dual_decrypt(
    aes_key: &[u8; 32],
    xchacha_key: &[u8; 32],
    nonce_aes: &[u8],
    nonce_x: &[u8],
    ciphertext: &[u8],
    aad_inner: &[u8],
    aad_outer: &[u8],
    auth_error: bool,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce_aes.len() != AES_NONCE_SIZE || nonce_x.len() != XCHACHA_NONCE_SIZE {
        return Err(CryptoError::InvalidFormat("invalid dual-cipher nonce length".into()));
    }
    let fail = |msg: &str| {
        if auth_error {
            CryptoError::AuthenticationFailed(msg.into())
        } else {
            CryptoError::IntegrityFailed(msg.into())
        }
    };

    // 先解外层 XChaCha20-Poly1305，再解内层 AES-256-GCM
    let x_cipher = XChaCha20Poly1305::new_from_slice(xchacha_key)
        .map_err(|_| CryptoError::InvalidFormat("bad xchacha key".into()))?;
    let inner_ct = Zeroizing::new(
        x_cipher
            .decrypt(
                XNonce::from_slice(nonce_x),
                Payload {
                    msg: ciphertext,
                    aad: aad_outer,
                },
            )
            .map_err(|_| fail("outer xchacha authentication failed"))?,
    );

    let aes_cipher = Aes256Gcm::new_from_slice(aes_key)
        .map_err(|_| CryptoError::InvalidFormat("bad aes key".into()))?;
    let plaintext = aes_cipher
        .decrypt(
            AesNonce::from_slice(nonce_aes),
            Payload {
                msg: inner_ct.as_slice(),
                aad: aad_inner,
            },
        )
        .map_err(|_| fail("inner aes-gcm authentication failed"))?;
    Ok(Zeroizing::new(plaintext))
}

/// 使用用户凭据经 Argon2id + HKDF-SHA512 + 双算法级联封装 DEK。
pub fn wrap_dek_dual(
    dek: &[u8; DEK_SIZE],
    vault_id: &str,
    creds: &Credentials,
    slot_type: SlotType,
    kdf: &KdfParams,
) -> Result<KeySlot, CryptoError> {
    kdf.validate(false)?;
    let slot_id = Uuid::new_v4().to_string();
    let mut salt = [0u8; SALT_SIZE];
    OsRng.fill_bytes(&mut salt);

    let secret = build_secret_material(creds, true)?;
    let kek_seed = derive_argon2id(&secret, &salt, kdf)?;
    let (slot_aes, slot_x) = derive_slot_keys(&kek_seed, &salt);

    let aad_inner = format!("cbk:slot:inner:{vault_id}:{slot_id}:{}:{}", slot_type.as_str(), creds.auth_mode.as_str());
    let aad_outer = format!("cbk:slot:outer:{vault_id}:{slot_id}:{}:{}", slot_type.as_str(), creds.auth_mode.as_str());
    let (nonce_aes, nonce_x, wrapped) = dual_encrypt(&slot_aes, &slot_x, dek, aad_inner.as_bytes(), aad_outer.as_bytes())?;

    Ok(KeySlot {
        slot_id,
        slot_type,
        auth_mode: creds.auth_mode,
        kdf: kdf.clone(),
        salt: B64.encode(salt),
        wrap_nonce_aes: B64.encode(nonce_aes),
        wrap_nonce_xchacha: B64.encode(nonce_x),
        wrapped_dek: B64.encode(wrapped),
    })
}

/// 解封装双算法密钥槽位得到 DEK。
pub fn unwrap_dek_dual(
    slot: &KeySlot,
    vault_id: &str,
    creds: &Credentials,
) -> Result<Zeroizing<[u8; DEK_SIZE]>, CryptoError> {
    slot.validate()?;
    if creds.auth_mode != slot.auth_mode {
        return Err(CryptoError::AuthenticationFailed("auth mode mismatch".into()));
    }
    let salt = b64_decode(&slot.salt, "slot.salt")?;
    let nonce_aes = b64_decode(&slot.wrap_nonce_aes, "slot.wrap_nonce_aes")?;
    let nonce_x = b64_decode(&slot.wrap_nonce_xchacha, "slot.wrap_nonce_xchacha")?;
    let wrapped = b64_decode(&slot.wrapped_dek, "slot.wrapped_dek")?;

    let secret = build_secret_material(creds, true)?;
    let kek_seed = derive_argon2id(&secret, &salt, &slot.kdf)?;
    let (slot_aes, slot_x) = derive_slot_keys(&kek_seed, &salt);

    let aad_inner = format!(
        "cbk:slot:inner:{vault_id}:{}:{}:{}",
        slot.slot_id,
        slot.slot_type.as_str(),
        slot.auth_mode.as_str()
    );
    let aad_outer = format!(
        "cbk:slot:outer:{vault_id}:{}:{}:{}",
        slot.slot_id,
        slot.slot_type.as_str(),
        slot.auth_mode.as_str()
    );
    let raw = dual_decrypt(
        &slot_aes,
        &slot_x,
        &nonce_aes,
        &nonce_x,
        &wrapped,
        aad_inner.as_bytes(),
        aad_outer.as_bytes(),
        true,
    )?;
    if raw.len() != DEK_SIZE {
        return Err(CryptoError::IntegrityFailed("unwrapped DEK length mismatch".into()));
    }
    let mut dek = Zeroizing::new([0u8; DEK_SIZE]);
    dek.copy_from_slice(&raw);
    Ok(dek)
}

/// 使用 DEK 派生的独立双密钥级联加密压缩后的保险库正文。
pub fn encrypt_dual_payload(
    dek: &[u8; DEK_SIZE],
    plaintext: &[u8],
    vault_id: &str,
    compression: &str,
) -> Result<(String, String, Vec<u8>), CryptoError> {
    let keys = derive_payload_keys(dek, vault_id);
    let aad_inner = format!("cbk:inner:{vault_id}:{compression}");
    let aad_outer = format!("cbk:outer:{vault_id}:{compression}");
    let (nonce_aes, nonce_x, ct) =
        dual_encrypt(&keys.aes_key, &keys.xchacha_key, plaintext, aad_inner.as_bytes(), aad_outer.as_bytes())?;
    Ok((B64.encode(nonce_aes), B64.encode(nonce_x), ct))
}

/// 解密并双重认证校验保险库正文。
pub fn decrypt_dual_payload(
    dek: &[u8; DEK_SIZE],
    nonce_aes_b64: &str,
    nonce_x_b64: &str,
    ciphertext: &[u8],
    vault_id: &str,
    compression: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let nonce_aes = b64_decode(nonce_aes_b64, "payload_nonce_aes")?;
    let nonce_x = b64_decode(nonce_x_b64, "payload_nonce_xchacha")?;
    let keys = derive_payload_keys(dek, vault_id);
    let aad_inner = format!("cbk:inner:{vault_id}:{compression}");
    let aad_outer = format!("cbk:outer:{vault_id}:{compression}");
    dual_decrypt(
        &keys.aes_key,
        &keys.xchacha_key,
        &nonce_aes,
        &nonce_x,
        ciphertext,
        aad_inner.as_bytes(),
        aad_outer.as_bytes(),
        false,
    )
}

/// 规范化序列化包含 header_mac 的完整文件头 JSON（按键名严格排序）。
pub fn canonical_json_with_mac(header: &serde_json::Map<String, serde_json::Value>) -> Vec<u8> {
    let sorted: std::collections::BTreeMap<&str, serde_json::Value> = header
        .iter()
        .map(|(k, v)| (k.as_str(), sort_json_value(v)))
        .collect();
    serde_json::to_vec(&sorted).expect("serialize canonical full header json")
}

/// 对规范化后的文件头 JSON（剔除 header_mac 并按键名排序）计算 HMAC-SHA512。
pub fn canonical_json_without_mac(header: &serde_json::Map<String, serde_json::Value>) -> Vec<u8> {
    let sorted: std::collections::BTreeMap<&str, serde_json::Value> = header
        .iter()
        .filter(|(k, _)| k.as_str() != "header_mac")
        .map(|(k, v)| (k.as_str(), sort_json_value(v)))
        .collect();
    serde_json::to_vec(&sorted).expect("serialize canonical header json")
}

fn sort_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut ordered: std::collections::BTreeMap<String, serde_json::Value> =
                std::collections::BTreeMap::new();
            for (k, v) in map {
                ordered.insert(k.clone(), sort_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in ordered {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(sort_json_value).collect())
        }
        other => other.clone(),
    }
}

pub fn compute_header_mac_sha512(
    dek: &[u8; DEK_SIZE],
    vault_id: &str,
    header_without_mac: &serde_json::Map<String, serde_json::Value>,
) -> String {
    let keys = derive_payload_keys(dek, vault_id);
    let canonical = canonical_json_without_mac(header_without_mac);
    let mut mac = <HmacSha512 as Mac>::new_from_slice(&*keys.mac_key).expect("hmac key len");
    mac.update(&canonical);
    B64.encode(mac.finalize().into_bytes())
}

pub fn verify_header_mac_sha512(
    dek: &[u8; DEK_SIZE],
    vault_id: &str,
    header: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Some(stored_b64) = header.get("header_mac").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(stored_bytes) = B64.decode(stored_b64) else {
        return false;
    };
    let keys = derive_payload_keys(dek, vault_id);
    let canonical = canonical_json_without_mac(header);
    let mut mac = <HmacSha512 as Mac>::new_from_slice(&*keys.mac_key).expect("hmac key len");
    mac.update(&canonical);
    // 常量时间比对，避免时序侧信道泄露
    mac.verify_slice(&stored_bytes).is_ok()
}

// ---------------------------------------------------------------------------
// 旧版兼容只读解码（用于无损打开历史单层 AES-256-GCM 容器并在保存时自动升级）
// ---------------------------------------------------------------------------

pub fn unwrap_dek_legacy(
    slot: &LegacyKeySlot,
    vault_id: &str,
    creds: &Credentials,
) -> Result<Zeroizing<[u8; DEK_SIZE]>, CryptoError> {
    slot.validate()?;
    if creds.auth_mode != slot.auth_mode {
        return Err(CryptoError::AuthenticationFailed("auth mode mismatch".into()));
    }
    let salt = b64_decode(&slot.salt, "legacy_slot.salt")?;
    let nonce = b64_decode(&slot.wrap_nonce, "legacy_slot.wrap_nonce")?;
    let wrapped = b64_decode(&slot.wrapped_dek, "legacy_slot.wrapped_dek")?;

    let secret = build_secret_material(creds, false)?;
    let kek = derive_argon2id(&secret, &salt, &slot.kdf)?;
    let aad = format!(
        "cbk-v2:slot:{vault_id}:{}:{}:{}",
        slot.slot_id,
        slot.slot_type.as_str(),
        slot.auth_mode.as_str()
    );
    let cipher = Aes256Gcm::new_from_slice(&kek)
        .map_err(|_| CryptoError::InvalidFormat("bad legacy kek".into()))?;
    let raw = Zeroizing::new(
        cipher
            .decrypt(
                AesNonce::from_slice(&nonce),
                Payload {
                    msg: &wrapped,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed("legacy slot unlock failed".into()))?,
    );
    if raw.len() != DEK_SIZE {
        return Err(CryptoError::IntegrityFailed("legacy DEK size mismatch".into()));
    }
    let mut dek = Zeroizing::new([0u8; DEK_SIZE]);
    dek.copy_from_slice(&raw);
    Ok(dek)
}

pub fn decrypt_payload_legacy(
    dek: &[u8; DEK_SIZE],
    nonce_b64: &str,
    ciphertext: &[u8],
    vault_id: &str,
    compression: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let nonce = b64_decode(nonce_b64, "legacy.payload_nonce")?;
    if nonce.len() != AES_NONCE_SIZE {
        return Err(CryptoError::InvalidFormat("invalid legacy nonce len".into()));
    }
    let aad = format!("cbk-v2:payload:{vault_id}:{compression}");
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| CryptoError::InvalidFormat("bad legacy dek".into()))?;
    let pt = cipher
        .decrypt(
            AesNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::IntegrityFailed("legacy payload auth failed".into()))?;
    Ok(Zeroizing::new(pt))
}

pub fn verify_header_mac_legacy(
    dek: &[u8; DEK_SIZE],
    header: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Some(stored_b64) = header.get("header_mac").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(stored_bytes) = B64.decode(stored_b64) else {
        return false;
    };
    let mut subkey_hasher = Sha256::new();
    subkey_hasher.update(b"cbk-v2:header-mac:");
    subkey_hasher.update(dek);
    let subkey = subkey_hasher.finalize();
    let canonical = canonical_json_without_mac(header);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&subkey).expect("hmac sha256 key");
    mac.update(&canonical);
    mac.verify_slice(&stored_bytes).is_ok()
}

pub fn b64_decode(input: &str, label: &str) -> Result<Vec<u8>, CryptoError> {
    B64.decode(input)
        .map_err(|e| CryptoError::InvalidFormat(format!("bad base64 for {label}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            name: "argon2id".to_string(),
            time_cost: 1,
            memory_cost: 8192,
            parallelism: 1,
            hash_len: 64,
        }
    }

    #[test]
    fn recovery_key_is_256_bit_and_normalizes() {
        let key = generate_recovery_key();
        assert_eq!(key.split('-').count(), 13);
        assert!(is_valid_recovery_key(&key));
        let messy = format!("  {}  ", key.to_lowercase().replace('-', " "));
        assert!(is_valid_recovery_key(&messy));
        assert_eq!(normalize_recovery_key(&messy).len(), 52);
        assert!(!is_valid_recovery_key("SHORT-KEY"));
    }

    #[test]
    fn dual_cipher_payload_roundtrip_and_tamper_detection() {
        let dek = generate_dek();
        let pt = b"post-quantum hardened dual cascade payload";
        let (n_aes, n_x, ct) = encrypt_dual_payload(&dek, pt, "vid-1", "zstd").unwrap();
        let dec = decrypt_dual_payload(&dek, &n_aes, &n_x, &ct, "vid-1", "zstd").unwrap();
        assert_eq!(dec.as_slice(), pt);

        // 篡改密文任意 1 bit 必须失败
        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        assert!(decrypt_dual_payload(&dek, &n_aes, &n_x, &bad, "vid-1", "zstd").is_err());
        bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(decrypt_dual_payload(&dek, &n_aes, &n_x, &bad, "vid-1", "zstd").is_err());

        // 篡改 AAD 上下文必须失败
        assert!(decrypt_dual_payload(&dek, &n_aes, &n_x, &ct, "vid-2", "zstd").is_err());
    }

    #[test]
    fn dual_slot_wrap_unwrap_all_modes() {
        let dir = std::env::temp_dir().join(format!("cb_crypto_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let kf = dir.join("test.cbkey");
        let kf2 = dir.join("other.cbkey");
        let raw_kf = generate_keyfile(&kf).unwrap();
        generate_keyfile(&kf2).unwrap();
        assert_eq!(raw_kf.len(), 64);

        let dek = generate_dek();
        let kdf = fast_kdf();

        // Password
        let p_slot = wrap_dek_dual(&dek, "v1", &Credentials::password_only("Secret!1"), SlotType::Primary, &kdf).unwrap();
        assert_eq!(
            *unwrap_dek_dual(&p_slot, "v1", &Credentials::password_only("Secret!1")).unwrap(),
            *dek
        );
        assert!(unwrap_dek_dual(&p_slot, "v1", &Credentials::password_only("Wrong!1")).is_err());

        // Keyfile
        let k_slot = wrap_dek_dual(&dek, "v1", &Credentials::keyfile_path(&kf), SlotType::Primary, &kdf).unwrap();
        assert_eq!(*unwrap_dek_dual(&k_slot, "v1", &Credentials::keyfile_path(&kf)).unwrap(), *dek);
        assert!(unwrap_dek_dual(&k_slot, "v1", &Credentials::keyfile_path(&kf2)).is_err());

        // 2FA + keyfile_hash reuse
        let h_kf = hash_bytes_sha512(&*raw_kf);
        let two_slot = wrap_dek_dual(
            &dek,
            "v1",
            &Credentials::password_and_keyfile_hash("Pass!2", h_kf.to_vec()),
            SlotType::Primary,
            &kdf,
        )
        .unwrap();
        assert_eq!(
            *unwrap_dek_dual(&two_slot, "v1", &Credentials::password_and_keyfile("Pass!2", &kf)).unwrap(),
            *dek
        );
        assert!(
            unwrap_dek_dual(&two_slot, "v1", &Credentials::password_and_keyfile("Pass!2", &kf2)).is_err()
        );

        // Recovery key (256-bit)
        let rec = generate_recovery_key();
        let r_slot = wrap_dek_dual(&dek, "v1", &Credentials::recovery_key(rec.as_str()), SlotType::Recovery, &kdf).unwrap();
        let messy = rec.to_lowercase().replace('-', " ");
        assert_eq!(*unwrap_dek_dual(&r_slot, "v1", &Credentials::recovery_key(messy)).unwrap(), *dek);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kdf_bounds_and_header_mac_sha512() {
        assert_eq!(KdfParams::default().memory_cost, 131_072);
        assert_eq!(KdfParams::default().hash_len, 64);

        let mut bad = KdfParams::default();
        bad.memory_cost = 99_999_999;
        assert!(bad.validate(false).is_err());
        bad = KdfParams::default();
        bad.time_cost = 0;
        assert!(bad.validate(false).is_err());
        bad = KdfParams::default();
        bad.hash_len = 32;
        assert!(bad.validate(false).is_err());
        assert!(bad.validate(true).is_ok());

        let dek = generate_dek();
        let mut header = serde_json::Map::new();
        header.insert("vault_id".into(), "id-1".into());
        header.insert("hint".into(), "my hint".into());
        let mac = compute_header_mac_sha512(&dek, "id-1", &header);
        header.insert("header_mac".into(), mac.into());
        assert!(verify_header_mac_sha512(&dek, "id-1", &header));

        header.insert("hint".into(), "tampered".into());
        assert!(!verify_header_mac_sha512(&dek, "id-1", &header));
    }
}
