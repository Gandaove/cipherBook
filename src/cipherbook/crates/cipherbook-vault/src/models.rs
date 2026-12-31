//! 递归树模型与运行态内存二次加密（ProtectedBlob）。
//! 解锁状态下，机密字段值与附件字节流始终以会话临时 XChaCha20-Poly1305 密钥加密存于内存，
//! 仅在展示/复制/导出那一瞬间按需解包到 Zeroizing 缓冲，用完立刻原地擦除。

use std::fs;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Local};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::t;

pub const FIELD_EXPORT_FILENAME: &str = "cipherBook_field_out.txt";

#[derive(Debug, Error)]
pub enum VaultModelError {
    #[error("节点不存在: {0}")]
    NodeNotFound(String),
    #[error("非法树操作: {0}")]
    InvalidTreeOp(String),
    #[error("内存解密失败: {0}")]
    MemoryDecryptFailed(String),
    #[error("文件 IO 错误: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    Group,
    Field,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Secret,
    Url,
    Note,
}

/// 运行态受保护内存块：在内存中保持密文，Drop 时自动清零。
#[derive(Debug, Clone)]
pub struct ProtectedBlob {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl Drop for ProtectedBlob {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.ciphertext.zeroize();
    }
}

impl ProtectedBlob {
    pub fn seal(ram_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Self {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new_from_slice(ram_key).expect("ram key len");
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .expect("ram seal");
        Self {
            nonce,
            ciphertext: ct,
        }
    }

    pub fn open(&self, ram_key: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultModelError> {
        let cipher = XChaCha20Poly1305::new_from_slice(ram_key).expect("ram key len");
        let pt = cipher
            .decrypt(
                XNonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad,
                },
            )
            .map_err(|_| VaultModelError::MemoryDecryptFailed("RAM secret auth failed".into()))?;
        Ok(Zeroizing::new(pt))
    }

    pub fn open_string(&self, ram_key: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<String>, VaultModelError> {
        let bytes = self.open(ram_key, aad)?;
        let s = String::from_utf8(bytes.as_slice().to_vec())
            .map_err(|_| VaultModelError::MemoryDecryptFailed("invalid utf-8".into()))?;
        Ok(Zeroizing::new(s))
    }
}

/// 跨语言 MessagePack 序列化 DTO（键名与 Python 端保持一致）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawVaultDto {
    pub vault_id: String,
    pub name: String,
    #[serde(default)]
    pub hint: String,
    pub root: RawNodeDto,
    #[serde(default = "local_now_str")]
    pub created_at: String,
    #[serde(default = "local_now_str")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawNodeDto {
    pub id: String,
    pub name: String,
    pub node_type: NodeType,
    #[serde(default = "local_now_str")]
    pub created_at: String,
    #[serde(default = "local_now_str")]
    pub updated_at: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<RawNodeDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_kind: Option<FieldKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, with = "serde_bytes_opt", skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

mod serde_bytes_opt {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(val: &Option<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(bytes) => ser.serialize_some(serde_bytes::Bytes::new(bytes)),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(de: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<serde_bytes::ByteBuf> = serde::Deserialize::deserialize(de)?;
        Ok(opt.map(|b| b.into_vec()))
    }
}

#[derive(Debug, Clone)]
pub struct VaultNode {
    pub id: String,
    pub name: String,
    pub node_type: NodeType,
    pub created_at: String,
    pub updated_at: String,
    pub tags: Vec<String>,
    pub note: String,
    pub children: Vec<VaultNode>,
    pub field_kind: FieldKind,
    /// 非机密字段（Text/Url/Note）直存明文；Secret 字段清空此项并存入 protected_value。
    pub plain_value: String,
    pub protected_value: Option<ProtectedBlob>,
    pub filename: String,
    pub mime_type: String,
    pub protected_file: Option<ProtectedBlob>,
    pub size: usize,
    pub sha256: String,
}

impl VaultNode {
    pub fn touch(&mut self) {
        self.updated_at = local_now_str();
    }

    pub fn make_group(name: impl Into<String>) -> Self {
        let now = local_now_str();
        Self {
            id: Uuid::new_v4().to_string(),
            name: name.into().trim().to_string(),
            node_type: NodeType::Group,
            created_at: now.clone(),
            updated_at: now,
            tags: Vec::new(),
            note: String::new(),
            children: Vec::new(),
            field_kind: FieldKind::Text,
            plain_value: String::new(),
            protected_value: None,
            filename: String::new(),
            mime_type: String::new(),
            protected_file: None,
            size: 0,
            sha256: String::new(),
        }
    }

    pub fn make_field(
        ram_key: &[u8; 32],
        name: impl Into<String>,
        value: impl Into<String>,
        kind: FieldKind,
        tags: Vec<String>,
        note: impl Into<String>,
    ) -> Self {
        let id = Uuid::new_v4().to_string();
        let now = local_now_str();
        let raw_val = Zeroizing::new(value.into());
        let (plain_value, protected_value) = if kind == FieldKind::Secret {
            (String::new(), Some(ProtectedBlob::seal(ram_key, id.as_bytes(), raw_val.as_bytes())))
        } else {
            (raw_val.as_str().to_string(), None)
        };
        Self {
            id,
            name: name.into().trim().to_string(),
            node_type: NodeType::Field,
            created_at: now.clone(),
            updated_at: now,
            tags,
            note: note.into().trim().to_string(),
            children: Vec::new(),
            field_kind: kind,
            plain_value,
            protected_value,
            filename: String::new(),
            mime_type: String::new(),
            protected_file: None,
            size: 0,
            sha256: String::new(),
        }
    }

    pub fn make_file(
        ram_key: &[u8; 32],
        name: impl Into<String>,
        filename: impl Into<String>,
        data: &[u8],
    ) -> Self {
        let id = Uuid::new_v4().to_string();
        let now = local_now_str();
        let filename_str = filename.into();
        let mime_type = guess_mime_type(&filename_str).to_string();
        let sha256 = hex_sha256(data);
        let blob = ProtectedBlob::seal(ram_key, id.as_bytes(), data);
        Self {
            id,
            name: name.into().trim().to_string(),
            node_type: NodeType::File,
            created_at: now.clone(),
            updated_at: now,
            tags: Vec::new(),
            note: String::new(),
            children: Vec::new(),
            field_kind: FieldKind::Text,
            plain_value: String::new(),
            protected_value: None,
            filename: filename_str,
            mime_type,
            protected_file: Some(blob),
            size: data.len(),
            sha256,
        }
    }

    pub fn has_secret_value(&self) -> bool {
        self.node_type == NodeType::Field && self.field_kind == FieldKind::Secret && self.size_hint_secret()
    }

    fn size_hint_secret(&self) -> bool {
        self.protected_value.as_ref().is_some_and(|b| b.ciphertext.len() > 16)
    }

    /// 按需解包字段文本（机密字段返回 Zeroizing<String>，使用后自动擦除）。
    pub fn read_field_value(&self, ram_key: &[u8; 32]) -> Result<Zeroizing<String>, VaultModelError> {
        if self.field_kind == FieldKind::Secret {
            if let Some(ref blob) = self.protected_value {
                return blob.open_string(ram_key, self.id.as_bytes());
            }
            return Ok(Zeroizing::new(String::new()));
        }
        Ok(Zeroizing::new(self.plain_value.clone()))
    }

    /// 更新字段值与类型（切换为 Secret 时立即转为内存密文块并擦除旧明文）。
    pub fn set_field_value(&mut self, ram_key: &[u8; 32], kind: FieldKind, value: &str) {
        self.plain_value.zeroize();
        self.plain_value.clear();
        self.protected_value = None;
        self.field_kind = kind;
        if kind == FieldKind::Secret {
            self.protected_value = Some(ProtectedBlob::seal(ram_key, self.id.as_bytes(), value.as_bytes()));
        } else {
            self.plain_value = value.to_string();
        }
        self.touch();
    }

    /// 按需解包附件明文字节。
    pub fn read_file_bytes(&self, ram_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VaultModelError> {
        if let Some(ref blob) = self.protected_file {
            return blob.open(ram_key, self.id.as_bytes());
        }
        Ok(Zeroizing::new(Vec::new()))
    }

    /// 替换附件内容并同步更新标题与哈希（保持交互一致性）。
    pub fn replace_file(&mut self, ram_key: &[u8; 32], filename: impl Into<String>, data: &[u8]) {
        let filename_str = filename.into();
        self.name = filename_str.clone();
        self.filename = filename_str.clone();
        self.mime_type = guess_mime_type(&filename_str).to_string();
        self.size = data.len();
        self.sha256 = hex_sha256(data);
        self.protected_file = Some(ProtectedBlob::seal(ram_key, self.id.as_bytes(), data));
        self.touch();
    }

    pub fn scrub(&mut self) {
        for child in &mut self.children {
            child.scrub();
        }
        self.plain_value.zeroize();
        self.note.zeroize();
        self.filename.zeroize();
        self.protected_value = None;
        self.protected_file = None;
        self.tags.clear();
        self.children.clear();
    }

    fn from_raw_dto(ram_key: &[u8; 32], raw: RawNodeDto) -> Self {
        let mut node = Self {
            id: raw.id,
            name: raw.name,
            node_type: raw.node_type,
            created_at: raw.created_at,
            updated_at: raw.updated_at,
            tags: raw.tags,
            note: raw.note,
            children: Vec::new(),
            field_kind: raw.field_kind.unwrap_or(FieldKind::Text),
            plain_value: String::new(),
            protected_value: None,
            filename: String::new(),
            mime_type: String::new(),
            protected_file: None,
            size: 0,
            sha256: String::new(),
        };
        match node.node_type {
            NodeType::Group => {
                node.children = raw
                    .children
                    .into_iter()
                    .map(|c| Self::from_raw_dto(ram_key, c))
                    .collect();
            }
            NodeType::Field => {
                let val = Zeroizing::new(raw.value.unwrap_or_default());
                if node.field_kind == FieldKind::Secret {
                    node.protected_value = Some(ProtectedBlob::seal(
                        ram_key,
                        node.id.as_bytes(),
                        val.as_bytes(),
                    ));
                } else {
                    node.plain_value = val.as_str().to_string();
                }
            }
            NodeType::File => {
                let data = Zeroizing::new(raw.data.unwrap_or_default());
                node.filename = raw.filename.unwrap_or_else(|| node.name.clone());
                node.mime_type = raw
                    .mime_type
                    .unwrap_or_else(|| guess_mime_type(&node.filename).to_string());
                node.size = raw.size.unwrap_or(data.len());
                node.sha256 = raw.sha256.unwrap_or_else(|| hex_sha256(&data));
                node.protected_file = Some(ProtectedBlob::seal(ram_key, node.id.as_bytes(), &data));
            }
        }
        node
    }

    fn to_raw_dto(&self, ram_key: &[u8; 32]) -> Result<RawNodeDto, VaultModelError> {
        let mut dto = RawNodeDto {
            id: self.id.clone(),
            name: self.name.clone(),
            node_type: self.node_type,
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            tags: self.tags.clone(),
            note: self.note.clone(),
            children: Vec::new(),
            field_kind: None,
            value: None,
            filename: None,
            mime_type: None,
            data: None,
            size: None,
            sha256: None,
        };
        match self.node_type {
            NodeType::Group => {
                dto.children = self
                    .children
                    .iter()
                    .map(|c| c.to_raw_dto(ram_key))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            NodeType::Field => {
                dto.field_kind = Some(self.field_kind);
                let val = self.read_field_value(ram_key)?;
                dto.value = Some(val.as_str().to_string());
            }
            NodeType::File => {
                let bytes = self.read_file_bytes(ram_key)?;
                dto.filename = Some(self.filename.clone());
                dto.mime_type = Some(self.mime_type.clone());
                dto.size = Some(bytes.len());
                dto.sha256 = Some(self.sha256.clone());
                dto.data = Some(bytes.as_slice().to_vec());
            }
        }
        Ok(dto)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultStats {
    pub groups: usize,
    pub fields: usize,
    pub files: usize,
}

#[derive(Debug, Clone)]
pub struct Vault {
    pub vault_id: String,
    pub name: String,
    pub hint: String,
    pub root: VaultNode,
    pub created_at: String,
    pub updated_at: String,
}

impl Vault {
    pub fn new(name: impl Into<String>, hint: impl Into<String>) -> Self {
        let now = local_now_str();
        let clean_name = {
            let s = name.into();
            let tr = s.trim();
            if tr.is_empty() {
                t("model.default_vault").to_string()
            } else {
                tr.to_string()
            }
        };
        let mut root = VaultNode::make_group(&clean_name);
        root.created_at = now.clone();
        root.updated_at = now.clone();
        Self {
            vault_id: Uuid::new_v4().to_string(),
            name: clean_name,
            hint: hint.into().trim().to_string(),
            root,
            created_at: now.clone(),
            updated_at: now,
        }
    }

    pub fn from_raw_dto(ram_key: &[u8; 32], raw: RawVaultDto) -> Self {
        Self {
            vault_id: raw.vault_id,
            name: raw.name,
            hint: raw.hint,
            root: VaultNode::from_raw_dto(ram_key, raw.root),
            created_at: format_local_time(&raw.created_at),
            updated_at: format_local_time(&raw.updated_at),
        }
    }

    pub fn to_raw_dto(&self, ram_key: &[u8; 32]) -> Result<RawVaultDto, VaultModelError> {
        Ok(RawVaultDto {
            vault_id: self.vault_id.clone(),
            name: self.name.clone(),
            hint: self.hint.clone(),
            root: self.root.to_raw_dto(ram_key)?,
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        })
    }

    pub fn touch(&mut self) {
        self.updated_at = local_now_str();
    }

    pub fn scrub_all(&mut self) {
        self.root.scrub();
        self.name.zeroize();
        self.hint.zeroize();
    }

    pub fn stats(&self) -> VaultStats {
        fn walk(node: &VaultNode, st: &mut VaultStats) {
            match node.node_type {
                NodeType::Group => st.groups += 1,
                NodeType::Field => st.fields += 1,
                NodeType::File => st.files += 1,
            }
            for c in &node.children {
                walk(c, st);
            }
        }
        let mut st = VaultStats::default();
        walk(&self.root, &mut st);
        st
    }

    pub fn find_by_id(&self, id: &str) -> Option<&VaultNode> {
        fn search<'a>(node: &'a VaultNode, id: &str) -> Option<&'a VaultNode> {
            if node.id == id {
                return Some(node);
            }
            for child in &node.children {
                if let Some(found) = search(child, id) {
                    return Some(found);
                }
            }
            None
        }
        search(&self.root, id)
    }

    pub fn find_by_id_mut(&mut self, id: &str) -> Option<&mut VaultNode> {
        fn search<'a>(node: &'a mut VaultNode, id: &str) -> Option<&'a mut VaultNode> {
            if node.id == id {
                return Some(node);
            }
            for child in &mut node.children {
                if let Some(found) = search(child, id) {
                    return Some(found);
                }
            }
            None
        }
        search(&mut self.root, id)
    }

    pub fn find_parent_id(&self, id: &str) -> Option<String> {
        if self.root.id == id {
            return None;
        }
        fn search(parent: &VaultNode, target_id: &str) -> Option<String> {
            for child in &parent.children {
                if child.id == target_id {
                    return Some(parent.id.clone());
                }
                if let Some(found) = search(child, target_id) {
                    return Some(found);
                }
            }
            None
        }
        search(&self.root, id)
    }

    pub fn get_path(&self, id: &str) -> Vec<(String, String)> {
        fn search(node: &VaultNode, id: &str, path: &mut Vec<(String, String)>) -> bool {
            path.push((node.id.clone(), node.name.clone()));
            if node.id == id {
                return true;
            }
            for child in &node.children {
                if search(child, id, path) {
                    return true;
                }
            }
            path.pop();
            false
        }
        let mut path = Vec::new();
        if search(&self.root, id, &mut path) {
            path
        } else {
            vec![(self.root.id.clone(), self.root.name.clone())]
        }
    }

    pub fn add_child(&mut self, parent_id: &str, child: VaultNode) -> Result<(), VaultModelError> {
        let parent = self
            .find_by_id_mut(parent_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(parent_id.to_string()))?;
        if parent.node_type != NodeType::Group {
            return Err(VaultModelError::InvalidTreeOp("parent is not a group".into()));
        }
        parent.children.push(child);
        parent.touch();
        self.touch();
        Ok(())
    }

    pub fn insert_child_at(
        &mut self,
        parent_id: &str,
        index: usize,
        child: VaultNode,
    ) -> Result<(), VaultModelError> {
        let parent = self
            .find_by_id_mut(parent_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(parent_id.to_string()))?;
        if parent.node_type != NodeType::Group {
            return Err(VaultModelError::InvalidTreeOp("parent is not a group".into()));
        }
        let pos = index.min(parent.children.len());
        parent.children.insert(pos, child);
        parent.touch();
        self.touch();
        Ok(())
    }

    pub fn remove_node(&mut self, node_id: &str) -> Result<(String, usize, VaultNode), VaultModelError> {
        if node_id == self.root.id {
            return Err(VaultModelError::InvalidTreeOp("cannot delete root node".into()));
        }
        let parent_id = self
            .find_parent_id(node_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(node_id.to_string()))?;
        let parent = self
            .find_by_id_mut(&parent_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(parent_id.clone()))?;
        let idx = parent
            .children
            .iter()
            .position(|c| c.id == node_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(node_id.to_string()))?;
        let removed = parent.children.remove(idx);
        parent.touch();
        self.touch();
        Ok((parent_id, idx, removed))
    }

    /// 安全移动节点至目标分组，阻止将分组移动到自身或其子孙节点内形成环路。
    pub fn move_node(&mut self, node_id: &str, target_parent_id: &str) -> Result<(), VaultModelError> {
        if node_id == self.root.id {
            return Err(VaultModelError::InvalidTreeOp("cannot move root node".into()));
        }
        if node_id == target_parent_id {
            return Err(VaultModelError::InvalidTreeOp("cannot move node into itself".into()));
        }
        let target_path = self.get_path(target_parent_id);
        if target_path.iter().any(|(pid, _)| pid == node_id) {
            return Err(VaultModelError::InvalidTreeOp("cycle detected".into()));
        }
        let target_is_group = self
            .find_by_id(target_parent_id)
            .map(|n| n.node_type == NodeType::Group)
            .ok_or_else(|| VaultModelError::NodeNotFound(target_parent_id.to_string()))?;
        if !target_is_group {
            return Err(VaultModelError::InvalidTreeOp("target is not a group".into()));
        }
        let (_, _, node) = self.remove_node(node_id)?;
        self.add_child(target_parent_id, node)?;
        Ok(())
    }

    pub fn reorder_child(&mut self, parent_id: &str, node_id: &str, new_index: usize) -> Result<bool, VaultModelError> {
        let parent = self
            .find_by_id_mut(parent_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(parent_id.to_string()))?;
        let old_idx = parent
            .children
            .iter()
            .position(|c| c.id == node_id)
            .ok_or_else(|| VaultModelError::NodeNotFound(node_id.to_string()))?;
        let clamped = new_index.min(parent.children.len().saturating_sub(1));
        if old_idx == clamped {
            return Ok(false);
        }
        let item = parent.children.remove(old_idx);
        parent.children.insert(clamped, item);
        parent.touch();
        self.touch();
        Ok(true)
    }
}

pub fn create_template_group(ram_key: &[u8; 32], template_key: &str, name: &str) -> VaultNode {
    let mut group = VaultNode::make_group(name);
    match template_key {
        "login" => {
            group.children.push(VaultNode::make_field(ram_key, t("tpl.login.url"), "", FieldKind::Url, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.login.user"), "", FieldKind::Text, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.login.pwd"), "", FieldKind::Secret, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.login.note"), "", FieldKind::Note, vec![], ""));
        }
        "server" => {
            group.children.push(VaultNode::make_field(ram_key, t("tpl.server.host"), "", FieldKind::Text, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.server.port"), "22", FieldKind::Text, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.server.user"), "root", FieldKind::Text, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.server.pwd"), "", FieldKind::Secret, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.server.note"), "", FieldKind::Note, vec![], ""));
        }
        "card" => {
            group.children.push(VaultNode::make_field(ram_key, t("tpl.card.holder"), "", FieldKind::Text, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.card.number"), "", FieldKind::Secret, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.card.expiry"), "", FieldKind::Text, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.card.cvv"), "", FieldKind::Secret, vec![], ""));
            group.children.push(VaultNode::make_field(ram_key, t("tpl.card.note"), "", FieldKind::Note, vec![], ""));
        }
        "note" => {
            group.children.push(VaultNode::make_field(ram_key, t("tpl.note.content"), "", FieldKind::Note, vec![], ""));
        }
        _ => {}
    }
    group
}

pub fn import_file_node(ram_key: &[u8; 32], path: &Path) -> Result<VaultNode, VaultModelError> {
    let data = Zeroizing::new(fs::read(path)?);
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    Ok(VaultNode::make_file(ram_key, &fname, &fname, &data))
}

pub fn import_directory_node(ram_key: &[u8; 32], dir_path: &Path) -> Result<VaultNode, VaultModelError> {
    let name = dir_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "group".to_string());
    let mut group = VaultNode::make_group(name);
    let mut entries: Vec<_> = fs::read_dir(dir_path)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| (!e.path().is_dir(), e.file_name().to_string_lossy().to_lowercase()));
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            group.children.push(import_directory_node(ram_key, &p)?);
        } else if p.is_file() {
            group.children.push(import_file_node(ram_key, &p)?);
        }
    }
    Ok(group)
}

/// 清理非法路径字符、拦截路径穿越与 Windows 保留设备名。
pub fn sanitize_filename(raw: &str, fallback: &str) -> String {
    let leaf = raw.replace('\\', "/");
    let leaf = leaf.rsplit('/').next().unwrap_or(raw);
    let mut cleaned: String = leaf
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') && !c.is_control())
        .collect();
    cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() {
        return fallback.to_string();
    }
    let upper_stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&upper_stem.as_str()) {
        cleaned.insert(0, '_');
    }
    cleaned
}

fn unique_target_path(dir: &Path, filename: &str) -> PathBuf {
    let safe = sanitize_filename(filename, "file");
    let cand = dir.join(&safe);
    if !cand.exists() {
        return cand;
    }
    let stem = cand.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
    let ext = cand.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
    let mut n = 1usize;
    loop {
        let alt = dir.join(format!("{stem}_{n}{ext}"));
        if !alt.exists() {
            return alt;
        }
        n += 1;
    }
}

/// 递归导出节点到目标目录；直接字段统一汇总为 cipherBook_field_out.txt。
pub fn export_node_to_dir(
    ram_key: &[u8; 32],
    node: &VaultNode,
    dest_dir: &Path,
) -> Result<Vec<PathBuf>, VaultModelError> {
    fs::create_dir_all(dest_dir)?;
    let mut exported = Vec::new();
    match node.node_type {
        NodeType::File => {
            let fname = if node.filename.is_empty() { &node.name } else { &node.filename };
            let target = unique_target_path(dest_dir, fname);
            let bytes = node.read_file_bytes(ram_key)?;
            fs::write(&target, bytes.as_slice())?;
            exported.push(target);
        }
        NodeType::Field => {
            let target = unique_target_path(dest_dir, FIELD_EXPORT_FILENAME);
            let val = node.read_field_value(ram_key)?;
            let mut lines = vec![
                format!("字段名称: {}", node.name),
                format!("字段类型: {:?}", node.field_kind).to_lowercase(),
                format!("内容:\n{}", val.as_str()),
            ];
            if !node.note.is_empty() {
                lines.push(format!("备注:\n{}", node.note));
            }
            let content = Zeroizing::new(lines.join("\n\n"));
            fs::write(&target, content.as_bytes())?;
            exported.push(target);
        }
        NodeType::Group => {
            let group_dir = dest_dir.join(sanitize_filename(&node.name, "group"));
            fs::create_dir_all(&group_dir)?;
            let direct_fields: Vec<&VaultNode> = node
                .children
                .iter()
                .filter(|c| c.node_type == NodeType::Field)
                .collect();
            if !direct_fields.is_empty() || !node.note.is_empty() {
                let mut lines = vec![format!("# {}", node.name)];
                if !node.note.is_empty() {
                    lines.push(format!("备注: {}", node.note));
                }
                if !node.tags.is_empty() {
                    lines.push(format!("标签: {}", node.tags.join(", ")));
                }
                lines.push(String::new());
                for fld in direct_fields {
                    let val = fld.read_field_value(ram_key)?;
                    lines.push(format!("[{}] ({:?})", fld.name, fld.field_kind));
                    lines.push(val.as_str().to_string());
                    if !fld.note.is_empty() {
                        lines.push(format!("  备注: {}", fld.note));
                    }
                    lines.push(String::new());
                }
                let fields_file = unique_target_path(&group_dir, FIELD_EXPORT_FILENAME);
                let text = Zeroizing::new(lines.join("\n"));
                fs::write(&fields_file, text.as_bytes())?;
                exported.push(fields_file);
            }
            for child in &node.children {
                if matches!(child.node_type, NodeType::Group | NodeType::File) {
                    exported.extend(export_node_to_dir(ram_key, child, &group_dir)?);
                }
            }
        }
    }
    Ok(exported)
}

pub fn local_now_str() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn format_local_time(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string();
    }
    trimmed.to_string()
}

pub fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

pub fn hex_sha256(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn guess_mime_type(filename: &str) -> &'static str {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "txt" | "md" | "log" | "csv" | "ini" | "cfg" | "conf" | "toml" | "yaml" | "yml" => "text/plain",
        "json" => "application/json",
        "xml" => "application/xml",
        "py" | "rs" | "js" | "ts" | "html" | "css" | "sql" | "sh" | "ps1" => "text/plain",
        _ => "application/octet-stream",
    }
}
