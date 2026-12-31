//! 全树递归模糊搜索（支持按需临时解包机密字段值进行匹配并立即擦除）。

use crate::i18n::t;
use crate::models::{FieldKind, NodeType, Vault, VaultNode};

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub node_id: String,
    pub node_name: String,
    pub node_type: NodeType,
    pub matched_in: &'static str,
    pub preview: String,
    pub path_names: Vec<String>,
}

pub fn search_vault(
    vault: &Vault,
    ram_key: &[u8; 32],
    query: &str,
    include_secrets: bool,
) -> Vec<SearchHit> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut path = Vec::new();
    walk(&vault.root, ram_key, &q, include_secrets, &mut path, &mut hits);
    hits
}

fn walk(
    node: &VaultNode,
    ram_key: &[u8; 32],
    q: &str,
    include_secrets: bool,
    path: &mut Vec<String>,
    hits: &mut Vec<SearchHit>,
) {
    path.push(node.name.clone());
    let mut matched: Option<(&'static str, String)> = None;

    if node.name.to_lowercase().contains(q) {
        matched = Some((t("search.match.name"), node.name.clone()));
    } else if node.tags.iter().any(|tg| tg.to_lowercase().contains(q)) {
        matched = Some((t("search.match.tag"), node.tags.join(", ")));
    } else if !node.note.is_empty() && node.note.to_lowercase().contains(q) {
        matched = Some((t("search.match.note"), truncate(&node.note, 48)));
    } else if node.node_type == NodeType::File && node.filename.to_lowercase().contains(q) {
        matched = Some((t("search.match.filename"), node.filename.clone()));
    } else if node.node_type == NodeType::Field {
        if node.field_kind == FieldKind::Secret {
            if include_secrets {
                if let Ok(secret) = node.read_field_value(ram_key) {
                    if secret.to_lowercase().contains(q) {
                        matched = Some((t("search.match.value"), "••••••••".to_string()));
                    }
                }
                // secret 在此作用域结束自动 Zeroize
            }
        } else if node.plain_value.to_lowercase().contains(q) {
            matched = Some((t("search.match.value"), truncate(&node.plain_value, 48)));
        }
    }

    if let Some((matched_in, preview)) = matched {
        hits.push(SearchHit {
            node_id: node.id.clone(),
            node_name: node.name.clone(),
            node_type: node.node_type,
            matched_in,
            preview,
            path_names: path.clone(),
        });
    }

    for child in &node.children {
        walk(child, ram_key, q, include_secrets, path, hits);
    }
    path.pop();
}

fn truncate(s: &str, max_chars: usize) -> String {
    let first_line = s.lines().next().unwrap_or("");
    let count = first_line.chars().count();
    if count <= max_chars {
        first_line.to_string()
    } else {
        let mut out: String = first_line.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}
