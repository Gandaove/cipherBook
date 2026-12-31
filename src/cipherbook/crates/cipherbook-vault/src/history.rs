//! 50 步撤销/重做历史栈：机密字段快照在内存中始终以 ProtectedBlob 加密存放。

use std::collections::VecDeque;

use crate::models::{FieldKind, ProtectedBlob, Vault, VaultModelError, VaultNode};

pub const MAX_HISTORY_STEPS: usize = 50;

#[derive(Debug, Clone)]
pub struct FieldSnapshot {
    pub id: String,
    pub parent_id: String,
    pub index: usize,
    pub name: String,
    pub kind: FieldKind,
    pub plain_value: String,
    pub protected_value: Option<ProtectedBlob>,
    pub tags: Vec<String>,
    pub note: String,
    pub created_at: String,
    pub updated_at: String,
}

impl FieldSnapshot {
    pub fn from_node(node: &VaultNode, parent_id: String, index: usize) -> Self {
        Self {
            id: node.id.clone(),
            parent_id,
            index,
            name: node.name.clone(),
            kind: node.field_kind,
            plain_value: node.plain_value.clone(),
            protected_value: node.protected_value.clone(),
            tags: node.tags.clone(),
            note: node.note.clone(),
            created_at: node.created_at.clone(),
            updated_at: node.updated_at.clone(),
        }
    }

    pub fn into_node(self) -> VaultNode {
        VaultNode {
            id: self.id,
            name: self.name,
            node_type: crate::models::NodeType::Field,
            created_at: self.created_at,
            updated_at: self.updated_at,
            tags: self.tags,
            note: self.note,
            children: Vec::new(),
            field_kind: self.kind,
            plain_value: self.plain_value,
            protected_value: self.protected_value,
            filename: String::new(),
            mime_type: String::new(),
            protected_file: None,
            size: 0,
            sha256: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum HistoryAction {
    FieldEdit { before: FieldSnapshot, after: FieldSnapshot },
    FieldDelete { snapshot: FieldSnapshot },
    ChildReorder { parent_id: String, node_id: String, old_index: usize, new_index: usize },
}

impl HistoryAction {
    pub fn apply_undo(&self, vault: &mut Vault) -> Result<(), VaultModelError> {
        match self {
            HistoryAction::FieldEdit { before, .. } => {
                let node = vault
                    .find_by_id_mut(&before.id)
                    .ok_or_else(|| VaultModelError::NodeNotFound(before.id.clone()))?;
                node.name = before.name.clone();
                node.field_kind = before.kind;
                node.plain_value = before.plain_value.clone();
                node.protected_value = before.protected_value.clone();
                node.tags = before.tags.clone();
                node.note = before.note.clone();
                node.updated_at = before.updated_at.clone();
                vault.touch();
                Ok(())
            }
            HistoryAction::FieldDelete { snapshot } => {
                vault.insert_child_at(&snapshot.parent_id, snapshot.index, snapshot.clone().into_node())
            }
            HistoryAction::ChildReorder { parent_id, node_id, old_index, .. } => {
                vault.reorder_child(parent_id, node_id, *old_index)?;
                Ok(())
            }
        }
    }

    pub fn apply_redo(&self, vault: &mut Vault) -> Result<(), VaultModelError> {
        match self {
            HistoryAction::FieldEdit { after, .. } => {
                let node = vault
                    .find_by_id_mut(&after.id)
                    .ok_or_else(|| VaultModelError::NodeNotFound(after.id.clone()))?;
                node.name = after.name.clone();
                node.field_kind = after.kind;
                node.plain_value = after.plain_value.clone();
                node.protected_value = after.protected_value.clone();
                node.tags = after.tags.clone();
                node.note = after.note.clone();
                node.updated_at = after.updated_at.clone();
                vault.touch();
                Ok(())
            }
            HistoryAction::FieldDelete { snapshot } => {
                let _ = vault.remove_node(&snapshot.id)?;
                Ok(())
            }
            HistoryAction::ChildReorder { parent_id, node_id, new_index, .. } => {
                vault.reorder_child(parent_id, node_id, *new_index)?;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct HistoryManager {
    undo_stack: VecDeque<HistoryAction>,
    redo_stack: VecDeque<HistoryAction>,
}

impl HistoryManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, action: HistoryAction) {
        self.redo_stack.clear();
        if self.undo_stack.len() >= MAX_HISTORY_STEPS {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(action);
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub fn undo_count(&self) -> usize {
        self.undo_stack.len()
    }

    pub fn redo_count(&self) -> usize {
        self.redo_stack.len()
    }

    pub fn undo(&mut self, vault: &mut Vault) -> Result<bool, VaultModelError> {
        let Some(action) = self.undo_stack.pop_back() else {
            return Ok(false);
        };
        action.apply_undo(vault)?;
        self.redo_stack.push_back(action);
        Ok(true)
    }

    pub fn redo(&mut self, vault: &mut Vault) -> Result<bool, VaultModelError> {
        let Some(action) = self.redo_stack.pop_back() else {
            return Ok(false);
        };
        action.apply_redo(vault)?;
        self.undo_stack.push_back(action);
        Ok(true)
    }

    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}
