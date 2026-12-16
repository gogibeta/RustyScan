//! Cross-platform ChaCha20-Poly1305 encrypted quarantine vault core with
//! collision-safe restore semantics.
//!
//! On Windows, `src/vault.rs` wraps the per-user key with DPAPI (`CryptProtectData`).
//! In cross-platform/isolated test environments, `vault_core` stores a local 32-byte
//! key inside `<data_dir>/Vault/vault.key.raw` with owner-only permissions so the
//! complete encrypt/list/restore-collision/delete flow is testable end-to-end.

use crate::data_root::{
    now_iso_utc, now_unix_secs, read_typed_in, write_bytes_atomic_in, write_typed_in,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const MAX_VAULT_FILE: u64 = 128 * 1024 * 1024;
const VAULT_INDEX_REL: &str = "Vault/index.json";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub sha256: String,
    pub size: u64,
    pub reason: String,
    pub quarantined_at: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreConflictPolicy {
    /// Refuse to overwrite an existing file at the destination (safe default).
    Refuse,
    /// Generate a non-colliding sibling filename (e.g. `report (restored 1).txt`).
    Rename,
}

impl Default for RestoreConflictPolicy {
    fn default() -> Self {
        Self::Refuse
    }
}

pub fn load_or_create_local_key(data_dir: &Path) -> io::Result<[u8; 32]> {
    let vault_dir = data_dir.join("Vault");
    fs::create_dir_all(&vault_dir)?;
    let key_path = vault_dir.join("vault.local.key");
    if key_path.is_file() {
        let bytes = fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    write_bytes_atomic_in(data_dir, "Vault/vault.local.key", &key)?;
    Ok(key)
}

pub fn list_entries(data_dir: &Path) -> Vec<VaultEntry> {
    read_typed_in::<Vec<VaultEntry>>(data_dir, VAULT_INDEX_REL).unwrap_or_default()
}

pub fn save_entries(data_dir: &Path, items: &[VaultEntry]) -> io::Result<()> {
    write_typed_in(data_dir, VAULT_INDEX_REL, &items)
}

pub fn resolve_restore_destination(
    original: &Path,
    policy: RestoreConflictPolicy,
) -> io::Result<PathBuf> {
    if !original.exists() {
        return Ok(original.to_path_buf());
    }
    match policy {
        RestoreConflictPolicy::Refuse => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "Destination already exists: {}. Use conflict=rename to restore beside the existing file.",
                original.display()
            ),
        )),
        RestoreConflictPolicy::Rename => {
            let parent = original.parent().unwrap_or_else(|| Path::new("."));
            let stem = original
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "restored".to_string());
            let ext = original.extension().map(|e| e.to_string_lossy().into_owned());
            for i in 1..=999u32 {
                let candidate_name = match &ext {
                    Some(e) if !e.is_empty() => format!("{stem} (restored {i}).{e}"),
                    _ => format!("{stem} (restored {i})"),
                };
                let candidate = parent.join(candidate_name);
                if !candidate.exists() {
                    return Ok(candidate);
                }
            }
            Err(io::Error::other(
                "Could not allocate non-colliding restore filename",
            ))
        }
    }
}

pub fn quarantine_with_key(
    data_dir: &Path,
    key: &[u8; 32],
    path: &Path,
    reason: &str,
) -> io::Result<VaultEntry> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::other("Only regular files can be quarantined"));
    }
    if meta.len() > MAX_VAULT_FILE {
        return Err(io::Error::other(
            "File exceeds 128 MiB quarantine limit. Delete manually after review.",
        ));
    }

    let plaintext = fs::read(path)?;
    let sha256 = hex::encode(Sha256::digest(&plaintext));
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| io::Error::other("Quarantine encryption failed"))?;

    let mut id_rand = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut id_rand);
    let id = format!("q-{}-{}", now_unix_secs(), hex::encode(id_rand));

    let mut blob = Vec::with_capacity(4 + 12 + ciphertext.len());
    blob.extend_from_slice(b"RSV1");
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    write_bytes_atomic_in(data_dir, &format!("Vault/{id}.rsv"), &blob)?;
    fs::remove_file(path)?;

    let entry = VaultEntry {
        id,
        original_path: path.to_string_lossy().into_owned(),
        file_name: path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        sha256,
        size: meta.len(),
        reason: reason.to_string(),
        quarantined_at: now_iso_utc(),
    };

    let mut items = list_entries(data_dir);
    items.push(entry.clone());
    save_entries(data_dir, &items)?;
    Ok(entry)
}

pub fn restore_with_key(
    data_dir: &Path,
    key: &[u8; 32],
    id: &str,
    policy: RestoreConflictPolicy,
) -> io::Result<PathBuf> {
    let mut items = list_entries(data_dir);
    let pos = items
        .iter()
        .position(|e| e.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Quarantine entry not found"))?;
    let entry = items[pos].clone();

    let original = PathBuf::from(&entry.original_path);
    let dest = resolve_restore_destination(&original, policy)?;

    let blob_path = data_dir.join("Vault").join(format!("{id}.rsv"));
    let blob = fs::read(&blob_path)?;
    if blob.len() < 16 || &blob[..4] != b"RSV1" {
        return Err(io::Error::other("Corrupted quarantine container"));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&blob[4..16]), &blob[16..])
        .map_err(|_| io::Error::other("Quarantine decryption failed (key mismatch or tampered)"))?;

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    // Use create_new so race conditions cannot silently overwrite an existing file.
    use io::Write;
    let mut f = fs::File::create_new(&dest)?;
    f.write_all(&plaintext)?;
    f.sync_all()?;

    let _ = fs::remove_file(&blob_path);
    items.remove(pos);
    save_entries(data_dir, &items)?;
    Ok(dest)
}

pub fn delete_entry_in(data_dir: &Path, id: &str) -> io::Result<()> {
    let mut items = list_entries(data_dir);
    let before = items.len();
    items.retain(|e| e.id != id);
    if items.len() == before {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Quarantine entry not found",
        ));
    }
    let blob_path = data_dir.join("Vault").join(format!("{id}.rsv"));
    if blob_path.exists() {
        let _ = fs::remove_file(&blob_path);
    }
    save_entries(data_dir, &items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn quarantine_restore_handles_collisions_safely() {
        let root = env::temp_dir().join(format!(
            "rustyscan_vault_test_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let data_dir = root.join("data");
        let work_dir = root.join("work");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        let key = load_or_create_local_key(&data_dir).unwrap();
        let file = work_dir.join("sample.txt");
        fs::write(&file, b"original quarantined payload").unwrap();

        let entry = quarantine_with_key(&data_dir, &key, &file, "Test fixture").unwrap();
        assert!(!file.exists());
        assert_eq!(list_entries(&data_dir).len(), 1);

        // Create a colliding file at original path
        fs::write(&file, b"new user file must not be overwritten").unwrap();

        // Default Refuse policy must fail and keep vault intact + existing file untouched
        let err = restore_with_key(&data_dir, &key, &entry.id, RestoreConflictPolicy::Refuse);
        assert!(err.is_err());
        assert_eq!(
            fs::read(&file).unwrap(),
            b"new user file must not be overwritten"
        );
        assert_eq!(list_entries(&data_dir).len(), 1);

        // Rename policy restores alongside without overwriting
        let restored =
            restore_with_key(&data_dir, &key, &entry.id, RestoreConflictPolicy::Rename).unwrap();
        assert_ne!(restored, file);
        assert!(restored
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("(restored 1)"));
        assert_eq!(
            fs::read(&restored).unwrap(),
            b"original quarantined payload"
        );
        assert_eq!(
            fs::read(&file).unwrap(),
            b"new user file must not be overwritten"
        );
        assert!(list_entries(&data_dir).is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}
