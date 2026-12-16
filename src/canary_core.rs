//! Shared cross-platform infostealer/ransomware canary manager used identically
//! by both the desktop UI and headless `rustyscanctl` CLI/MCP.
//!
//! Safety guarantees:
//! - Only creates decoy files inside `<data_dir>/Canaries/`.
//! - Every decoy starts with `CANARY_MARKER` and has a recorded SHA-256 hash.
//! - `disarm_in` NEVER calls `fs::remove_dir_all`; it removes ONLY validated
//!   app-managed canary files and prunes empty subdirectories via `fs::remove_dir`.

use crate::data_root::{is_regular_path, read_bounded, read_typed_in, write_typed_in};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub const CANARY_MARKER: &str = "# RustyScan Infostealer Canary (Decoy Only)";
const STATE_FILE: &str = "honeypot.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CanaryItem {
    pub id: String,
    pub label: String,
    pub category: String,
    pub path: String,
    pub sha256: String,
    pub armed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HoneypotState {
    pub enabled: bool,
    pub canaries: Vec<CanaryItem>,
    pub trusted_processes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisarmReport {
    pub state: HoneypotState,
    pub removed_files: usize,
    pub skipped_unmanaged: Vec<String>,
    pub preserved_extra_files: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CanaryCheckItem {
    pub id: String,
    pub path: String,
    pub status: String, // "intact" | "modified" | "missing"
}

pub fn canary_root(data_dir: &Path) -> PathBuf {
    data_dir.join("Canaries")
}

pub fn load_state_in(data_dir: &Path) -> HoneypotState {
    read_typed_in::<HoneypotState>(data_dir, STATE_FILE).unwrap_or_default()
}

pub fn save_state_in(data_dir: &Path, state: &HoneypotState) -> io::Result<()> {
    write_typed_in(data_dir, STATE_FILE, state)
}

fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Deploy realistic, harmless decoy credential/wallet files inside `<data_dir>/Canaries/`.
pub fn arm_in(data_dir: &Path) -> io::Result<HoneypotState> {
    let root = canary_root(data_dir);
    fs::create_dir_all(&root)?;

    let specs: Vec<(&str, &str, &str, PathBuf, &str)> = vec![
        (
            "canary-browser-login",
            "Decoy Browser Login Vault",
            "Browser Credentials",
            root.join("Browser_Profile_Canary").join("Login Data.txt"),
            "# RustyScan Infostealer Canary (Decoy Only)\norigin_url=https://accounts.example.invalid\nusername_value=canary_user@example.invalid\npassword_value=CANARY_DECOY_NOT_REAL_9f8e7d6c\n",
        ),
        (
            "canary-crypto-seed",
            "Decoy Crypto Wallet Seed",
            "Crypto Wallet",
            root.join("Wallet_Canary").join("wallet_backup_seed.txt"),
            "# RustyScan Infostealer Canary (Decoy Only)\n# Non-functional mnemonic bait\nabandon ability able about above absent absorb abstract absurd abuse access accident\n",
        ),
        (
            "canary-discord-token",
            "Decoy Discord Session Token",
            "Chat Tokens",
            root.join("Discord_Canary").join("discord_tokens_backup.txt"),
            "# RustyScan Infostealer Canary (Decoy Only)\nTOKEN=CANARY000000000000000000.XXXXXX.YYYYYYYYYYYYYYYYYYYYYYYYYYY\n",
        ),
        (
            "canary-env-secrets",
            "Decoy Cloud & API .env",
            "Developer Secrets",
            root.join("Dev_Canary").join(".env.canary"),
            "# RustyScan Infostealer Canary (Decoy Only)\nAWS_ACCESS_KEY_ID=AKIACANARYDECOY00000\nAWS_SECRET_ACCESS_KEY=canary_decoy_secret_do_not_use\nOPENAI_API_KEY=sk-canary-decoy-0000000000000000\n",
        ),
        (
            "canary-ssh-key",
            "Decoy SSH Private Key",
            "SSH Keys",
            root.join("SSH_Canary").join("id_ed25519_canary.pem"),
            "# RustyScan Infostealer Canary (Decoy Only)\n-----BEGIN OPENSSH PRIVATE KEY-----\nRUSTYSCAN-CANARY-DECOY-NONFUNCTIONAL-KEY-MATERIAL\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
    ];

    let mut state = load_state_in(data_dir);
    state.enabled = true;
    state.canaries.clear();

    for (id, label, category, path, content) in specs {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, content.as_bytes())?;
        state.canaries.push(CanaryItem {
            id: id.into(),
            label: label.into(),
            category: category.into(),
            path: path.to_string_lossy().into_owned(),
            sha256: sha256_bytes(content.as_bytes()),
            armed: true,
        });
    }

    save_state_in(data_dir, &state)?;
    Ok(state)
}

/// Safely disarm canaries without ever deleting an entire folder recursively.
/// Only removes tracked files inside `<data_dir>/Canaries/` that are regular files
/// matching either their recorded hash or the RustyScan canary marker header.
pub fn disarm_in(data_dir: &Path) -> io::Result<DisarmReport> {
    let mut state = load_state_in(data_dir);
    let root = canary_root(data_dir);
    let canon_root = fs::canonicalize(&root).ok();

    let mut removed_files = 0usize;
    let mut skipped_unmanaged = Vec::new();
    let mut parents_to_prune: Vec<PathBuf> = Vec::new();

    for c in &state.canaries {
        let p = PathBuf::from(&c.path);
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_file() || !is_regular_path(&meta) {
            skipped_unmanaged.push(c.path.clone());
            continue;
        }
        let inside_root = match (&canon_root, fs::canonicalize(&p)) {
            (Some(cr), Ok(cp)) => cp.starts_with(cr),
            _ => false,
        };
        if !inside_root {
            skipped_unmanaged.push(c.path.clone());
            continue;
        }
        let verified_canary = read_bounded(&p, 256 * 1024)
            .map(|bytes| {
                sha256_bytes(&bytes) == c.sha256
                    || String::from_utf8_lossy(&bytes).starts_with(CANARY_MARKER)
            })
            .unwrap_or(false);
        if !verified_canary {
            skipped_unmanaged.push(c.path.clone());
            continue;
        }
        if fs::remove_file(&p).is_ok() {
            removed_files += 1;
            if let Some(parent) = p.parent() {
                parents_to_prune.push(parent.to_path_buf());
            }
        }
    }

    // Prune ONLY empty app-created subdirectories (fs::remove_dir fails safely if non-empty).
    for dir in parents_to_prune {
        if dir != root {
            let _ = fs::remove_dir(&dir);
        }
    }
    let _ = fs::remove_dir(&root);

    // Count any unrelated user files preserved inside Canaries/
    let mut preserved_extra_files = 0usize;
    if root.is_dir() {
        fn count_files(d: &Path, acc: &mut usize) {
            if let Ok(rd) = fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        count_files(&p, acc);
                    } else {
                        *acc += 1;
                    }
                }
            }
        }
        count_files(&root, &mut preserved_extra_files);
    }

    state.enabled = false;
    state.canaries.clear();
    save_state_in(data_dir, &state)?;

    Ok(DisarmReport {
        state,
        removed_files,
        skipped_unmanaged,
        preserved_extra_files,
    })
}

pub fn verify_integrity_in(data_dir: &Path) -> Vec<CanaryCheckItem> {
    let state = load_state_in(data_dir);
    state
        .canaries
        .iter()
        .map(|c| {
            let p = Path::new(&c.path);
            let status = match read_bounded(p, 256 * 1024) {
                None => "missing".to_string(),
                Some(bytes) if sha256_bytes(&bytes) == c.sha256 => "intact".to_string(),
                Some(_) => "modified".to_string(),
            };
            CanaryCheckItem {
                id: c.id.clone(),
                path: c.path.clone(),
                status,
            }
        })
        .collect()
}

pub fn is_canary_path_in(data_dir: &Path, p: &Path) -> Option<CanaryItem> {
    let state = load_state_in(data_dir);
    if !state.enabled {
        return None;
    }
    let target = p.to_string_lossy().to_ascii_lowercase();
    state
        .canaries
        .into_iter()
        .find(|c| c.path.to_ascii_lowercase() == target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn disarm_removes_only_validated_canaries_and_preserves_user_files() {
        let dir = env::temp_dir().join(format!(
            "rustyscan_canary_safe_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let armed = arm_in(&dir).expect("arm canaries");
        assert!(armed.enabled);
        assert_eq!(armed.canaries.len(), 5);
        for item in &armed.canaries {
            assert!(Path::new(&item.path).is_file());
        }

        // Drop an unrelated user file inside the Canaries folder — disarm MUST NOT delete it!
        let bystander = canary_root(&dir).join("user_notes_do_not_delete.txt");
        fs::write(&bystander, b"important user file").unwrap();

        let report = disarm_in(&dir).expect("safe disarm");
        assert!(!report.state.enabled);
        assert_eq!(report.removed_files, 5);
        assert_eq!(report.preserved_extra_files, 1);
        assert!(
            bystander.is_file(),
            "Safe disarm must never delete unrelated user files"
        );
        assert_eq!(fs::read(&bystander).unwrap(), b"important user file");

        let _ = fs::remove_dir_all(&dir);
    }
}
