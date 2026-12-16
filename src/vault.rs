//! Windows DPAPI-protected encrypted Quarantine Vault with collision-safe restore.
//!
//! Uses `RustyScan::vault_core` for ChaCha20-Poly1305 container format and
//! collision-safe destination resolution while protecting the 32-byte key on disk
//! using Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`).

use super::*;
use crate::desktop;
use rand::RngCore;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
pub use RustyScan::vault_core::{RestoreConflictPolicy, VaultEntry};

fn vault_dir() -> PathBuf {
    desktop::data().join("Vault")
}

fn dpapi_protect(plain: &[u8]) -> io::Result<Vec<u8>> {
    unsafe {
        let mut inp = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        if CryptProtectData(
            &mut inp,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let slice = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Ok(slice)
    }
}

fn dpapi_unprotect(cipher: &[u8]) -> io::Result<Vec<u8>> {
    unsafe {
        let mut inp = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        if CryptUnprotectData(
            &mut inp,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let slice = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Ok(slice)
    }
}

fn load_or_create_key() -> io::Result<[u8; 32]> {
    let dir = vault_dir();
    fs::create_dir_all(&dir)?;
    let key_file = dir.join("vault.key");
    if key_file.is_file() {
        let enc = fs::read(&key_file)?;
        let raw = dpapi_unprotect(&enc)?;
        if raw.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            return Ok(key);
        }
    }
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let enc = dpapi_protect(&key)?;
    desktop::put_bytes("Vault/vault.key", &enc)?;
    Ok(key)
}

pub fn list() -> Vec<VaultEntry> {
    RustyScan::vault_core::list_entries(&desktop::data())
}

pub fn quarantine(path: &Path, reason: &str) -> io::Result<VaultEntry> {
    let key = load_or_create_key()?;
    RustyScan::vault_core::quarantine_with_key(&desktop::data(), &key, path, reason)
}

/// Restore with explicit collision policy (`Refuse` prevents overwriting; `Rename` writes sibling).
pub fn restore_with_policy(id: &str, policy: RestoreConflictPolicy) -> io::Result<PathBuf> {
    let key = load_or_create_key()?;
    RustyScan::vault_core::restore_with_key(&desktop::data(), &key, id, policy)
}

#[allow(dead_code)]
pub fn restore(id: &str) -> io::Result<PathBuf> {
    restore_with_policy(id, RestoreConflictPolicy::Refuse)
}

pub fn delete_entry(id: &str) -> io::Result<()> {
    RustyScan::vault_core::delete_entry_in(&desktop::data(), id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let secret = b"rustyscan-dpapi-vault-test-key-32b";
        let enc = dpapi_protect(secret).unwrap();
        assert_ne!(enc.as_slice(), secret);
        let dec = dpapi_unprotect(&enc).unwrap();
        assert_eq!(dec.as_slice(), secret);
    }
}
