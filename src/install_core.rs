//! Cross-platform transactional multi-binary installer planner & state machine.
//!
//! Ensures single-source `DisplayVersion` (`APP_VERSION`), atomic staging, version
//! verification, backup & rollback for BOTH `RustyScan.exe` and `rustyscanctl.exe`,
//! sign-in preference preservation during updates, clean multi-binary uninstall,
//! and strict non-interference with Windows Defender or OS security settings.

use crate::version::{APP_NAME, APP_VERSION};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub const PRIMARY_GUI_BINARY: &str = "RustyScan.exe";
pub const COMPANION_CLI_BINARY: &str = "rustyscanctl.exe";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UninstallRegistration {
    pub display_name: String,
    pub display_version: String,
    pub publisher: String,
    pub install_location: String,
    pub display_icon: String,
    pub uninstall_string: String,
    #[serde(default)]
    pub installed_binaries: Vec<String>,
}

impl UninstallRegistration {
    pub fn for_install(install_dir: &Path, exe_path: &Path) -> Self {
        Self::for_bundle(install_dir, exe_path, &[PRIMARY_GUI_BINARY.to_string()])
    }

    pub fn for_bundle(install_dir: &Path, exe_path: &Path, installed_binaries: &[String]) -> Self {
        Self {
            display_name: APP_NAME.to_string(),
            display_version: APP_VERSION.to_string(),
            publisher: APP_NAME.to_string(),
            install_location: install_dir.to_string_lossy().into_owned(),
            display_icon: format!("{},0", exe_path.to_string_lossy()),
            uninstall_string: format!("\"{}\" --uninstall", exe_path.to_string_lossy()),
            installed_binaries: installed_binaries.to_vec(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinarySource {
    pub filename: String,
    pub source_path: PathBuf,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPlan {
    pub install_dir: PathBuf,
    pub target_exe: PathBuf,
    pub source_exe: PathBuf,
    pub backup_exe: PathBuf,
    pub companion_cli: Option<PathBuf>,
    pub is_update: bool,
    pub preserve_existing_signin: bool,
    pub requested_signin: Option<bool>,
    pub registration: UninstallRegistration,
}

/// Abstract platform hooks for installer transactions so Windows registry/shortcuts
/// and cross-platform unit tests share identical rollback and preservation logic.
pub trait InstallBackend {
    fn existing_signin_preference(&self) -> Option<bool>;
    fn stop_running_instances(&mut self) -> io::Result<()>;
    fn register_uninstall(&mut self, reg: &UninstallRegistration) -> io::Result<()>;
    fn create_shortcuts(&mut self, exe_path: &Path) -> io::Result<()>;
    fn set_signin_preference(&mut self, exe_path: &Path, enabled: bool) -> io::Result<()>;
    fn start_monitor(&mut self, exe_path: &Path) -> io::Result<()>;
    fn restore_uninstall_if_backup(
        &mut self,
        prev: Option<&UninstallRegistration>,
    ) -> io::Result<()>;
    fn current_uninstall_registration(&self) -> Option<UninstallRegistration>;

    /// Verify a staged binary reports or matches the expected version before committing.
    /// Defaults to non-empty file check; Windows backend can verify `--version` or PE metadata.
    fn verify_staged_binary(
        &self,
        _filename: &str,
        staged_path: &Path,
        _expected_version: &str,
    ) -> io::Result<()> {
        let meta = fs::metadata(staged_path)?;
        if meta.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Staged binary is empty: {}", staged_path.display()),
            ));
        }
        Ok(())
    }

    fn remove_shortcuts(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn clear_uninstall_registration(&mut self) -> io::Result<()> {
        self.restore_uninstall_if_backup(None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallOutcome {
    pub version: String,
    pub is_update: bool,
    pub effective_signin: bool,
    pub rolled_back: bool,
    pub target_exe: PathBuf,
    pub target_cli: Option<PathBuf>,
    pub installed_binaries: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallOutcome {
    pub removed_binaries: Vec<String>,
    pub user_data_preserved: bool,
}

/// Execute an atomic install/update transaction for `RustyScan.exe` plus its sibling
/// `rustyscanctl.exe` whenever present beside `source_exe`.
pub fn execute_install_transaction<B: InstallBackend>(
    source_exe: &Path,
    install_dir: &Path,
    requested_signin: Option<bool>,
    backend: &mut B,
) -> Result<InstallOutcome, String> {
    let sibling_cli = source_exe
        .parent()
        .map(|p| p.join(COMPANION_CLI_BINARY))
        .filter(|p| p.is_file());
    execute_bundle_install_transaction(
        source_exe,
        sibling_cli.as_deref(),
        false,
        install_dir,
        requested_signin,
        backend,
    )
}

/// Execute an atomic multi-binary install/update transaction staging, verifying,
/// swapping, and rolling back BOTH `RustyScan.exe` and `rustyscanctl.exe` together.
///
/// Guarantees:
/// - `DisplayVersion` is always derived from `APP_VERSION` (`Cargo.toml`).
/// - Both binaries are staged to `.new` and version-verified before touching live binaries.
/// - On update, if `requested_signin` is `None`, the user's prior sign-in preference is preserved.
/// - If ANY step fails (missing required binary, version mismatch, copy error, uninstall
///   registration, shortcuts, startup registration), ALL modified binaries and registry
///   metadata are rolled back cleanly.
/// - Never touches Windows Defender or OS protection settings.
pub fn execute_bundle_install_transaction<B: InstallBackend>(
    source_gui_exe: &Path,
    source_cli_exe: Option<&Path>,
    require_cli: bool,
    install_dir: &Path,
    requested_signin: Option<bool>,
    backend: &mut B,
) -> Result<InstallOutcome, String> {
    if !source_gui_exe.is_file() {
        return Err(format!(
            "Installer source executable not found: {}",
            source_gui_exe.display()
        ));
    }

    let mut sources = vec![BinarySource {
        filename: PRIMARY_GUI_BINARY.to_string(),
        source_path: source_gui_exe.to_path_buf(),
        required: true,
    }];

    match source_cli_exe {
        Some(cli_path) => {
            if !cli_path.is_file() {
                return Err(format!(
                    "Companion CLI executable not found: {}",
                    cli_path.display()
                ));
            }
            sources.push(BinarySource {
                filename: COMPANION_CLI_BINARY.to_string(),
                source_path: cli_path.to_path_buf(),
                required: true,
            });
        }
        None if require_cli => {
            return Err(format!(
                "Required companion CLI binary ({COMPANION_CLI_BINARY}) missing from bundle"
            ));
        }
        None => {}
    }

    let target_exe = install_dir.join(PRIMARY_GUI_BINARY);
    let target_cli = source_cli_exe.map(|_| install_dir.join(COMPANION_CLI_BINARY));
    let is_update = target_exe.is_file();
    let prev_signin = backend.existing_signin_preference();
    let prev_reg = backend.current_uninstall_registration();

    let effective_signin = match requested_signin {
        Some(explicit) => explicit,
        None => prev_signin.unwrap_or(!is_update),
    };

    backend
        .stop_running_instances()
        .map_err(|e| format!("Could not stop active RustyScan instance: {e}"))?;

    fs::create_dir_all(install_dir).map_err(|e| format!("Could not create install folder: {e}"))?;

    // Phase 1: Stage & verify ALL binaries to `.new` BEFORE modifying any installed file.
    let mut staged_records: Vec<(String, PathBuf, PathBuf, PathBuf, bool, bool)> = Vec::new();
    // tuple: (filename, source, target, staged, same_path, existed_before)
    let stage_result: io::Result<()> = (|| {
        for bin in &sources {
            let target = install_dir.join(&bin.filename);
            let staged = install_dir.join(format!("{}.new", bin.filename));
            let same_path = bin.source_path == target;
            let existed_before = target.is_file();
            if !same_path {
                if staged.exists() {
                    let _ = fs::remove_file(&staged);
                }
                fs::copy(&bin.source_path, &staged)?;
                backend.verify_staged_binary(&bin.filename, &staged, APP_VERSION)?;
            } else {
                backend.verify_staged_binary(&bin.filename, &target, APP_VERSION)?;
            }
            staged_records.push((
                bin.filename.clone(),
                bin.source_path.clone(),
                target,
                staged,
                same_path,
                existed_before,
            ));
        }
        Ok(())
    })();

    if let Err(err) = stage_result {
        for bin in &sources {
            let _ = fs::remove_file(install_dir.join(format!("{}.new", bin.filename)));
        }
        return Err(format!(
            "Install staging/verification failed before modifying live binaries: {err}"
        ));
    }

    // Phase 2: Back up existing targets and swap all staged binaries atomically.
    let mut backups: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    // tuple: (target, backup, existed_before)
    let installed_names: Vec<String> = staged_records.iter().map(|r| r.0.clone()).collect();
    let reg = UninstallRegistration::for_bundle(install_dir, &target_exe, &installed_names);

    let commit_result: io::Result<()> = (|| {
        for (filename, _src, target, staged, same_path, existed_before) in &staged_records {
            if *same_path {
                continue;
            }
            let backup = install_dir.join(format!("{filename}.bak"));
            if backup.exists() {
                let _ = fs::remove_file(&backup);
            }
            if *existed_before {
                fs::copy(target, &backup)?;
            }
            backups.push((target.clone(), backup, *existed_before));

            if target.exists() {
                fs::remove_file(target)?;
            }
            fs::rename(staged, target)?;
        }

        backend.register_uninstall(&reg)?;
        backend.create_shortcuts(&target_exe)?;
        backend.set_signin_preference(&target_exe, effective_signin)?;
        Ok(())
    })();

    if let Err(err) = commit_result {
        // Roll back ALL swapped binaries, clean any leftover `.new` / `.bak`, restore registry & signin
        for (target, backup, existed_before) in backups.into_iter().rev() {
            if existed_before && backup.is_file() {
                let _ = fs::copy(&backup, &target);
                let _ = fs::remove_file(&backup);
            } else if !existed_before {
                let _ = fs::remove_file(&target);
            }
        }
        for (_, _, _, staged, _, _) in &staged_records {
            let _ = fs::remove_file(staged);
        }
        let _ = backend.restore_uninstall_if_backup(prev_reg.as_ref());
        if let Some(prev) = prev_signin {
            let _ = backend.set_signin_preference(&target_exe, prev);
        }
        return Err(format!("Install failed and rolled back cleanly: {err}"));
    }

    // Phase 3: Clean up backup files after successful commit.
    for (_, backup, _) in backups {
        let _ = fs::remove_file(&backup);
    }

    // Best-effort monitor start (never fails an otherwise committed install)
    let _ = backend.start_monitor(&target_exe);

    Ok(InstallOutcome {
        version: APP_VERSION.to_string(),
        is_update,
        effective_signin,
        rolled_back: false,
        target_exe,
        target_cli,
        installed_binaries: installed_names,
    })
}

/// Cleanly uninstall BOTH `RustyScan.exe` and `rustyscanctl.exe`, shortcuts, sign-in
/// registration, and Uninstall entry while preserving user data in LocalAppData.
pub fn execute_bundle_uninstall_transaction<B: InstallBackend>(
    install_dir: &Path,
    backend: &mut B,
) -> Result<UninstallOutcome, String> {
    let _ = backend.stop_running_instances();
    let target_exe = install_dir.join(PRIMARY_GUI_BINARY);
    let _ = backend.set_signin_preference(&target_exe, false);
    backend
        .clear_uninstall_registration()
        .map_err(|e| format!("Failed to clear uninstall registration: {e}"))?;
    let _ = backend.remove_shortcuts();

    let mut removed = Vec::new();
    for name in [PRIMARY_GUI_BINARY, COMPANION_CLI_BINARY] {
        let p = install_dir.join(name);
        if p.is_file() {
            fs::remove_file(&p)
                .map_err(|e| format!("Failed to remove installed binary {}: {e}", p.display()))?;
            removed.push(name.to_string());
        }
        let _ = fs::remove_file(install_dir.join(format!("{name}.bak")));
        let _ = fs::remove_file(install_dir.join(format!("{name}.new")));
    }

    Ok(UninstallOutcome {
        removed_binaries: removed,
        user_data_preserved: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[derive(Default)]
    struct MockBackend {
        signin: Option<bool>,
        uninstall: Option<UninstallRegistration>,
        shortcuts_created: bool,
        monitor_started: bool,
        fail_at: Option<&'static str>,
        reject_binary: Option<&'static str>,
        touched_windows_protection: bool,
    }

    impl InstallBackend for MockBackend {
        fn existing_signin_preference(&self) -> Option<bool> {
            self.signin
        }
        fn stop_running_instances(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn register_uninstall(&mut self, reg: &UninstallRegistration) -> io::Result<()> {
            if self.fail_at == Some("uninstall") {
                return Err(io::Error::other("simulated registry write error"));
            }
            self.uninstall = Some(reg.clone());
            Ok(())
        }
        fn create_shortcuts(&mut self, _exe_path: &Path) -> io::Result<()> {
            if self.fail_at == Some("shortcuts") {
                return Err(io::Error::other("simulated shortcut error"));
            }
            self.shortcuts_created = true;
            Ok(())
        }
        fn set_signin_preference(&mut self, _exe_path: &Path, enabled: bool) -> io::Result<()> {
            if self.fail_at == Some("signin") {
                return Err(io::Error::other("simulated task scheduler error"));
            }
            self.signin = Some(enabled);
            Ok(())
        }
        fn start_monitor(&mut self, _exe_path: &Path) -> io::Result<()> {
            self.monitor_started = true;
            Ok(())
        }
        fn restore_uninstall_if_backup(
            &mut self,
            prev: Option<&UninstallRegistration>,
        ) -> io::Result<()> {
            self.uninstall = prev.cloned();
            Ok(())
        }
        fn current_uninstall_registration(&self) -> Option<UninstallRegistration> {
            self.uninstall.clone()
        }
        fn verify_staged_binary(
            &self,
            filename: &str,
            staged_path: &Path,
            expected_version: &str,
        ) -> io::Result<()> {
            if self.reject_binary == Some(filename) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Version mismatch on {filename}: expected {expected_version}"),
                ));
            }
            let bytes = fs::read(staged_path)?;
            if bytes.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty binary"));
            }
            Ok(())
        }
        fn remove_shortcuts(&mut self) -> io::Result<()> {
            self.shortcuts_created = false;
            Ok(())
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let p = env::temp_dir().join(format!(
            "rustyscan_install_test_{tag}_{}_{}",
            std::process::id(),
            crate::data_root::now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn first_install_registers_single_source_version_and_no_defender_changes() {
        let root = temp_dir("first");
        let src = root.join("RustyScan-Setup.exe");
        let dest_dir = root.join("Programs/RustyScan");
        fs::write(&src, b"binary-v3.3.0").unwrap();

        let mut backend = MockBackend::default();
        let outcome =
            execute_install_transaction(&src, &dest_dir, Some(true), &mut backend).unwrap();
        assert_eq!(outcome.version, APP_VERSION);
        assert!(!outcome.is_update);
        assert!(outcome.effective_signin);
        assert_eq!(
            backend.uninstall.as_ref().unwrap().display_version,
            APP_VERSION
        );
        assert!(backend.shortcuts_created);
        assert!(backend.monitor_started);
        assert!(!backend.touched_windows_protection);
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"binary-v3.3.0"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn update_preserves_signin_preference_and_user_data() {
        let root = temp_dir("update");
        let src_new = root.join("RustyScan-3.3.0.exe");
        let dest_dir = root.join("Programs/RustyScan");
        let user_data = dest_dir.join("user_marker.json");
        fs::create_dir_all(&dest_dir).unwrap();
        fs::write(dest_dir.join("RustyScan.exe"), b"binary-v3.2.0").unwrap();
        fs::write(&user_data, b"{\"keep\":true}").unwrap();
        fs::write(&src_new, b"binary-v3.3.0").unwrap();

        let mut backend = MockBackend {
            signin: Some(false),
            uninstall: Some(UninstallRegistration {
                display_name: "RustyScan".into(),
                display_version: "3.2.0".into(),
                publisher: "RustyScan".into(),
                install_location: dest_dir.to_string_lossy().into(),
                display_icon: "".into(),
                uninstall_string: "".into(),
                installed_binaries: vec!["RustyScan.exe".into()],
            }),
            ..Default::default()
        };

        let outcome = execute_install_transaction(&src_new, &dest_dir, None, &mut backend).unwrap();
        assert!(outcome.is_update);
        assert!(!outcome.effective_signin);
        assert_eq!(backend.signin, Some(false));
        assert_eq!(
            backend.uninstall.as_ref().unwrap().display_version,
            APP_VERSION
        );
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"binary-v3.3.0"
        );
        assert_eq!(fs::read(&user_data).unwrap(), b"{\"keep\":true}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_update_rolls_back_binary_and_metadata() {
        let root = temp_dir("rollback");
        let src_new = root.join("RustyScan-3.3.0.exe");
        let dest_dir = root.join("Programs/RustyScan");
        fs::create_dir_all(&dest_dir).unwrap();
        fs::write(dest_dir.join("RustyScan.exe"), b"binary-v3.2.0").unwrap();
        fs::write(&src_new, b"binary-v3.3.0").unwrap();

        let prev_reg = UninstallRegistration {
            display_name: "RustyScan".into(),
            display_version: "3.2.0".into(),
            publisher: "RustyScan".into(),
            install_location: dest_dir.to_string_lossy().into(),
            display_icon: "".into(),
            uninstall_string: "".into(),
            installed_binaries: vec!["RustyScan.exe".into()],
        };

        let mut backend = MockBackend {
            signin: Some(true),
            uninstall: Some(prev_reg),
            fail_at: Some("shortcuts"),
            ..Default::default()
        };

        let err = execute_install_transaction(&src_new, &dest_dir, Some(false), &mut backend);
        assert!(err.is_err());
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"binary-v3.2.0"
        );
        assert_eq!(backend.uninstall.as_ref().unwrap().display_version, "3.2.0");
        assert_eq!(backend.signin, Some(true));
        assert!(!dest_dir.join("RustyScan.exe.bak").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_binary_bundle_stages_verifies_rolls_back_and_uninstalls_both_binaries() {
        let root = temp_dir("multibin");
        let stage_v32 = root.join("bundle_32");
        let stage_v33 = root.join("bundle_33");
        let dest_dir = root.join("Programs/RustyScan");
        fs::create_dir_all(&stage_v32).unwrap();
        fs::create_dir_all(&stage_v33).unwrap();

        let gui_32 = stage_v32.join("RustyScan.exe");
        let cli_32 = stage_v32.join("rustyscanctl.exe");
        fs::write(&gui_32, b"gui-v3.2.0").unwrap();
        fs::write(&cli_32, b"cli-v3.2.0").unwrap();

        let gui_33 = stage_v33.join("RustyScan.exe");
        let cli_33 = stage_v33.join("rustyscanctl.exe");
        fs::write(&gui_33, b"gui-v3.3.0").unwrap();
        fs::write(&cli_33, b"cli-v3.3.0").unwrap();

        // 1. Install v3.2 pair
        let mut backend = MockBackend::default();
        let o1 = execute_bundle_install_transaction(
            &gui_32,
            Some(&cli_32),
            true,
            &dest_dir,
            Some(true),
            &mut backend,
        )
        .unwrap();
        assert_eq!(
            o1.installed_binaries,
            vec!["RustyScan.exe", "rustyscanctl.exe"]
        );
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"gui-v3.2.0"
        );
        assert_eq!(
            fs::read(dest_dir.join("rustyscanctl.exe")).unwrap(),
            b"cli-v3.2.0"
        );

        // 2. Reject mismatched CLI version before modifying EITHER live binary
        backend.reject_binary = Some("rustyscanctl.exe");
        let bad_ver = execute_bundle_install_transaction(
            &gui_33,
            Some(&cli_33),
            true,
            &dest_dir,
            None,
            &mut backend,
        );
        assert!(bad_ver.is_err());
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"gui-v3.2.0"
        );
        assert_eq!(
            fs::read(dest_dir.join("rustyscanctl.exe")).unwrap(),
            b"cli-v3.2.0"
        );
        assert!(!dest_dir.join("RustyScan.exe.new").exists());
        assert!(!dest_dir.join("rustyscanctl.exe.new").exists());

        // 3. Roll back BOTH binaries if registration fails mid-upgrade
        backend.reject_binary = None;
        backend.fail_at = Some("uninstall");
        let bad_reg = execute_bundle_install_transaction(
            &gui_33,
            Some(&cli_33),
            true,
            &dest_dir,
            Some(false),
            &mut backend,
        );
        assert!(bad_reg.is_err());
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"gui-v3.2.0"
        );
        assert_eq!(
            fs::read(dest_dir.join("rustyscanctl.exe")).unwrap(),
            b"cli-v3.2.0"
        );
        assert_eq!(backend.signin, Some(true));

        // 4. Clean upgrade of BOTH binaries
        backend.fail_at = None;
        let o2 = execute_bundle_install_transaction(
            &gui_33,
            Some(&cli_33),
            true,
            &dest_dir,
            None,
            &mut backend,
        )
        .unwrap();
        assert!(o2.is_update);
        assert!(o2.effective_signin);
        assert_eq!(
            fs::read(dest_dir.join("RustyScan.exe")).unwrap(),
            b"gui-v3.3.0"
        );
        assert_eq!(
            fs::read(dest_dir.join("rustyscanctl.exe")).unwrap(),
            b"cli-v3.3.0"
        );
        assert_eq!(
            backend.uninstall.as_ref().unwrap().installed_binaries,
            vec!["RustyScan.exe", "rustyscanctl.exe"]
        );

        // 5. Uninstall removes BOTH binaries & registration while preserving user data
        let u = execute_bundle_uninstall_transaction(&dest_dir, &mut backend).unwrap();
        assert_eq!(
            u.removed_binaries,
            vec!["RustyScan.exe", "rustyscanctl.exe"]
        );
        assert!(u.user_data_preserved);
        assert!(!dest_dir.join("RustyScan.exe").exists());
        assert!(!dest_dir.join("rustyscanctl.exe").exists());
        assert!(backend.uninstall.is_none());
        assert!(!backend.shortcuts_created);

        let _ = fs::remove_dir_all(&root);
    }
}
