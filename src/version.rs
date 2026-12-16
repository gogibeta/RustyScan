//! Single source of truth for RustyScan product and API version metadata.
//! All binaries (`RustyScan.exe`, `rustyscanctl.exe`), installer metadata (`DisplayVersion`),
//! UI headers, tray tooltips, and JSON/MCP envelopes derive from `Cargo.toml`.

pub const APP_NAME: &str = "RustyScan";
pub const CLI_NAME: &str = "rustyscanctl";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CLI_SCHEMA_VERSION: &str = "1.1";
pub const SUPPORTED_CLI_SCHEMAS: &[&str] = &["1.0", "1.1"];
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SCAN_ENGINE_VERSION: &str = "rustyscan-engine-4";

pub fn display_version() -> &'static str {
    APP_VERSION
}

pub fn app_version_tag() -> String {
    format!("v{APP_VERSION}")
}

pub fn installer_window_title() -> String {
    format!("Install {APP_NAME} {APP_VERSION}")
}

pub fn setup_window_title() -> String {
    format!("{APP_NAME} {APP_VERSION} Setup")
}

pub fn install_button_label() -> String {
    format!("Install {APP_NAME} {APP_VERSION}")
}

pub fn tray_tooltip() -> String {
    format!("{APP_NAME} {APP_VERSION} · Guard, Canary & Memory")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_source_version_matches_cargo_toml() {
        assert_eq!(APP_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(display_version(), "3.3.5");
        assert_eq!(app_version_tag(), "v3.3.5");
        assert!(installer_window_title().contains(APP_VERSION));
        assert!(setup_window_title().contains(APP_VERSION));
        assert!(install_button_label().contains(APP_VERSION));
        assert!(tray_tooltip().contains(APP_VERSION));
    }
}
