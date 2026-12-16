//! Canonical UI route & subtab registry shared by the desktop GUI, CLI, and MCP.
//!
//! Resolves legacy aliases (such as `honeypot` -> `canaries`, `quarantine` -> `vault`,
//! `scans` -> `scan`) to stable canonical IDs so navigation and state readback always
//! round-trip cleanly.

use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RouteSpec {
    pub index: usize,
    pub canonical_id: &'static str,
    pub display_name: &'static str,
    pub aliases: &'static [&'static str],
    pub subtabs: &'static [&'static str],
}

pub const ROUTE_SPECS: &[RouteSpec] = &[
    RouteSpec {
        index: 0,
        canonical_id: "overview",
        display_name: "Overview",
        aliases: &["home", "dashboard"],
        subtabs: &[],
    },
    RouteSpec {
        index: 1,
        canonical_id: "scan",
        display_name: "Scan",
        aliases: &["scans", "scanner"],
        subtabs: &["quick", "full", "registry", "folder"],
    },
    RouteSpec {
        index: 2,
        canonical_id: "alerts",
        display_name: "Alerts",
        aliases: &["findings"],
        subtabs: &["open", "dismissed"],
    },
    RouteSpec {
        index: 3,
        canonical_id: "canaries",
        display_name: "Canaries",
        aliases: &["honeypot", "canary", "honeypots"],
        subtabs: &[],
    },
    RouteSpec {
        index: 4,
        canonical_id: "vault",
        display_name: "Vault",
        aliases: &["quarantine"],
        subtabs: &[],
    },
    RouteSpec {
        index: 5,
        canonical_id: "startup",
        display_name: "Startup",
        aliases: &["autostart"],
        subtabs: &[],
    },
    RouteSpec {
        index: 6,
        canonical_id: "network",
        display_name: "Network",
        aliases: &["connections", "net"],
        subtabs: &[],
    },
    RouteSpec {
        index: 7,
        canonical_id: "browsers",
        display_name: "Browsers",
        aliases: &["browser", "extensions"],
        subtabs: &[],
    },
    RouteSpec {
        index: 8,
        canonical_id: "cleanup",
        display_name: "Cleanup",
        aliases: &["cleaner", "clean"],
        subtabs: &[],
    },
    RouteSpec {
        index: 9,
        canonical_id: "activity",
        display_name: "Activity",
        aliases: &["log", "history"],
        subtabs: &[],
    },
    RouteSpec {
        index: 10,
        canonical_id: "settings",
        display_name: "Settings",
        aliases: &["preferences", "prefs", "config"],
        subtabs: &["general", "signatures", "agent_access", "memory", "cleanup"],
    },
    RouteSpec {
        index: 11,
        canonical_id: "memory",
        display_name: "Memory",
        aliases: &["ram", "memory_manager"],
        subtabs: &[
            "overview",
            "details",
            "processes",
            "findings",
            "alerts",
            "review",
        ],
    },
];

pub const PAGE_INDEX_SETTINGS: usize = 10;
pub const PAGE_INDEX_MEMORY: usize = 11;

pub fn resolve_route(input: &str) -> Option<&'static RouteSpec> {
    let norm = input.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    ROUTE_SPECS
        .iter()
        .find(|r| r.canonical_id == norm || r.aliases.iter().any(|a| *a == norm))
}

pub fn route_by_index(index: usize) -> &'static RouteSpec {
    ROUTE_SPECS.get(index).unwrap_or(&ROUTE_SPECS[0])
}

pub fn resolve_subtab(
    route: &RouteSpec,
    subtab: Option<&str>,
) -> Result<Option<&'static str>, String> {
    let Some(raw) = subtab else {
        return Ok(None);
    };
    let norm = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    if norm.is_empty() {
        return Ok(None);
    }
    if route.subtabs.is_empty() {
        return Err(format!(
            "Route '{}' does not define subtabs (got '{}')",
            route.canonical_id, raw
        ));
    }
    // Accept common aliases for subtabs
    let mapped = match (route.canonical_id, norm.as_str()) {
        ("settings", "agent") | ("settings", "mcp") | ("settings", "cli") => "agent_access",
        ("settings", "rules") | ("settings", "sigs") => "signatures",
        ("memory", "tree") | ("memory", "groups") => "processes",
        ("memory", "close") | ("memory", "reclaim") => "review",
        _ => norm.as_str(),
    };
    route
        .subtabs
        .iter()
        .copied()
        .find(|s| *s == mapped)
        .map(Some)
        .ok_or_else(|| {
            format!(
                "Invalid subtab '{}' for route '{}'. Allowed: {}",
                raw,
                route.canonical_id,
                route.subtabs.join(", ")
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_routes_and_aliases_roundtrip_every_page_and_subtab() {
        // Legacy honeypot -> canaries, and canaries itself both resolve identically
        let a = resolve_route("honeypot").expect("honeypot alias");
        let b = resolve_route("canaries").expect("canaries canonical");
        assert_eq!(a.canonical_id, "canaries");
        assert_eq!(a.index, b.index);

        for spec in ROUTE_SPECS {
            let found = resolve_route(spec.canonical_id).expect("canonical lookup");
            assert_eq!(found.index, spec.index);
            assert_eq!(route_by_index(spec.index).canonical_id, spec.canonical_id);
            for alias in spec.aliases {
                let fa = resolve_route(alias).expect("alias lookup");
                assert_eq!(fa.canonical_id, spec.canonical_id);
            }
            for sub in spec.subtabs {
                let rs = resolve_subtab(spec, Some(sub)).expect("subtab lookup");
                assert_eq!(rs, Some(*sub));
            }
        }
        assert!(resolve_route("nonexistent_route").is_none());
        let mem = resolve_route("memory").unwrap();
        assert!(resolve_subtab(mem, Some("bogus")).is_err());
    }
}
