//! Windows desktop wrapper around `RustyScan::scan_core::CleanCacheV2`.
//! Ensures identical v2 schema, rule-snapshot digest binding, legacy entry
//! retirement, and concurrency-safe atomic persistence across UI, CLI, and `rustyscanctl`.

use crate::desktop;
use std::path::Path;
use RustyScan::scan_core::CleanCacheV2;

pub struct CleanCache {
    inner: CleanCacheV2,
}

impl CleanCache {
    pub fn load() -> Self {
        Self {
            inner: CleanCacheV2::load_from(&desktop::data()),
        }
    }

    pub fn is_clean_hit(&self, p: &Path, size: u64, mtime_ns: u64, rule_digest: &str) -> bool {
        self.inner.is_clean_hit(p, size, mtime_ns, rule_digest)
    }

    pub fn record_clean(&mut self, p: &Path, size: u64, mtime_ns: u64, rule_digest: &str) {
        self.inner.record_clean(p, size, mtime_ns, rule_digest);
    }

    pub fn save_for_digest(&mut self, rule_digest: &str) {
        let _ = self.inner.save_merged(&desktop::data(), rule_digest);
    }

    pub fn clear() -> std::io::Result<()> {
        CleanCacheV2::clear_in(&desktop::data())
    }

    pub fn entry_count() -> usize {
        CleanCacheV2::entry_count_in(&desktop::data())
    }
}
