//! Windows desktop process close and approval-gated force-end executors,
//! re-exported directly from the shared `native_collectors::win_native` module.

pub use RustyScan::native_collectors::win_native::{WinCloseExecutor, WinForceEndExecutor};
