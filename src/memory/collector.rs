#![allow(unused_imports)]
//! Windows desktop memory collector thin re-export of the shared `native_collectors::win_native`
//! implementation so desktop UI, CLI, and MCP always use the exact same collector logic.

pub use RustyScan::data_root::now_unix_ms;
pub use RustyScan::native_collectors::win_native::{
    collect_processes, collect_processes_with_gpu, collect_system_memory,
    current_session_and_elevation, logical_cpu_count, query_process_image_path,
    visible_windows_by_pid, PdhSampler, SafeHandle,
};
