use super::*;
use serde::Serialize;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::AF_INET,
};

#[derive(Clone, Debug, Serialize)]
pub struct ConnectionRow {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub state: &'static str,
    pub suspicious: bool,
    pub reason: String,
}

fn tcp_state_name(s: u32) -> &'static str {
    match s {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn load_c2_ips() -> HashSet<String> {
    let mut set = HashSet::new();
    let p = desktop::data().join("c2-ips.txt");
    if let Some(bytes) = bounded(&p, 2 * MB) {
        for line in String::from_utf8_lossy(&bytes).lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                set.insert(t.to_string());
            }
        }
    }
    set
}

/// Snapshot active IPv4 TCP connections mapped to process paths with C2 port & path heuristics.
pub fn snapshot_tcp() -> Vec<ConnectionRow> {
    let c2_ips = load_c2_ips();
    let mut out = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 || size > 16 * 1024 * 1024 {
            return out;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            1,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != 0 {
            return out;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let rows = std::slice::from_raw_parts(rows_ptr, count.min(4096));

        for r in rows {
            let row: &MIB_TCPROW_OWNER_PID = r;
            let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
            let local_port = u16::from_be(row.dwLocalPort as u16);
            let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            let state = tcp_state_name(row.dwState);
            let pid = row.dwOwningPid;

            if state == "LISTEN" && remote_ip.is_unspecified() {
                continue;
            }

            let process_path = honeypot::process_path_for_pid(pid).unwrap_or_default();
            let process_name = if process_path.is_empty() {
                format!("PID {pid}")
            } else {
                file(Path::new(&process_path))
            };
            let low_path = process_path.to_ascii_lowercase();
            let external = !remote_ip.is_loopback() && !remote_ip.is_unspecified();

            let mut suspicious = false;
            let mut reason = String::new();
            if c2_ips.contains(&remote_ip.to_string()) {
                suspicious = true;
                reason = "Remote IP matches local C2 IOC blocklist".into();
            } else if external
                && (low_path.contains("\\temp\\")
                    || low_path.contains("\\downloads\\")
                    || low_path.contains("\\$recycle.bin\\"))
            {
                suspicious = true;
                reason = "External connection from temporary or Downloads executable".into();
            }

            out.push(ConnectionRow {
                pid,
                process_name,
                process_path,
                local_addr: format!("{local_ip}:{local_port}"),
                remote_addr: format!("{remote_ip}:{remote_port}"),
                state,
                suspicious,
                reason,
            });
        }
    }
    out.sort_by_key(|r| (!r.suspicious, r.process_name.to_ascii_lowercase()));
    let _ = desktop::put_typed("network_snapshot.json", &out);
    out
}
