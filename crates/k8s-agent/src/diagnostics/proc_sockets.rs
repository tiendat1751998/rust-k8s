//! Pure-Rust bounded `/proc/net/tcp` and `/proc/net/tcp6` socket state & top remote peer analyzer.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use chrono::Utc;
use common::{AgentResponse, ErrorCode, RemotePeerCount, TcpSocketState, TcpSocketSummary};

const MAX_PROC_NET_LINES: usize = 32_768;
const MAX_PROC_NET_FILE_BYTES: u64 = 8 * 1024 * 1024;
const TOP_REMOTE_PEERS_CAP: usize = 25;

#[derive(Default)]
struct PeerTally {
    connection_count: u32,
    established_count: u32,
    time_wait_count: u32,
}

/// Inspects `{proc_root}/net/tcp` and `{proc_root}/net/tcp6`, returning a bounded [`TcpSocketSummary`].
pub(super) async fn inspect_tcp_socket_summary(proc_root: &Path) -> AgentResponse {
    let root = proc_root.to_path_buf();
    let res = tokio::task::spawn_blocking(move || collect_tcp_socket_summary(&root)).await;
    match res {
        Ok(Ok(summary)) => {
            if let Err(err) = summary.validate() {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("tcp socket summary failed validation: {err}"),
                };
            }
            AgentResponse::TcpSocketSummary(summary)
        }
        Ok(Err(err)) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: err,
        },
        Err(join_err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("tcp socket inspection task failed: {join_err}"),
        },
    }
}

pub(crate) fn collect_tcp_socket_summary(proc_root: &Path) -> Result<TcpSocketSummary, String> {
    let mut total_sockets: u32 = 0;
    let mut states: BTreeMap<TcpSocketState, u32> = BTreeMap::new();
    let mut peers: HashMap<IpAddr, PeerTally> = HashMap::new();
    let mut remaining_lines = MAX_PROC_NET_LINES;
    let mut truncated = false;

    for (rel_name, is_ipv6) in [("net/tcp", false), ("net/tcp6", true)] {
        if remaining_lines == 0 {
            truncated = true;
            break;
        }
        let path = proc_root.join(rel_name);
        let Some(file) = open_proc_net_file(&path) else {
            continue;
        };
        let reader = BufReader::new(file.take(MAX_PROC_NET_FILE_BYTES));
        parse_proc_net_reader(
            reader,
            is_ipv6,
            &mut total_sockets,
            &mut states,
            &mut peers,
            &mut remaining_lines,
            &mut truncated,
        );
    }

    let mut top_remote_peers: Vec<RemotePeerCount> = peers
        .into_iter()
        .map(|(ip, tally)| RemotePeerCount {
            remote_ip: ip.to_string(),
            connection_count: tally.connection_count,
            established_count: tally.established_count,
            time_wait_count: tally.time_wait_count,
        })
        .collect();

    top_remote_peers.sort_by(|a, b| {
        b.connection_count
            .cmp(&a.connection_count)
            .then_with(|| b.established_count.cmp(&a.established_count))
            .then_with(|| b.time_wait_count.cmp(&a.time_wait_count))
            .then_with(|| a.remote_ip.cmp(&b.remote_ip))
    });
    top_remote_peers.truncate(TOP_REMOTE_PEERS_CAP);

    Ok(TcpSocketSummary {
        total_sockets,
        states,
        top_remote_peers,
        truncated,
        collected_at: Utc::now(),
    })
}

fn parse_proc_net_reader<R: BufRead>(
    reader: R,
    is_ipv6: bool,
    total_sockets: &mut u32,
    states: &mut BTreeMap<TcpSocketState, u32>,
    peers: &mut HashMap<IpAddr, PeerTally>,
    remaining_lines: &mut usize,
    truncated: &mut bool,
) {
    let mut lines = reader.lines();
    // Skip header row (`sl  local_address rem_address st ...`).
    if lines.next().is_none() {
        return;
    }

    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        if *remaining_lines == 0 {
            *truncated = true;
            break;
        }
        *remaining_lines -= 1;

        let mut cols = line.split_whitespace();
        let _sl = cols.next();
        let _local = cols.next();
        let Some(rem_addr_col) = cols.next() else {
            continue;
        };
        let Some(state_hex) = cols.next() else {
            continue;
        };

        let state = parse_tcp_state_hex(state_hex);
        *total_sockets = total_sockets.saturating_add(1);
        let state_entry = states.entry(state).or_insert(0);
        *state_entry = state_entry.saturating_add(1);

        if let Some(remote_ip) = parse_proc_hex_ip(rem_addr_col, is_ipv6)
            && !remote_ip.is_loopback()
            && !remote_ip.is_unspecified()
        {
            let tally = peers.entry(remote_ip).or_default();
            tally.connection_count = tally.connection_count.saturating_add(1);
            match state {
                TcpSocketState::Established => {
                    tally.established_count = tally.established_count.saturating_add(1);
                }
                TcpSocketState::TimeWait => {
                    tally.time_wait_count = tally.time_wait_count.saturating_add(1);
                }
                _ => {}
            }
        }
    }
}

fn parse_tcp_state_hex(hex: &str) -> TcpSocketState {
    match hex {
        "01" => TcpSocketState::Established,
        "02" => TcpSocketState::SynSent,
        "03" => TcpSocketState::SynRecv,
        "04" => TcpSocketState::FinWait1,
        "05" => TcpSocketState::FinWait2,
        "06" => TcpSocketState::TimeWait,
        "07" => TcpSocketState::Close,
        "08" => TcpSocketState::CloseWait,
        "09" => TcpSocketState::LastAck,
        "0A" | "0a" => TcpSocketState::Listen,
        "0B" | "0b" => TcpSocketState::Closing,
        _ => TcpSocketState::Unknown,
    }
}

fn parse_proc_hex_ip(rem_col: &str, is_ipv6: bool) -> Option<IpAddr> {
    let (ip_hex, _port_hex) = rem_col.split_once(':')?;
    if !is_ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        return Some(IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())));
    }
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (idx, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let start = idx * 8;
        let word = u32::from_str_radix(&ip_hex[start..start + 8], 16).ok()?;
        *chunk = word.to_ne_bytes();
    }
    let v6 = Ipv6Addr::from(bytes);
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(IpAddr::V4(mapped));
    }
    Some(IpAddr::V6(v6))
}

#[cfg(unix)]
fn open_proc_net_file(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    Some(File::from(fd))
}

#[cfg(not(unix))]
fn open_proc_net_file(path: &Path) -> Option<File> {
    File::open(path).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_and_tcp6_excluding_loopback_and_unspecified() {
        let ipv4_sample = concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001\n",
            "   1: 0100007F:238C 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 1002\n",
            "   2: 0A00000A:01BB 1400000A:9001 01 00000000:00000000 00:00000000 00000000     0        0 1003\n",
            "   3: 0A00000A:01BB 1400000A:9002 06 00000000:00000000 00:00000000 00000000     0        0 1004\n",
        );
        let ipv6_sample = concat!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 00000000000000000000000001000000:0050 00000000000000000000000001000000:C350 01 00000000:00000000 00:00000000 00000000     0        0 2001\n",
            "   1: 0000000000000000FFFF00000A00000A:01BB 0000000000000000FFFF00001400000A:9003 01 00000000:00000000 00:00000000 00000000     0        0 2002\n",
        );

        let dir = std::env::temp_dir().join(format!("proc-sock-unit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("net")).unwrap();
        std::fs::write(dir.join("net/tcp"), ipv4_sample).unwrap();
        std::fs::write(dir.join("net/tcp6"), ipv6_sample).unwrap();

        let summary = collect_tcp_socket_summary(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(summary.total_sockets, 6);
        assert_eq!(summary.states.get(&TcpSocketState::Listen), Some(&1));
        assert_eq!(summary.states.get(&TcpSocketState::Established), Some(&4));
        assert_eq!(summary.states.get(&TcpSocketState::TimeWait), Some(&1));
        // Only non-loopback, non-unspecified remote peer `10.0.0.20` (2 IPv4 + 1 IPv4-mapped IPv6).
        assert_eq!(summary.top_remote_peers.len(), 1);
        assert_eq!(summary.top_remote_peers[0].remote_ip, "10.0.0.20");
        assert_eq!(summary.top_remote_peers[0].connection_count, 3);
        assert_eq!(summary.top_remote_peers[0].established_count, 2);
        assert_eq!(summary.top_remote_peers[0].time_wait_count, 1);
        assert!(summary.validate().is_ok());
    }
}
