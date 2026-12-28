use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// SSH *server* executables. The `ssh` client is deliberately not listed: an outgoing session
/// (or an `ssh -L` forward) is not remote administrative access to this host. OpenSSH >= 9.8
/// serves accepted connections from `sshd-session`/`sshd-auth`, not from `sshd` itself.
pub(crate) fn is_ssh_server_exe_name(name: &str) -> bool {
    let basename = name.rsplit('/').next().unwrap_or(name);
    matches!(
        basename,
        "sshd" | "sshd-session" | "sshd-auth" | "dropbear" | "dropbear_multi"
    )
}

/// Local TCP ports on which a (root-owned) SSH server executable is listening. Identity comes
/// from the trusted `/proc/<pid>/exe` basename only; `comm` can be set by any user with prctl.
pub(crate) fn ssh_server_listen_ports(
    inode_procs: &HashMap<u64, (String, Option<String>)>,
) -> std::collections::HashSet<u16> {
    let mut ports = std::collections::HashSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            let Some((_, port_hex)) = cols[1].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let server_owned = cols[9]
                .parse::<u64>()
                .ok()
                .and_then(|ino| inode_procs.get(&ino))
                .is_some_and(|(_, exe)| exe.as_deref().is_some_and(is_ssh_server_exe_name));
            if port != 0 && server_owned {
                ports.insert(port);
            }
        }
    }
    ports
}

pub(crate) enum ProcTcpTable {
    Present(String),
    /// The table does not exist (e.g. `/proc/net/tcp6` with `ipv6.disable=1`).
    Absent,
    /// The table exists but could not be read, so nothing can be said about it.
    Unreadable,
}

pub(crate) fn read_proc_tcp_table(path: &str) -> ProcTcpTable {
    match fs::read_to_string(path) {
        Ok(content) => ProcTcpTable::Present(content),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProcTcpTable::Absent,
        Err(_) => ProcTcpTable::Unreadable,
    }
}

/// True when the TCP socket tables cannot be inspected, so SSH presence cannot be ruled out.
/// A missing IPv6 table is not a failure: the IPv6 stack is simply disabled.
pub(crate) fn tcp_tables_unreadable() -> bool {
    matches!(
        read_proc_tcp_table("/proc/net/tcp"),
        ProcTcpTable::Absent | ProcTcpTable::Unreadable
    ) || matches!(
        read_proc_tcp_table("/proc/net/tcp6"),
        ProcTcpTable::Unreadable
    )
}

pub(crate) struct TcpListenEntry {
    port: u16,
    loopback: bool,
    inode: Option<u64>,
}

/// Parses LISTEN (`0A`) rows of a `/proc/net/tcp*` table; rows with port 0 are skipped.
pub(crate) fn tcp_listen_entries(content: &str, is_v6: bool) -> Vec<TcpListenEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<_> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let (_addr, loopback) = decode_proc_net_addr(addr_hex, is_v6);
        entries.push(TcpListenEntry {
            port,
            loopback,
            inode: cols.get(9).and_then(|v| v.parse::<u64>().ok()),
        });
    }
    entries
}

/// Non-loopback TCP listener ports whose owner could not be attributed to a trusted
/// executable (containers, untrusted install paths). An inbound connection to such a port may
/// be a remote SSH session served from an environment we cannot see into.
pub(crate) fn unknown_owner_listen_ports(
    inode_procs: &HashMap<u64, (String, Option<String>)>,
) -> std::collections::HashSet<u16> {
    let mut ports = std::collections::HashSet::new();
    for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let ProcTcpTable::Present(content) = read_proc_tcp_table(path) else {
            continue;
        };
        for entry in tcp_listen_entries(&content, is_v6) {
            if entry.loopback {
                continue;
            }
            let known = entry
                .inode
                .and_then(|ino| inode_procs.get(&ino))
                .is_some_and(|(_, exe)| exe.is_some());
            if !known {
                ports.insert(entry.port);
            }
        }
    }
    ports
}

pub(crate) fn decode_proc_net_addr(hex: &str, is_v6: bool) -> (String, bool) {
    if !is_v6 {
        if let Ok(raw) = u32::from_str_radix(hex, 16) {
            let bytes = raw.to_ne_bytes();
            let ip = std::net::Ipv4Addr::from(bytes);
            return (ip.to_string(), ip.is_loopback());
        }
        return (hex.to_string(), false);
    }
    if hex.len() == 32 {
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (word_idx, chunk) in hex.as_bytes().chunks(8).enumerate() {
            let Ok(s) = std::str::from_utf8(chunk) else {
                ok = false;
                break;
            };
            let Ok(word) = u32::from_str_radix(s, 16) else {
                ok = false;
                break;
            };
            let b = word.to_ne_bytes();
            octets[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&b);
        }
        if ok {
            let ip = std::net::Ipv6Addr::from(octets);
            let is_lo = ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
            return (ip.to_string(), is_lo);
        }
    }
    (hex.to_string(), false)
}

pub(crate) fn map_socket_inodes_to_processes() -> HashMap<u64, (String, Option<String>)> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(fd_entries) = fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        let mut info_cache: Option<(String, Option<String>)> = None;
        for fd in fd_entries.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = link.to_str() else {
                continue;
            };
            if let Some(ino_str) = target
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                if let Ok(ino) = ino_str.parse::<u64>() {
                    let proc_info = info_cache.get_or_insert_with(|| {
                        let comm = fs::read_to_string(pid_dir.join("comm"))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_else(|_| format!("pid:{}", pid_str));
                        let exe_link = pid_dir.join("exe");
                        let exe_base = fs::read_link(&exe_link)
                            .ok()
                            .and_then(|p| trusted_system_exe_basename(&p, Some(&exe_link)));
                        (comm, exe_base)
                    });
                    map.insert(ino, proc_info.clone());
                }
            }
        }
    }
    map
}

pub(crate) fn read_ip_local_port_range() -> (u16, u16) {
    fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut nums = s.split_whitespace().filter_map(|t| t.parse::<u16>().ok());
            Some((nums.next()?, nums.next()?))
        })
        .unwrap_or((32768, 60999))
}

const TRUSTED_EXE_PREFIXES: [&str; 5] = ["/usr/", "/opt/", "/app/", "/snap/", "/var/lib/flatpak/"];

/// Returns the executable basename only when `exe_target` resides under a trusted system prefix
/// without `..` traversal and (when `exe_link` is provided) refers to a root-owned inode not
/// writable by group or others. Prevents user-controlled binaries like `~/bin/firefox` from
/// hiding UDP listeners from the posture report.
pub fn trusted_system_exe_basename(exe_target: &Path, exe_link: Option<&Path>) -> Option<String> {
    let raw = exe_target.to_str()?;
    let (full, is_deleted) = match raw.strip_suffix(" (deleted)") {
        Some(stripped) => (stripped, true),
        None => (raw, false),
    };
    let full_path = Path::new(full);
    if !full_path.is_absolute()
        || full_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || !TRUSTED_EXE_PREFIXES.iter().any(|pre| full.starts_with(pre))
    {
        return None;
    }
    if let Some(link) = exe_link {
        let meta = fs::metadata(link).ok()?;
        if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return None;
        }
        // If the path exists in the host mount namespace, ensure no symlink escapes the trusted
        // prefixes (container-private paths like Flatpak's `/app/...` are checked via inode above).
        if !is_deleted && full_path.exists() {
            let canon = fs::canonicalize(full_path).ok()?;
            let canon_str = canon.to_str()?;
            if !TRUSTED_EXE_PREFIXES
                .iter()
                .any(|pre| canon_str.starts_with(pre))
            {
                return None;
            }
        }
    }
    full_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

pub(crate) fn is_ephemeral_udp_client_proc(comm: &str) -> bool {
    let lower = comm.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "firefox"
            | "firefox-bin"
            | "chromium"
            | "chrome"
            | "vivaldi-bin"
            | "brave"
            | "msedge"
            | "opera"
            | "epiphany"
            | "webprocess"
            | "webkitwebproces"
            | "isolated web co"
            | "socket process"
            | "steam"
            | "steamwebhelper"
            | "discord"
            | "telegram-deskto"
            | "thunderbird"
    )
}

#[cfg(test)]
mod ssh_process_tests {
    use super::is_ssh_server_exe_name;

    #[test]
    fn detects_ssh_server_executables() {
        assert!(is_ssh_server_exe_name("sshd"));
        assert!(is_ssh_server_exe_name("/usr/sbin/sshd"));
        assert!(is_ssh_server_exe_name("sshd-session"));
        assert!(is_ssh_server_exe_name("/usr/libexec/openssh/sshd-auth"));
        assert!(is_ssh_server_exe_name("dropbear"));
        assert!(is_ssh_server_exe_name("dropbear_multi"));
    }

    #[test]
    fn ignores_ssh_clients_and_unrelated_processes() {
        assert!(!is_ssh_server_exe_name("ssh"));
        assert!(!is_ssh_server_exe_name("/usr/bin/ssh"));
        assert!(!is_ssh_server_exe_name("sshfs"));
        assert!(!is_ssh_server_exe_name("nginx"));
        assert!(!is_ssh_server_exe_name(""));
    }
}

#[cfg(test)]
mod tcp_table_tests {
    use super::{read_proc_tcp_table, tcp_listen_entries, ProcTcpTable};
    use std::fs;

    const SAMPLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23456 1 0000000000000000 100 0 0 10 0\n   2: 0A00A8C0:C350 0100A8C0:0016 01 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0000000000000000 20 4 30 10 -1\n   3: 00000000:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 45678 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parses_only_listening_rows_with_nonzero_port() {
        let entries = tcp_listen_entries(SAMPLE, false);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].port, 22);
        assert!(!entries[0].loopback);
        assert_eq!(entries[0].inode, Some(12345));
        assert_eq!(entries[1].port, 631);
        assert!(entries[1].loopback);
    }

    #[test]
    fn established_outbound_rows_are_not_listeners() {
        let entries = tcp_listen_entries(SAMPLE, false);
        assert!(entries.iter().all(|e| e.port != 0xC350));
    }

    #[test]
    fn reads_present_table_content() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("tcp");
        fs::write(&path, SAMPLE).unwrap();
        let ProcTcpTable::Present(content) = read_proc_tcp_table(path.to_str().unwrap()) else {
            panic!("expected a present TCP table");
        };
        assert_eq!(content, SAMPLE);
    }

    #[test]
    fn classifies_a_missing_table_as_absent() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("missing-tcp");
        assert!(matches!(
            read_proc_tcp_table(path.to_str().unwrap()),
            ProcTcpTable::Absent
        ));
    }

    #[test]
    fn classifies_a_read_error_as_unreadable() {
        let temp = tempfile::TempDir::new().unwrap();
        assert!(matches!(
            read_proc_tcp_table(temp.path().to_str().unwrap()),
            ProcTcpTable::Unreadable
        ));
    }
}
