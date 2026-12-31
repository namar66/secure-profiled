use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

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

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExeIdentity {
    /// The executable was matched to a root-owned host file by device and inode.
    Verified(String),
    /// The executable was read, but failed a trust or host-identity check.
    Rejected,
    /// The executable identity could not be read.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SshDisposition {
    Verified,
    Unknown,
    Rejected,
}

/// Identity of one process holding a socket. A socket inode can have several owners; keeping
/// only one of them makes the result depend on `/proc` traversal order and can hide an
/// untrusted co-owner.
#[derive(Clone, Debug)]
pub(crate) struct ProcessInfo {
    pid: u32,
    comm: String,
    exe: ExeIdentity,
    /// `None` means that the mapped host UID could not be determined.
    host_root: Option<bool>,
    /// `None` means that the process user namespace could not be compared with the host.
    host_user_ns: Option<bool>,
    /// Recorded for the special `/app` policy only. SSH deliberately does not require this to
    /// match, because both the daemon and legitimate services may use PrivateTmp=yes.
    host_mnt_ns: Option<bool>,
    /// Whether the executable path is under `/app`; cross-namespace status is derived from the
    /// namespace fields rather than stored as a second, potentially inconsistent flag.
    is_app: bool,
}

impl ProcessInfo {
    pub(crate) fn comm(&self) -> &str {
        &self.comm
    }

    fn same_security_identity(&self, other: &Self) -> bool {
        self.exe == other.exe
            && self.host_root == other.host_root
            && self.host_user_ns == other.host_user_ns
            && self.host_mnt_ns == other.host_mnt_ns
            && self.is_app == other.is_app
    }

    /// Return a basename only when the executable itself is verified for host trust. Process
    /// UID and user-namespace checks for SSH are deliberately separate (see below).
    pub(crate) fn verified_exe_name(&self) -> Option<&str> {
        let cross_namespace_app =
            self.is_app && (self.host_user_ns != Some(true) || self.host_mnt_ns != Some(true));
        if cross_namespace_app {
            return None;
        }
        match &self.exe {
            ExeIdentity::Verified(name) => Some(name),
            ExeIdentity::Rejected | ExeIdentity::Unknown => None,
        }
    }

    fn is_verified_ssh(&self) -> bool {
        self.ssh_disposition() == SshDisposition::Verified
    }

    /// Whether this owner is suitable as a co-owner of a verified root SSH socket. In
    /// particular, an unreadable or untrusted co-owner must not be overwritten by a later
    /// trusted process during `/proc` traversal.
    fn is_root_host_verified(&self) -> bool {
        self.host_root == Some(true)
            && self.host_user_ns == Some(true)
            && self.verified_exe_name().is_some()
    }

    /// Distinguish an affirmatively rejected identity from missing evidence. Only the latter
    /// may use the fail-safe preserve path; a known unprivileged or wrong-namespace process
    /// must not be able to spoof an active SSH session merely by making a connection.
    fn ssh_disposition(&self) -> SshDisposition {
        if self.host_root == Some(false) || self.host_user_ns == Some(false) {
            return SshDisposition::Rejected;
        }
        if self.host_root.is_none() || self.host_user_ns.is_none() {
            return SshDisposition::Unknown;
        }
        match self.verified_exe_name() {
            Some(name) if is_ssh_server_exe_name(name) => SshDisposition::Verified,
            // A verified non-SSH executable is affirmative evidence against SSH attribution.
            Some(_) => SshDisposition::Rejected,
            // An untrusted/unreadable executable may still be a legitimate SSH server in a
            // container or custom install path, so preserve remains fail-safe.
            None => SshDisposition::Unknown,
        }
    }
}

pub(crate) type SocketProcessMap = HashMap<u64, Vec<ProcessInfo>>;

/// True only when the socket UID and every piece of SSH identity evidence are verified.
/// Unknown/unreadable data therefore never becomes evidence for opening a specific
/// nonstandard port (the later TX-02 consumer relies on this distinction).
pub(crate) fn verified_ssh_listen_socket(
    owners: Option<&[ProcessInfo]>,
    socket_uid: Option<u32>,
) -> bool {
    if socket_uid != Some(0) {
        return false;
    }
    owners.is_some_and(|owners| {
        owners.iter().any(ProcessInfo::is_verified_ssh)
            && owners.iter().all(ProcessInfo::is_root_host_verified)
    })
}

/// Verified evidence for an already established SSH session, not for opening a listener port.
/// OpenSSH post-auth privilege separation permanently drops the session child's process UID,
/// while the accepted socket retains the root UID from the root listener/accept. Therefore this
/// path deliberately does not require process UID 0. The root socket UID, host user namespace
/// and verified host executable are still required for every owner, and at least one owner must
/// be an SSH server executable. This function must not be used for TX-02 verified listen ports.
pub(crate) fn verified_ssh_session_socket(
    owners: Option<&[ProcessInfo]>,
    socket_uid: Option<u32>,
) -> bool {
    if socket_uid != Some(0) {
        return false;
    }
    owners.is_some_and(|owners| {
        owners.iter().any(|owner| {
            owner.host_user_ns == Some(true)
                && owner
                    .verified_exe_name()
                    .is_some_and(is_ssh_server_exe_name)
        }) && owners
            .iter()
            .all(|owner| owner.host_user_ns == Some(true) && owner.verified_exe_name().is_some())
    })
}

/// Whether an owner is unknown for the fail-safe preserve path. This is intentionally
/// separate from `verified_ssh_listen_socket`: preserve may err on the side of availability, but the
/// verified-port set above may not.
pub(crate) fn socket_owner_unknown(
    owners: Option<&[ProcessInfo]>,
    socket_uid: Option<u32>,
) -> bool {
    let Some(owners) = owners else {
        return true;
    };
    if owners.is_empty() {
        return true;
    }

    let mut has_verified = false;
    let mut has_unknown = false;
    for owner in owners {
        match owner.ssh_disposition() {
            SshDisposition::Verified => has_verified = true,
            SshDisposition::Unknown => has_unknown = true,
            SshDisposition::Rejected => {}
        }
    }
    if has_unknown {
        return true;
    }
    if has_verified {
        // A verified process with an unreadable/non-root socket UID is not verified socket
        // evidence, but preserve may still err on the side of availability. A known non-root
        // process never reaches this branch and therefore cannot spoof preserve.
        return socket_uid != Some(0) || !verified_ssh_listen_socket(Some(owners), socket_uid);
    }

    // All owners are affirmatively known not to be verified host-root SSH.
    false
}

/// Local TCP ports on which a verified host-root SSH server executable is listening. Identity
/// comes from `/proc/<pid>/exe`, mapped process/socket UIDs and the host user namespace; `comm`
/// can be set by any user with prctl and is never a trust anchor.
pub(crate) fn ssh_server_listen_ports(inode_procs: &SocketProcessMap) -> HashSet<u16> {
    let tables = [("/proc/net/tcp", false), ("/proc/net/tcp6", true)]
        .into_iter()
        .filter_map(|(path, is_v6)| match read_proc_tcp_table(path) {
            ProcTcpTable::Present(content) => Some((content, is_v6)),
            ProcTcpTable::Absent | ProcTcpTable::Unreadable => None,
        })
        .collect::<Vec<_>>();
    ssh_server_listen_ports_from_tables(inode_procs, &tables)
}

fn ssh_server_listen_ports_from_tables(
    inode_procs: &SocketProcessMap,
    tables: &[(String, bool)],
) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for (content, is_v6) in tables {
        for entry in tcp_listen_entries(content, *is_v6) {
            let owners = entry
                .inode
                .and_then(|ino| inode_procs.get(&ino))
                .map(Vec::as_slice);
            if verified_ssh_listen_socket(owners, entry.uid) {
                ports.insert(entry.port);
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
    /// Owner UID as mapped in the procfs reader's host user namespace.
    uid: Option<u32>,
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
            uid: cols.get(7).and_then(|v| v.parse::<u32>().ok()),
        });
    }
    entries
}

/// Non-loopback TCP listener ports whose owner could not be attributed to a trusted
/// executable (containers, untrusted install paths). An inbound connection to such a port may
/// be a remote SSH session served from an environment we cannot see into.
pub(crate) fn unknown_owner_listen_ports(inode_procs: &SocketProcessMap) -> HashSet<u16> {
    let tables = [("/proc/net/tcp", false), ("/proc/net/tcp6", true)]
        .into_iter()
        .filter_map(|(path, is_v6)| match read_proc_tcp_table(path) {
            ProcTcpTable::Present(content) => Some((content, is_v6)),
            ProcTcpTable::Absent | ProcTcpTable::Unreadable => None,
        })
        .collect::<Vec<_>>();
    unknown_owner_listen_ports_from_tables(inode_procs, &tables)
}

fn unknown_owner_listen_ports_from_tables(
    inode_procs: &SocketProcessMap,
    tables: &[(String, bool)],
) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for (content, is_v6) in tables {
        for entry in tcp_listen_entries(content, *is_v6) {
            if entry.loopback {
                continue;
            }
            let owners = entry
                .inode
                .and_then(|ino| inode_procs.get(&ino))
                .map(Vec::as_slice);
            if socket_owner_unknown(owners, entry.uid) {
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

#[derive(Default)]
struct HostNamespaces {
    user: Option<String>,
    // PID 1 is the host mount-namespace reference. The daemon itself has PrivateTmp=yes, so
    // comparing with /proc/self/ns/mnt would reject legitimate host services.
    mnt: Option<String>,
}

impl HostNamespaces {
    fn load() -> Self {
        Self {
            user: namespace_link(Path::new("/proc/self/ns/user")),
            mnt: namespace_link(Path::new("/proc/1/ns/mnt")),
        }
    }
}

fn namespace_link(path: &Path) -> Option<String> {
    fs::read_link(path)
        .ok()
        .and_then(|target| target.to_str().map(str::to_string))
}

fn compare_namespace(expected: &Option<String>, path: &Path) -> Option<bool> {
    let expected = expected.as_ref()?;
    let actual = namespace_link(path)?;
    Some(expected == &actual)
}

/// Read the four UIDs from procfs. Since the daemon reads this in its host user namespace,
/// these are the mapped host UIDs, not merely UID 0 inside a child user namespace.
fn parse_host_root(status: &str) -> Option<bool> {
    let uid_line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    let ids = uid_line
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if ids.len() != 4 {
        return None;
    }
    Some(ids.iter().all(|uid| *uid == 0))
}

fn inspect_process(pid: u32, pid_dir: &Path, host_ns: &HostNamespaces) -> ProcessInfo {
    let comm = fs::read_to_string(pid_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("pid:{pid}"));
    let host_root = fs::read_to_string(pid_dir.join("status"))
        .ok()
        .and_then(|status| parse_host_root(&status));
    let host_user_ns = compare_namespace(&host_ns.user, &pid_dir.join("ns/user"));
    let host_mnt_ns = compare_namespace(&host_ns.mnt, &pid_dir.join("ns/mnt"));
    let (exe, is_app) = inspect_executable(pid_dir, host_user_ns, host_mnt_ns);
    ProcessInfo {
        pid,
        comm,
        exe,
        host_root,
        host_user_ns,
        host_mnt_ns,
        is_app,
    }
}

fn insert_process_owner(map: &mut SocketProcessMap, inode: u64, info: ProcessInfo) {
    let owners = map.entry(inode).or_default();
    // Several FDs in one process commonly refer to the same socket. They are one owner, not
    // several independent identities. If the identity changed between reads (for example an
    // exec race), retain the owner but downgrade it to unknown instead of keeping stale trust.
    if let Some(existing) = owners.iter_mut().find(|owner| owner.pid == info.pid) {
        if !existing.same_security_identity(&info) {
            existing.comm = "unknown".to_string();
            existing.exe = ExeIdentity::Unknown;
            existing.host_root = None;
            existing.host_user_ns = None;
            existing.host_mnt_ns = None;
            existing.is_app = false;
        }
        return;
    }
    owners.push(info);
}

pub(crate) fn map_socket_inodes_to_processes() -> SocketProcessMap {
    let mut map = HashMap::new();
    let host_ns = HostNamespaces::load();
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
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let pid_dir = entry.path();
        let Ok(fd_entries) = fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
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
                    // Re-read identity for every socket inode. Caching it across FDs would let
                    // an exec/setns race lend one socket's trust to another socket.
                    let proc_info = inspect_process(pid, &pid_dir, &host_ns);
                    insert_process_owner(&mut map, ino, proc_info);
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
const APP_EXE_PREFIX: &str = "/app/";

fn trusted_exe_path(exe_target: &Path) -> Option<PathBuf> {
    let raw = exe_target.to_str()?;
    let full = raw.strip_suffix(" (deleted)").unwrap_or(raw);
    let full_path = Path::new(full);
    if !full_path.is_absolute()
        || full_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || !TRUSTED_EXE_PREFIXES
            .iter()
            .any(|prefix| full.starts_with(prefix))
    {
        return None;
    }
    Some(full_path.to_path_buf())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
    is_file: bool,
}

impl FileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            uid: meta.uid(),
            mode: meta.mode(),
            is_file: meta.is_file(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExeVerification {
    Rejected,
    Unreadable,
}

fn ensure_safe_host_file(
    proc_file: &FileIdentity,
    host_file: &FileIdentity,
) -> Result<(), ExeVerification> {
    if proc_file.dev != host_file.dev || proc_file.ino != host_file.ino {
        return Err(ExeVerification::Rejected);
    }
    if !proc_file.is_file
        || !host_file.is_file
        || proc_file.uid != 0
        || host_file.uid != 0
        || (proc_file.mode & 0o022) != 0
        || (host_file.mode & 0o022) != 0
        || (proc_file.mode & 0o111) == 0
        || (host_file.mode & 0o111) == 0
    {
        return Err(ExeVerification::Rejected);
    }
    Ok(())
}

/// Verify the magic `/proc/<pid>/exe` referent against the path in the daemon's host mount
/// namespace. The daemon's PrivateTmp mount namespace does not affect the trusted system
/// prefixes, and no blanket mount-namespace equality is required for SSH.
fn verify_host_executable(full_path: &Path, exe_link: &Path) -> Result<String, ExeVerification> {
    let proc_meta = fs::metadata(exe_link).map_err(|_| ExeVerification::Unreadable)?;
    let canonical = fs::canonicalize(full_path).map_err(|_| ExeVerification::Unreadable)?;
    let canonical_str = canonical.to_str().ok_or(ExeVerification::Rejected)?;
    if !TRUSTED_EXE_PREFIXES
        .iter()
        .any(|prefix| canonical_str.starts_with(prefix))
    {
        return Err(ExeVerification::Rejected);
    }
    let host_meta = fs::metadata(&canonical).map_err(|_| ExeVerification::Unreadable)?;
    ensure_safe_host_file(
        &FileIdentity::from_metadata(&proc_meta),
        &FileIdentity::from_metadata(&host_meta),
    )?;
    canonical
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .ok_or(ExeVerification::Rejected)
}

fn inspect_executable(
    pid_dir: &Path,
    host_user_ns: Option<bool>,
    host_mnt_ns: Option<bool>,
) -> (ExeIdentity, bool) {
    let exe_link = pid_dir.join("exe");
    let Ok(target) = fs::read_link(&exe_link) else {
        return (ExeIdentity::Unknown, false);
    };
    let Some(full_path) = trusted_exe_path(&target) else {
        return (ExeIdentity::Rejected, false);
    };
    let is_app = full_path
        .to_str()
        .is_some_and(|path| path.starts_with(APP_EXE_PREFIX));
    // Fail closed for Flatpak/container /app identities. PID 1, rather than the daemon's
    // PrivateTmp namespace, is the host mount-namespace reference.
    let cross_namespace_app = is_app && (host_user_ns != Some(true) || host_mnt_ns != Some(true));
    if cross_namespace_app {
        return (ExeIdentity::Rejected, is_app);
    }
    match verify_host_executable(&full_path, &exe_link) {
        Ok(name) => (ExeIdentity::Verified(name), is_app),
        Err(ExeVerification::Rejected) => (ExeIdentity::Rejected, is_app),
        Err(ExeVerification::Unreadable) => (ExeIdentity::Unknown, is_app),
    }
}

/// Returns the executable basename only when `exe_target` resides under a trusted system prefix
/// without `..` traversal. When `exe_link` is provided, the referent must also match a
/// root-owned, non-group/world-writable host executable by `(st_dev, st_ino)`. The `None` form
/// is a path-only helper for callers that already performed host verification; production
/// socket inspection always supplies the link and additionally checks namespaces.
pub fn trusted_system_exe_basename(exe_target: &Path, exe_link: Option<&Path>) -> Option<String> {
    let full_path = trusted_exe_path(exe_target)?;
    if let Some(link) = exe_link {
        return verify_host_executable(&full_path, link).ok();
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

/// Suppress an ephemeral UDP client only when every owner has a verified trusted executable.
/// A cross-namespace `/app` process, an unreadable identity, or an untrusted co-owner keeps the
/// socket visible as unknown/exposed in GetPosture.
pub(crate) fn should_suppress_ephemeral_udp(
    owners: Option<&[ProcessInfo]>,
    port: u16,
    ephemeral_range: (u16, u16),
) -> bool {
    if port < ephemeral_range.0 || port > ephemeral_range.1 {
        return false;
    }
    owners.is_some_and(|owners| {
        !owners.is_empty()
            && owners.iter().all(|owner| {
                owner
                    .verified_exe_name()
                    .is_some_and(is_ephemeral_udp_client_proc)
            })
    })
}

/// Display only identities that passed host executable verification. Unknown is deliberate:
/// GetPosture must not turn an unverified or cross-namespace `/app` owner into a trusted client.
pub(crate) fn socket_owner_display(owners: Option<&[ProcessInfo]>) -> String {
    match owners {
        Some(owners)
            if !owners.is_empty()
                && owners
                    .iter()
                    .all(|owner| owner.verified_exe_name().is_some()) =>
        {
            let mut names = owners.iter().map(|owner| owner.comm()).collect::<Vec<_>>();
            names.sort_unstable();
            names.dedup();
            names.join(", ")
        }
        _ => "unknown".to_string(),
    }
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
mod identity_tests {
    use super::{
        ensure_safe_host_file, insert_process_owner, parse_host_root,
        should_suppress_ephemeral_udp, socket_owner_display, socket_owner_unknown,
        ssh_server_listen_ports_from_tables, verified_ssh_listen_socket,
        verified_ssh_session_socket, ExeIdentity, FileIdentity, ProcessInfo, SocketProcessMap,
    };
    use std::collections::HashMap;

    fn owner(
        pid: u32,
        name: &str,
        host_root: Option<bool>,
        host_user_ns: Option<bool>,
    ) -> ProcessInfo {
        ProcessInfo {
            pid,
            comm: name.to_string(),
            exe: ExeIdentity::Verified(name.to_string()),
            host_root,
            host_user_ns,
            host_mnt_ns: Some(true),
            is_app: false,
        }
    }

    fn root_ssh(pid: u32) -> ProcessInfo {
        owner(pid, "sshd", Some(true), Some(true))
    }

    fn file(dev: u64, ino: u64, uid: u32, mode: u32) -> FileIdentity {
        FileIdentity {
            dev,
            ino,
            uid,
            mode,
            is_file: true,
        }
    }

    fn listen_table(uid: u32, port: u16, inode: u64) -> Vec<(String, bool)> {
        vec![(
            format!(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     {uid}        0 {inode} 1 0000000000000000 100 0 0 10 0\n"
            ),
            false,
        )]
    }

    #[test]
    fn mapped_process_uid_must_be_root_in_all_four_fields() {
        assert_eq!(parse_host_root("Uid:\t0\t0\t0\t0\n"), Some(true));
        assert_eq!(parse_host_root("Uid:\t1000\t0\t0\t0\n"), Some(false));
        assert_eq!(parse_host_root("Uid:\t0\t1000\t0\t0\n"), Some(false));
        assert_eq!(parse_host_root("Uid:\t0\t0\t0\n"), None);
        assert_eq!(parse_host_root("Uid:\tunknown\t0\t0\t0\n"), None);
        assert_eq!(parse_host_root("Gid:\t0\t0\t0\t0\n"), None);
    }

    #[test]
    fn verified_ssh_requires_root_process_socket_and_host_user_namespace() {
        let owners = vec![root_ssh(10)];
        assert!(verified_ssh_listen_socket(Some(&owners), Some(0)));
        assert!(!verified_ssh_listen_socket(Some(&owners), Some(1000)));
        assert!(!verified_ssh_listen_socket(Some(&owners), None));

        let non_root = vec![owner(11, "sshd", Some(false), Some(true))];
        assert!(!verified_ssh_listen_socket(Some(&non_root), Some(0)));
        assert!(!socket_owner_unknown(Some(&non_root), Some(0)));
        assert!(!socket_owner_unknown(Some(&non_root), Some(1000)));
        let wrong_ns = vec![owner(12, "sshd", Some(true), Some(false))];
        assert!(!verified_ssh_listen_socket(Some(&wrong_ns), Some(0)));
        assert!(!socket_owner_unknown(Some(&wrong_ns), Some(0)));
        let unknown = vec![owner(13, "sshd", None, None)];
        assert!(!verified_ssh_listen_socket(Some(&unknown), Some(0)));
        assert!(socket_owner_unknown(Some(&unknown), Some(0)));
        let unreadable_exe = vec![ProcessInfo {
            pid: 14,
            comm: "sshd".to_string(),
            exe: ExeIdentity::Unknown,
            host_root: Some(true),
            host_user_ns: Some(true),
            host_mnt_ns: Some(true),
            is_app: false,
        }];
        assert!(!verified_ssh_listen_socket(Some(&unreadable_exe), Some(0)));
        assert!(socket_owner_unknown(Some(&unreadable_exe), Some(0)));
    }

    #[test]
    fn established_session_accepts_openssh_privsep_without_weakening_listen_checks() {
        let user_child = owner(20, "sshd-session", Some(false), Some(true));
        assert!(verified_ssh_session_socket(
            Some(std::slice::from_ref(&user_child)),
            Some(0)
        ));
        assert!(!verified_ssh_listen_socket(
            Some(std::slice::from_ref(&user_child)),
            Some(0)
        ));
        assert!(!verified_ssh_session_socket(
            Some(std::slice::from_ref(&user_child)),
            Some(1000)
        ));

        let wrong_ns = owner(21, "sshd-session", Some(false), Some(false));
        assert!(!verified_ssh_session_socket(
            Some(std::slice::from_ref(&wrong_ns)),
            Some(0)
        ));

        // OpenSSH may share the accepted FD between the root monitor and the
        // permanently-set-UID session child.
        let shared = vec![
            root_ssh(22),
            owner(23, "sshd-session", Some(false), Some(true)),
        ];
        assert!(verified_ssh_session_socket(Some(&shared), Some(0)));
        assert!(!verified_ssh_listen_socket(Some(&shared), Some(0)));

        // With socket activation the LISTEN owner can be systemd while the
        // ESTABLISHED socket belongs to the privsep session child.
        let socket_activated = vec![
            owner(24, "systemd", Some(true), Some(true)),
            owner(25, "sshd-session", Some(false), Some(true)),
        ];
        assert!(verified_ssh_session_socket(
            Some(&socket_activated),
            Some(0)
        ));

        let with_unknown = vec![
            root_ssh(26),
            ProcessInfo {
                pid: 27,
                comm: "mystery".to_string(),
                exe: ExeIdentity::Unknown,
                host_root: None,
                host_user_ns: None,
                host_mnt_ns: None,
                is_app: false,
            },
        ];
        assert!(!verified_ssh_session_socket(Some(&with_unknown), Some(0)));
    }

    #[test]
    fn private_tmp_mount_namespace_does_not_reject_verified_root_ssh() {
        let mut private_tmp = root_ssh(15);
        private_tmp.host_mnt_ns = Some(false);
        assert!(verified_ssh_listen_socket(Some(&[private_tmp]), Some(0)));
    }

    #[test]
    fn host_executable_identity_rejects_mismatch_owner_mode_and_non_executable() {
        let good = file(10, 20, 0, 0o100755);
        assert!(ensure_safe_host_file(&good, &good).is_ok());
        assert!(ensure_safe_host_file(&good, &file(11, 20, 0, 0o100755)).is_err());
        assert!(ensure_safe_host_file(&good, &file(10, 21, 0, 0o100755)).is_err());
        assert!(ensure_safe_host_file(&good, &file(10, 20, 1000, 0o100755)).is_err());
        assert!(ensure_safe_host_file(&good, &file(10, 20, 0, 0o100775)).is_err());
        assert!(ensure_safe_host_file(&good, &file(10, 20, 0, 0o100644)).is_err());
        let mut directory = good;
        directory.is_file = false;
        assert!(ensure_safe_host_file(&good, &directory).is_err());
    }

    #[test]
    fn shared_socket_preserves_all_owners_and_unknown_coowner_is_not_verified() {
        let mut map: SocketProcessMap = HashMap::new();
        insert_process_owner(&mut map, 42, root_ssh(1));
        insert_process_owner(&mut map, 42, root_ssh(1));
        insert_process_owner(&mut map, 42, owner(2, "systemd", Some(true), Some(true)));
        assert_eq!(map.get(&42).map(Vec::len), Some(2));
        let tables = listen_table(0, 2222, 42);
        assert_eq!(
            ssh_server_listen_ports_from_tables(&map, &tables)
                .into_iter()
                .collect::<Vec<_>>(),
            vec![2222]
        );

        let mut with_unknown = map.clone();
        insert_process_owner(
            &mut with_unknown,
            42,
            ProcessInfo {
                pid: 3,
                comm: "mystery".to_string(),
                exe: ExeIdentity::Unknown,
                host_root: None,
                host_user_ns: None,
                host_mnt_ns: None,
                is_app: false,
            },
        );
        assert!(ssh_server_listen_ports_from_tables(&with_unknown, &tables).is_empty());
        assert!(socket_owner_unknown(
            with_unknown.get(&42).map(Vec::as_slice),
            Some(0)
        ));
    }

    #[test]
    fn changed_identity_for_the_same_pid_is_downgraded_to_unknown() {
        let mut map: SocketProcessMap = HashMap::new();
        insert_process_owner(&mut map, 42, root_ssh(1));
        insert_process_owner(&mut map, 42, owner(1, "firefox", Some(false), Some(true)));
        let owners = map.get(&42).map(Vec::as_slice);
        assert_eq!(owners.map(|owners| owners.len()), Some(1));
        assert!(!verified_ssh_listen_socket(owners, Some(0)));
        assert!(socket_owner_unknown(owners, Some(0)));
        assert_eq!(socket_owner_display(owners), "unknown");
    }

    #[test]
    fn non_root_or_wrong_socket_uid_never_becomes_verified_port() {
        let mut map: SocketProcessMap = HashMap::new();
        insert_process_owner(&mut map, 42, owner(1, "sshd", Some(false), Some(true)));
        assert!(
            ssh_server_listen_ports_from_tables(&map, &listen_table(1000, 2222, 42)).is_empty()
        );
        assert!(ssh_server_listen_ports_from_tables(&map, &listen_table(0, 2222, 42)).is_empty());
    }

    #[test]
    fn cross_namespace_app_and_shared_unknown_owners_are_not_suppressed() {
        let firefox = owner(1, "firefox", Some(false), Some(true));
        assert!(should_suppress_ephemeral_udp(
            Some(std::slice::from_ref(&firefox)),
            40000,
            (32768, 60999)
        ));
        let cross_app = ProcessInfo {
            pid: 2,
            comm: "firefox".to_string(),
            exe: ExeIdentity::Verified("firefox".to_string()),
            host_root: Some(false),
            host_user_ns: Some(false),
            host_mnt_ns: Some(false),
            is_app: true,
        };
        assert!(!should_suppress_ephemeral_udp(
            Some(std::slice::from_ref(&cross_app)),
            40000,
            (32768, 60999)
        ));
        assert_eq!(
            socket_owner_display(Some(std::slice::from_ref(&cross_app))),
            "unknown"
        );
        assert!(!should_suppress_ephemeral_udp(
            Some(&[firefox.clone(), cross_app.clone()]),
            40000,
            (32768, 60999)
        ));
        assert_eq!(
            socket_owner_display(Some(&[firefox.clone(), cross_app])),
            "unknown"
        );
        assert!(!should_suppress_ephemeral_udp(None, 40000, (32768, 60999)));
        assert_eq!(socket_owner_display(None), "unknown");

        // A genuinely host-namespace /app executable is different from a Flatpak/container
        // /app identity; it still has to pass the host inode check in production.
        let host_app = ProcessInfo {
            pid: 3,
            comm: "firefox".to_string(),
            exe: ExeIdentity::Verified("firefox".to_string()),
            host_root: Some(false),
            host_user_ns: Some(true),
            host_mnt_ns: Some(true),
            is_app: true,
        };
        assert!(should_suppress_ephemeral_udp(
            Some(std::slice::from_ref(&host_app)),
            40000,
            (32768, 60999)
        ));
        assert_eq!(socket_owner_display(Some(&[host_app])), "firefox");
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
        assert_eq!(entries[0].uid, Some(0));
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
