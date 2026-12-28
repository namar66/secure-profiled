use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use zbus::Connection;

use crate::{build_tx_manager, SecureProfileManagerProxy};
use secure_profiled::backends::SystemPaths;
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::posture::evaluate_posture_report;
use secure_profiled::transaction::ActiveState;
use secure_profiled::{build_loader, AppConfig};

struct RedactConfig {
    usernames: Vec<String>,
    hostnames: Vec<String>,
    boot_id: Option<String>,
}

impl RedactConfig {
    fn from_host() -> Self {
        let mut usernames: Vec<String> = Vec::new();
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let mut cols = line.split(':');
                let Some(name) = cols.next() else { continue };
                let _pw = cols.next();
                let Some(uid_str) = cols.next() else { continue };
                if let Ok(uid) = uid_str.parse::<u32>() {
                    if uid >= 1000
                        && name != "nobody"
                        && name.len() >= 2
                        && !usernames.iter().any(|u| u == name)
                    {
                        usernames.push(name.to_string());
                    }
                }
            }
        }
        for env_key in ["SUDO_USER", "USER", "LOGNAME"] {
            if let Ok(val) = std::env::var(env_key) {
                let trimmed = val.trim();
                if trimmed.len() >= 2
                    && trimmed != "root"
                    && trimmed != "nobody"
                    && !usernames.iter().any(|u| u == trimmed)
                {
                    usernames.push(trimmed.to_string());
                }
            }
        }
        // Sort longest-first so shorter names cannot partially shadow longer ones
        usernames.sort_by_key(|a| std::cmp::Reverse(a.len()));

        let mut hostnames: Vec<String> = Vec::new();
        for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                let full = raw.trim();
                let mut push_host = |candidate: &str| {
                    if candidate.len() >= 2
                        && candidate != "localhost"
                        && candidate != "localhost.localdomain"
                        && candidate != "(none)"
                        && !hostnames.iter().any(|h| h == candidate)
                    {
                        hostnames.push(candidate.to_string());
                    }
                };
                push_host(full);
                if let Some((short, _)) = full.split_once('.') {
                    push_host(short);
                }
            }
        }
        hostnames.sort_by_key(|h| std::cmp::Reverse(h.len()));

        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());

        Self {
            usernames,
            hostnames,
            boot_id,
        }
    }
}

fn is_word_boundary_byte(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(c) => !c.is_ascii_alphanumeric() && c != b'_' && c != b'-',
    }
}

fn is_json_key_at(input: &str, pos: usize, end: usize) -> bool {
    let bytes = input.as_bytes();
    if pos == 0 || bytes[pos - 1] != b'"' {
        return false;
    }
    input[end..]
        .strip_prefix('"')
        .is_some_and(|after| after.trim_start().starts_with(':'))
}

fn replace_whole_word(
    input: &str,
    needle: &str,
    replacement: &str,
    preserve_json_keys: bool,
) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find(needle) {
        let pos = cursor + rel;
        let end = pos + needle.len();
        let prev_b = if pos > 0 { Some(bytes[pos - 1]) } else { None };
        let next_b = bytes.get(end).copied();
        let skip_json_key = preserve_json_keys && is_json_key_at(input, pos, end);
        if !skip_json_key && is_word_boundary_byte(prev_b) && is_word_boundary_byte(next_b) {
            out.push_str(&input[cursor..pos]);
            out.push_str(replacement);
        } else {
            out.push_str(&input[cursor..end]);
        }
        cursor = end;
    }
    out.push_str(&input[cursor..]);
    out
}

#[derive(Clone, Copy)]
enum RedactMode {
    Text,
    Json,
    Log,
}

fn resolve_system_bin(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin"] {
        let candidate = PathBuf::from(dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn redact_home_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let marker = "/home/";
    while let Some(rel) = input[cursor..].find(marker) {
        let pos = cursor + rel;
        out.push_str(&input[cursor..pos + marker.len()]);
        let after = pos + marker.len();
        let len = input[after..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        if len > 0 {
            out.push_str("<REDACTED_USER>");
            cursor = after + len;
        } else {
            cursor = after;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_via_sudo_uid(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let marker = "via_sudo_uid=";
    while let Some(rel) = input[cursor..].find(marker) {
        let pos = cursor + rel;
        out.push_str(&input[cursor..pos + marker.len()]);
        let after = pos + marker.len();
        let len = input[after..]
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if len > 0 {
            out.push_str("<REDACTED_UID>");
            cursor = after + len;
        } else {
            cursor = after;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn is_ip_token_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':' || b == b'%'
}

fn redact_ip_addresses(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ip_token_char(bytes[i]) {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ip_token_char(bytes[i]) {
            if bytes[i] == b'%' {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.'))
                {
                    i += 1;
                }
                break;
            }
            i += 1;
        }
        let token = &input[start..i];
        // Split trailing punctuation like `:` or `.` (e.g. `192.168.1.10:22` or `192.168.1.10.`)
        let trimmed = token.trim_end_matches(['.', ':']);
        let suffix = &token[trimmed.len()..];

        // Check IPv6 first (may contain `%zone`)
        let core_v6 = trimmed.split('%').next().unwrap_or(trimmed);
        if core_v6.contains(':') {
            if let Ok(ip6) = core_v6.parse::<std::net::Ipv6Addr>() {
                if !ip6.is_loopback() && !ip6.is_unspecified() {
                    out.push_str("<REDACTED_IP>");
                    out.push_str(suffix);
                    continue;
                }
            }
        }
        // Check IPv4 (plain or followed by `:port` inside the same token)
        if let Ok(ip4) = trimmed.parse::<std::net::Ipv4Addr>() {
            if !ip4.is_loopback() && !ip4.is_unspecified() {
                out.push_str("<REDACTED_IP>");
                out.push_str(suffix);
                continue;
            }
        } else if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
            if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(ip4) = host_part.parse::<std::net::Ipv4Addr>() {
                    if !ip4.is_loopback() && !ip4.is_unspecified() {
                        out.push_str("<REDACTED_IP>:");
                        out.push_str(port_part);
                        out.push_str(suffix);
                        continue;
                    }
                }
            }
        }
        out.push_str(token);
    }
    out
}

fn line_has_sensitive_keyword(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "bearer ",
        "authorization:",
        "private key",
        "api_key",
        "access_token",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn redact_support_text_inner(
    input: &str,
    cfg: &RedactConfig,
    redact_log_lines: bool,
    preserve_json_keys: bool,
) -> String {
    let mut lines_out = Vec::new();
    for line in input.lines() {
        if redact_log_lines && line_has_sensitive_keyword(line) {
            lines_out.push("<REDACTED_LOG_LINE>".to_string());
            continue;
        }
        let mut s = redact_home_paths(line);
        s = redact_via_sudo_uid(&s);
        s = redact_ip_addresses(&s);
        for host in &cfg.hostnames {
            s = replace_whole_word(&s, host, "<REDACTED_HOST>", preserve_json_keys);
        }
        if let Some(boot_id) = &cfg.boot_id {
            s = replace_whole_word(&s, boot_id, "<REDACTED_BOOT_ID>", preserve_json_keys);
        }
        for user in &cfg.usernames {
            s = replace_whole_word(&s, user, "<REDACTED_USER>", preserve_json_keys);
        }
        lines_out.push(s);
    }
    let mut joined = lines_out.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn redact_support_text(input: &str, cfg: &RedactConfig, redact_log_lines: bool) -> String {
    redact_support_text_inner(input, cfg, redact_log_lines, false)
}

fn is_sensitive_json_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "password"
            | "passwd"
            | "secret"
            | "client_secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "api_key"
            | "authorization"
            | "private_key"
            | "boot_id"
            | "pending_reboot_boot_id"
            | "credential"
            | "credentials"
    )
}

fn redact_json_value(val: &mut serde_json::Value, cfg: &RedactConfig) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == "user" {
                    if let serde_json::Value::String(s) = v {
                        if !s.is_empty() && s != "root" && s != "unknown" && s != "<REDACTED_USER>"
                        {
                            *s = "<REDACTED_USER>".to_string();
                        }
                    } else {
                        redact_json_value(v, cfg);
                    }
                } else if is_sensitive_json_key(k) {
                    if let serde_json::Value::String(s) = v {
                        if !s.is_empty() && s != "<REDACTED>" {
                            *s = "<REDACTED>".to_string();
                        }
                    } else {
                        redact_json_value(v, cfg);
                    }
                } else {
                    redact_json_value(v, cfg);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item, cfg);
            }
        }
        serde_json::Value::String(s) => {
            *s = redact_support_text_inner(s, cfg, false, false);
        }
        _ => {}
    }
}

fn redact_support_json(input: &str, cfg: &RedactConfig) -> String {
    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(input) {
        redact_json_value(&mut val, cfg);
        if let Ok(mut pretty) = serde_json::to_string_pretty(&val) {
            if input.ends_with('\n') {
                pretty.push('\n');
            }
            return pretty;
        }
    }
    redact_support_text_inner(input, cfg, true, true)
}

struct SupportBundleStage {
    parent: PathBuf,
    dry_run_root: Option<PathBuf>,
    _live_temp: Option<tempfile::TempDir>,
}

impl SupportBundleStage {
    fn create(cfg: &AppConfig) -> Result<Self> {
        if cfg.dry_run_mode {
            let parent = cfg
                .dry_run_root
                .join(format!(".secure-profiled-bundle-{}", uuid::Uuid::new_v4()));
            secure_profiled::dry_run::create_dir_all_with_root(cfg.dry_run_root_opt(), &parent)?;
            let stage = Self {
                parent,
                dry_run_root: Some(cfg.dry_run_root.clone()),
                _live_temp: None,
            };
            secure_profiled::dry_run::set_dir_permissions_with_root(
                cfg.dry_run_root_opt(),
                &stage.parent,
                0o700,
            )?;
            Ok(stage)
        } else {
            let live_temp = tempfile::Builder::new()
                .prefix("secure-profiled-bundle-")
                .tempdir()
                .with_context(|| "Failed creating secure temporary directory for support bundle")?;
            let parent = live_temp.path().to_path_buf();
            Ok(Self {
                parent,
                dry_run_root: None,
                _live_temp: Some(live_temp),
            })
        }
    }
}

impl Drop for SupportBundleStage {
    fn drop(&mut self) {
        if let Some(root) = self.dry_run_root.as_deref() {
            secure_profiled::dry_run::remove_dir_all_with_root(Some(root), &self.parent).ok();
        }
    }
}

fn dbus_result_or_warning<T, E: std::fmt::Display>(
    result: std::result::Result<T, E>,
    warnings: &mut Vec<String>,
    operation: &str,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            warnings.push(format!("D-Bus {} failed: {}", operation, error));
            None
        }
    }
}

fn support_bundle_completion_message(out_path: &Path, warnings: &[String]) -> String {
    if warnings.is_empty() {
        format!("Created support bundle: {}", out_path.display())
    } else {
        format!(
            "Created incomplete support bundle: {} ({} warning(s)); see warnings.txt in archive",
            out_path.display(),
            warnings.len()
        )
    }
}

pub(crate) async fn run_support_bundle(
    cfg: &AppConfig,
    offline: bool,
    output_opt: Option<PathBuf>,
    redact: bool,
) -> Result<()> {
    use std::io::Write;
    use std::process::Command;

    let redact_cfg = if redact {
        Some(RedactConfig::from_host())
    } else {
        None
    };

    let write_private_file = |path: &std::path::Path,
                              bytes: &[u8],
                              mode: RedactMode,
                              dry_run_root: Option<&std::path::Path>|
     -> Result<()> {
        let owned;
        let payload: &[u8] = if let Some(ref rcfg) = redact_cfg {
            let text = String::from_utf8_lossy(bytes);
            let redacted = match mode {
                RedactMode::Json => redact_support_json(&text, rcfg),
                RedactMode::Log => redact_support_text(&text, rcfg, true),
                RedactMode::Text => redact_support_text(&text, rcfg, false),
            };
            owned = redacted.into_bytes();
            &owned
        } else {
            bytes
        };
        let mut f = secure_profiled::dry_run::create_new_with_root(dry_run_root, path, 0o600)
            .with_context(|| format!("Failed creating private file {}", path.display()))?;
        f.write_all(payload)?;
        f.sync_all()?;
        Ok(())
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ts_tag = secure_profiled::audit_log::format_epoch_iso8601(now).replace(':', "");
    let out_path = output_opt.unwrap_or_else(|| {
        let name = format!("secure-profiled-support-{}.tar.gz", ts_tag);
        if cfg.dry_run_mode {
            cfg.dry_run_root.join(name)
        } else {
            PathBuf::from(name)
        }
    });
    if cfg.dry_run_mode {
        cfg.validate_dry_run_output_path(&out_path)?;
    }

    let stage = SupportBundleStage::create(cfg)?;
    let stage_parent = stage.parent.as_path();
    let stage_root = cfg.dry_run_root_opt().map(Path::to_path_buf);
    let bundle_dir = stage_parent.join("secure-profiled-support");
    secure_profiled::dry_run::create_dir_all_with_root(stage_root.as_deref(), &bundle_dir)?;
    secure_profiled::dry_run::set_dir_permissions_with_root(
        stage_root.as_deref(),
        &bundle_dir,
        0o700,
    )?;

    // 1. Host metadata
    let uname = resolve_system_bin("uname")
        .and_then(|bin| Command::new(bin).arg("-a").output().ok())
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let os_rel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let boot_id = if redact {
        "<REDACTED>".to_string()
    } else {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap_or_else(|_| "unknown".to_string())
    };
    let pkg_ver = resolve_system_bin("rpm")
        .and_then(|bin| {
            Command::new(bin)
                .args(["-q", "secure-profiled"])
                .output()
                .ok()
        })
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let meta = format!(
        "Generated : {}\nPackage   : {}\nRedacted  : {}\nKernel    : {}\nBoot ID   : {}\n--- /etc/os-release ---\n{}",
        secure_profiled::audit_log::format_epoch_iso8601(now),
        pkg_ver,
        redact,
        uname,
        boot_id.trim(),
        os_rel
    );
    write_private_file(
        &bundle_dir.join("meta.txt"),
        meta.as_bytes(),
        RedactMode::Text,
        stage_root.as_deref(),
    )?;

    // 2. Status & history
    let mgr = build_tx_manager(cfg);
    let mut bundle_warnings: Vec<String> = Vec::new();
    let mut dbus_history_saved = false;
    let mut dbus_audit_saved = false;
    let state = if !offline {
        let conn = if cfg.dry_run_mode {
            Connection::session().await.ok()
        } else {
            Connection::system().await.ok()
        };
        if let Some(c) = conn {
            if let Ok(proxy) = SecureProfileManagerProxy::new(&c).await {
                if let Some(raw_hist) = dbus_result_or_warning(
                    proxy.get_history(30 * 86_400).await,
                    &mut bundle_warnings,
                    "GetHistory",
                ) {
                    let text = if raw_hist.ends_with('\n') {
                        raw_hist
                    } else {
                        format!("{}\n", raw_hist)
                    };
                    match write_private_file(
                        &bundle_dir.join("history-30d.json"),
                        text.as_bytes(),
                        RedactMode::Json,
                        stage_root.as_deref(),
                    ) {
                        Ok(()) => dbus_history_saved = true,
                        Err(e) => {
                            bundle_warnings.push(format!("Failed writing D-Bus history: {}", e));
                        }
                    }
                }
                if let Some(raw_audit) =
                    dbus_result_or_warning(proxy.audit().await, &mut bundle_warnings, "Audit")
                {
                    let text = if raw_audit.ends_with('\n') {
                        raw_audit
                    } else {
                        format!("{}\n", raw_audit)
                    };
                    match write_private_file(
                        &bundle_dir.join("audit.json"),
                        text.as_bytes(),
                        RedactMode::Json,
                        stage_root.as_deref(),
                    ) {
                        Ok(()) => dbus_audit_saved = true,
                        Err(e) => {
                            bundle_warnings.push(format!("Failed writing D-Bus audit: {}", e));
                        }
                    }
                }
                match proxy.get_status_interactive().await {
                    Ok(raw) => serde_json::from_str::<ActiveState>(&raw).with_context(|| {
                        "Daemon returned malformed status JSON for support bundle"
                    })?,
                    Err(e) => {
                        bundle_warnings.push(format!("D-Bus GetStatusInteractive failed: {}", e));
                        match mgr.load_state() {
                            Ok(st) => st,
                            Err(le) => {
                                bundle_warnings
                                    .push(format!("Local state.json unreadable: {}", le));
                                ActiveState::default()
                            }
                        }
                    }
                }
            } else {
                bundle_warnings.push("Failed creating D-Bus proxy".to_string());
                mgr.load_state().unwrap_or_else(|le| {
                    bundle_warnings.push(format!("Local state.json unreadable: {}", le));
                    ActiveState::default()
                })
            }
        } else {
            bundle_warnings.push("D-Bus daemon unreachable".to_string());
            mgr.load_state().unwrap_or_else(|le| {
                bundle_warnings.push(format!("Local state.json unreadable: {}", le));
                ActiveState::default()
            })
        }
    } else {
        mgr.load_state().unwrap_or_else(|le| {
            bundle_warnings.push(format!("Local state.json unreadable: {}", le));
            ActiveState::default()
        })
    };
    write_private_file(
        &bundle_dir.join("status.json"),
        (serde_json::to_string_pretty(&state)? + "\n").as_bytes(),
        RedactMode::Json,
        stage_root.as_deref(),
    )?;

    if !dbus_history_saved {
        match mgr.read_audit_history(Some(30 * 86_400)) {
            Ok(entries) => {
                write_private_file(
                    &bundle_dir.join("history-30d.json"),
                    (serde_json::to_string_pretty(&entries)? + "\n").as_bytes(),
                    RedactMode::Json,
                    stage_root.as_deref(),
                )?;
            }
            Err(e) => bundle_warnings.push(format!("Failed reading 30d audit history: {}", e)),
        }
    }

    // 3. Capabilities (doctor)
    let caps = SystemCapabilities::probe(cfg).await;
    write_private_file(
        &bundle_dir.join("doctor.json"),
        (serde_json::to_string_pretty(&caps)? + "\n").as_bytes(),
        RedactMode::Json,
        stage_root.as_deref(),
    )?;

    // 4. Active profile resolved TOML + audit + posture
    let loader = build_loader(cfg);
    let active_prof = match state.active_profile.as_deref() {
        Some(name) => match loader.load_resolved(name) {
            Ok(loaded) => Some(loaded),
            Err(e) => {
                bundle_warnings.push(format!("Failed loading active profile '{}': {}", name, e));
                None
            }
        },
        None => None,
    };
    if let Some((ref prof, ref canonical, _)) = active_prof {
        write_private_file(
            &bundle_dir.join("active-profile.toml"),
            canonical.as_bytes(),
            RedactMode::Text,
            stage_root.as_deref(),
        )?;
        if !dbus_audit_saved {
            match mgr.audit(prof).await {
                Ok(audit_items) => {
                    write_private_file(
                        &bundle_dir.join("audit.json"),
                        (serde_json::to_string_pretty(&audit_items)? + "\n").as_bytes(),
                        RedactMode::Json,
                        stage_root.as_deref(),
                    )?;
                }
                Err(e) => bundle_warnings.push(format!("Failed running audit: {}", e)),
            }
        }
    }

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        cfg.dry_run_mode,
    );
    match evaluate_posture_report(&paths, active_prof.as_ref().map(|(p, _, _)| p)).await {
        Ok(posture) => {
            write_private_file(
                &bundle_dir.join("posture.json"),
                (serde_json::to_string_pretty(&posture)? + "\n").as_bytes(),
                RedactMode::Json,
                stage_root.as_deref(),
            )?;
        }
        Err(e) => bundle_warnings.push(format!("Failed evaluating posture: {}", e)),
    }

    // 5. Read-only journal excerpt (best effort)
    if let Some(jctl_bin) = resolve_system_bin("journalctl") {
        match Command::new(jctl_bin)
            .args(["-u", "secure-profiled.service", "-n", "200", "--no-pager"])
            .output()
        {
            Ok(j_out) if j_out.status.success() => {
                write_private_file(
                    &bundle_dir.join("journal-secure-profiled.txt"),
                    &j_out.stdout,
                    RedactMode::Log,
                    stage_root.as_deref(),
                )?;
            }
            Ok(j_out) => {
                bundle_warnings.push(format!("journalctl exited with status {}", j_out.status));
            }
            Err(e) => {
                bundle_warnings.push(format!("Failed invoking journalctl: {}", e));
            }
        }
    } else {
        bundle_warnings.push("Neither /usr/bin/journalctl nor /bin/journalctl found".to_string());
    }

    if !bundle_warnings.is_empty() {
        write_private_file(
            &bundle_dir.join("warnings.txt"),
            (bundle_warnings.join("\n") + "\n").as_bytes(),
            RedactMode::Log,
            stage_root.as_deref(),
        )?;
    }

    // Explicit denylist verification: never include private key material
    for entry in
        secure_profiled::dry_run::read_dir_names_with_root(stage_root.as_deref(), &bundle_dir)?
    {
        let name = entry.to_string_lossy().to_string();
        if name.ends_with(".key") || name.ends_with(".pem") || name.contains("trusted-keys") {
            bail!(
                "Refusing to pack sensitive key material '{}' into support bundle",
                name
            );
        }
    }

    pack_support_bundle_archive_with_root(stage_parent, &out_path, cfg.dry_run_root_opt())?;

    println!(
        "{}",
        support_bundle_completion_message(&out_path, &bundle_warnings)
    );
    if redact {
        eprintln!(
            "Note: --redact applies best-effort masking; review the archive before sharing externally."
        );
    }
    Ok(())
}

fn ensure_no_unsafe_bundle_symlinks(out_path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    if let Ok(meta) = std::fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            bail!(
                "Refusing to write support bundle to symlink '{}'",
                out_path.display()
            );
        }
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            for anc in parent.ancestors() {
                if anc.as_os_str().is_empty() {
                    continue;
                }
                if let Ok(meta) = std::fs::symlink_metadata(anc) {
                    if meta.file_type().is_symlink() && (anc == parent || meta.uid() != 0) {
                        bail!(
                            "Refusing to create support bundle through symlinked directory '{}'",
                            anc.display()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn pack_support_bundle_archive(
    stage_parent: &std::path::Path,
    out_path: &std::path::Path,
) -> Result<()> {
    pack_support_bundle_archive_with_root(stage_parent, out_path, None)
}

fn pack_support_bundle_archive_with_root(
    stage_parent: &std::path::Path,
    out_path: &std::path::Path,
    dry_run_root: Option<&std::path::Path>,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::process::Command;

    if dry_run_root.is_none() {
        ensure_no_unsafe_bundle_symlinks(out_path)?;
    }

    let out_parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            secure_profiled::dry_run::create_dir_all_with_root(dry_run_root, p)?;
            p.to_path_buf()
        }
        _ => PathBuf::from("."),
    };

    struct TempArchiveCleanup {
        path: PathBuf,
        root: Option<PathBuf>,
    }
    impl Drop for TempArchiveCleanup {
        fn drop(&mut self) {
            secure_profiled::dry_run::remove_file_with_root(self.root.as_deref(), &self.path).ok();
        }
    }

    let tmp_path = out_parent.join(format!(
        ".secure-profiled-bundle-{}.tar.gz.tmp",
        uuid::Uuid::new_v4()
    ));
    let _cleanup = TempArchiveCleanup {
        path: tmp_path.clone(),
        root: dry_run_root.map(|root| root.to_path_buf()),
    };
    let tmp_file = secure_profiled::dry_run::create_new_with_root(dry_run_root, &tmp_path, 0o600)
        .with_context(|| {
        format!(
            "Failed creating temporary archive in {}",
            out_parent.display()
        )
    })?;

    let dry_run_stage = match dry_run_root {
        Some(root) => {
            let directory =
                secure_profiled::dry_run::DryRunRoot::open(root)?.open_directory(stage_parent)?;
            rustix::io::fcntl_setfd(&directory, rustix::io::FdFlags::empty())
                .with_context(|| "Failed preparing support bundle directory descriptor")?;
            Some(directory)
        }
        None => None,
    };
    let tar_stage_parent = match dry_run_stage.as_ref() {
        Some(directory) => PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())),
        None => stage_parent.to_path_buf(),
    };
    let tar_bin = resolve_system_bin("tar")
        .ok_or_else(|| anyhow::anyhow!("Neither /usr/bin/tar nor /bin/tar was found"))?;
    let tar_stdout = tmp_file
        .try_clone()
        .with_context(|| "Failed duplicating temporary archive file descriptor")?;
    let tar_status = Command::new(&tar_bin)
        .arg("-cz")
        .arg("-C")
        .arg(&tar_stage_parent)
        .arg("secure-profiled-support")
        .stdout(std::process::Stdio::from(tar_stdout))
        .status()
        .with_context(|| {
            format!(
                "Failed spawning `{}` to build support bundle",
                tar_bin.display()
            )
        })?;
    if !tar_status.success() {
        bail!("`tar -cz` exited with status {}", tar_status);
    }
    tmp_file
        .sync_all()
        .with_context(|| "Failed flushing temporary support bundle archive")?;

    if dry_run_root.is_none() {
        ensure_no_unsafe_bundle_symlinks(out_path)?;
    }

    secure_profiled::dry_run::rename_between_with_root(
        dry_run_root,
        dry_run_root,
        &tmp_path,
        out_path,
    )
    .with_context(|| {
        format!(
            "Failed moving support bundle archive into {}",
            out_path.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod support_bundle_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn support_bundle_dbus_errors_are_recorded() {
        let mut warnings = Vec::new();
        let value = dbus_result_or_warning(Ok::<u32, &str>(7), &mut warnings, "GetHistory");
        assert_eq!(value, Some(7));
        assert!(warnings.is_empty());

        let value = dbus_result_or_warning(Err::<u32, _>("denied"), &mut warnings, "Audit");
        assert_eq!(value, None);
        assert_eq!(warnings, ["D-Bus Audit failed: denied"]);
    }

    #[test]
    fn support_bundle_completion_message_reports_incomplete_archive() {
        let out = Path::new("/tmp/support.tar.gz");
        assert_eq!(
            support_bundle_completion_message(out, &[]),
            "Created support bundle: /tmp/support.tar.gz"
        );

        let warnings = vec!["first".to_string(), "second".to_string()];
        let message = support_bundle_completion_message(out, &warnings);
        assert!(message.contains("Created incomplete support bundle"));
        assert!(message.contains("2 warning(s)"));
        assert!(message.contains("warnings.txt"));
    }

    #[test]
    fn support_bundle_redact_masks_boot_identifiers() {
        let rcfg = RedactConfig {
            usernames: Vec::new(),
            hostnames: Vec::new(),
            boot_id: Some("boot-one".to_string()),
        };
        let redacted = redact_support_json(
            r#"{"boot_id":"boot-one","pending_reboot_boot_id":"boot-two","status":"ok"}"#,
            &rcfg,
        );
        let parsed: serde_json::Value = serde_json::from_str(&redacted).unwrap();
        assert_eq!(parsed["boot_id"], "<REDACTED>");
        assert_eq!(parsed["pending_reboot_boot_id"], "<REDACTED>");
        assert_eq!(parsed["status"], "ok");
        assert_eq!(
            redact_support_text("boot-one", &rcfg, false),
            "<REDACTED_BOOT_ID>"
        );
    }

    #[test]
    fn support_bundle_refuses_symlink_output_and_preserves_target() {
        let tmp = tempfile::TempDir::new().unwrap();
        let stage = tmp.path().join("stage");
        let bundle_dir = stage.join("secure-profiled-support");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::write(bundle_dir.join("meta.txt"), "ok").unwrap();

        let victim = tmp.path().join("important-target.txt");
        std::fs::write(&victim, "DO NOT OVERWRITE").unwrap();

        let evil_link = tmp.path().join("bundle-out.tar.gz");
        symlink(&victim, &evil_link).unwrap();

        let err = pack_support_bundle_archive(&stage, &evil_link)
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "DO NOT OVERWRITE"
        );

        let valid_out = tmp.path().join("valid-bundle.tar.gz");
        pack_support_bundle_archive(&stage, &valid_out).unwrap();
        let meta = std::fs::metadata(&valid_out).unwrap();
        assert!(meta.len() > 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn support_bundle_dry_run_packs_through_directory_descriptor() {
        use std::io::Write;
        use std::process::Command;

        let root = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let stage = root.path().join("stage");
        let bundle = stage.join("secure-profiled-support");
        secure_profiled::dry_run::create_dir_all_with_root(Some(root.path()), &bundle).unwrap();
        let mut meta = secure_profiled::dry_run::create_new_with_root(
            Some(root.path()),
            &bundle.join("meta.txt"),
            0o600,
        )
        .unwrap();
        meta.write_all(b"ok\n").unwrap();
        drop(meta);

        let out = root.path().join("output/bundle.tar.gz");
        pack_support_bundle_archive_with_root(&stage, &out, Some(root.path())).unwrap();
        assert!(out.exists());
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let listing = Command::new(resolve_system_bin("tar").unwrap())
            .arg("-tzf")
            .arg(&out)
            .output()
            .unwrap();
        assert!(listing.status.success());
        assert!(
            String::from_utf8_lossy(&listing.stdout).contains("secure-profiled-support/meta.txt")
        );

        let outside = tempfile::TempDir::new().unwrap();
        let stage_link = root.path().join("stage-link");
        symlink(outside.path(), &stage_link).unwrap();
        let err = pack_support_bundle_archive_with_root(
            &stage_link,
            &root.path().join("rejected.tar.gz"),
            Some(root.path()),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("dry-run"));
        assert!(!root.path().join("rejected.tar.gz").exists());
    }

    #[test]
    fn support_bundle_redact_masks_pii_ips_host_and_secret_lines() {
        let rcfg = RedactConfig {
            usernames: vec![
                "alice".to_string(),
                "user".to_string(),
                "status".to_string(),
            ],
            hostnames: vec![
                "workstation01.corp.local".to_string(),
                "workstation01".to_string(),
            ],
            boot_id: None,
        };
        let raw = concat!(
            "host=workstation01.corp.local short=workstation01 user=alice path=/home/alice/.config\n",
            "src=192.168.1.42:22 local=127.0.0.1 any=0.0.0.0\n",
            "v6=2001:db8::1 link=fe80::1%eth0 wifi=fe80::2%wlp3s0 loop6=::1 time=12:34:56\n",
            "source=offline-cli(via_sudo_uid=1000)\n",
            "Dec 19 12:00:00 workstation01 daemon: password=supersecret\n",
            "Dec 19 12:00:01 workstation01 daemon: ok\n",
        );
        let redacted = redact_support_text(raw, &rcfg, true);
        assert!(!redacted.contains("workstation01"));
        assert!(!redacted.contains("corp.local"));
        assert!(!redacted.contains("alice"));
        assert!(!redacted.contains("192.168.1.42"));
        assert!(!redacted.contains("2001:db8::1"));
        assert!(!redacted.contains("fe80::1"));
        assert!(!redacted.contains("eth0"));
        assert!(!redacted.contains("wlp3s0"));
        assert!(!redacted.contains("supersecret"));
        assert!(redacted.contains("/home/<REDACTED_USER>/.config"));
        assert!(redacted.contains("<REDACTED_HOST>"));
        assert!(redacted.contains("<REDACTED_IP>:22"));
        assert!(redacted.contains("link=<REDACTED_IP>"));
        assert!(redacted.contains("wifi=<REDACTED_IP>"));
        assert!(redacted.contains("127.0.0.1"));
        assert!(redacted.contains("0.0.0.0"));
        assert!(redacted.contains("::1"));
        assert!(redacted.contains("12:34:56"));
        assert!(redacted.contains("via_sudo_uid=<REDACTED_UID>"));
        assert!(redacted.contains("<REDACTED_LOG_LINE>"));
        assert!(redacted.contains("daemon: ok"));

        // JSON redaction via serde_json: compact JSON, variable whitespace, multiple nested
        // "user" fields on one line, escaped quotes in usernames, and JSON key preservation.
        let compact_json = r#"{"status":"ok","user":"ldapuser","actor":"user","entries":[{"user":   "ldap2"},{"nested":{"user":"weird\"user"}},{"user":"root"},{"user":"unknown"}],"detail":"host workstation01.corp.local ip 192.168.1.42"}"#;
        let json_redacted = redact_support_json(compact_json, &rcfg);
        let parsed: serde_json::Value =
            serde_json::from_str(&json_redacted).expect("redacted output must remain valid JSON");
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["user"], "<REDACTED_USER>");
        assert_eq!(parsed["actor"], "<REDACTED_USER>");
        assert_eq!(parsed["entries"][0]["user"], "<REDACTED_USER>");
        assert_eq!(parsed["entries"][1]["nested"]["user"], "<REDACTED_USER>");
        assert_eq!(parsed["entries"][2]["user"], "root");
        assert_eq!(parsed["entries"][3]["user"], "unknown");
        assert_eq!(parsed["detail"], "host <REDACTED_HOST> ip <REDACTED_IP>");
        assert!(!json_redacted.contains("ldapuser"));
        assert!(!json_redacted.contains("ldap2"));
        assert!(!json_redacted.contains("weird"));
        assert!(!json_redacted.contains("workstation01"));
        assert!(!json_redacted.contains("192.168.1.42"));

        // Sensitive JSON keys (case-insensitive, nested objects & arrays) + invalid JSON fallback.
        let secrets_json = r#"{"password":"secret123","nested":{"API_KEY":"abc123","credentials":{"access_token":"token123"}},"items":[{"authorization":"Bearer xyz"}],"status":"ok"}"#;
        let secrets_redacted = redact_support_json(secrets_json, &rcfg);
        let parsed_secrets: serde_json::Value =
            serde_json::from_str(&secrets_redacted).expect("redacted secrets JSON must stay valid");
        assert_eq!(parsed_secrets["password"], "<REDACTED>");
        assert_eq!(parsed_secrets["nested"]["API_KEY"], "<REDACTED>");
        assert_eq!(
            parsed_secrets["nested"]["credentials"]["access_token"],
            "<REDACTED>"
        );
        assert_eq!(parsed_secrets["items"][0]["authorization"], "<REDACTED>");
        assert_eq!(parsed_secrets["status"], "ok");
        assert!(!secrets_redacted.contains("secret123"));
        assert!(!secrets_redacted.contains("abc123"));
        assert!(!secrets_redacted.contains("token123"));
        assert!(!secrets_redacted.contains("Bearer xyz"));

        let invalid_json = "not valid json: password=topsecret workstation01";
        let invalid_redacted = redact_support_json(invalid_json, &rcfg);
        assert!(!invalid_redacted.contains("topsecret"));
        assert!(!invalid_redacted.contains("workstation01"));
    }

    #[test]
    fn support_bundle_refuses_symlinked_parent_directory() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let stage = tmp.path().join("stage");
        let bundle_dir = stage.join("secure-profiled-support");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::write(bundle_dir.join("meta.txt"), "ok").unwrap();

        let real_dir = tmp.path().join("real-dir");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = tmp.path().join("link-dir");
        symlink(&real_dir, &link_dir).unwrap();

        let direct_in_link = link_dir.join("bundle.tar.gz");
        let err = pack_support_bundle_archive(&stage, &direct_in_link)
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        // Also check multi-level nested path through a non-root symlinked ancestor
        let nested_in_link = link_dir.join("nested").join("sub").join("bundle.tar.gz");
        if std::fs::symlink_metadata(&link_dir)
            .map(|m| m.uid() != 0)
            .unwrap_or(false)
        {
            let err2 = pack_support_bundle_archive(&stage, &nested_in_link)
                .unwrap_err()
                .to_string();
            assert!(err2.contains("symlink"), "unexpected error: {err2}");
        }
    }
}
