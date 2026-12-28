use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tracing::{info, warn};

const MAX_AUDIT_LOG_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
const MAX_AUDIT_LOG_BACKUPS: usize = 5;
const NSS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const NSS_TASK_TIMEOUT: Duration = Duration::from_secs(3);
const GETENT_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditActor {
    pub uid: u32,
    pub user: String,
    pub source: String,
}

impl AuditActor {
    pub fn system(source: &str) -> Self {
        Self {
            uid: 0,
            user: "root".to_string(),
            source: source.to_string(),
        }
    }

    pub fn from_uid(uid: u32, source: &str) -> Self {
        Self {
            uid,
            user: resolve_uid_username(uid),
            source: source.to_string(),
        }
    }

    pub async fn from_uid_async(uid: u32, source: &str) -> Self {
        Self {
            uid,
            user: resolve_uid_username_async(uid).await,
            source: source.to_string(),
        }
    }

    pub fn current_process(source: &str) -> Self {
        let uid = current_process_uid().unwrap_or(0);
        let user = resolve_uid_username(uid);
        Self::current_process_with_username(uid, user, source)
    }

    pub async fn current_process_async(source: &str) -> Self {
        let uid = current_process_uid().unwrap_or(0);
        let user = resolve_uid_username_async(uid).await;
        Self::current_process_with_username(uid, user, source)
    }

    fn current_process_with_username(uid: u32, user: String, source: &str) -> Self {
        let effective_source = if uid == 0 {
            if let Ok(sudo_uid_str) = std::env::var("SUDO_UID") {
                if let Ok(sudo_uid) = sudo_uid_str.trim().parse::<u32>() {
                    if sudo_uid > 0 {
                        format!("{}(via_sudo_uid={})", source, sudo_uid)
                    } else {
                        source.to_string()
                    }
                } else {
                    source.to_string()
                }
            } else {
                source.to_string()
            }
        } else {
            source.to_string()
        };
        Self {
            uid,
            user,
            source: effective_source,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub timestamp_epoch_secs: u64,
    pub timestamp_iso: String,
    pub uid: u32,
    pub user: String,
    pub source: String,
    pub action: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub struct AuditLogger {
    state_dir: PathBuf,
    dry_run_root: Option<PathBuf>,
}

impl AuditLogger {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            dry_run_root: None,
        }
    }

    pub fn with_dry_run_root(state_dir: PathBuf, dry_run_root: Option<PathBuf>) -> Self {
        Self {
            state_dir,
            dry_run_root,
        }
    }

    pub fn log_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn backup_log_path(&self) -> PathBuf {
        self.backup_log_path_n(1)
    }

    pub fn backup_log_path_n(&self, index: usize) -> PathBuf {
        self.state_dir.join(format!("audit.jsonl.{}", index))
    }

    fn lock_path(&self) -> PathBuf {
        self.state_dir.join("audit.lock")
    }

    fn acquire_audit_lock(&self) -> Result<File> {
        crate::dry_run::create_dir_all_with_root(self.dry_run_root.as_deref(), &self.state_dir)
            .with_context(|| format!("Failed creating state dir {}", self.state_dir.display()))?;
        let lp = self.lock_path();
        let file = crate::dry_run::open_lock_with_root(self.dry_run_root.as_deref(), &lp, 0o600)
            .with_context(|| format!("Failed opening audit lock {}", lp.display()))?;
        file.lock_exclusive()
            .with_context(|| "Failed acquiring exclusive audit log lock")?;
        Ok(file)
    }

    pub fn append(
        &self,
        actor: &AuditActor,
        action: &str,
        profile: &str,
        transaction_id: Option<&str>,
        outcome: &str,
        detail: Option<String>,
    ) {
        if let Err(e) = self.try_append(actor, action, profile, transaction_id, outcome, detail) {
            warn!("Failed writing structured audit journal entry: {}", e);
        }
    }

    pub fn try_append(
        &self,
        actor: &AuditActor,
        action: &str,
        profile: &str,
        transaction_id: Option<&str>,
        outcome: &str,
        detail: Option<String>,
    ) -> Result<()> {
        let _lock = self.acquire_audit_lock()?;
        let path = self.log_path();
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() >= MAX_AUDIT_LOG_BYTES {
                for idx in (1..MAX_AUDIT_LOG_BACKUPS).rev() {
                    let src = self.backup_log_path_n(idx);
                    if src.exists() {
                        let dst = self.backup_log_path_n(idx + 1);
                        if let Err(e) = crate::dry_run::rename_with_root(
                            self.dry_run_root.as_deref(),
                            &src,
                            &dst,
                        ) {
                            warn!(
                                "Failed rotating audit backup {} -> {}: {}",
                                src.display(),
                                dst.display(),
                                e
                            );
                        }
                    }
                }
                let bak = self.backup_log_path_n(1);
                if let Err(e) =
                    crate::dry_run::rename_with_root(self.dry_run_root.as_deref(), &path, &bak)
                {
                    warn!(
                        "Failed rotating audit log {} -> {}: {}",
                        path.display(),
                        bak.display(),
                        e
                    );
                }
            }
        }

        let now = now_epoch_secs();
        let entry = AuditLogEntry {
            timestamp_epoch_secs: now,
            timestamp_iso: format_epoch_iso8601(now),
            uid: actor.uid,
            user: actor.user.clone(),
            source: actor.source.clone(),
            action: action.to_string(),
            profile: profile.to_string(),
            transaction_id: transaction_id.map(str::to_string),
            outcome: outcome.to_string(),
            detail,
        };

        let line = serde_json::to_string(&entry)? + "\n";
        let mut file =
            crate::dry_run::open_append_with_root(self.dry_run_root.as_deref(), &path, 0o600)
                .with_context(|| format!("Failed opening audit journal {}", path.display()))?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        info!(
            target: "secure_profiled::audit",
            action = ?entry.action,
            profile = ?entry.profile,
            outcome = ?entry.outcome,
            uid = entry.uid,
            user = ?entry.user,
            source = ?entry.source,
            tx = ?entry.transaction_id.as_deref().unwrap_or(""),
            detail = ?entry.detail.as_deref().unwrap_or(""),
            "audit event"
        );
        Ok(())
    }

    pub fn read_entries(&self, since_secs: Option<u64>) -> Result<Vec<AuditLogEntry>> {
        let _lock = self.acquire_audit_lock()?;
        let cutoff = since_secs.map(|s| now_epoch_secs().saturating_sub(s));
        let mut entries = Vec::new();
        let mut paths: Vec<PathBuf> = (1..=MAX_AUDIT_LOG_BACKUPS)
            .rev()
            .map(|idx| self.backup_log_path_n(idx))
            .collect();
        paths.push(self.log_path());
        for path in paths {
            if !path.exists() {
                continue;
            }
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("Failed reading audit journal {}", path.display()))?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<AuditLogEntry>(trimmed) {
                    if cutoff.is_none_or(|c| entry.timestamp_epoch_secs >= c) {
                        entries.push(entry);
                    }
                }
            }
        }
        Ok(entries)
    }
}

pub fn parse_since_duration(spec: &str) -> Result<u64> {
    let s = spec.trim();
    let Some(unit_char) = s.chars().next_back() else {
        bail!("Duration specification must not be empty");
    };
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(secs);
    }
    let num_part = &s[..s.len() - unit_char.len_utf8()];
    let n: u64 = num_part
        .parse()
        .with_context(|| format!("Invalid duration '{}': expected e.g. 30m, 24h, 7d", spec))?;
    let mult = match unit_char {
        's' | 'S' => 1,
        'm' | 'M' => 60,
        'h' | 'H' => 3600,
        'd' | 'D' => 86_400,
        'w' | 'W' => 604_800,
        _ => bail!(
            "Unknown duration unit '{}' in '{}': supported units are s, m, h, d, w",
            unit_char,
            spec
        ),
    };
    n.checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("Duration '{}' overflows u64 seconds", spec))
}

pub fn resolve_uid_username(uid: u32) -> String {
    resolve_uid_username_blocking(uid, NSS_LOOKUP_TIMEOUT)
}

pub async fn resolve_uid_username_async(uid: u32) -> String {
    if uid == 0 {
        return "root".to_string();
    }
    run_blocking_nss_task(NSS_TASK_TIMEOUT, move || {
        resolve_uid_username_blocking(uid, NSS_LOOKUP_TIMEOUT)
    })
    .await
    .unwrap_or_else(|| fallback_uid_username(uid))
}

async fn run_blocking_nss_task(
    timeout: Duration,
    task: impl FnOnce() -> String + Send + 'static,
) -> Option<String> {
    let task = tokio::task::spawn_blocking(task);
    match tokio::time::timeout(timeout, task).await {
        Ok(Ok(username)) => Some(username),
        Ok(Err(_)) | Err(_) => None,
    }
}

fn resolve_uid_username_blocking(uid: u32, timeout: Duration) -> String {
    if uid == 0 {
        return "root".to_string();
    }
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        let uid_str = uid.to_string();
        for line in passwd.lines() {
            let mut cols = line.split(':');
            let Some(name) = cols.next() else { continue };
            let _pw = cols.next();
            let Some(uid_col) = cols.next() else { continue };
            if uid_col == uid_str && !name.is_empty() {
                return name.to_string();
            }
        }
    }
    if let Ok(binary) = crate::system_command::binary("getent") {
        if let Some(username) = getent_passwd_username(&binary, uid, timeout) {
            return username;
        }
    }
    fallback_uid_username(uid)
}

fn getent_passwd_username(binary: &Path, uid: u32, timeout: Duration) -> Option<String> {
    let mut child = Command::new(binary)
        .args(["passwd", &uid.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut stdout = child.stdout.take()?;
                let mut bytes = Vec::new();
                stdout.read_to_end(&mut bytes).ok()?;
                let line = String::from_utf8_lossy(&bytes);
                let username = line.split(':').next()?.trim();
                if username.is_empty() {
                    return None;
                }
                return Some(username.to_string());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _kill_result = child.kill();
                    let _wait_result = child.wait();
                    return None;
                }
                std::thread::sleep(GETENT_POLL_INTERVAL);
            }
            Err(_) => {
                let _kill_result = child.kill();
                let _wait_result = child.wait();
                return None;
            }
        }
    }
}

fn fallback_uid_username(uid: u32) -> String {
    if let Ok(env_user) = std::env::var("SUDO_USER").or_else(|_| std::env::var("USER")) {
        if !env_user.trim().is_empty() && current_process_uid() == Some(uid) {
            return env_user;
        }
    }
    format!("uid:{}", uid)
}

fn current_process_uid() -> Option<u32> {
    let status = fs::read_to_string(Path::new("/proc/self/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn format_epoch_iso8601(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil_from_days algorithm (UTC)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}

#[cfg(test)]
mod nss_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{}", body)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn getent_reads_username_from_absolute_binary() {
        let temp = TempDir::new().unwrap();
        let script = write_script(
            temp.path(),
            "getent-success",
            "printf 'nss-user:x:123:123::/home/nss:/bin/sh\\n'\n",
        );

        let username = getent_passwd_username(&script, 123, Duration::from_secs(1)).unwrap();
        assert_eq!(username, "nss-user");
    }

    #[test]
    fn getent_timeout_kills_process_and_returns_none() {
        let temp = TempDir::new().unwrap();
        let script = write_script(temp.path(), "getent-timeout", "exec /usr/bin/sleep 5\n");
        let started = Instant::now();

        assert!(getent_passwd_username(&script, 123, Duration::from_millis(50)).is_none());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "getent was not killed at its deadline"
        );
    }

    #[tokio::test]
    async fn blocking_nss_task_timeout_discards_late_result() {
        let result = run_blocking_nss_task(Duration::from_millis(10), || {
            std::thread::sleep(Duration::from_millis(100));
            "late".to_string()
        })
        .await;

        assert!(result.is_none());
    }
}
