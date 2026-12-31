use super::{
    atomic_write_synced_and_root, atomic_write_synced_with_mode_and_root, relabel_if_selinux,
    AuditItem, AuditStatus, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::warn;

pub struct ResolvedBackend;

const MANAGED_REL: &str = "systemd/resolved.conf.d/80-secure-profiled-managed.conf";
const PENDING_REL: &str = "systemd/resolved.conf.d/85-secure-profiled-pending.conf";
const SNAPSHOT_META_FILE: &str = "resolved-snapshot.json";

/// Snapshot metadata for `ResolvedBackend` (TX-06).
///
/// Backward-compatibility contract for legacy snapshots that only contain `resolved-snapshot.flag`
/// (without `resolved-snapshot.json` / `previously_active`):
/// - Currently `active` (or `reloading`): always reload `systemd-resolved.service` cleanly before
///   clearing the dirty marker and returning `Ok`.
/// - Currently `inactive` with a present unit (`LoadState` in `loaded`/`masked`/`static`/`disabled`):
///   leave it stopped (never start a previously disabled optional service).
/// - Currently `failed`, `LoadState=not-found`, other unexpected state, or state query error:
///   fail closed rather than guessing whether it was previously running or falsely reporting a
///   healthy rollback (even on no-op rollbacks).
#[derive(Debug, Serialize, Deserialize)]
struct ResolvedSnapshotMeta {
    previously_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedUnitState {
    Active,
    Inactive,
    Failed,
    NotFound,
    Other(String),
}

impl ResolvedBackend {
    fn has_any_setting(profile: &Profile) -> bool {
        let r = &profile.network.resolved;
        r.dnssec.is_some()
            || r.dns_over_tls.is_some()
            || r.llmnr.is_some()
            || r.multicast_dns.is_some()
            || r.resolve_unicast_single_label.is_some()
            || r.cache.is_some()
            || r.cache_from_localhost.is_some()
            || r.read_etc_hosts.is_some()
            || r.dns_stub_listener.is_some()
            || r.dns.is_some()
            || r.fallback_dns.is_some()
    }

    fn render(profile: &Profile) -> String {
        let r = &profile.network.resolved;
        let mut lines = vec![
            format!(
                "# Managed by secure-profiled (profile: {})",
                profile.meta.name
            ),
            "[Resolve]".to_string(),
        ];
        if let Some(v) = &r.dnssec {
            lines.push(format!("DNSSEC={}", v));
        }
        if let Some(v) = &r.dns_over_tls {
            lines.push(format!("DNSOverTLS={}", v));
        }
        if let Some(v) = &r.llmnr {
            lines.push(format!("LLMNR={}", v));
        }
        if let Some(v) = &r.multicast_dns {
            lines.push(format!("MulticastDNS={}", v));
        }
        if let Some(v) = &r.resolve_unicast_single_label {
            lines.push(format!("ResolveUnicastSingleLabel={}", v));
        }
        if let Some(v) = &r.cache {
            lines.push(format!("Cache={}", v));
        }
        if let Some(v) = &r.cache_from_localhost {
            lines.push(format!("CacheFromLocalhost={}", v));
        }
        if let Some(v) = &r.read_etc_hosts {
            lines.push(format!("ReadEtcHosts={}", v));
        }
        if let Some(v) = &r.dns_stub_listener {
            lines.push(format!("DNSStubListener={}", v));
        }
        if let Some(servers) = &r.dns {
            lines.push("DNS=".to_string());
            if !servers.is_empty() {
                lines.push(format!("DNS={}", servers.join(" ")));
            }
        }
        if let Some(servers) = &r.fallback_dns {
            lines.push("FallbackDNS=".to_string());
            if !servers.is_empty() {
                lines.push(format!("FallbackDNS={}", servers.join(" ")));
            }
        }
        lines.join("\n") + "\n"
    }

    fn parse_resolved_file(path: &Path, map: &mut HashMap<String, String>) {
        let Ok(content) = fs::read_to_string(path) else {
            return;
        };
        let mut in_resolve = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') {
                in_resolve = trimmed == "[Resolve]";
                continue;
            }
            if !in_resolve {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                match key {
                    "DNS" | "FallbackDNS" => {
                        let norm = v.split_whitespace().collect::<Vec<_>>().join(" ");
                        if norm.is_empty() {
                            map.insert(key.to_string(), String::new());
                        } else if let Some(prev) = map.get_mut(key) {
                            if prev.is_empty() {
                                *prev = norm;
                            } else {
                                prev.push(' ');
                                prev.push_str(&norm);
                            }
                        } else {
                            map.insert(key.to_string(), norm);
                        }
                    }
                    "DNSSEC"
                    | "DNSOverTLS"
                    | "LLMNR"
                    | "MulticastDNS"
                    | "ResolveUnicastSingleLabel"
                    | "Cache"
                    | "CacheFromLocalhost"
                    | "ReadEtcHosts"
                    | "DNSStubListener" => {
                        map.insert(key.to_string(), v.trim().to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    /// Reads the effective `systemd-resolved` configuration across `resolved.conf` and drop-in
    /// directories, mirroring systemd precedence (`/etc` > `/run` > `/usr/lib`, including masks).
    pub fn read_config_hierarchy(paths: &SystemPaths) -> HashMap<String, String> {
        let mut map = HashMap::new();
        Self::parse_resolved_file(&paths.etc_root.join("systemd/resolved.conf"), &mut map);

        let mut dirs = vec![
            paths.etc_root.join("systemd/resolved.conf.d"),
            paths.run_root.join("systemd/resolved.conf.d"),
        ];
        if !paths.dry_run_mode {
            dirs.push(PathBuf::from("/usr/lib/systemd/resolved.conf.d"));
        }

        let mut effective: BTreeMap<String, Option<PathBuf>> = BTreeMap::new();
        for dir in dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                    continue;
                }
                let Some(name) = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
                else {
                    continue;
                };
                if effective.contains_key(&name) {
                    continue;
                }
                let masked = fs::canonicalize(&path)
                    .is_ok_and(|real| real == Path::new("/dev/null"))
                    || fs::metadata(&path).is_ok_and(|m| m.len() == 0);
                effective.insert(name, if masked { None } else { Some(path) });
            }
        }

        for path in effective.into_values().flatten() {
            Self::parse_resolved_file(&path, &mut map);
        }
        map
    }

    fn dirty_marker_path(paths: &SystemPaths) -> std::path::PathBuf {
        paths.state_dir.join("resolved-dirty.flag")
    }

    fn mark_dirty(paths: &SystemPaths) -> Result<()> {
        atomic_write_synced_and_root(
            &Self::dirty_marker_path(paths),
            "1
",
            paths.dry_run_root_opt(),
        )
    }

    fn is_dirty(paths: &SystemPaths) -> bool {
        Self::dirty_marker_path(paths).exists()
    }

    fn clear_dirty(paths: &SystemPaths) {
        crate::dry_run::remove_file_with_root(
            paths.dry_run_root_opt(),
            Self::dirty_marker_path(paths),
        )
        .ok();
    }

    async fn is_available(paths: &SystemPaths) -> bool {
        if paths.dry_run_mode {
            return true;
        }
        paths.ops.is_unit_active("systemd-resolved.service").await
    }

    /// Fallible unit-state probe for transactional paths (TX-06 / TX-15): never collapses
    /// `systemctl` spawn/timeout/query errors into `inactive`, and distinguishes `LoadState=not-found`
    /// from an intentionally stopped existing unit.
    async fn probe_unit_state(paths: &SystemPaths) -> Result<ResolvedUnitState> {
        if paths.dry_run_mode {
            return Ok(ResolvedUnitState::Active);
        }
        let props = paths
            .ops
            .query_unit_properties("systemd-resolved.service", &["LoadState", "ActiveState"])
            .await
            .with_context(|| "Failed querying systemd-resolved.service state")?;
        let load_state = props
            .get("LoadState")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Incomplete systemctl show output for systemd-resolved.service (missing LoadState)"
                )
            })?;
        let active_state = props
            .get("ActiveState")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Incomplete systemctl show output for systemd-resolved.service (missing ActiveState)"
                )
            })?;

        if load_state == "not-found" {
            Ok(ResolvedUnitState::NotFound)
        } else if matches!(active_state, "active" | "reloading") {
            Ok(ResolvedUnitState::Active)
        } else if active_state == "failed" {
            Ok(ResolvedUnitState::Failed)
        } else if active_state == "inactive"
            && matches!(load_state, "loaded" | "masked" | "static" | "disabled")
        {
            Ok(ResolvedUnitState::Inactive)
        } else {
            Ok(ResolvedUnitState::Other(format!(
                "LoadState={}, ActiveState={}",
                load_state, active_state
            )))
        }
    }

    /// Fail-closed existence check for `run_pending` (TX-15): uses `symlink_metadata` so dangling
    /// symlinks are treated as present and metadata errors (`EACCES`, `ELOOP`, `ENOTDIR`, `EIO`)
    /// are propagated instead of being collapsed to `false`.
    fn pending_dropin_exists_checked(run_pending: &Path) -> Result<bool> {
        match fs::symlink_metadata(run_pending) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| {
                format!(
                    "Failed inspecting pending drop-in {}",
                    run_pending.display()
                )
            }),
        }
    }

    /// Writes a `systemd-resolved` drop-in with explicit `0644` file permissions and ensures
    /// its `resolved.conf.d` parent directory is `0755` so the unprivileged `systemd-resolve`
    /// daemon user can always read it even under a restrictive process `umask`.
    fn write_dropin(paths: &SystemPaths, target: &Path, content: &str) -> Result<()> {
        atomic_write_synced_with_mode_and_root(
            target,
            content,
            Some(0o644),
            None,
            paths.dry_run_root_opt(),
        )?;
        if let Some(parent) = target.parent() {
            crate::dry_run::set_dir_permissions_with_root(paths.dry_run_root_opt(), parent, 0o755)
                .with_context(|| {
                    format!(
                        "Failed setting 0755 permissions on systemd-resolved drop-in directory {}",
                        parent.display()
                    )
                })?;
        }
        Ok(())
    }

    async fn reload_resolved(paths: &SystemPaths) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        // Prefer SIGHUP reload (`systemctl reload`) so systemd-resolved keeps per-link DNS
        // servers pushed by NetworkManager/DHCP intact without temporary resolution loss.
        if paths
            .ops
            .run_systemctl(&["reload", "systemd-resolved.service"])
            .await
            .is_err()
        {
            paths
                .ops
                .run_systemctl(&["try-reload-or-restart", "systemd-resolved.service"])
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl SubsystemBackend for ResolvedBackend {
    fn name(&self) -> &'static str {
        "resolved"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        let etc_file = paths.etc_root.join(MANAGED_REL);
        let current_content = fs::read_to_string(&etc_file).unwrap_or_default();

        if !Self::has_any_setting(profile) {
            if !current_content.is_empty() {
                items.push(DiffItem {
                    subsystem: "resolved".to_string(),
                    key: MANAGED_REL.to_string(),
                    current: "<existing drop-in>".to_string(),
                    target: "<will be removed>".to_string(),
                    shadowed_by: None,
                });
            }
            if profile.network.resolved.required
                && !paths.dry_run_mode
                && !Self::is_available(paths).await
            {
                items.push(DiffItem {
                    subsystem: "resolved".to_string(),
                    key: "service".to_string(),
                    current: "<systemd-resolved inactive>".to_string(),
                    target: "active (REQUIRED - will fail)".to_string(),
                    shadowed_by: None,
                });
            }
            return Ok(items);
        }
        if !Self::is_available(paths).await {
            items.push(DiffItem {
                subsystem: "resolved".to_string(),
                key: MANAGED_REL.to_string(),
                current: "<systemd-resolved inactive>".to_string(),
                target: if profile.network.resolved.required {
                    format!("profile '{}' (REQUIRED - will fail)", profile.meta.name)
                } else {
                    format!("profile '{}' (skipped while inactive)", profile.meta.name)
                },
                shadowed_by: None,
            });
            return Ok(items);
        }

        let target_content = Self::render(profile);
        if current_content != target_content {
            items.push(DiffItem {
                subsystem: "resolved".to_string(),
                key: MANAGED_REL.to_string(),
                current: if current_content.is_empty() {
                    "<not configured>".to_string()
                } else {
                    "<existing drop-in>".to_string()
                },
                target: format!("profile '{}'", profile.meta.name),
                shadowed_by: None,
            });
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let etc_file = paths.etc_root.join(MANAGED_REL);
        if !Self::has_any_setting(profile) {
            let mut items = Vec::new();
            if etc_file.exists() {
                items.push(AuditItem {
                    subsystem: "resolved".to_string(),
                    key: MANAGED_REL.to_string(),
                    status: AuditStatus::Drift,
                    compliant: false,
                    expected: "<no managed drop-in>".to_string(),
                    actual: "stale managed drop-in present".to_string(),
                    note: Some("Active profile does not configure systemd-resolved".to_string()),
                });
            }
            if profile.network.resolved.required && !paths.dry_run_mode {
                let active = Self::is_available(paths).await;
                items.push(AuditItem {
                    subsystem: "resolved".to_string(),
                    key: "service".to_string(),
                    status: if active {
                        AuditStatus::Pass
                    } else {
                        AuditStatus::Drift
                    },
                    compliant: active,
                    expected: "active".to_string(),
                    actual: if active {
                        "active".to_string()
                    } else {
                        "<systemd-resolved inactive>".to_string()
                    },
                    note: if active {
                        None
                    } else {
                        Some(
                            "systemd-resolved.service is required by this profile but is not active"
                                .to_string(),
                        )
                    },
                });
            }
            return Ok(items);
        }
        if !Self::is_available(paths).await {
            let required = profile.network.resolved.required;
            return Ok(vec![AuditItem {
                subsystem: "resolved".to_string(),
                key: MANAGED_REL.to_string(),
                status: if required {
                    AuditStatus::Drift
                } else {
                    AuditStatus::Unsupported
                },
                compliant: false,
                expected: format!("drop-in for '{}'", profile.meta.name),
                actual: "<systemd-resolved inactive>".to_string(),
                note: Some(if required {
                    "systemd-resolved.service is required by this profile but is not active"
                        .to_string()
                } else {
                    "systemd-resolved.service is not active on this host".to_string()
                }),
            }]);
        }

        let expected = Self::render(profile);
        let actual = fs::read_to_string(&etc_file).unwrap_or_default();
        let file_ok = actual == expected;
        let mut items = vec![AuditItem {
            subsystem: "resolved".to_string(),
            key: MANAGED_REL.to_string(),
            status: if file_ok {
                AuditStatus::Pass
            } else {
                AuditStatus::Drift
            },
            compliant: file_ok,
            expected: format!("drop-in for '{}'", profile.meta.name),
            actual: if file_ok {
                "matches".to_string()
            } else {
                "drift or missing".to_string()
            },
            note: None,
        }];

        if !paths.dry_run_mode {
            let live = paths.ops.resolved_live_properties().await;
            let checks = [
                ("DNSSEC", profile.network.resolved.dnssec.as_deref()),
                (
                    "DNSOverTLS",
                    profile.network.resolved.dns_over_tls.as_deref(),
                ),
                ("LLMNR", profile.network.resolved.llmnr.as_deref()),
                (
                    "MulticastDNS",
                    profile.network.resolved.multicast_dns.as_deref(),
                ),
            ];
            for (key, exp_opt) in checks {
                let Some(exp) = exp_opt else {
                    continue;
                };
                if let Some(live_val) = live.get(key) {
                    let ok = live_val == exp;
                    items.push(AuditItem {
                        subsystem: "resolved".to_string(),
                        key: key.to_string(),
                        status: if ok {
                            AuditStatus::Pass
                        } else {
                            AuditStatus::Drift
                        },
                        compliant: ok,
                        expected: exp.to_string(),
                        actual: live_val.clone(),
                        note: if ok {
                            None
                        } else {
                            Some(
                                "Live D-Bus property overridden by higher-priority drop-in"
                                    .to_string(),
                            )
                        },
                    });
                } else {
                    items.push(AuditItem {
                        subsystem: "resolved".to_string(),
                        key: key.to_string(),
                        status: AuditStatus::Unsupported,
                        compliant: false,
                        expected: exp.to_string(),
                        actual: "<unavailable via D-Bus>".to_string(),
                        note: Some(
                            "Could not verify live systemd-resolved property over D-Bus"
                                .to_string(),
                        ),
                    });
                }
            }

            let r = &profile.network.resolved;
            let dns_exp = r.dns.as_ref().map(|v| v.join(" "));
            let fallback_exp = r.fallback_dns.as_ref().map(|v| v.join(" "));
            let file_checks = [
                (
                    "ResolveUnicastSingleLabel",
                    r.resolve_unicast_single_label.as_deref(),
                ),
                ("Cache", r.cache.as_deref()),
                ("CacheFromLocalhost", r.cache_from_localhost.as_deref()),
                ("ReadEtcHosts", r.read_etc_hosts.as_deref()),
                ("DNSStubListener", r.dns_stub_listener.as_deref()),
                ("DNS", dns_exp.as_deref()),
                ("FallbackDNS", fallback_exp.as_deref()),
            ];
            if file_checks.iter().any(|(_, exp)| exp.is_some()) {
                let hierarchy = Self::read_config_hierarchy(paths);
                for (key, exp_opt) in file_checks {
                    let Some(exp) = exp_opt else {
                        continue;
                    };
                    if let Some(eff_val) = hierarchy.get(key) {
                        let ok = eff_val == exp;
                        items.push(AuditItem {
                            subsystem: "resolved".to_string(),
                            key: key.to_string(),
                            status: if ok {
                                AuditStatus::Pass
                            } else {
                                AuditStatus::Drift
                            },
                            compliant: ok,
                            expected: exp.to_string(),
                            actual: eff_val.clone(),
                            note: if ok {
                                Some(
                                    "Verified from effective systemd-resolved drop-in hierarchy"
                                        .to_string(),
                                )
                            } else {
                                Some(
                                    "Effective value overridden by another systemd-resolved drop-in"
                                        .to_string(),
                                )
                            },
                        });
                    } else if !file_ok {
                        items.push(AuditItem {
                            subsystem: "resolved".to_string(),
                            key: key.to_string(),
                            status: AuditStatus::Drift,
                            compliant: false,
                            expected: exp.to_string(),
                            actual: "<not configured>".to_string(),
                            note: Some("Managed drop-in is missing or altered".to_string()),
                        });
                    }
                }
            }
        }
        Ok(items)
    }

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        let etc_file = paths.etc_root.join(MANAGED_REL);
        let run_pending = paths.run_root.join(PENDING_REL);
        let has_existing_state = etc_file.exists()
            || Self::pending_dropin_exists_checked(&run_pending)?
            || Self::is_dirty(paths);
        if !Self::has_any_setting(profile)
            && !profile.network.resolved.required
            && !has_existing_state
        {
            return Ok(());
        }
        let previously_active = Self::probe_unit_state(paths).await? == ResolvedUnitState::Active;
        if profile.network.resolved.required && !previously_active {
            bail!(
                "Profile '{}' requires systemd-resolved.service, which is not active",
                profile.meta.name
            );
        }
        // Always snapshot existing `/etc` drop-in and write metadata + legacy flag so rollback is idempotent
        if etc_file.exists() {
            crate::dry_run::copy_with_root(
                paths.dry_run_root_opt(),
                &etc_file,
                snap_dir.join("resolved-etc.conf"),
            )?;
        }
        let meta = ResolvedSnapshotMeta { previously_active };
        atomic_write_synced_and_root(
            &snap_dir.join(SNAPSHOT_META_FILE),
            &serde_json::to_string_pretty(&meta)?,
            paths.dry_run_root_opt(),
        )?;
        atomic_write_synced_and_root(
            &snap_dir.join("resolved-snapshot.flag"),
            "1\n",
            paths.dry_run_root_opt(),
        )?;
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        let run_pending = paths.run_root.join(PENDING_REL);
        let etc_file = paths.etc_root.join(MANAGED_REL);
        if !Self::has_any_setting(profile) {
            if profile.network.resolved.required
                && Self::probe_unit_state(paths).await? != ResolvedUnitState::Active
            {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            let mut changed = false;
            if Self::pending_dropin_exists_checked(&run_pending)? {
                Self::mark_dirty(paths)?;
                crate::dry_run::remove_file_if_exists_with_root(
                    paths.dry_run_root_opt(),
                    &run_pending,
                )
                .with_context(|| {
                    format!("Failed removing pending drop-in {}", run_pending.display())
                })?;
                if let Some(parent) = run_pending.parent() {
                    crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
                }
                changed = true;
            }
            if etc_file.exists() {
                Self::mark_dirty(paths)?;
                crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &etc_file)
                    .with_context(|| {
                        format!(
                            "Failed removing stale managed drop-in {}",
                            etc_file.display()
                        )
                    })?;
                if let Some(parent) = etc_file.parent() {
                    crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
                }
                changed = true;
            }
            if changed {
                if Self::probe_unit_state(paths).await? == ResolvedUnitState::Active {
                    Self::reload_resolved(paths).await?;
                }
                Self::clear_dirty(paths);
            }
            return Ok(BackendOutcome::default());
        }
        if Self::probe_unit_state(paths).await? != ResolvedUnitState::Active {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            warn!(
                "systemd-resolved.service is not active; skipping resolved drop-in for profile '{}'",
                profile.meta.name
            );
            return Ok(BackendOutcome::default());
        }
        Self::mark_dirty(paths)?;
        Self::write_dropin(paths, &run_pending, &Self::render(profile))?;
        Self::reload_resolved(paths).await?;
        Self::clear_dirty(paths);
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let etc_file = paths.etc_root.join(MANAGED_REL);
        let run_pending = paths.run_root.join(PENDING_REL);

        if !Self::has_any_setting(profile) {
            if profile.network.resolved.required
                && Self::probe_unit_state(paths).await? != ResolvedUnitState::Active
            {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            let mut changed = false;
            if Self::pending_dropin_exists_checked(&run_pending)? {
                Self::mark_dirty(paths)?;
                crate::dry_run::remove_file_if_exists_with_root(
                    paths.dry_run_root_opt(),
                    &run_pending,
                )
                .with_context(|| {
                    format!("Failed removing pending drop-in {}", run_pending.display())
                })?;
                if let Some(parent) = run_pending.parent() {
                    crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
                }
                changed = true;
            }
            if etc_file.exists() {
                Self::mark_dirty(paths)?;
                crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &etc_file)
                    .with_context(|| {
                        format!(
                            "Failed removing stale managed drop-in {}",
                            etc_file.display()
                        )
                    })?;
                if let Some(parent) = etc_file.parent() {
                    crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
                }
                changed = true;
            }
            if changed {
                if Self::probe_unit_state(paths).await? == ResolvedUnitState::Active {
                    Self::reload_resolved(paths).await?;
                }
                Self::clear_dirty(paths);
            }
            return Ok(BackendOutcome::default());
        }

        if Self::probe_unit_state(paths).await? != ResolvedUnitState::Active {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            if Self::pending_dropin_exists_checked(&run_pending)? {
                bail!(
                    "Cannot confirm profile '{}': systemd-resolved.service became inactive while pending drop-in {} exists; rollback or restart systemd-resolved.service before confirming",
                    profile.meta.name,
                    run_pending.display()
                );
            }
            return Ok(BackendOutcome::default());
        }
        Self::mark_dirty(paths)?;
        Self::write_dropin(paths, &etc_file, &Self::render(profile))?;
        relabel_if_selinux(paths, &etc_file).await;

        if Self::pending_dropin_exists_checked(&run_pending)? {
            crate::dry_run::remove_file_if_exists_with_root(paths.dry_run_root_opt(), &run_pending)
                .with_context(|| {
                    format!("Failed removing pending drop-in {}", run_pending.display())
                })?;
            if let Some(parent) = run_pending.parent() {
                crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
            }
        }
        Self::reload_resolved(paths).await?;
        Self::clear_dirty(paths);
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let snap_meta = snap_dir.join(SNAPSHOT_META_FILE);
        let snap_flag = snap_dir.join("resolved-snapshot.flag");
        let etc_bak = snap_dir.join("resolved-etc.conf");
        if !snap_meta.exists() && !snap_flag.exists() && !etc_bak.exists() {
            return Ok(BackendOutcome::default());
        }

        // Persist the dirty/reload-needed marker BEFORE any fallible rollback step so any error
        // leaves recovery visibility on disk until rollback completes cleanly including reload.
        Self::mark_dirty(paths)?;

        let previously_active: Option<bool> = if snap_meta.exists() {
            let raw = fs::read_to_string(&snap_meta).with_context(|| {
                format!(
                    "Failed reading resolved snapshot metadata {}",
                    snap_meta.display()
                )
            })?;
            let meta: ResolvedSnapshotMeta = serde_json::from_str(&raw).with_context(|| {
                format!(
                    "Corrupted resolved snapshot metadata {}",
                    snap_meta.display()
                )
            })?;
            Some(meta.previously_active)
        } else {
            None
        };

        let run_pending = paths.run_root.join(PENDING_REL);
        if Self::pending_dropin_exists_checked(&run_pending)? {
            crate::dry_run::remove_file_if_exists_with_root(
                paths.dry_run_root_opt(),
                &run_pending,
            )?;
            if let Some(parent) = run_pending.parent() {
                crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
            }
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        if etc_bak.exists() {
            let orig = fs::read_to_string(&etc_bak)?;
            if fs::read_to_string(&etc_file).ok().as_deref() != Some(orig.as_str()) {
                Self::write_dropin(paths, &etc_file, &orig)?;
                relabel_if_selinux(paths, &etc_file).await;
            }
        } else if etc_file.exists() {
            crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &etc_file)?;
            if let Some(parent) = etc_file.parent() {
                crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
            }
        }

        // Conservatively evaluate unit state on every non-dry-run snapshot rollback and always
        // reload an active systemd-resolved before clearing dirty/reporting success, even if
        // files already match and the incoming dirty marker was absent (e.g. legacy pre-upgrade
        // recovery retry). Intentionally inactive services are still never started.
        if !paths.dry_run_mode {
            let unit_state = Self::probe_unit_state(paths).await?;
            match (unit_state, previously_active) {
                (ResolvedUnitState::Active, _) => {
                    Self::reload_resolved(paths).await?;
                }
                (ResolvedUnitState::NotFound, Some(true)) => {
                    bail!(
                        "systemd-resolved.service was active before the transaction but now reports LoadState=not-found; refusing blind restart during rollback"
                    );
                }
                (state, Some(true)) => {
                    if state == ResolvedUnitState::Failed {
                        paths
                            .ops
                            .run_systemctl(&["reset-failed", "systemd-resolved.service"])
                            .await
                            .with_context(|| {
                                "Failed resetting failed state of systemd-resolved.service during rollback"
                            })?;
                    }
                    paths
                        .ops
                        .run_systemctl(&["restart", "systemd-resolved.service"])
                        .await
                        .with_context(|| {
                            "Failed restarting systemd-resolved.service during rollback"
                        })?;
                    if Self::probe_unit_state(paths).await? != ResolvedUnitState::Active {
                        bail!(
                            "systemd-resolved.service did not become active after rollback restart"
                        );
                    }
                }
                (_, Some(false)) => {
                    // Service was inactive before the transaction; do not start it.
                }
                (ResolvedUnitState::Inactive, None) => {
                    // Legacy snapshot without `previously_active` and unit is loaded/masked and
                    // cleanly inactive: leave it stopped.
                }
                (state, None) => {
                    bail!(
                        "Legacy resolved snapshot lacks previously_active metadata while systemd-resolved.service is in state {:?}; refusing to guess whether to restart it",
                        state
                    );
                }
            }
        }
        Self::clear_dirty(paths);
        Ok(BackendOutcome::default())
    }
}
