use super::{
    atomic_write_synced, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome, DiffItem,
    SubsystemBackend, SystemPaths,
};
use crate::profile::{resolve_installed_units, Profile};
use crate::validation::is_additive_list_directive;
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tracing::warn;

pub struct SystemdUnitsBackend;

const MANAGED_NAME: &str = "80-secure-profiled-managed.conf";
const PENDING_NAME: &str = "85-secure-profiled-pending.conf";

#[derive(Debug, Serialize, Deserialize)]
struct UnitsSnapshot {
    previous_units: Vec<String>,
    new_units: Vec<String>,
}

impl SystemdUnitsBackend {
    fn render_unit_dropin(profile: &Profile, unit: &str) -> String {
        let mut directives = profile.services.hardening.directives.clone();
        if let Some(unit_overrides) = profile.services.overrides.get(unit) {
            directives.extend(unit_overrides.clone());
        }

        let mut lines = vec![
            format!("# Managed by secure-profiled (profile: {})", profile.meta.name),
            "[Service]".to_string(),
        ];
        for (key, val) in &directives {
            if is_additive_list_directive(key) {
                lines.push(format!("{}=", key));
            }
            let formatted = match val {
                toml::Value::String(s) => s.clone(),
                toml::Value::Boolean(b) => if *b { "yes" } else { "no" }.to_string(),
                toml::Value::Integer(i) => i.to_string(),
                toml::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
                other => other.to_string(),
            };
            lines.push(format!("{}={}", key, formatted));
        }
        lines.join("\n") + "\n"
    }

    fn resolved_targets(profile: &Profile, paths: &SystemPaths) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        let check_host = !paths.dry_run_mode;
        for raw_target in &profile.services.hardening.targets {
            for unit in resolve_installed_units(raw_target, &paths.etc_root, check_host) {
                let content = Self::render_unit_dropin(profile, &unit);
                map.insert(unit, content);
            }
        }
        map
    }

    fn find_existing_managed_units(etc_root: &Path) -> Vec<String> {
        let mut units = Vec::new();
        let sys_dir = etc_root.join("systemd/system");
        let Ok(entries) = fs::read_dir(&sys_dir) else {
            return units;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) {
                    if let Some(unit_name) = dir_name.strip_suffix(".d") {
                        if path.join(MANAGED_NAME).exists() {
                            units.push(unit_name.to_string());
                        }
                    }
                }
            }
        }
        units.sort();
        units
    }

    async fn daemon_reload(paths: &SystemPaths) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        paths.ops.run_systemctl(&["daemon-reload"]).await
    }

    async fn daemon_reload_and_restart(paths: &SystemPaths, units: &[String]) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        if !paths.dry_run_mode {
            for unit in units {
                paths
                    .ops
                    .run_systemctl(&["reset-failed", "--quiet", unit])
                    .await
                    .ok();
            }
        }
        Self::daemon_reload(paths).await?;
        Self::restart_units(paths, units).await
    }

    async fn restart_units(paths: &SystemPaths, units: &[String]) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        for unit in units {
            paths
                .ops
                .run_systemctl(&["reset-failed", "--quiet", unit])
                .await
                .ok();
            paths
                .ops
                .run_systemctl(&["try-reload-or-restart", unit])
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl SubsystemBackend for SystemdUnitsBackend {
    fn name(&self) -> &'static str {
        "systemd-units"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        let targets = Self::resolved_targets(profile, paths);

        for (unit, target_content) in &targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let current = fs::read_to_string(&etc_dropin).unwrap_or_default();
            if &current != target_content {
                items.push(DiffItem {
                    subsystem: "systemd-units".to_string(),
                    key: unit.clone(),
                    current: if current.is_empty() {
                        "<no drop-in>".to_string()
                    } else {
                        "<existing drop-in>".to_string()
                    },
                    target: format!("hardening ({})", profile.meta.name),
                    shadowed_by: None,
                });
            }
        }

        for prev_unit in Self::find_existing_managed_units(&paths.etc_root) {
            if !targets.contains_key(&prev_unit) {
                items.push(DiffItem {
                    subsystem: "systemd-units".to_string(),
                    key: prev_unit,
                    current: "<existing drop-in>".to_string(),
                    target: "<will be removed>".to_string(),
                    shadowed_by: None,
                });
            }
        }

        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        for (unit, expected) in Self::resolved_targets(profile, paths) {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let actual = fs::read_to_string(&etc_dropin).unwrap_or_default();
            let ok = actual == expected;
            items.push(AuditItem {
                subsystem: "systemd-units".to_string(),
                key: unit,
                status: if ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Drift
                },
                compliant: ok,
                expected: "managed drop-in present".to_string(),
                actual: if ok {
                    "matches".to_string()
                } else {
                    "missing or modified".to_string()
                },
                note: None,
            });
        }
        Ok(items)
    }

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        let previous_units = Self::find_existing_managed_units(&paths.etc_root);
        let new_units: Vec<String> = Self::resolved_targets(profile, paths)
            .keys()
            .cloned()
            .collect();

        let bak_dir = snap_dir.join("units-etc");
        fs::create_dir_all(&bak_dir)?;
        for unit in &previous_units {
            let src = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            if src.exists() {
                fs::copy(&src, bak_dir.join(format!("{}.conf", unit)))?;
            }
        }

        let snap = UnitsSnapshot {
            previous_units,
            new_units,
        };
        fs::write(
            snap_dir.join("units-manifest.json"),
            serde_json::to_string_pretty(&snap)?,
        )?;
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        let targets = Self::resolved_targets(profile, paths);
        let mut affected = Vec::new();
        for (unit, content) in targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            let already_active = fs::read_to_string(&run_dropin)
                .or_else(|_| fs::read_to_string(&etc_dropin))
                .ok()
                .as_deref()
                == Some(content.as_str());
            atomic_write_synced(&run_dropin, &content)?;
            if !already_active {
                affected.push(unit);
            }
        }
        Self::daemon_reload_and_restart(paths, &affected).await?;
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let targets = Self::resolved_targets(profile, paths);
        let mut affected = Vec::new();

        for (unit, content) in &targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            atomic_write_synced(&etc_dropin, content)?;
            relabel_if_selinux(paths, &etc_dropin).await;

            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            if run_dropin.exists() {
                fs::remove_file(&run_dropin).ok();
                if let Some(parent) = run_dropin.parent() {
                    fs::remove_dir(parent).ok();
                }
            }
        }

        let manifest_path = snap_dir.join("units-manifest.json");
        if manifest_path.exists() {
            let snap: UnitsSnapshot = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
            for old_unit in snap.previous_units {
                if !targets.contains_key(&old_unit) {
                    let old_dropin = paths
                        .etc_root
                        .join(format!("systemd/system/{}.d/{}", old_unit, MANAGED_NAME));
                    if old_dropin.exists() {
                        fs::remove_file(&old_dropin).ok();
                        if let Some(parent) = old_dropin.parent() {
                            fs::remove_dir(parent).ok();
                        }
                        affected.push(old_unit);
                    }
                }
            }
        }

        if !targets.is_empty() || !affected.is_empty() {
            Self::daemon_reload(paths).await?;
        }
        if let Err(e) = Self::restart_units(paths, &affected).await {
            warn!("Non-fatal unit reload/restart warning during confirm: {}", e);
        }
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let manifest_path = snap_dir.join("units-manifest.json");
        if !manifest_path.exists() {
            return Ok(BackendOutcome::default());
        }
        let snap: UnitsSnapshot = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
        let mut affected: Vec<String> = Vec::new();

        for unit in &snap.new_units {
            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            if run_dropin.exists() {
                fs::remove_file(&run_dropin)?;
                if let Some(parent) = run_dropin.parent() {
                    fs::remove_dir(parent).ok();
                }
                affected.push(unit.clone());
            }
            if !snap.previous_units.contains(unit) {
                let etc_dropin = paths
                    .etc_root
                    .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
                if etc_dropin.exists() {
                    fs::remove_file(&etc_dropin)?;
                    if let Some(parent) = etc_dropin.parent() {
                        fs::remove_dir(parent).ok();
                    }
                    if !affected.contains(unit) {
                        affected.push(unit.clone());
                    }
                }
            }
        }

        let bak_dir = snap_dir.join("units-etc");
        for unit in &snap.previous_units {
            let bak_file = bak_dir.join(format!("{}.conf", unit));
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            if bak_file.exists() {
                let original = fs::read_to_string(&bak_file)?;
                let current = fs::read_to_string(&etc_dropin).ok();
                if current.as_deref() != Some(original.as_str()) {
                    atomic_write_synced(&etc_dropin, &original)?;
                    relabel_if_selinux(paths, &etc_dropin).await;
                    if !affected.contains(unit) {
                        affected.push(unit.clone());
                    }
                }
            }
        }

        Self::daemon_reload_and_restart(paths, &affected).await?;
        Ok(BackendOutcome::default())
    }
}
