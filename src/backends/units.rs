use super::{
    atomic_write_synced_and_root, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome,
    DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::{resolve_installed_units_checked, unit_file_state, Profile, UnitFileState};
use crate::validation::is_additive_list_directive;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
    #[serde(default)]
    previously_active_units: Vec<String>,
}

struct ResolvedUnitTargets {
    configured: BTreeMap<String, String>,
    missing_required: Vec<String>,
}

impl SystemdUnitsBackend {
    fn render_unit_dropin(profile: &Profile, unit: &str) -> String {
        let mut directives = profile.services.hardening.directives.clone();
        if let Some(unit_overrides) = profile.services.overrides.get(unit) {
            directives.extend(unit_overrides.clone());
        }

        let mut lines = vec![
            format!(
                "# Managed by secure-profiled (profile: {})",
                profile.meta.name
            ),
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
                    .map(|item| {
                        if item.chars().any(char::is_whitespace) {
                            format!("\"{}\"", item.replace('\\', "\\\\").replace('"', "\\\""))
                        } else {
                            item.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" "),
                other => other.to_string(),
            };
            lines.push(format!("{}={}", key, formatted));
        }
        lines.join("\n") + "\n"
    }

    fn resolve_targets(profile: &Profile, paths: &SystemPaths) -> Result<ResolvedUnitTargets> {
        let mut configured = BTreeMap::new();
        let mut missing_set = BTreeSet::new();
        let check_host = !paths.dry_run_mode;

        for raw_target in &profile.services.hardening.targets {
            if raw_target.starts_with('@') {
                for unit in
                    resolve_installed_units_checked(raw_target, &paths.etc_root, check_host)?
                {
                    let content = Self::render_unit_dropin(profile, &unit);
                    configured.insert(unit, content);
                }
            } else if !check_host {
                let content = Self::render_unit_dropin(profile, raw_target);
                configured.insert(raw_target.clone(), content);
            } else {
                match unit_file_state(raw_target, &paths.etc_root)? {
                    UnitFileState::Present => {
                        let content = Self::render_unit_dropin(profile, raw_target);
                        configured.insert(raw_target.clone(), content);
                    }
                    UnitFileState::Missing | UnitFileState::Masked => {
                        missing_set.insert(raw_target.clone());
                    }
                }
            }
        }

        for raw_target in &profile.services.hardening.optional_targets {
            for unit in resolve_installed_units_checked(raw_target, &paths.etc_root, check_host)? {
                configured
                    .entry(unit.clone())
                    .or_insert_with(|| Self::render_unit_dropin(profile, &unit));
            }
        }

        Ok(ResolvedUnitTargets {
            configured,
            missing_required: missing_set.into_iter().collect(),
        })
    }

    fn resolved_targets(
        profile: &Profile,
        paths: &SystemPaths,
    ) -> Result<BTreeMap<String, String>> {
        Ok(Self::resolve_targets(profile, paths)?.configured)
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

    fn dirty_marker_path(paths: &SystemPaths) -> std::path::PathBuf {
        paths.state_dir.join("units-dirty.json")
    }

    fn record_dirty_units(paths: &SystemPaths, units: &[String]) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        let mut set: BTreeSet<String> = fs::read_to_string(Self::dirty_marker_path(paths))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        for u in units {
            set.insert(u.clone());
        }
        let list: Vec<String> = set.into_iter().collect();
        atomic_write_synced_and_root(
            &Self::dirty_marker_path(paths),
            &serde_json::to_string(&list)?,
            paths.dry_run_root_opt(),
        )
    }

    fn load_dirty_units(paths: &SystemPaths) -> Vec<String> {
        fs::read_to_string(Self::dirty_marker_path(paths))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn clear_dirty_units(paths: &SystemPaths) {
        crate::dry_run::remove_file_with_root(
            paths.dry_run_root_opt(),
            Self::dirty_marker_path(paths),
        )
        .ok();
    }

    async fn daemon_reload(paths: &SystemPaths) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        paths.ops.run_systemctl(&["daemon-reload"]).await
    }

    async fn daemon_reload_and_restart(
        paths: &SystemPaths,
        units: &[String],
        revive_units: &BTreeSet<String>,
    ) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        Self::daemon_reload(paths).await?;
        Self::restart_units(paths, units, revive_units).await
    }

    async fn restart_units(
        paths: &SystemPaths,
        units: &[String],
        revive_units: &BTreeSet<String>,
    ) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        let mut errors = Vec::new();
        for unit in units {
            // Unknown state is an error, not permission to mutate the unit. Missing and masked
            // units are skipped before any reset/restart operation.
            let props = match paths
                .ops
                .query_unit_properties(unit, &["LoadState", "ActiveState"])
                .await
            {
                Ok(props) => props,
                Err(error) => {
                    errors.push(format!("Failed querying properties for {unit}: {error:#}"));
                    continue;
                }
            };
            match props.get("LoadState").map(String::as_str) {
                Some("not-found") | Some("masked") => continue,
                Some("loaded") => {}
                Some(other) => {
                    errors.push(format!(
                        "Failed querying properties for {unit}: unexpected LoadState '{other}'"
                    ));
                    continue;
                }
                None => {
                    errors.push(format!(
                        "Failed querying properties for {unit}: missing LoadState"
                    ));
                    continue;
                }
            }
            let Some(active_state) = props
                .get("ActiveState")
                .map(String::as_str)
                .filter(|state| !state.is_empty())
            else {
                errors.push(format!(
                    "Failed querying properties for {unit}: missing ActiveState"
                ));
                continue;
            };
            let is_failed = active_state == "failed";
            if is_failed {
                if let Err(error) = paths
                    .ops
                    .run_systemctl(&["reset-failed", "--quiet", unit])
                    .await
                    .with_context(|| format!("Failed resetting failed state for {unit}"))
                {
                    errors.push(format!("{error:#}"));
                    continue;
                }
            }
            // Fresh `exec()` is required for sandboxing directives; rollback also revives units
            // that were active before the transaction, while `try-restart` preserves inactive ones.
            let verb = if revive_units.contains(unit) {
                "restart"
            } else {
                "try-restart"
            };
            if let Err(error) = paths
                .ops
                .run_systemctl(&[verb, unit])
                .await
                .with_context(|| format!("Failed running systemctl {verb} for unit {unit}"))
            {
                errors.push(format!("{error:#}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("{}", errors.join("; "))
        }
    }
}

#[async_trait]
impl SubsystemBackend for SystemdUnitsBackend {
    fn name(&self) -> &'static str {
        "systemd-units"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        let resolved = Self::resolve_targets(profile, paths)?;
        let targets = &resolved.configured;

        for (unit, target_content) in targets {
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

        for missing in &resolved.missing_required {
            items.push(DiffItem {
                subsystem: "systemd-units".to_string(),
                key: missing.clone(),
                current: "<not installed>".to_string(),
                target: format!(
                    "hardening ({}, MISSING - audit will report unsupported)",
                    profile.meta.name
                ),
                shadowed_by: None,
            });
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
        let resolved = Self::resolve_targets(profile, paths)?;
        let targets = &resolved.configured;
        for (unit, expected) in targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let actual = fs::read_to_string(&etc_dropin).unwrap_or_default();
            let ok = &actual == expected;
            items.push(AuditItem {
                subsystem: "systemd-units".to_string(),
                key: unit.clone(),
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
        for missing in &resolved.missing_required {
            items.push(AuditItem {
                subsystem: "systemd-units".to_string(),
                key: missing.clone(),
                status: AuditStatus::Unsupported,
                compliant: false,
                expected: "unit installed and hardened".to_string(),
                actual: "<not installed>".to_string(),
                note: Some(
                    "Explicit target unit is not installed; move it to optional_targets if it is optional"
                        .to_string(),
                ),
            });
        }
        for existing_unit in Self::find_existing_managed_units(&paths.etc_root) {
            if !targets.contains_key(&existing_unit) {
                items.push(AuditItem {
                    subsystem: "systemd-units".to_string(),
                    key: existing_unit,
                    status: AuditStatus::Drift,
                    compliant: false,
                    expected: "<no managed drop-in>".to_string(),
                    actual: "stale managed drop-in present".to_string(),
                    note: Some("Unit is not targeted by the active profile".to_string()),
                });
            }
        }

        if !paths.dry_run_mode {
            for unit in targets.keys() {
                let mut effective = profile.services.hardening.directives.clone();
                if let Some(ov) = profile.services.overrides.get(unit) {
                    effective.extend(ov.clone());
                }
                let tracked_keys: Vec<&str> = [
                    "ProtectSystem",
                    "NoNewPrivileges",
                    "ProtectHome",
                    "PrivateTmp",
                    "PrivateDevices",
                    "ProtectKernelTunables",
                    "ProtectKernelModules",
                    "ProtectKernelLogs",
                    "ProtectControlGroups",
                    "MemoryDenyWriteExecute",
                    "LockPersonality",
                    "RestrictRealtime",
                ]
                .iter()
                .copied()
                .filter(|k| effective.contains_key(*k))
                .collect();
                if tracked_keys.is_empty() {
                    continue;
                }
                match paths.ops.query_unit_properties(unit, &tracked_keys).await {
                    Ok(live_props) => {
                        for k in tracked_keys {
                            let Some(live_val) = live_props.get(k) else {
                                continue;
                            };
                            if live_val.is_empty() {
                                continue;
                            }
                            let exp_str = match &effective[k] {
                                toml::Value::Boolean(b) => {
                                    if *b { "yes" } else { "no" }.to_string()
                                }
                                toml::Value::String(s) => {
                                    match s.trim().to_ascii_lowercase().as_str() {
                                        "true" | "1" | "on" | "yes" => "yes".to_string(),
                                        "false" | "0" | "off" | "no" => "no".to_string(),
                                        _ => s.clone(),
                                    }
                                }
                                other => other.to_string(),
                            };
                            let live_lower = live_val.trim().to_ascii_lowercase();
                            let live_norm = match live_lower.as_str() {
                                "true" | "1" | "on" | "yes" => "yes",
                                "false" | "0" | "off" | "no" => "no",
                                other => other,
                            };
                            if live_norm != exp_str.to_ascii_lowercase() {
                                items.push(AuditItem {
                                    subsystem: "systemd-units".to_string(),
                                    key: format!("{}:{}", unit, k),
                                    status: AuditStatus::Drift,
                                    compliant: false,
                                    expected: exp_str,
                                    actual: live_val.clone(),
                                    note: Some(
                                        "Effective systemd unit property overridden by a higher-priority drop-in"
                                            .to_string(),
                                    ),
                                });
                            }
                        }
                    }
                    Err(e) => {
                        items.push(AuditItem {
                            subsystem: "systemd-units".to_string(),
                            key: format!("{}:live-properties", unit),
                            status: AuditStatus::Unsupported,
                            compliant: false,
                            expected: "queryable unit properties".to_string(),
                            actual: "<systemctl show failed>".to_string(),
                            note: Some(format!("Failed querying live systemd properties: {}", e)),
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
        let previous_units = Self::find_existing_managed_units(&paths.etc_root);
        let new_units: Vec<String> = Self::resolved_targets(profile, paths)?
            .keys()
            .cloned()
            .collect();
        let mut previously_active_units = Vec::new();
        if !paths.dry_run_mode {
            let candidates: BTreeSet<String> = previous_units
                .iter()
                .chain(new_units.iter())
                .cloned()
                .collect();
            for unit in candidates {
                if paths.ops.is_unit_active(&unit).await {
                    previously_active_units.push(unit);
                }
            }
        }

        let bak_dir = snap_dir.join("units-etc");
        crate::dry_run::create_dir_all_with_root(paths.dry_run_root_opt(), &bak_dir)?;
        for unit in &previous_units {
            let src = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            if src.exists() {
                crate::dry_run::copy_with_root(
                    paths.dry_run_root_opt(),
                    &src,
                    bak_dir.join(format!("{}.conf", unit)),
                )?;
            }
        }

        let snap = UnitsSnapshot {
            previous_units,
            new_units,
            previously_active_units,
        };
        atomic_write_synced_and_root(
            &snap_dir.join("units-manifest.json"),
            &serde_json::to_string_pretty(&snap)?,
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
        let resolved = Self::resolve_targets(profile, paths)?;
        if !resolved.missing_required.is_empty() {
            warn!(
                units = ?resolved.missing_required,
                "Explicit hardening target unit(s) are not installed; audit will report Unsupported"
            );
        }
        let targets = resolved.configured;
        let mut affected = Vec::new();
        for (unit, content) in targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            let already_active = !run_dropin.exists()
                && fs::read_to_string(&etc_dropin).ok().as_deref() == Some(content.as_str());
            Self::record_dirty_units(paths, std::slice::from_ref(&unit))?;
            atomic_write_synced_and_root(&run_dropin, &content, paths.dry_run_root_opt())?;
            if !already_active {
                affected.push(unit);
            }
        }
        Self::daemon_reload_and_restart(paths, &affected, &BTreeSet::new()).await?;
        Self::clear_dirty_units(paths);
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let targets = Self::resolved_targets(profile, paths)?;
        let mut affected = Vec::new();

        for (unit, content) in &targets {
            Self::record_dirty_units(paths, std::slice::from_ref(unit))?;
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            atomic_write_synced_and_root(&etc_dropin, content, paths.dry_run_root_opt())?;
            relabel_if_selinux(paths, &etc_dropin).await;

            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            if run_dropin.exists() {
                crate::dry_run::remove_file_if_exists_with_root(
                    paths.dry_run_root_opt(),
                    &run_dropin,
                )
                .with_context(|| {
                    format!("Failed removing pending drop-in {}", run_dropin.display())
                })?;
                if let Some(parent) = run_dropin.parent() {
                    crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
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
                        Self::record_dirty_units(paths, std::slice::from_ref(&old_unit))?;
                        crate::dry_run::remove_file_with_root(
                            paths.dry_run_root_opt(),
                            &old_dropin,
                        )
                        .with_context(|| {
                            format!("Failed removing stale drop-in {}", old_dropin.display())
                        })?;
                        if let Some(parent) = old_dropin.parent() {
                            crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent)
                                .ok();
                        }
                        affected.push(old_unit);
                    }
                }
            }
        }

        if !targets.is_empty() || !affected.is_empty() {
            Self::daemon_reload(paths).await?;
        }
        Self::restart_units(paths, &affected, &BTreeSet::new()).await?;
        Self::clear_dirty_units(paths);
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let manifest_path = snap_dir.join("units-manifest.json");
        if !manifest_path.exists() {
            return Ok(BackendOutcome::default());
        }
        let snap: UnitsSnapshot = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
        let mut units_to_reload: BTreeSet<String> =
            Self::load_dirty_units(paths).into_iter().collect();

        for unit in &snap.new_units {
            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            if run_dropin.exists() {
                crate::dry_run::remove_file_if_exists_with_root(
                    paths.dry_run_root_opt(),
                    &run_dropin,
                )?;
                if let Some(parent) = run_dropin.parent() {
                    crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
                }
                units_to_reload.insert(unit.clone());
            }
            if !snap.previous_units.contains(unit) {
                let etc_dropin = paths
                    .etc_root
                    .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
                if etc_dropin.exists() {
                    crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &etc_dropin)?;
                    if let Some(parent) = etc_dropin.parent() {
                        crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
                    }
                    units_to_reload.insert(unit.clone());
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
                    atomic_write_synced_and_root(&etc_dropin, &original, paths.dry_run_root_opt())?;
                    relabel_if_selinux(paths, &etc_dropin).await;
                    units_to_reload.insert(unit.clone());
                }
            }
        }

        let affected: Vec<String> = units_to_reload.into_iter().collect();
        if !affected.is_empty() {
            Self::record_dirty_units(paths, &affected)?;
            let revive_units: BTreeSet<String> =
                snap.previously_active_units.iter().cloned().collect();
            Self::daemon_reload_and_restart(paths, &affected, &revive_units).await?;
        }
        Self::clear_dirty_units(paths);
        Ok(BackendOutcome::default())
    }
}
