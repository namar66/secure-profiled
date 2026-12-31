use super::{
    atomic_write_synced_and_root, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome,
    DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::{Profile, SysctlRule};
use crate::validation::is_irreversible_sysctl;
use anyhow::{bail, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

/// `actual` value reported when the running kernel does not expose a sysctl key at all.
pub const SYSCTL_KERNEL_MISSING: &str = "<not supported by kernel>";

pub struct SysctlBackend;

const MANAGED_FILE: &str = "80-secure-profiled-managed.conf";
const PENDING_FILE: &str = "85-secure-profiled-pending.conf";
const MANAGED_REL: &str = "sysctl.d/80-secure-profiled-managed.conf";
const PENDING_REL: &str = "sysctl.d/85-secure-profiled-pending.conf";
const INTERFACE_SNAPSHOT_FILE: &str = "sysctl-interfaces-live.json";
const INTERFACE_PARAMETERS: &[&str] = &["log_martians", "secure_redirects"];

#[derive(Debug, Serialize, Deserialize)]
struct InterfaceLiveValue {
    interface: String,
    parameter: String,
    value: String,
}

struct InterfaceSysctl<'a> {
    key: String,
    interface: String,
    parameter: &'static str,
    rule: &'a SysctlRule,
}

/// The setting a `sysctl.d` file applied after our managed drop-in would impose on reboot.
struct Shadow {
    file: String,
    value: String,
}

impl SysctlBackend {
    fn interface_sysctls<'a>(
        profile: &'a Profile,
        paths: &SystemPaths,
    ) -> Result<Vec<InterfaceSysctl<'a>>> {
        if paths.dry_run_mode
            || !INTERFACE_PARAMETERS.iter().any(|parameter| {
                profile
                    .kernel
                    .sysctl
                    .contains_key(&format!("net.ipv4.conf.all.{parameter}"))
            })
        {
            return Ok(Vec::new());
        }

        let mut interfaces = paths.ops.network_interfaces()?;
        interfaces.retain(|interface| interface != "lo");
        interfaces.sort();
        interfaces.dedup();

        let mut entries = Vec::new();
        for &parameter in INTERFACE_PARAMETERS {
            let Some(rule) = profile
                .kernel
                .sysctl
                .get(&format!("net.ipv4.conf.all.{parameter}"))
            else {
                continue;
            };
            for interface in &interfaces {
                entries.push(InterfaceSysctl {
                    key: format!("net.ipv4.conf.{interface}.{parameter}"),
                    interface: interface.clone(),
                    parameter,
                    rule,
                });
            }
        }
        Ok(entries)
    }

    fn write_live_interface_key(
        paths: &SystemPaths,
        interface: &str,
        parameter: &str,
        value: &str,
    ) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        paths
            .ops
            .write_ipv4_interface_sysctl(interface, parameter, value)
    }

    /// Renders only kernel-supported keys and preserves already-compliant host values for
    /// directional (`min` / `max`) and `OneOf` rules so reboot persistence never downgrades
    /// stronger distro defaults or fails on disabled subsystems (such as `ipv6.disable=1`).
    /// For `OneOf`, an irreversible transition from the default target to the live value is
    /// not preserved, avoiding accidental boot-time persistence of a temporary kernel lock.
    fn render_effective(profile: &Profile, paths: &SystemPaths) -> String {
        let mut lines = vec![
            format!(
                "# Managed by secure-profiled (profile: {})",
                profile.meta.name
            ),
            "# Do not edit manually; changes will be overwritten.".to_string(),
            String::new(),
        ];
        for (key, rule) in &profile.kernel.sysctl {
            if paths.dry_run_mode {
                lines.push(format!("{} = {}", key, rule.target_string()));
                continue;
            }
            let Some(live) = paths.ops.read_proc_sys(key) else {
                continue;
            };
            let target = rule.target_string();
            let effective_val = match rule {
                SysctlRule::Min { .. } | SysctlRule::Max { .. }
                    if rule.is_compliant_for_key(key, &live) =>
                {
                    live
                }
                SysctlRule::OneOf { .. }
                    if rule.is_compliant_for_key(key, &live)
                        && !is_irreversible_sysctl(key, &target, &live) =>
                {
                    live
                }
                _ => target,
            };
            lines.push(format!("{} = {}", key, effective_val));
        }
        lines.join("\n") + "\n"
    }

    /// Parses `key = value` lines of a managed drop-in; comments and blank lines are skipped and
    /// whitespace inside values is collapsed so formatting changes never matter.
    fn parse_managed_conf(raw: &str) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let value = v.split_whitespace().collect::<Vec<_>>().join(" ");
                map.insert(k.trim().to_string(), value);
            }
        }
        map
    }

    /// Semantic comparison of the persisted drop-in against the profile. The file must carry a
    /// value that satisfies each rule (min/max rules may legitimately persist the live value that
    /// was current at apply time) and must not contain keys the profile does not manage.
    fn managed_file_problems(profile: &Profile, paths: &SystemPaths, raw: &str) -> Vec<String> {
        let persisted = Self::parse_managed_conf(raw);
        let mut problems = Vec::new();
        for (key, rule) in &profile.kernel.sysctl {
            match persisted.get(key) {
                None => {
                    if paths.dry_run_mode || paths.ops.read_proc_sys(key).is_some() {
                        problems.push(format!("{} is missing", key));
                    }
                }
                Some(v) if !rule.is_compliant_for_key(key, v) => {
                    problems.push(format!("{} = {} does not satisfy the profile", key, v))
                }
                Some(_) => {}
            }
        }
        for key in persisted.keys() {
            if !profile.kernel.sysctl.contains_key(key) {
                problems.push(format!("unexpected key {}", key));
            }
        }
        problems
    }

    fn write_live_key(paths: &SystemPaths, key: &str, value: &str) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        paths.ops.write_proc_sys(key, value)
    }

    /// Finds the file that decides `key` after our managed drop-in on the next boot.
    ///
    /// Mirrors `systemd-sysctl`: the first directory (`/etc`, `/run`, vendor dirs) providing a
    /// given file name wins and a masked entry (symlink to `/dev/null` or empty file) hides lower
    /// priority files of that name; files are applied in file-name order and the last writer wins.
    fn find_shadowing(paths: &SystemPaths, key: &str) -> Option<Shadow> {
        let mut dirs = vec![
            paths.etc_root.join("sysctl.d"),
            paths.run_root.join("sysctl.d"),
        ];
        dirs.extend(paths.ops.vendor_sysctl_dirs());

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

        let mut winner = None;
        for (name, path) in effective {
            let Some(path) = path else {
                continue;
            };
            if name.as_str() <= MANAGED_FILE || name == PENDING_FILE {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                let trimmed = trimmed.trim_start_matches('-');
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim().replace('/', ".") == key {
                        winner = Some(Shadow {
                            file: path.display().to_string(),
                            value: v.split_whitespace().collect::<Vec<_>>().join(" "),
                        });
                    }
                }
            }
        }
        winner
    }

    /// A later-applied file only matters when the value it imposes breaks the rule.
    fn conflicting_shadow(paths: &SystemPaths, key: &str, rule: &SysctlRule) -> Option<Shadow> {
        Self::find_shadowing(paths, key).filter(|s| !rule.is_compliant_for_key(key, &s.value))
    }
}

#[async_trait]
impl SubsystemBackend for SysctlBackend {
    fn name(&self) -> &'static str {
        "sysctl"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        for (key, rule) in &profile.kernel.sysctl {
            let current = paths
                .ops
                .read_proc_sys(key)
                .unwrap_or_else(|| "<unsupported>".to_string());
            let shadowed = Self::conflicting_shadow(paths, key, rule)
                .map(|s| format!("{} (sets {})", s.file, s.value));
            let satisfied = current != "<unsupported>" && rule.is_compliant_for_key(key, &current);

            if !satisfied || shadowed.is_some() {
                items.push(DiffItem {
                    subsystem: "sysctl".to_string(),
                    key: key.clone(),
                    current,
                    target: rule.display_expected(),
                    shadowed_by: shadowed,
                });
            }
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        if !profile.kernel.sysctl.is_empty() {
            let etc_file = paths.etc_root.join(MANAGED_REL);
            let actual_conf = fs::read_to_string(&etc_file).unwrap_or_default();
            let problems = Self::managed_file_problems(profile, paths, &actual_conf);
            let file_ok = problems.is_empty();
            items.push(AuditItem {
                subsystem: "sysctl".to_string(),
                key: MANAGED_REL.to_string(),
                status: if file_ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Drift
                },
                compliant: file_ok,
                expected: format!("managed sysctl drop-in for '{}'", profile.meta.name),
                actual: if file_ok {
                    "matches".to_string()
                } else {
                    "missing or modified".to_string()
                },
                note: if file_ok {
                    None
                } else {
                    Some(format!(
                        "Persistent sysctl.d managed drop-in is missing or altered (changes may be lost on reboot): {}",
                        problems
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("; ")
                    ))
                },
            });
        }
        for (key, rule) in &profile.kernel.sysctl {
            let expected = rule.display_expected();
            let shadowed = Self::conflicting_shadow(paths, key, rule);
            match paths.ops.read_proc_sys(key) {
                Some(actual) => {
                    let val_ok = rule.is_compliant_for_key(key, &actual);
                    let compliant = val_ok && shadowed.is_none();
                    let status = if compliant {
                        AuditStatus::Pass
                    } else {
                        AuditStatus::Drift
                    };
                    let note = if let Some(s) = shadowed {
                        Some(format!(
                            "Shadowed by {} (sets {}; will override on reboot)",
                            s.file, s.value
                        ))
                    } else if val_ok && actual != rule.target_string() {
                        Some(format!(
                            "Host value ({}) satisfies rule ({})",
                            actual, expected
                        ))
                    } else {
                        None
                    };
                    items.push(AuditItem {
                        subsystem: "sysctl".to_string(),
                        key: key.clone(),
                        status,
                        compliant,
                        expected,
                        actual,
                        note,
                    });
                }
                None => {
                    items.push(AuditItem {
                        subsystem: "sysctl".to_string(),
                        key: key.clone(),
                        status: AuditStatus::Unsupported,
                        compliant: false,
                        expected,
                        actual: SYSCTL_KERNEL_MISSING.to_string(),
                        note: Some("Kernel does not expose this sysctl parameter".to_string()),
                    });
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
        let mut live_values = HashMap::new();
        for key in profile.kernel.sysctl.keys() {
            if let Some(val) = paths.ops.read_proc_sys(key) {
                live_values.insert(key.clone(), val);
            }
        }
        crate::dry_run::write_with_root(
            paths.dry_run_root_opt(),
            snap_dir.join("sysctl-live.json"),
            serde_json::to_string_pretty(&live_values)?,
        )?;

        let mut interface_values = Vec::new();
        for entry in Self::interface_sysctls(profile, paths)? {
            if let Some(value) = paths
                .ops
                .read_ipv4_interface_sysctl(&entry.interface, entry.parameter)
            {
                interface_values.push(InterfaceLiveValue {
                    interface: entry.interface,
                    parameter: entry.parameter.to_string(),
                    value,
                });
            }
        }
        if !interface_values.is_empty() {
            crate::dry_run::write_with_root(
                paths.dry_run_root_opt(),
                snap_dir.join(INTERFACE_SNAPSHOT_FILE),
                serde_json::to_string_pretty(&interface_values)?,
            )?;
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        if etc_file.exists() {
            crate::dry_run::copy_with_root(
                paths.dry_run_root_opt(),
                &etc_file,
                snap_dir.join("sysctl-etc.conf"),
            )?;
        }
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        let mut outcome = BackendOutcome::default();
        let run_pending = paths.run_root.join(PENDING_REL);
        atomic_write_synced_and_root(
            &run_pending,
            &Self::render_effective(profile, paths),
            paths.dry_run_root_opt(),
        )?;

        let mut deferred_irreversible: Vec<(String, String, String)> = Vec::new();

        for (key, rule) in &profile.kernel.sysctl {
            let target = rule.target_string();
            if paths.dry_run_mode {
                Self::write_live_key(paths, key, &target)?;
                continue;
            }
            let Some(live) = paths.ops.read_proc_sys(key) else {
                warn!("Sysctl key '{}' is unsupported on this kernel", key);
                continue;
            };
            if rule.is_compliant_for_key(key, &live) {
                continue;
            }
            // Kernel already holds a one-way lock (e.g. live='1', target='0'): cannot lower at
            // runtime without rebooting, so record pending_reboot instead of failing apply.
            if is_irreversible_sysctl(key, &target, &live) {
                let msg = format!(
                    "{}: cannot lower {} -> {} at runtime (will apply on reboot)",
                    key, live, target
                );
                warn!("{}", msg);
                outcome.pending_reboot_reasons.push(msg);
                continue;
            }
            if is_irreversible_sysctl(key, &live, &target) {
                deferred_irreversible.push((key.clone(), live, target));
                continue;
            }
            Self::write_live_key(paths, key, &target)?;
        }

        for entry in Self::interface_sysctls(profile, paths)? {
            let Some(live) = paths
                .ops
                .read_ipv4_interface_sysctl(&entry.interface, entry.parameter)
            else {
                warn!("Sysctl key '{}' is unsupported on this kernel", entry.key);
                continue;
            };
            if entry.rule.is_compliant_for_key(&entry.key, &live) {
                continue;
            }
            Self::write_live_interface_key(
                paths,
                &entry.interface,
                entry.parameter,
                &entry.rule.target_string(),
            )?;
        }

        for (key, live, target) in deferred_irreversible {
            outcome.pending_reboot_reasons.push(format!(
                "{}: transition {} -> {} is one-way until reboot",
                key, live, target
            ));
            Self::write_live_key(paths, &key, &target)?;
        }

        Ok(outcome)
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let etc_file = paths.etc_root.join(MANAGED_REL);
        atomic_write_synced_and_root(
            &etc_file,
            &Self::render_effective(profile, paths),
            paths.dry_run_root_opt(),
        )?;
        relabel_if_selinux(paths, &etc_file).await;

        let run_pending = paths.run_root.join(PENDING_REL);
        if run_pending.exists() {
            crate::dry_run::remove_file_if_exists_with_root(paths.dry_run_root_opt(), run_pending)?;
        }
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let mut outcome = BackendOutcome::default();
        let run_pending = paths.run_root.join(PENDING_REL);
        if run_pending.exists() {
            crate::dry_run::remove_file_if_exists_with_root(paths.dry_run_root_opt(), run_pending)?;
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        let etc_bak = snap_dir.join("sysctl-etc.conf");
        if etc_bak.exists() {
            let orig = fs::read_to_string(&etc_bak)?;
            if fs::read_to_string(&etc_file).ok().as_deref() != Some(orig.as_str()) {
                atomic_write_synced_and_root(&etc_file, &orig, paths.dry_run_root_opt())?;
                relabel_if_selinux(paths, &etc_file).await;
            }
        } else if etc_file.exists() {
            crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &etc_file)?;
        }

        let live_bak = snap_dir.join("sysctl-live.json");
        if live_bak.exists() {
            let content = fs::read_to_string(&live_bak)?;
            let map: HashMap<String, String> = serde_json::from_str(&content)?;
            for (k, v) in map {
                if let Some(current) = paths.ops.read_proc_sys(&k) {
                    if current == v {
                        continue;
                    }
                    if is_irreversible_sysctl(&k, &v, &current) {
                        let msg = format!(
                            "{}: cannot revert {} -> {} at runtime (reboot required)",
                            k, current, v
                        );
                        warn!("{}", msg);
                        outcome.pending_reboot_reasons.push(msg);
                        continue;
                    }
                }
                debug!("Restoring live sysctl {} = {}", k, v);
                Self::write_live_key(paths, &k, &v)?;
            }
        }

        let interface_bak = snap_dir.join(INTERFACE_SNAPSHOT_FILE);
        if interface_bak.exists() {
            let content = fs::read_to_string(&interface_bak)?;
            let values: Vec<InterfaceLiveValue> = serde_json::from_str(&content)?;
            for item in values {
                if !INTERFACE_PARAMETERS.contains(&item.parameter.as_str()) {
                    bail!(
                        "Unsupported per-interface sysctl parameter '{}' in snapshot",
                        item.parameter
                    );
                }
                if let Some(current) = paths
                    .ops
                    .read_ipv4_interface_sysctl(&item.interface, &item.parameter)
                {
                    if current == item.value {
                        continue;
                    }
                }
                debug!(
                    "Restoring live sysctl net.ipv4.conf.{}.{} = {}",
                    item.interface, item.parameter, item.value
                );
                Self::write_live_interface_key(
                    paths,
                    &item.interface,
                    &item.parameter,
                    &item.value,
                )?;
            }
        }
        Ok(outcome)
    }
}
