use super::{
    atomic_write_synced_and_root, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome,
    DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::{Profile, SysctlRule};
use crate::sys_ops::parse_ipv4_conf_key;
use crate::validation::is_irreversible_sysctl;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
const INTERFACE_SNAPSHOT_VERSION: u32 = 1;
const INTERFACE_PARAMETERS: &[&str] = &["log_martians", "secure_redirects"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum InterfaceTargetOrigin {
    Explicit,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfaceTarget {
    key: String,
    interface: String,
    parameter: String,
    origin: InterfaceTargetOrigin,
    rule: SysctlRule,
    baseline: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfaceSnapshot {
    version: u32,
    targets: Vec<InterfaceTarget>,
}

/// The setting a `sysctl.d` file applied after our managed drop-in would impose on reboot.
struct Shadow {
    file: String,
    value: String,
}

impl SysctlBackend {
    fn empty_interface_snapshot() -> InterfaceSnapshot {
        InterfaceSnapshot {
            version: INTERFACE_SNAPSHOT_VERSION,
            targets: Vec::new(),
        }
    }

    fn explicit_interface_parts(key: &str) -> Result<Option<(&str, &str)>> {
        let Some((interface, parameter)) = parse_ipv4_conf_key(key)? else {
            return Ok(None);
        };
        if matches!(interface, "all" | "default") {
            return Ok(None);
        }
        Ok(Some((interface, parameter)))
    }

    fn has_potential_interface_writes(profile: &Profile) -> Result<bool> {
        for key in profile.kernel.sysctl.keys() {
            if Self::explicit_interface_parts(key)?.is_some() {
                return Ok(true);
            }
        }
        Ok(INTERFACE_PARAMETERS.iter().any(|parameter| {
            profile
                .kernel
                .sysctl
                .contains_key(&format!("net.ipv4.conf.all.{parameter}"))
        }))
    }

    fn read_profile_key(paths: &SystemPaths, key: &str) -> Result<Option<String>> {
        // Use the fallible structured reader for every IPv4 conf scope, including
        // all/default; only non-IPv4 keys retain the legacy generic reader.
        if let Some((interface, parameter)) = parse_ipv4_conf_key(key)? {
            paths
                .ops
                .read_ipv4_interface_sysctl(interface, parameter)
                .with_context(|| format!("Failed reading per-interface sysctl '{}'", key))
        } else {
            Ok(paths.ops.read_proc_sys(key))
        }
    }

    /// Builds the complete per-interface transaction plan. Explicit keys have
    /// priority over `all` expansion and are never duplicated in the plan.
    fn build_interface_snapshot(
        profile: &Profile,
        paths: &SystemPaths,
    ) -> Result<InterfaceSnapshot> {
        let mut targets = Vec::new();
        let mut explicit_keys = BTreeSet::new();

        for (key, rule) in &profile.kernel.sysctl {
            if let Some((interface, parameter)) = Self::explicit_interface_parts(key)? {
                explicit_keys.insert(key.clone());
                let baseline = paths
                    .ops
                    .read_ipv4_interface_sysctl(interface, parameter)
                    .with_context(|| format!("Failed capturing baseline for '{}'", key))?;
                targets.push(InterfaceTarget {
                    key: key.clone(),
                    interface: interface.to_string(),
                    parameter: parameter.to_string(),
                    origin: InterfaceTargetOrigin::Explicit,
                    rule: rule.clone(),
                    baseline,
                });
            }
        }

        if !paths.dry_run_mode
            && INTERFACE_PARAMETERS.iter().any(|parameter| {
                profile
                    .kernel
                    .sysctl
                    .contains_key(&format!("net.ipv4.conf.all.{parameter}"))
            })
        {
            let mut interfaces = paths
                .ops
                .network_interfaces()
                .context("Failed enumerating interfaces for sysctl snapshot")?;
            interfaces.retain(|interface| interface != "lo");
            interfaces.sort();
            interfaces.dedup();

            for &parameter in INTERFACE_PARAMETERS {
                let Some(rule) = profile
                    .kernel
                    .sysctl
                    .get(&format!("net.ipv4.conf.all.{parameter}"))
                else {
                    continue;
                };
                for interface in &interfaces {
                    let key = format!("net.ipv4.conf.{interface}.{parameter}");
                    if explicit_keys.contains(&key) {
                        continue;
                    }
                    let baseline = paths
                        .ops
                        .read_ipv4_interface_sysctl(interface, parameter)
                        .with_context(|| format!("Failed capturing baseline for '{}'", key))?;
                    targets.push(InterfaceTarget {
                        key,
                        interface: interface.clone(),
                        parameter: parameter.to_string(),
                        origin: InterfaceTargetOrigin::All,
                        rule: rule.clone(),
                        baseline,
                    });
                }
            }
        }

        targets.sort_by(|left, right| left.key.cmp(&right.key));
        Ok(InterfaceSnapshot {
            version: INTERFACE_SNAPSHOT_VERSION,
            targets,
        })
    }

    fn validate_interface_target(target: &InterfaceTarget) -> Result<()> {
        let Some((interface, parameter)) = parse_ipv4_conf_key(&target.key)? else {
            bail!("Invalid per-interface snapshot key '{}'", target.key);
        };
        if matches!(interface, "all" | "default")
            || interface != target.interface
            || parameter != target.parameter
        {
            bail!(
                "Per-interface snapshot key '{}' does not match {}.{}",
                target.key,
                target.interface,
                target.parameter
            );
        }
        Ok(())
    }

    fn validate_interface_target_fields(value: &serde_json::Value) -> Result<()> {
        let Some(object) = value.as_object() else {
            bail!("Per-interface snapshot target must be an object");
        };
        for field in [
            "key",
            "interface",
            "parameter",
            "origin",
            "rule",
            "baseline",
        ] {
            if !object.contains_key(field) {
                bail!(
                    "Per-interface snapshot target is missing required field '{}'",
                    field
                );
            }
        }
        Ok(())
    }

    fn parse_interface_snapshot_value(
        value: serde_json::Value,
        allow_legacy_empty: bool,
    ) -> Result<InterfaceSnapshot> {
        match value {
            serde_json::Value::Array(entries) => {
                if allow_legacy_empty && entries.is_empty() {
                    return Ok(Self::empty_interface_snapshot());
                }
                bail!(
                    "Legacy per-interface snapshot arrays are incomplete; manual recovery required"
                );
            }
            value => {
                let Some(object) = value.as_object() else {
                    bail!("Versioned per-interface snapshot must be an object");
                };
                let Some(targets) = object.get("targets").and_then(|value| value.as_array()) else {
                    bail!("Versioned per-interface snapshot requires a targets array");
                };
                for target in targets {
                    Self::validate_interface_target_fields(target)?;
                }
                let snapshot: InterfaceSnapshot = serde_json::from_value(value)
                    .context("Invalid versioned per-interface snapshot")?;
                if snapshot.version != INTERFACE_SNAPSHOT_VERSION {
                    bail!(
                        "Unsupported per-interface snapshot version {}; manual recovery required",
                        snapshot.version
                    );
                }
                let mut keys = BTreeSet::new();
                for target in &snapshot.targets {
                    Self::validate_interface_target(target)?;
                    if !keys.insert(target.key.clone()) {
                        bail!("Duplicate per-interface snapshot target '{}'", target.key);
                    }
                }
                Ok(snapshot)
            }
        }
    }

    fn validate_snapshot_against_profile(
        profile: &Profile,
        snapshot: &InterfaceSnapshot,
    ) -> Result<()> {
        for target in &snapshot.targets {
            let expected_rule = match target.origin {
                InterfaceTargetOrigin::Explicit => profile.kernel.sysctl.get(&target.key),
                InterfaceTargetOrigin::All => {
                    let expected_key =
                        format!("net.ipv4.conf.{}.{}", target.interface, target.parameter);
                    if target.key != expected_key
                        || target.interface == "lo"
                        || !INTERFACE_PARAMETERS.contains(&target.parameter.as_str())
                    {
                        bail!("Invalid all-derived snapshot target '{}'", target.key);
                    }
                    if profile.kernel.sysctl.contains_key(&target.key) {
                        bail!(
                            "All-derived snapshot target '{}' duplicates an explicit profile rule",
                            target.key
                        );
                    }
                    profile
                        .kernel
                        .sysctl
                        .get(&format!("net.ipv4.conf.all.{}", target.parameter))
                }
            };
            let Some(expected_rule) = expected_rule else {
                bail!(
                    "Snapshot target '{}' is not present in the frozen profile",
                    target.key
                );
            };
            if expected_rule != &target.rule {
                bail!("Snapshot rule mismatch for target '{}'", target.key);
            }
        }
        // A truncated versioned document must not silently disable an explicit rule. Generated
        // `all` targets need no re-enumeration here: their frozen inventory is allowed to be
        // empty, while every explicit profile key must have exactly one planned owner.
        for key in profile.kernel.sysctl.keys() {
            if Self::explicit_interface_parts(key)?.is_some()
                && !snapshot.targets.iter().any(|target| {
                    target.origin == InterfaceTargetOrigin::Explicit
                        && target.key.as_str() == key.as_str()
                })
            {
                bail!(
                    "Explicit per-interface target '{}' is missing from snapshot",
                    key
                );
            }
        }
        Ok(())
    }

    fn load_interface_snapshot_for_apply(
        profile: &Profile,
        snap_dir: &Path,
    ) -> Result<InterfaceSnapshot> {
        let potential_writes = Self::has_potential_interface_writes(profile)?;
        let path = snap_dir.join(INTERFACE_SNAPSHOT_FILE);
        let value: serde_json::Value = match fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content).with_context(|| {
                format!("Failed parsing per-interface snapshot '{}'", path.display())
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !potential_writes => {
                return Ok(Self::empty_interface_snapshot());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                bail!(
                    "Required per-interface snapshot '{}' is missing; manual recovery required",
                    path.display()
                );
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed reading per-interface snapshot '{}'", path.display())
                });
            }
        };
        let snapshot = Self::parse_interface_snapshot_value(value, !potential_writes)
            .with_context(|| {
                format!(
                    "Invalid per-interface snapshot '{}'; manual recovery required",
                    path.display()
                )
            })?;
        Self::validate_snapshot_against_profile(profile, &snapshot)?;
        Ok(snapshot)
    }

    fn read_frozen_profile(snap_dir: &Path) -> Result<Profile> {
        let path = snap_dir.join("resolved-profile.toml");
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed reading frozen profile '{}'", path.display()))?;
        toml::from_str(&content)
            .with_context(|| format!("Invalid frozen profile '{}'", path.display()))
    }

    fn load_interface_snapshot_for_rollback(
        snap_dir: &Path,
        profile: &Profile,
    ) -> Result<InterfaceSnapshot> {
        let potential_writes = Self::has_potential_interface_writes(profile)?;
        let path = snap_dir.join(INTERFACE_SNAPSHOT_FILE);
        let value: serde_json::Value = match fs::read_to_string(&path) {
            Ok(content) => serde_json::from_str(&content).with_context(|| {
                format!("Failed parsing per-interface snapshot '{}'", path.display())
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if potential_writes {
                    bail!(
                        "Required per-interface snapshot '{}' is missing; manual recovery required",
                        path.display()
                    );
                }
                return Ok(Self::empty_interface_snapshot());
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed reading per-interface snapshot '{}'", path.display())
                });
            }
        };
        let snapshot = Self::parse_interface_snapshot_value(value, !potential_writes)
            .with_context(|| {
                format!(
                    "Invalid per-interface snapshot '{}'; manual recovery required",
                    path.display()
                )
            })?;
        Self::validate_snapshot_against_profile(profile, &snapshot)?;
        Ok(snapshot)
    }

    fn is_not_found_error(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        })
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
        match paths
            .ops
            .write_ipv4_interface_sysctl(interface, parameter, value)
        {
            Ok(()) => Ok(()),
            Err(error) if Self::is_not_found_error(&error) => {
                let interfaces = paths.ops.network_interfaces().with_context(|| {
                    format!(
                        "Failed checking whether interface '{}' disappeared during sysctl write",
                        interface
                    )
                })?;
                if interfaces.iter().any(|current| current == interface) {
                    Err(error).with_context(|| {
                        format!(
                            "Failed writing per-interface sysctl net.ipv4.conf.{}.{}",
                            interface, parameter
                        )
                    })
                } else {
                    debug!(
                        "Skipping per-interface sysctl net.ipv4.conf.{}.{}: interface disappeared",
                        interface, parameter
                    );
                    Ok(())
                }
            }
            Err(error) => Err(error).with_context(|| {
                format!(
                    "Failed writing per-interface sysctl net.ipv4.conf.{}.{}",
                    interface, parameter
                )
            }),
        }
    }

    /// Renders only kernel-supported keys and preserves already-compliant host values for
    /// directional (`min` / `max`) and `OneOf` rules so reboot persistence never downgrades
    /// stronger distro defaults or fails on disabled subsystems (such as `ipv6.disable=1`).
    /// For `OneOf`, an irreversible transition from the default target to the live value is
    /// not preserved, avoiding accidental boot-time persistence of a temporary kernel lock.
    fn render_effective(profile: &Profile, paths: &SystemPaths) -> Result<String> {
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
            let Some(live) = Self::read_profile_key(paths, key)? else {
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
        Ok(lines.join("\n") + "\n")
    }

    /// Render persistence from the same frozen plan as runtime apply. A target whose baseline
    /// was unavailable is omitted rather than being written later when its key happens to appear.
    fn render_effective_for_snapshot(
        profile: &Profile,
        paths: &SystemPaths,
        snapshot: Option<&InterfaceSnapshot>,
    ) -> Result<String> {
        let mut filtered = profile.clone();
        if let Some(snapshot) = snapshot {
            let without_baseline: BTreeSet<String> = snapshot
                .targets
                .iter()
                .filter(|target| target.baseline.is_none())
                .map(|target| target.key.clone())
                .collect();
            filtered
                .kernel
                .sysctl
                .retain(|key, _| !without_baseline.contains(key));
        }
        Self::render_effective(&filtered, paths)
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
                    if paths.dry_run_mode {
                        problems.push(format!("{} is missing", key));
                        continue;
                    }
                    match Self::read_profile_key(paths, key) {
                        Ok(Some(_)) => problems.push(format!("{} is missing", key)),
                        Ok(None) => {}
                        Err(error) => problems.push(format!(
                            "{} could not be read while checking the managed drop-in: {error:#}",
                            key
                        )),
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

    async fn apply_runtime_inner(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: Option<&Path>,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        // The snapshot's resolved profile, not a possibly mismatched caller object, is
        // authoritative for both classification and validation.
        let frozen_profile = match snap_dir {
            Some(snap_dir) => Some(Self::read_frozen_profile(snap_dir)?),
            None => None,
        };
        let profile = frozen_profile.as_ref().unwrap_or(profile);
        // Validate the complete frozen plan before the first mutable operation.
        let interface_snapshot = match snap_dir {
            Some(snap_dir) => Some(Self::load_interface_snapshot_for_apply(profile, snap_dir)?),
            None if Self::has_potential_interface_writes(profile)? => {
                bail!("Per-interface sysctl apply requires a transaction snapshot");
            }
            None => None,
        };

        let mut outcome = BackendOutcome::default();
        let run_pending = paths.run_root.join(PENDING_REL);
        atomic_write_synced_and_root(
            &run_pending,
            &Self::render_effective_for_snapshot(profile, paths, interface_snapshot.as_ref())?,
            paths.dry_run_root_opt(),
        )?;

        let mut deferred_irreversible: Vec<(String, String, String)> = Vec::new();
        let mut deferred_interface_irreversible: Vec<(InterfaceTarget, String, String)> =
            Vec::new();

        for (key, rule) in &profile.kernel.sysctl {
            if Self::explicit_interface_parts(key)?.is_some() {
                continue;
            }
            let target = rule.target_string();
            if paths.dry_run_mode {
                Self::write_live_key(paths, key, &target)?;
                continue;
            }
            let Some(live) = Self::read_profile_key(paths, key)? else {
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

        if let Some(snapshot) = interface_snapshot {
            for target in snapshot.targets {
                if paths.dry_run_mode {
                    continue;
                }
                if target.baseline.is_none() {
                    debug!(
                        "Skipping per-interface sysctl '{}': no baseline was captured",
                        target.key
                    );
                    continue;
                }
                let target_value = target.rule.target_string();
                let live = match paths
                    .ops
                    .read_ipv4_interface_sysctl(&target.interface, &target.parameter)
                {
                    Ok(Some(live)) => live,
                    Ok(None) => {
                        debug!(
                            "Skipping per-interface sysctl '{}': key or interface disappeared",
                            target.key
                        );
                        continue;
                    }
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!(
                                "Failed reading per-interface sysctl '{}' during apply",
                                target.key
                            )
                        });
                    }
                };
                if target.rule.is_compliant_for_key(&target.key, &live) {
                    continue;
                }

                if target.origin == InterfaceTargetOrigin::Explicit {
                    if is_irreversible_sysctl(&target.key, &target_value, &live) {
                        let msg = format!(
                            "{}: cannot lower {} -> {} at runtime (will apply on reboot)",
                            target.key, live, target_value
                        );
                        warn!("{}", msg);
                        outcome.pending_reboot_reasons.push(msg);
                        continue;
                    }
                    if is_irreversible_sysctl(&target.key, &live, &target_value) {
                        deferred_interface_irreversible.push((target, live, target_value));
                        continue;
                    }
                }

                Self::write_live_interface_key(
                    paths,
                    &target.interface,
                    &target.parameter,
                    &target_value,
                )?;
            }
        }

        for (key, live, target) in deferred_irreversible {
            outcome.pending_reboot_reasons.push(format!(
                "{}: transition {} -> {} is one-way until reboot",
                key, live, target
            ));
            Self::write_live_key(paths, &key, &target)?;
        }
        for (target, live, target_value) in deferred_interface_irreversible {
            outcome.pending_reboot_reasons.push(format!(
                "{}: transition {} -> {} is one-way until reboot",
                target.key, live, target_value
            ));
            Self::write_live_interface_key(
                paths,
                &target.interface,
                &target.parameter,
                &target_value,
            )?;
        }

        Ok(outcome)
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
            let current =
                Self::read_profile_key(paths, key)?.unwrap_or_else(|| "<unsupported>".to_string());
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
            match Self::read_profile_key(paths, key)? {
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
        _profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        // resolved-profile.toml is written before backend capture. Use it here as well as in
        // apply/rollback so a mismatched caller object cannot create an untracked baseline.
        let frozen_profile = Self::read_frozen_profile(snap_dir)?;
        let profile = &frozen_profile;
        let interface_snapshot = Self::build_interface_snapshot(profile, paths)?;
        let mut live_values = HashMap::new();
        for key in profile.kernel.sysctl.keys() {
            if Self::explicit_interface_parts(key)?.is_some() {
                continue;
            }
            if let Some(val) = Self::read_profile_key(paths, key)? {
                live_values.insert(key.clone(), val);
            }
        }
        crate::dry_run::write_with_root(
            paths.dry_run_root_opt(),
            snap_dir.join("sysctl-live.json"),
            serde_json::to_string_pretty(&live_values)?,
        )?;
        crate::dry_run::write_with_root(
            paths.dry_run_root_opt(),
            snap_dir.join(INTERFACE_SNAPSHOT_FILE),
            serde_json::to_string_pretty(&interface_snapshot)?,
        )?;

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
        timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        self.apply_runtime_inner(profile, paths, None, timeout_secs)
            .await
    }

    async fn apply_runtime_with_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
        timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        self.apply_runtime_inner(profile, paths, Some(snap_dir), timeout_secs)
            .await
    }

    async fn persist_confirmed(
        &self,
        _profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let frozen_profile = Self::read_frozen_profile(snap_dir)?;
        let profile = &frozen_profile;
        let interface_snapshot = Self::load_interface_snapshot_for_apply(profile, snap_dir)?;
        let etc_file = paths.etc_root.join(MANAGED_REL);
        atomic_write_synced_and_root(
            &etc_file,
            &Self::render_effective_for_snapshot(profile, paths, Some(&interface_snapshot))?,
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
        // Preflight every required snapshot and validate it against the frozen profile before
        // the first mutation. In particular, a truncated versioned plan must never look like a
        // successful no-op rollback.
        let frozen_profile = Self::read_frozen_profile(snap_dir)?;
        let interface_snapshot =
            Self::load_interface_snapshot_for_rollback(snap_dir, &frozen_profile)?;
        let live_bak = snap_dir.join("sysctl-live.json");
        let live_content = fs::read_to_string(&live_bak).with_context(|| {
            format!(
                "Required generic sysctl snapshot '{}' is missing or unreadable",
                live_bak.display()
            )
        })?;
        let live_map: HashMap<String, String> = serde_json::from_str(&live_content)
            .with_context(|| format!("Invalid generic sysctl snapshot '{}'", live_bak.display()))?;
        for key in live_map.keys() {
            if !frozen_profile.kernel.sysctl.contains_key(key) {
                bail!(
                    "Generic sysctl snapshot key '{}' is not present in the frozen profile",
                    key
                );
            }
            // Validate key parsing now, rather than aborting after earlier restores have run.
            let _parts = Self::explicit_interface_parts(key)?;
        }
        let etc_bak = snap_dir.join("sysctl-etc.conf");
        let etc_snapshot = match fs::read_to_string(&etc_bak) {
            Ok(content) => Some(content),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed reading sysctl etc snapshot '{}'", etc_bak.display())
                });
            }
        };

        let mut outcome = BackendOutcome::default();
        let mut errors: Vec<String> = Vec::new();
        let run_pending = paths.run_root.join(PENDING_REL);
        if let Err(error) =
            crate::dry_run::remove_file_if_exists_with_root(paths.dry_run_root_opt(), &run_pending)
        {
            errors.push(format!(
                "{}: remove pending file failed: {error:#}",
                run_pending.display()
            ));
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        if let Some(orig) = etc_snapshot {
            let mut restore_etc = false;
            match fs::read_to_string(&etc_file) {
                Ok(current) => restore_etc = current.as_str() != orig.as_str(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => restore_etc = true,
                Err(error) => errors.push(format!(
                    "{}: read current file failed: {error:#}",
                    etc_file.display()
                )),
            }
            if restore_etc {
                if let Err(error) =
                    atomic_write_synced_and_root(&etc_file, &orig, paths.dry_run_root_opt())
                {
                    errors.push(format!("{}: restore failed: {error:#}", etc_file.display()));
                } else {
                    relabel_if_selinux(paths, &etc_file).await;
                }
            }
        } else if let Err(error) =
            crate::dry_run::remove_file_if_exists_with_root(paths.dry_run_root_opt(), &etc_file)
        {
            errors.push(format!(
                "{}: remove managed file failed: {error:#}",
                etc_file.display()
            ));
        }

        for (key, baseline) in live_map {
            // Explicit interface keys are restored only from the structured plan below.
            match Self::explicit_interface_parts(&key) {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(error) => {
                    errors.push(format!("{key}: invalid snapshot key: {error:#}"));
                    continue;
                }
            }
            let current = match Self::read_profile_key(paths, &key) {
                Ok(current) => current,
                Err(error) => {
                    errors.push(format!("{key}: read failed: {error:#}"));
                    continue;
                }
            };
            if let Some(current) = current {
                if current == baseline {
                    continue;
                }
                if is_irreversible_sysctl(&key, &baseline, &current) {
                    let msg = format!(
                        "{}: cannot revert {} -> {} at runtime (reboot required)",
                        key, current, baseline
                    );
                    warn!("{}", msg);
                    outcome.pending_reboot_reasons.push(msg);
                    continue;
                }
            }
            debug!("Restoring live sysctl {} = {}", key, baseline);
            if let Err(error) = Self::write_live_key(paths, &key, &baseline) {
                errors.push(format!("{key}: restore failed: {error:#}"));
            }
        }

        for target in interface_snapshot.targets {
            let InterfaceTarget {
                key,
                interface,
                parameter,
                origin,
                baseline,
                ..
            } = target;
            let Some(baseline) = baseline else {
                continue;
            };
            let current = match paths.ops.read_ipv4_interface_sysctl(&interface, &parameter) {
                Ok(current) => current,
                Err(error) => {
                    errors.push(format!("{key}: read failed: {error:#}"));
                    continue;
                }
            };
            let Some(current) = current else {
                debug!("Rollback skipping vanished sysctl interface target {}", key);
                continue;
            };
            if current == baseline {
                continue;
            }
            // Explicit keys used the generic one-way-lock path before PR-1D; generated `all`
            // targets historically did not. Preserve that distinction during rollback.
            if origin == InterfaceTargetOrigin::Explicit
                && is_irreversible_sysctl(&key, &baseline, &current)
            {
                let msg = format!(
                    "{}: cannot revert {} -> {} at runtime (reboot required)",
                    key, current, baseline
                );
                warn!("{}", msg);
                outcome.pending_reboot_reasons.push(msg);
                continue;
            }
            debug!("Restoring live sysctl {} = {}", key, baseline);
            if let Err(error) =
                Self::write_live_interface_key(paths, &interface, &parameter, &baseline)
            {
                errors.push(format!("{key}: restore failed: {error:#}"));
            }
        }

        if errors.is_empty() {
            Ok(outcome)
        } else {
            bail!("{}", errors.join("; "))
        }
    }
}
