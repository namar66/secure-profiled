use crate::backends::{atomic_write_synced, SystemPaths};
use crate::capabilities::SystemCapabilities;
use crate::posture::evaluate_posture_report;
use crate::profile::{
    FirewallConfig, HealthChecksConfig, KernelConfig, MetaConfig, NetworkConfig, Profile,
    ResolvedConfig, ServiceHardeningConfig, ServicesConfig, SysctlRule,
};
use crate::validation::{
    is_protected_system_unit, is_ssh_unit_name, validate_profile, validate_unit_name,
};
use crate::{build_loader, AppConfig};
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Duration;
use tracing::{info, warn};

const PROBE_DROPIN_NAME: &str = "90-secure-profiled-probe.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorStrictness {
    /// Low-risk sandboxing directives unlikely to break standard system daemons.
    #[default]
    Balanced,
    /// Stricter sandboxing including ProtectSystem="strict", ProtectHome="yes", and PrivateDevices.
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorRole {
    #[default]
    Server,
    Workstation,
}

fn deserialize_optional_f64<'de, D>(deserializer: D) -> std::result::Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    })
}

fn deserialize_optional_bool<'de, D>(deserializer: D) -> std::result::Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<bool>::deserialize(deserializer)
}

#[derive(Debug, Clone, Deserialize)]
pub struct SystemdSecurityEntry {
    pub name: String,
    #[serde(default)]
    pub json_field: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default, deserialize_with = "deserialize_optional_f64")]
    pub exposure: f64,
    #[serde(default, deserialize_with = "deserialize_optional_bool")]
    pub set: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProbeOutcome {
    Passed,
    FailedReverted,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectiveSuggestion {
    pub directive: String,
    pub suggested_value: toml::Value,
    pub current_exposure: f64,
    pub reason: String,
    pub probe_status: Option<ProbeOutcome>,
}

/// Threshold below which a vendor unit is considered already well-hardened
/// (matches `systemd-analyze security` SAFE / OK range <= 4.0, e.g. `chronyd.service` ~1.8).
pub const GOOD_EXPOSURE_THRESHOLD: f64 = 4.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitAdviceReport {
    pub unit: String,
    pub strictness: AdvisorStrictness,
    pub overall_exposure: f64,
    pub exposure_is_estimated: bool,
    pub recommend_leave_untouched: bool,
    pub probe_executed: bool,
    pub warnings: Vec<String>,
    pub suggestions: Vec<DirectiveSuggestion>,
    pub rendered_toml_override: String,
}

#[derive(Debug, Clone)]
pub struct UnitProbeOptions {
    pub run_probe: bool,
    pub settle_millis: u64,
    pub test_cmd: Option<String>,
}

impl Default for UnitProbeOptions {
    fn default() -> Self {
        Self {
            run_probe: false,
            settle_millis: 1000,
            test_cmd: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSuggestionReport {
    pub name: String,
    pub role: AdvisorRole,
    pub inherits: String,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub rendered_profile_toml: String,
}

fn is_ssh_unit(unit: &str) -> bool {
    is_ssh_unit_name(unit)
}

fn is_time_sync_unit(unit: &str) -> bool {
    matches!(
        unit,
        "chronyd.service" | "systemd-timesyncd.service" | "ntpd.service"
    )
}

#[derive(Debug, Default)]
struct VendorHardeningContext {
    has_strict_protect_system: bool,
    explicit_no_new_privileges_false: bool,
    has_closed_device_policy: bool,
}

fn map_security_entry(
    entry: &SystemdSecurityEntry,
    strictness: AdvisorStrictness,
    unit: &str,
    vendor_ctx: &VendorHardeningContext,
    warnings: &mut Vec<String>,
) -> Option<(&'static str, toml::Value, String)> {
    // `Some(true)` = already hardened; `None` = N/A for this unit (e.g. runs as root)
    if entry.set != Some(false) {
        return None;
    }
    let clean_name = entry.name.trim_end_matches('=');

    if is_ssh_unit(unit) && matches!(clean_name, "NoNewPrivileges" | "ProtectHome") {
        let msg = format!(
            "Skipping {} for {}: would lock out new SSH sessions (sudo/su or /home access).",
            clean_name, unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    if is_time_sync_unit(unit) && matches!(clean_name, "ProtectClock" | "RestrictRealtime") {
        let msg = format!(
            "Skipping {} for {}: NTP/time synchronization daemons require clock access and realtime scheduling to minimize clock jitter.",
            clean_name, unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    if clean_name == "PrivateDevices" && vendor_ctx.has_closed_device_policy {
        let msg = format!(
            "Skipping PrivateDevices for {}: vendor unit already enforces DevicePolicy=closed/strict with explicit hardware device allowlists.",
            unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    if clean_name == "NoNewPrivileges"
        && vendor_ctx.has_strict_protect_system
        && vendor_ctx.explicit_no_new_privileges_false
    {
        let msg = format!(
            "Skipping NoNewPrivileges for {}: vendor unit already uses ProtectSystem=strict with an explicit NoNewPrivileges=no opt-out.",
            unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    match clean_name {
        "PrivateTmp" => Some((
            "PrivateTmp",
            toml::Value::Boolean(true),
            "Isolates /tmp and /var/tmp in a private mount namespace".to_string(),
        )),
        "ProtectKernelTunables" => Some((
            "ProtectKernelTunables",
            toml::Value::Boolean(true),
            "Makes /proc/sys and /sys kernel tunables read-only".to_string(),
        )),
        "ProtectKernelModules" => Some((
            "ProtectKernelModules",
            toml::Value::Boolean(true),
            "Blocks loading or unloading kernel modules".to_string(),
        )),
        "ProtectKernelLogs" => Some((
            "ProtectKernelLogs",
            toml::Value::Boolean(true),
            "Blocks access to kernel ring buffer (/dev/kmsg)".to_string(),
        )),
        "ProtectControlGroups" => Some((
            "ProtectControlGroups",
            toml::Value::Boolean(true),
            "Mounts /sys/fs/cgroup read-only for the service".to_string(),
        )),
        "ProtectClock" => Some((
            "ProtectClock",
            toml::Value::Boolean(true),
            "Prevents modifying the system or hardware RTC clock".to_string(),
        )),
        "ProtectHostname" => Some((
            "ProtectHostname",
            toml::Value::Boolean(true),
            "Prevents changing system hostname or NIS domain".to_string(),
        )),
        "LockPersonality" => Some((
            "LockPersonality",
            toml::Value::Boolean(true),
            "Locks execution domain to prevent legacy ABI personality switching".to_string(),
        )),
        "RestrictRealtime" => Some((
            "RestrictRealtime",
            toml::Value::Boolean(true),
            "Prevents acquiring realtime scheduling priorities".to_string(),
        )),
        "RestrictSUIDSGID" => Some((
            "RestrictSUIDSGID",
            toml::Value::Boolean(true),
            "Blocks creating SUID/SGID files or directories".to_string(),
        )),
        "SystemCallArchitectures" => Some((
            "SystemCallArchitectures",
            toml::Value::String("native".to_string()),
            "Restricts syscalls to the host native ABI (blocks 32-bit/compat syscall surface)"
                .to_string(),
        )),
        "NoNewPrivileges" => Some((
            "NoNewPrivileges",
            toml::Value::Boolean(true),
            "Prevents privilege elevation via setuid/setgid binaries or file capabilities"
                .to_string(),
        )),
        "ProtectSystem" if strictness == AdvisorStrictness::Strict => Some((
            "ProtectSystem",
            toml::Value::String("strict".to_string()),
            "Mounts the entire OS hierarchy read-only except explicit state/runtime directories"
                .to_string(),
        )),
        "ProtectSystem" if strictness == AdvisorStrictness::Balanced => Some((
            "ProtectSystem",
            toml::Value::String("full".to_string()),
            "Mounts /usr, /boot, and /etc read-only while preserving /var write access".to_string(),
        )),
        "ProtectHome" if strictness == AdvisorStrictness::Strict => Some((
            "ProtectHome",
            toml::Value::String("yes".to_string()),
            "Hides /home, /root, and /run/user from the service".to_string(),
        )),
        "PrivateDevices" if strictness == AdvisorStrictness::Strict => Some((
            "PrivateDevices",
            toml::Value::Boolean(true),
            "Replaces /dev with minimal pseudo-devices (null, zero, urandom)".to_string(),
        )),
        "MemoryDenyWriteExecute" if strictness == AdvisorStrictness::Strict => {
            warnings.push(
                "MemoryDenyWriteExecute=yes can break runtimes with JIT compilers (JVM, V8/Node, Python ctypes, PostgreSQL JIT)."
                    .to_string(),
            );
            Some((
                "MemoryDenyWriteExecute",
                toml::Value::Boolean(true),
                "Blocks writable+executable memory mappings (W^X enforcement)".to_string(),
            ))
        }
        "UMask" => Some((
            "UMask",
            toml::Value::String("0027".to_string()),
            "Restricts default file creation permissions so new files are not world-readable"
                .to_string(),
        )),
        name if (name == "RestrictNamespaces" || name.starts_with("RestrictNamespaces=~"))
            && strictness == AdvisorStrictness::Strict =>
        {
            Some((
                "RestrictNamespaces",
                toml::Value::Array(vec![
                    toml::Value::String("~user".to_string()),
                    toml::Value::String("~pid".to_string()),
                    toml::Value::String("~net".to_string()),
                    toml::Value::String("~mnt".to_string()),
                ]),
                "Denies creating unprivileged user, PID, network, or mount namespaces".to_string(),
            ))
        }
        _ => None,
    }
}

fn render_toml_value(val: &toml::Value) -> String {
    match val {
        toml::Value::String(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(render_toml_value).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

fn estimate_overall_exposure(entries: &[SystemdSecurityEntry]) -> f64 {
    // Each unhardened control (`set == Some(false)`) carries its `exposure` weight (0.1..0.5).
    // Hardened controls (`set == Some(true)`) have `exposure: null` in `--json=short`, so we
    // weight each hardened control by the mean weight (~0.17) of applicable controls, matching
    // `systemd-analyze security` output within ~0.1-0.2 points.
    let mut unhardened_sum = 0.0f64;
    let mut unhardened_count = 0usize;
    let mut hardened_count = 0usize;

    for e in entries {
        match e.set {
            Some(false) => {
                unhardened_sum += e.exposure.max(0.0);
                unhardened_count += 1;
            }
            Some(true) => {
                hardened_count += 1;
            }
            None => {}
        }
    }

    let total_applicable = unhardened_count + hardened_count;
    if total_applicable == 0 {
        return 0.0;
    }
    // Hardened vendor directives (ProtectSystem=strict, ProtectHome=yes, MemoryDenyWriteExecute=yes,
    // etc.) carry higher weights (~0.25-0.40) in systemd-analyze than minor remaining items (~0.10).
    let unhardened_avg = if unhardened_count > 0 && unhardened_sum > 0.0 {
        unhardened_sum / (unhardened_count as f64)
    } else {
        0.20
    };
    let hardened_weight = unhardened_avg.max(0.25);
    let estimated_total = unhardened_sum + (hardened_count as f64) * hardened_weight;
    if estimated_total <= 0.0 {
        0.0
    } else {
        ((unhardened_sum / estimated_total) * 100.0).round() / 10.0
    }
}

fn render_unit_override_toml(
    unit: &str,
    suggestions: &[DirectiveSuggestion],
    leave_untouched: bool,
    overall_exposure: f64,
) -> String {
    if leave_untouched {
        let mut lines = vec![
            format!(
                "# {} already has a strong vendor security posture (exposure {:.1}/10.0).",
                unit, overall_exposure
            ),
            "# Recommendation: leave this vendor unit unmodified without a profile override."
                .to_string(),
        ];
        if !suggestions.is_empty() {
            lines
                .push("# Optional directives if further restriction is still desired:".to_string());
            lines.push("# [services.hardening]".to_string());
            lines.push(format!("# targets = [\"{}\"]", unit));
            lines.push(format!("# [services.overrides.\"{}\"]", unit));
            for s in suggestions {
                lines.push(format!(
                    "# {} = {}",
                    s.directive,
                    render_toml_value(&s.suggested_value)
                ));
            }
        }
        return lines.join("\n") + "\n";
    }

    let mut lines = vec![
        format!("# Suggested hardening override for {}", unit),
        "[services.hardening]".to_string(),
        format!("targets = [\"{}\"]", unit),
        String::new(),
        format!("[services.overrides.\"{}\"]", unit),
    ];
    for s in suggestions {
        if matches!(s.probe_status, Some(ProbeOutcome::FailedReverted)) {
            lines.push(format!(
                "# FAILED PROBE (reverted): {} = {}",
                s.directive,
                render_toml_value(&s.suggested_value)
            ));
        } else {
            lines.push(format!(
                "{} = {}",
                s.directive,
                render_toml_value(&s.suggested_value)
            ));
        }
    }
    lines.join("\n") + "\n"
}

fn render_probe_dropin(directives: &BTreeMap<String, toml::Value>) -> String {
    let mut lines = vec![
        "# Temporary probe drop-in created by secure-profiled advisor".to_string(),
        "[Unit]".to_string(),
        "StartLimitIntervalSec=0".to_string(),
        "[Service]".to_string(),
    ];
    for (k, v) in directives {
        let formatted = match v {
            toml::Value::String(s) => s.clone(),
            toml::Value::Boolean(b) => if *b { "yes" } else { "no" }.to_string(),
            toml::Value::Integer(i) => i.to_string(),
            toml::Value::Array(arr) => arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(" "),
            other => other.to_string(),
        };
        lines.push(format!("{}={}", k, formatted));
    }
    lines.join("\n") + "\n"
}

async fn evaluate_unit_health(
    paths: &SystemPaths,
    unit: &str,
    baseline_restarts: u64,
    test_cmd: Option<&str>,
) -> bool {
    let Ok(props) = paths
        .ops
        .query_unit_properties(
            unit,
            &["ActiveState", "SubState", "Result", "NRestarts", "Type"],
        )
        .await
    else {
        return false;
    };

    let active = props.get("ActiveState").map(String::as_str).unwrap_or("");
    let sub = props.get("SubState").map(String::as_str).unwrap_or("");
    let result = props.get("Result").map(String::as_str).unwrap_or("");
    let unit_type = props.get("Type").map(String::as_str).unwrap_or("");
    let restarts = props
        .get("NRestarts")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(baseline_restarts);

    if restarts > baseline_restarts {
        return false;
    }

    let state_ok = if unit_type == "oneshot" {
        ((active == "active" && matches!(sub, "exited" | "running"))
            || (active == "inactive" && sub == "dead"))
            && result == "success"
    } else {
        active == "active" && matches!(sub, "running" | "listening")
    };

    if !state_ok {
        return false;
    }

    if let Some(cmd) = test_cmd {
        if paths.ops.run_probe_command(cmd).await.is_err() {
            return false;
        }
    }

    true
}

async fn current_unit_restarts(paths: &SystemPaths, unit: &str) -> u64 {
    paths
        .ops
        .query_unit_properties(unit, &["NRestarts"])
        .await
        .ok()
        .and_then(|p| p.get("NRestarts").and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(0)
}

async fn apply_and_test_probe_set(
    paths: &SystemPaths,
    unit: &str,
    directives: &BTreeMap<String, toml::Value>,
    settle_millis: u64,
    test_cmd: Option<&str>,
) -> Result<bool> {
    let pre_attempt_restarts = current_unit_restarts(paths, unit).await;
    let probe_path = paths
        .run_root
        .join(format!("systemd/system/{}.d/{}", unit, PROBE_DROPIN_NAME));
    atomic_write_synced(&probe_path, &render_probe_dropin(directives))?;
    paths.ops.run_systemctl(&["daemon-reload"]).await?;
    paths
        .ops
        .run_systemctl(&["reset-failed", "--quiet", unit])
        .await
        .ok();
    if paths.ops.run_systemctl(&["restart", unit]).await.is_err() {
        return Ok(false);
    }
    if settle_millis > 0 {
        tokio::time::sleep(Duration::from_millis(settle_millis)).await;
    }
    Ok(evaluate_unit_health(paths, unit, pre_attempt_restarts, test_cmd).await)
}

async fn cleanup_probe_dropin(paths: &SystemPaths, unit: &str) -> Result<()> {
    let probe_path = paths
        .run_root
        .join(format!("systemd/system/{}.d/{}", unit, PROBE_DROPIN_NAME));
    let mut errs = Vec::new();
    if probe_path.exists() {
        if let Err(e) = fs::remove_file(&probe_path) {
            errs.push(format!(
                "Failed removing temporary probe drop-in {}; unit may still run with probe overrides: {}",
                probe_path.display(),
                e
            ));
        } else if let Some(parent) = probe_path.parent() {
            fs::remove_dir(parent).ok();
        }
    }
    if let Err(e) = paths.ops.run_systemctl(&["daemon-reload"]).await {
        errs.push(format!(
            "Failed running systemctl daemon-reload after probing '{}': {}",
            unit, e
        ));
    }
    paths
        .ops
        .run_systemctl(&["reset-failed", "--quiet", unit])
        .await
        .ok();
    if let Err(e) = paths.ops.run_systemctl(&["restart", unit]).await {
        errs.push(format!(
            "Failed restoring unit '{}' after sandbox probe: {}",
            unit, e
        ));
    }
    if !errs.is_empty() {
        bail!("{}", errs.join("; "));
    }
    Ok(())
}

pub async fn analyze_unit(
    paths: &SystemPaths,
    unit: &str,
    strictness: AdvisorStrictness,
    probe_opts: &UnitProbeOptions,
) -> Result<UnitAdviceReport> {
    validate_unit_name(unit)?;
    if unit.starts_with('@') {
        bail!(
            "Pass a concrete systemd unit name (e.g. 'nginx.service'), not alias '{}'",
            unit
        );
    }
    if is_protected_system_unit(unit) {
        bail!(
            "Refusing to analyze or probe critical system/recovery unit '{}'",
            unit
        );
    }

    let raw_json = paths
        .ops
        .analyze_unit_security_json(unit)
        .await
        .with_context(|| format!("Failed analyzing systemd security posture for '{}'", unit))?;
    let entries: Vec<SystemdSecurityEntry> = serde_json::from_str(&raw_json)
        .with_context(|| format!("Failed parsing systemd-analyze JSON output for '{}'", unit))?;

    let (overall_exposure, exposure_is_estimated) = match paths
        .ops
        .analyze_unit_security_score(unit)
        .await
        .ok()
        .flatten()
    {
        Some(real_score) => (real_score, false),
        None => (estimate_overall_exposure(&entries), true),
    };
    let recommend_leave_untouched = overall_exposure <= GOOD_EXPOSURE_THRESHOLD;

    let mut warnings = Vec::new();
    if recommend_leave_untouched {
        let src_tag = if exposure_is_estimated {
            "estimated exposure"
        } else {
            "systemd-analyze exposure"
        };
        warnings.push(format!(
            "Unit '{}' already achieves a good security posture ({} {:.1}/10.0 <= {:.1}); leaving the vendor unit unmodified is recommended.",
            unit, src_tag, overall_exposure, GOOD_EXPOSURE_THRESHOLD
        ));
    }
    let mut vendor_ctx = VendorHardeningContext::default();
    if let Ok(props) = paths
        .ops
        .query_unit_properties(unit, &["ProtectSystem", "NoNewPrivileges", "DevicePolicy"])
        .await
    {
        if props.get("ProtectSystem").map(String::as_str) == Some("strict") {
            vendor_ctx.has_strict_protect_system = true;
            warnings.push(format!(
                "Vendor unit '{}' already sets ProtectSystem=strict (already strongly sandboxed).",
                unit
            ));
        }
        if props.get("NoNewPrivileges").map(String::as_str) == Some("no") {
            vendor_ctx.explicit_no_new_privileges_false = true;
        }
        if matches!(
            props.get("DevicePolicy").map(String::as_str),
            Some("closed" | "strict")
        ) {
            vendor_ctx.has_closed_device_policy = true;
        }
    }

    let mut seen_directives = BTreeSet::new();
    let mut suggestions = Vec::new();

    for entry in &entries {
        if let Some((dir_name, val, reason)) =
            map_security_entry(entry, strictness, unit, &vendor_ctx, &mut warnings)
        {
            if seen_directives.insert(dir_name) {
                suggestions.push(DirectiveSuggestion {
                    directive: dir_name.to_string(),
                    suggested_value: val,
                    current_exposure: entry.exposure,
                    reason,
                    probe_status: None,
                });
            }
        }
    }

    if probe_opts.run_probe && !suggestions.is_empty() {
        if paths.dry_run_mode {
            warnings.push("Skipping live --probe in dry-run / session-bus mode.".to_string());
            for s in &mut suggestions {
                s.probe_status = Some(ProbeOutcome::Skipped);
            }
        } else {
            // Remove any stale probe drop-ins left behind by an interrupted previous run
            let stale_probe = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PROBE_DROPIN_NAME));
            if stale_probe.exists() {
                fs::remove_file(&stale_probe).ok();
                if let Some(p) = stale_probe.parent() {
                    fs::remove_dir(p).ok();
                }
            }

            let initial_props = paths
                .ops
                .query_unit_properties(unit, &["ActiveState"])
                .await?;
            let initial_active = initial_props
                .get("ActiveState")
                .map(String::as_str)
                .unwrap_or("");
            if initial_active != "active" {
                bail!(
                    "Refusing to run --probe on '{}': unit is currently '{}' (must be 'active' beforehand)",
                    unit,
                    initial_active
                );
            }

            struct ProbeDropinGuard {
                probe_path: std::path::PathBuf,
                armed: bool,
            }
            impl Drop for ProbeDropinGuard {
                fn drop(&mut self) {
                    if self.armed && self.probe_path.exists() {
                        warn!(
                            path = %self.probe_path.display(),
                            "Removed leftover temporary probe drop-in during early exit; run 'systemctl daemon-reload' if needed"
                        );
                        fs::remove_file(&self.probe_path).ok();
                        if let Some(parent) = self.probe_path.parent() {
                            fs::remove_dir(parent).ok();
                        }
                    }
                }
            }

            let mut guard = ProbeDropinGuard {
                probe_path: stale_probe,
                armed: true,
            };

            let mut candidate_map = BTreeMap::new();
            for s in &suggestions {
                candidate_map.insert(s.directive.clone(), s.suggested_value.clone());
            }

            info!(
                unit,
                directives = candidate_map.len(),
                "Running live sandbox probe"
            );

            let bulk_ok = apply_and_test_probe_set(
                paths,
                unit,
                &candidate_map,
                probe_opts.settle_millis,
                probe_opts.test_cmd.as_deref(),
            )
            .await
            .unwrap_or(false);

            if bulk_ok {
                for s in &mut suggestions {
                    s.probe_status = Some(ProbeOutcome::Passed);
                }
            } else {
                warn!(
                    unit,
                    "Bulk sandbox probe failed; isolating incompatible directives one by one"
                );
                let mut accepted = BTreeMap::new();
                for s in &mut suggestions {
                    accepted.insert(s.directive.clone(), s.suggested_value.clone());
                    let ok = apply_and_test_probe_set(
                        paths,
                        unit,
                        &accepted,
                        probe_opts.settle_millis,
                        probe_opts.test_cmd.as_deref(),
                    )
                    .await
                    .unwrap_or(false);
                    if ok {
                        s.probe_status = Some(ProbeOutcome::Passed);
                        continue;
                    }
                    // Automatic fallback: ProtectSystem="strict" -> "full"
                    if s.directive == "ProtectSystem"
                        && s.suggested_value.as_str() == Some("strict")
                    {
                        let full_val = toml::Value::String("full".to_string());
                        accepted.insert(s.directive.clone(), full_val.clone());
                        let full_ok = apply_and_test_probe_set(
                            paths,
                            unit,
                            &accepted,
                            probe_opts.settle_millis,
                            probe_opts.test_cmd.as_deref(),
                        )
                        .await
                        .unwrap_or(false);
                        if full_ok {
                            s.suggested_value = full_val;
                            s.reason = "Fell back to ProtectSystem=\"full\" after \"strict\" broke service write paths".to_string();
                            s.probe_status = Some(ProbeOutcome::Passed);
                            continue;
                        }
                    }
                    accepted.remove(&s.directive);
                    s.probe_status = Some(ProbeOutcome::FailedReverted);
                }
            }

            cleanup_probe_dropin(paths, unit).await?;
            guard.armed = false;
        }
    }

    let rendered_toml_override = render_unit_override_toml(
        unit,
        &suggestions,
        recommend_leave_untouched,
        overall_exposure,
    );
    Ok(UnitAdviceReport {
        unit: unit.to_string(),
        strictness,
        overall_exposure,
        exposure_is_estimated,
        recommend_leave_untouched,
        probe_executed: probe_opts.run_probe && !paths.dry_run_mode,
        warnings,
        suggestions,
        rendered_toml_override,
    })
}

fn map_port_to_fw_service(protocol: &str, port: u16) -> Option<&'static str> {
    match (protocol, port) {
        ("tcp", 22) => Some("ssh"),
        ("tcp", 53) | ("udp", 53) => Some("dns"),
        ("tcp", 80) => Some("http"),
        ("tcp", 443) => Some("https"),
        ("tcp", 631) | ("udp", 631) => Some("ipp"),
        ("tcp", 1716) | ("udp", 1716) => Some("kdeconnect"),
        ("tcp", 5432) => Some("postgresql"),
        ("tcp", 3306) => Some("mysql"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 9090) => Some("cockpit"),
        ("tcp", 27036) | ("udp", 27036) | ("udp", 27031) => Some("steam-streaming"),
        _ => None,
    }
}

pub async fn suggest_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    profile_name: &str,
    role: AdvisorRole,
    inherits: &str,
) -> Result<ProfileSuggestionReport> {
    let caps = SystemCapabilities::probe_with_ops(cfg, paths.ops.as_ref()).await;
    let posture = evaluate_posture_report(paths, None).await?;

    let mut warnings = caps.warnings.clone();
    let mut notes = Vec::new();
    let mut rationale = BTreeMap::new();

    // 1. Firewall suggestions based on live non-loopback listening sockets
    let listeners = paths.ops.listening_ports().await;
    let mut detected_services = BTreeSet::new();
    for l in &listeners {
        if l.is_loopback {
            continue;
        }
        if let Some(svc) = map_port_to_fw_service(&l.protocol, l.port) {
            if role == AdvisorRole::Server
                && matches!(
                    svc,
                    "postgresql" | "mysql" | "kdeconnect" | "steam-streaming"
                )
            {
                warnings.push(format!(
                    "External listener {}/{} ({}) detected: not auto-opening '{}' in server profile; bind to 127.0.0.1 or add to open_services manually if intentional.",
                    l.protocol,
                    l.port,
                    l.process.as_deref().unwrap_or("unknown"),
                    svc
                ));
            } else {
                detected_services.insert(svc.to_string());
            }
        } else {
            warnings.push(format!(
                "Unmapped external listener {}/{} ({}) detected; verify if it needs a custom firewalld service or loopback binding.",
                l.protocol,
                l.port,
                l.process.as_deref().unwrap_or("unknown")
            ));
        }
    }

    let default_zone = match role {
        AdvisorRole::Server => {
            detected_services.insert("ssh".to_string());
            "drop".to_string()
        }
        AdvisorRole::Workstation => {
            detected_services.insert("mdns".to_string());
            "home".to_string()
        }
    };
    notes.push(format!(
        "Firewalld services included in open_services: {:?}",
        detected_services
    ));

    // 2. DNS / systemd-resolved suggestions based on live resolution probe
    let dns_works = paths
        .ops
        .resolve_dns_host("fedoraproject.org")
        .await
        .is_ok();
    let (dnssec, dns_over_tls, multicast_dns) = match role {
        AdvisorRole::Server => {
            if dns_works {
                notes.push(
                    "Upstream DNS resolved fedoraproject.org; defaulting to DNSSEC=allow-downgrade and DNSOverTLS=opportunistic (upgrade to 'yes' after verifying upstream DNSSEC/DoT support)."
                        .to_string(),
                );
            } else {
                warnings.push(
                    "Live DNS probe failed; using safe DNSSEC=allow-downgrade and DNSOverTLS=opportunistic."
                        .to_string(),
                );
            }
            (
                Some("allow-downgrade".to_string()),
                Some("opportunistic".to_string()),
                Some("no".to_string()),
            )
        }
        AdvisorRole::Workstation => (
            Some("allow-downgrade".to_string()),
            Some("opportunistic".to_string()),
            Some("resolve".to_string()),
        ),
    };

    // 3. Kernel sysctl suggestions tailored to role & host capabilities
    let mut sysctl = BTreeMap::new();
    let supported_set: BTreeSet<&str> = caps
        .sysctl
        .supported_keys
        .iter()
        .map(String::as_str)
        .collect();

    let mut add_if_supported = |key: &str, rule: SysctlRule| {
        if supported_set.contains(key) {
            sysctl.insert(key.to_string(), rule);
        }
    };

    match role {
        AdvisorRole::Server => {
            add_if_supported("kernel.kptr_restrict", SysctlRule::ExactInt(2));
            add_if_supported("kernel.yama.ptrace_scope", SysctlRule::ExactInt(2));
            add_if_supported("kernel.kexec_load_disabled", SysctlRule::ExactInt(1));
            add_if_supported("kernel.sysrq", SysctlRule::ExactInt(0));
            add_if_supported("user.max_user_namespaces", SysctlRule::Max { max: 64 });
            rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Caps user namespaces at 64 so systemd PrivateUsers=yes system daemons keep working"
                    .to_string(),
            );
        }
        AdvisorRole::Workstation => {
            add_if_supported("kernel.yama.ptrace_scope", SysctlRule::ExactInt(1));
            add_if_supported(
                "kernel.kexec_load_disabled",
                SysctlRule::OneOf { one_of: vec![0, 1] },
            );
            add_if_supported("kernel.sysrq", SysctlRule::ExactInt(176));
            add_if_supported("user.max_user_namespaces", SysctlRule::Min { min: 15000 });
            add_if_supported("vm.max_map_count", SysctlRule::Min { min: 2147483642 });
            add_if_supported("net.ipv4.conf.all.rp_filter", SysctlRule::ExactInt(2));
            add_if_supported("net.ipv4.conf.default.rp_filter", SysctlRule::ExactInt(2));
            add_if_supported("net.ipv6.conf.all.accept_ra", SysctlRule::ExactInt(1));
        }
    }

    let base_score_str = posture
        .summary
        .baseline_score
        .map(|s| format!("{}/100", s))
        .unwrap_or_else(|| "N/A".to_string());
    notes.push(format!(
        "Current host posture before profile: baseline {} ({} vulnerable controls).",
        base_score_str, posture.summary.vulnerable
    ));

    let parent_prof = build_loader(cfg)
        .load_resolved(inherits)
        .ok()
        .map(|(p, _, _)| p);

    if let Some(ref parent) = parent_prof {
        sysctl.retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
        rationale.retain(|k, _| sysctl.contains_key(k));
    }

    let mut open_services: Vec<String> = detected_services.into_iter().collect();
    if let Some(ref parent) = parent_prof {
        if parent.network.firewall.default_zone.as_deref() == Some(default_zone.as_str()) {
            open_services.retain(|s| !parent.network.firewall.open_services.contains(s));
        }
    }

    let fw_zone_opt = if open_services.is_empty()
        && parent_prof
            .as_ref()
            .and_then(|p| p.network.firewall.default_zone.as_deref())
            == Some(default_zone.as_str())
    {
        None
    } else {
        Some(default_zone)
    };

    let (res_dnssec, res_dot, res_llmnr, res_mdns) = if let Some(ref parent) = parent_prof {
        (
            if parent.network.resolved.dnssec == dnssec {
                None
            } else {
                dnssec
            },
            if parent.network.resolved.dns_over_tls == dns_over_tls {
                None
            } else {
                dns_over_tls
            },
            if parent.network.resolved.llmnr.as_deref() == Some("no") {
                None
            } else {
                Some("no".to_string())
            },
            if parent.network.resolved.multicast_dns == multicast_dns {
                None
            } else {
                multicast_dns
            },
        )
    } else {
        (dnssec, dns_over_tls, Some("no".to_string()), multicast_dns)
    };

    let profile = Profile {
        meta: MetaConfig {
            name: profile_name.to_string(),
            description: format!("Generated {:?} profile tailored to host capabilities", role),
            inherits: Some(inherits.to_string()),
            rollback_timeout: if role == AdvisorRole::Server { 60 } else { 30 },
            check_selinux_enforcing: caps.selinux.status == "enforcing",
            check_secure_boot: role == AdvisorRole::Server && caps.boot.secure_boot == Some(true),
        },
        network: NetworkConfig {
            firewall: FirewallConfig {
                required: caps.firewalld.available,
                default_zone: fw_zone_opt,
                open_services,
                preserve_ssh: true,
                preserve_cockpit: true,
            },
            resolved: ResolvedConfig {
                required: caps.resolved.available,
                dnssec: res_dnssec,
                dns_over_tls: res_dot,
                llmnr: res_llmnr,
                multicast_dns: res_mdns,
                ..ResolvedConfig::default()
            },
        },
        kernel: KernelConfig { sysctl },
        services: ServicesConfig {
            hardening: ServiceHardeningConfig::default(),
            overrides: BTreeMap::new(),
        },
        checks: HealthChecksConfig {
            verify_default_route: true,
            verify_dns_host: if dns_works {
                Some("fedoraproject.org".to_string())
            } else {
                None
            },
        },
        rationale,
    };

    validate_profile(&profile)?;
    let rendered_profile_toml = toml::to_string_pretty(&profile)?;

    Ok(ProfileSuggestionReport {
        name: profile_name.to_string(),
        role,
        inherits: inherits.to_string(),
        warnings,
        notes,
        rendered_profile_toml,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WizardSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub role: AdvisorRole,
    pub inherits: String,
    #[serde(default)]
    pub firewall_zone: Option<String>,
    #[serde(default)]
    pub open_services: Option<Vec<String>>,
    #[serde(default)]
    pub dnssec: Option<String>,
    #[serde(default)]
    pub dns_over_tls: Option<String>,
    #[serde(default)]
    pub multicast_dns: Option<String>,
    #[serde(default)]
    pub containers_or_flatpak: Option<bool>,
    #[serde(default)]
    pub check_secure_boot: Option<bool>,
    #[serde(default)]
    pub harden_units: Vec<String>,
    #[serde(default)]
    pub unit_strictness: AdvisorStrictness,
    #[serde(default)]
    pub probe_units: bool,
    #[serde(default)]
    pub test_cmd: Option<String>,
    #[serde(default)]
    pub sysctl_overrides: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WizardBuildReport {
    pub name: String,
    pub role: AdvisorRole,
    pub inherits: String,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub unit_reports: Vec<UnitAdviceReport>,
    pub rendered_profile_toml: String,
}

const CANDIDATE_WIZARD_UNITS: &[&str] = &[
    "nginx.service",
    "httpd.service",
    "apache2.service",
    "caddy.service",
    "postgresql.service",
    "mariadb.service",
    "redis.service",
    "valkey.service",
    "cups.service",
    "avahi-daemon.service",
    "bluetooth.service",
];

pub fn detect_installed_wizard_units(etc_root: &std::path::Path) -> Vec<String> {
    CANDIDATE_WIZARD_UNITS
        .iter()
        .filter(|u| crate::profile::unit_file_exists(u, etc_root))
        .map(|u| (*u).to_string())
        .collect()
}

pub async fn build_wizard_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    spec: &WizardSpec,
) -> Result<WizardBuildReport> {
    crate::profile::ProfileLoader::validate_profile_name(&spec.name)?;
    let base_suggestion =
        suggest_profile(cfg, paths, &spec.name, spec.role, &spec.inherits).await?;
    let mut profile: Profile = toml::from_str(&base_suggestion.rendered_profile_toml)?;

    let mut warnings = base_suggestion.warnings;
    let mut notes = base_suggestion.notes;

    if let Some(desc) = &spec.description {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            profile.meta.description = trimmed.to_string();
        }
    }

    let parent_prof = build_loader(cfg)
        .load_resolved(&spec.inherits)
        .ok()
        .map(|(p, _, _)| p);

    if let Some(zone) = &spec.firewall_zone {
        let z = zone.trim();
        if !z.is_empty() {
            if parent_prof
                .as_ref()
                .and_then(|p| p.network.firewall.default_zone.as_deref())
                == Some(z)
            {
                profile.network.firewall.default_zone = None;
            } else {
                profile.network.firewall.default_zone = Some(z.to_string());
            }
        }
    }

    if let Some(svcs) = &spec.open_services {
        let mut deduped: Vec<String> = Vec::new();
        for s in svcs {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !deduped.contains(&trimmed.to_string()) {
                deduped.push(trimmed.to_string());
            }
        }
        profile.network.firewall.open_services = deduped;
    }

    if !profile.network.firewall.open_services.is_empty()
        && profile.network.firewall.default_zone.is_none()
    {
        profile.network.firewall.default_zone = spec
            .firewall_zone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                parent_prof
                    .as_ref()
                    .and_then(|p| p.network.firewall.default_zone.clone())
            });
    }

    if let Some(dnssec) = &spec.dnssec {
        let v = dnssec.trim();
        if !v.is_empty() {
            profile.network.resolved.dnssec = Some(v.to_string());
        }
    }
    if let Some(dot) = &spec.dns_over_tls {
        let v = dot.trim();
        if !v.is_empty() {
            profile.network.resolved.dns_over_tls = Some(v.to_string());
        }
    }
    if let Some(mdns) = &spec.multicast_dns {
        let v = mdns.trim();
        if !v.is_empty() {
            profile.network.resolved.multicast_dns = Some(v.to_string());
        }
    }

    if let Some(allow_containers) = spec.containers_or_flatpak {
        if allow_containers {
            profile.kernel.sysctl.insert(
                "user.max_user_namespaces".to_string(),
                SysctlRule::Min { min: 15000 },
            );
            profile.kernel.sysctl.insert(
                "net.ipv4.conf.all.rp_filter".to_string(),
                SysctlRule::ExactInt(2),
            );
            profile.kernel.sysctl.insert(
                "net.ipv4.conf.default.rp_filter".to_string(),
                SysctlRule::ExactInt(2),
            );
            profile.rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Enabled by wizard for rootless containers (Podman/Docker), Flatpak, or Steam sandboxes"
                    .to_string(),
            );
            profile.rationale.insert(
                "net.ipv4.conf.all.rp_filter".to_string(),
                "Loose rp_filter (2) avoids packet drops on container bridge and VPN interfaces"
                    .to_string(),
            );
            notes.push("Configured user namespaces (>= 15000) and loose rp_filter (2) for containers/Flatpak.".to_string());
        } else if spec.role == AdvisorRole::Server {
            profile.kernel.sysctl.insert(
                "user.max_user_namespaces".to_string(),
                SysctlRule::Max { max: 64 },
            );
            profile.rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Caps user namespaces at 64 so systemd PrivateUsers=yes system daemons keep working"
                    .to_string(),
            );
        }
    }

    for (k, v) in &spec.sysctl_overrides {
        profile
            .kernel
            .sysctl
            .insert(k.clone(), SysctlRule::ExactInt(*v));
    }

    if let Some(sb) = spec.check_secure_boot {
        profile.meta.check_secure_boot = sb;
    }

    // Deduplicate sysctl and resolved fields against inherited parent profile
    if let Some(ref parent) = parent_prof {
        profile
            .kernel
            .sysctl
            .retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
        profile
            .rationale
            .retain(|k, _| !k.contains('.') || profile.kernel.sysctl.contains_key(k));
        if profile.network.resolved.dnssec == parent.network.resolved.dnssec {
            profile.network.resolved.dnssec = None;
        }
        if profile.network.resolved.dns_over_tls == parent.network.resolved.dns_over_tls {
            profile.network.resolved.dns_over_tls = None;
        }
        if profile.network.resolved.llmnr == parent.network.resolved.llmnr {
            profile.network.resolved.llmnr = None;
        }
        if profile.network.resolved.multicast_dns == parent.network.resolved.multicast_dns {
            profile.network.resolved.multicast_dns = None;
        }
    }

    let mut unit_reports = Vec::new();

    for raw_unit in &spec.harden_units {
        let trimmed = raw_unit.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if trimmed.contains('.') || trimmed.starts_with('@') {
            trimmed.to_string()
        } else {
            format!("{}.service", trimmed)
        };
        let unit = normalized.as_str();

        let mut unit_probe = spec.probe_units;
        if unit_probe && !paths.dry_run_mode && !paths.ops.is_unit_active(unit).await {
            warnings.push(format!(
                "Skipping live --probe on '{}' because unit is inactive; using static systemd-analyze recommendations.",
                unit
            ));
            unit_probe = false;
        }
        let probe_opts = UnitProbeOptions {
            run_probe: unit_probe,
            settle_millis: 1000,
            test_cmd: spec.test_cmd.clone(),
        };
        let u_rep = analyze_unit(paths, unit, spec.unit_strictness, &probe_opts).await?;
        warnings.extend(u_rep.warnings.clone());
        if u_rep.recommend_leave_untouched {
            notes.push(format!(
                "Left '{}' untouched (already strongly sandboxed, exposure {:.1}/10.0).",
                unit, u_rep.overall_exposure
            ));
            unit_reports.push(u_rep);
            continue;
        }

        let mut accepted_directives = BTreeMap::new();
        for s in &u_rep.suggestions {
            if !matches!(s.probe_status, Some(ProbeOutcome::FailedReverted)) {
                accepted_directives.insert(s.directive.clone(), s.suggested_value.clone());
            }
        }
        if !accepted_directives.is_empty() {
            if !profile
                .services
                .hardening
                .targets
                .contains(&unit.to_string())
            {
                profile.services.hardening.targets.push(unit.to_string());
            }
            profile
                .services
                .overrides
                .insert(unit.to_string(), accepted_directives);
            notes.push(format!(
                "Added sandbox overrides for '{}' ({} directive(s), probe={}).",
                unit,
                profile
                    .services
                    .overrides
                    .get(unit)
                    .map(|m| m.len())
                    .unwrap_or(0),
                u_rep.probe_executed
            ));
        }
        unit_reports.push(u_rep);
    }

    validate_profile(&profile)?;
    let rendered_profile_toml = toml::to_string_pretty(&profile)?;

    Ok(WizardBuildReport {
        name: spec.name.clone(),
        role: spec.role,
        inherits: spec.inherits.clone(),
        warnings,
        notes,
        unit_reports,
        rendered_profile_toml,
    })
}
