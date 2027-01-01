mod probe;
mod wizard;

pub use wizard::{
    build_wizard_profile, detect_installed_wizard_units, sign_wizard_profile,
    sign_wizard_profile_verified, sign_wizard_profile_verified_in_target, suggest_profile,
    validate_wizard_output_path, validate_wizard_sign_output_path, ProfileSuggestionReport,
    WizardBuildReport, WizardSpec,
};

use probe::{apply_and_test_probe_set, cleanup_probe_dropin, PROBE_DROPIN_NAME};

use crate::backends::SystemPaths;
use crate::validation::{is_protected_system_unit, is_ssh_unit_name, validate_unit_name};
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use tracing::{info, warn};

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
