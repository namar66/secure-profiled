use crate::audit_log::format_epoch_iso8601;
use crate::backends::{AuditStatus, SafeDirectFileTarget, SystemPaths};
use crate::capabilities::SystemCapabilities;
use crate::posture::{evaluate_posture_report, PostureStatus};
use crate::signing::SignaturePolicy;
use crate::transaction::{ActiveState, LastTransactionRecord, TransactionManager};
use crate::{build_loader, AppConfig};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Flat, osquery / FleetDM-friendly security facts snapshot (configurable permissions, default `0640`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSecurityFacts {
    pub schema_version: u32,
    pub tool_version: String,
    pub generated_epoch_secs: u64,
    pub generated_iso: String,
    pub kernel_release: String,

    pub state_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_error: Option<String>,
    pub active_profile: Option<String>,
    pub profile_sha256: Option<String>,
    pub signature_policy: SignaturePolicy,

    pub pending_transaction_id: Option<String>,
    pub recovery_required: Option<bool>,
    pub recovery_reason: Option<String>,
    pub pending_reboot: Option<bool>,
    pub pending_reboot_reasons: Vec<String>,
    pub last_transaction: Option<LastTransactionRecord>,

    pub audit_compliant: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_error: Option<String>,
    pub audit_passed: usize,
    pub audit_drifted: usize,
    pub audit_drifted_keys: Vec<String>,
    pub audit_unsupported: usize,
    pub audit_unsupported_keys: Vec<String>,

    pub baseline_score: Option<u8>,
    pub profile_score: Option<u8>,
    pub posture_secured: usize,
    pub posture_expected: usize,
    pub posture_vulnerable: usize,
    pub posture_unsupported: usize,
    pub vulnerable_controls: Vec<String>,

    pub selinux_status: String,
    pub uefi_booted: bool,
    pub secure_boot_enabled: Option<bool>,
    pub tpm_present: bool,
    pub tpm_version: Option<String>,
    pub kernel_lockdown_mode: Option<String>,
    pub iommu_enabled: Option<bool>,
    pub iommu_passthrough: bool,
    pub cmdline_warnings: Vec<String>,
    pub vulnerable_cpu_mitigations: Vec<String>,

    pub firewalld_available: bool,
    pub firewalld_default_zone: Option<String>,
    pub resolved_available: bool,
}

pub fn default_facts_path(run_root: &Path) -> PathBuf {
    run_root.join("secure-profiled/facts.json")
}

pub async fn collect_host_facts(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
) -> Result<HostSecurityFacts> {
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        cfg.dry_run_mode,
    );
    collect_host_facts_with_paths(cfg, tx_mgr, &paths).await
}

pub async fn collect_host_facts_with_paths(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
    paths: &SystemPaths,
) -> Result<HostSecurityFacts> {
    let (mut state, mut state_error, state_readable) = match tx_mgr.load_state() {
        Ok(st) => (st, None, true),
        Err(e) => (ActiveState::default(), Some(e.to_string()), false),
    };
    if state.signature_policy.is_none() {
        state.signature_policy = Some(cfg.signature_policy);
    }

    let caps = SystemCapabilities::probe_with_ops(cfg, paths.ops.as_ref()).await;
    let loader = build_loader(cfg);
    let mut profile_load_failed = false;
    let active_prof = if state_readable {
        match state.active_profile.as_deref() {
            Some(name) => match loader.load_resolved(name) {
                Ok((p, _, _)) => Some(p),
                Err(e) => {
                    profile_load_failed = true;
                    state_error = Some(format!("Failed loading active profile '{}': {}", name, e));
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    let (
        audit_compliant,
        audit_error,
        audit_passed,
        audit_drifted,
        audit_drifted_keys,
        audit_unsupported,
        audit_unsupported_keys,
    ) = if profile_load_failed {
        (
            Some(false),
            state_error.clone(),
            0,
            0,
            Vec::new(),
            0,
            Vec::new(),
        )
    } else if let Some(ref prof) = active_prof {
        match tx_mgr.audit(prof).await {
            Ok(items) => {
                let mut passed = 0usize;
                let mut drifted_keys = Vec::new();
                let mut unsupported_keys = Vec::new();
                for item in items {
                    match item.status {
                        AuditStatus::Pass => passed += 1,
                        AuditStatus::Drift => {
                            drifted_keys.push(format!("{}:{}", item.subsystem, item.key));
                        }
                        AuditStatus::Unsupported => {
                            unsupported_keys.push(format!("{}:{}", item.subsystem, item.key));
                        }
                    }
                }
                let drifted = drifted_keys.len();
                let unsupported = unsupported_keys.len();
                let compliant = if passed == 0 && drifted == 0 {
                    None
                } else {
                    Some(drifted == 0 && unsupported == 0)
                };
                (
                    compliant,
                    None,
                    passed,
                    drifted,
                    drifted_keys,
                    unsupported,
                    unsupported_keys,
                )
            }
            Err(e) => (None, Some(e.to_string()), 0, 0, Vec::new(), 0, Vec::new()),
        }
    } else {
        (None, None, 0, 0, Vec::new(), 0, Vec::new())
    };

    let posture = evaluate_posture_report(paths, active_prof.as_ref()).await?;
    let vulnerable_controls: Vec<String> = posture
        .items
        .iter()
        .filter(|i| i.status == PostureStatus::Vulnerable)
        .map(|i| format!("{}:{}", i.subsystem, i.key))
        .collect();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let state_status = if state_error.is_some() {
        "error".to_string()
    } else {
        "ok".to_string()
    };

    let (recovery_required, pending_reboot) = if state_readable {
        (Some(state.recovery_required), Some(state.pending_reboot))
    } else {
        (None, None)
    };

    Ok(HostSecurityFacts {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_epoch_secs: now,
        generated_iso: format_epoch_iso8601(now),
        kernel_release: caps.kernel_release,

        state_status,
        state_error,
        active_profile: state.active_profile,
        profile_sha256: state.profile_sha256,
        signature_policy: state.signature_policy.unwrap_or(cfg.signature_policy),

        pending_transaction_id: state.pending_transaction.map(|p| p.transaction_id),
        recovery_required,
        recovery_reason: state.recovery_reason,
        pending_reboot,
        pending_reboot_reasons: state.pending_reboot_reasons,
        last_transaction: state.last_transaction,

        audit_compliant,
        audit_error,
        audit_passed,
        audit_drifted,
        audit_drifted_keys,
        audit_unsupported,
        audit_unsupported_keys,

        baseline_score: posture.summary.baseline_score,
        profile_score: posture.summary.profile_score,
        posture_secured: posture.summary.secured,
        posture_expected: posture.summary.expected,
        posture_vulnerable: posture.summary.vulnerable,
        posture_unsupported: posture.summary.unsupported,
        vulnerable_controls,

        selinux_status: caps.selinux.status,
        uefi_booted: caps.boot.uefi,
        secure_boot_enabled: caps.boot.secure_boot,
        tpm_present: caps.boot.tpm_present,
        tpm_version: caps.boot.tpm_version,
        kernel_lockdown_mode: caps.boot.lockdown_mode,
        iommu_enabled: caps.boot.iommu_enabled,
        iommu_passthrough: caps.boot.iommu_passthrough,
        cmdline_warnings: caps.boot.cmdline_warnings,
        vulnerable_cpu_mitigations: caps.boot.vulnerable_cpu_mitigations,

        firewalld_available: caps.firewalld.available,
        firewalld_default_zone: caps.firewalld.default_zone,
        resolved_available: caps.resolved.available,
    })
}

pub async fn export_host_facts_file(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
    out_path: &Path,
) -> Result<HostSecurityFacts> {
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        cfg.dry_run_mode,
    );
    export_host_facts_file_with_paths(cfg, tx_mgr, &paths, out_path).await
}

pub fn remove_stale_facts_file(out_path: &Path) {
    remove_stale_facts_file_with_root(out_path, None);
}

pub fn remove_stale_facts_file_with_root(out_path: &Path, dry_run_root: Option<&Path>) {
    if let Err(e) = crate::dry_run::remove_file_with_root(dry_run_root, out_path) {
        if e.downcast_ref::<std::io::Error>()
            .is_none_or(|error| error.kind() != std::io::ErrorKind::NotFound)
        {
            tracing::warn!(
                "Failed removing stale facts file {}: {}",
                out_path.display(),
                e
            );
        }
    }
}

pub async fn export_host_facts_file_with_paths(
    cfg: &AppConfig,
    tx_mgr: &TransactionManager,
    paths: &SystemPaths,
    out_path: &Path,
) -> Result<HostSecurityFacts> {
    paths.validate_dry_run_roots()?;
    if paths.dry_run_mode {
        cfg.validate_dry_run_output_path(out_path)?;
    }
    let facts = collect_host_facts_with_paths(cfg, tx_mgr, paths).await?;
    let json = format!("{}\n", serde_json::to_string_pretty(&facts)?);
    if let Some(ref group) = cfg.facts_group {
        crate::validate_facts_group_name(group)?;
    }
    let out_owned = out_path.to_path_buf();
    let mode = cfg.facts_mode;
    let group = cfg.facts_group.clone();
    let dry_run_root = paths.dry_run_root_opt().map(Path::to_path_buf);
    tokio::task::spawn_blocking(move || {
        let safe_target = SafeDirectFileTarget::open(&out_owned, dry_run_root.as_deref())
            .with_context(|| {
                format!(
                    "Failed preparing safe facts export target {}",
                    out_owned.display()
                )
            })?;
        safe_target.atomic_write_with_group(json.as_bytes(), mode, group.as_deref())
    })
    .await
    .map_err(|e| anyhow::anyhow!("Host facts write task failed: {}", e))?
    .with_context(|| format!("Failed writing host facts to {}", out_path.display()))?;
    Ok(facts)
}
