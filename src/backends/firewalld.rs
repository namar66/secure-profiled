use super::{
    AuditItem, AuditStatus, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use tracing::{info, warn};

#[derive(Debug, Serialize, Deserialize, Default)]
struct FirewallManifest {
    managed_zone: String,
    /// Services that did not exist in `managed_zone` before secure-profiled added them.
    owned_services: Vec<String>,
    /// All services required/managed in `managed_zone` (including preexisting ones).
    #[serde(default)]
    managed_services: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FirewallSnapshot {
    previous_zone: String,
    previous_manifest: FirewallManifest,
    target_zone: String,
    target_zone_preexisting_services: Vec<String>,
    #[serde(default)]
    target_zone_preexisting_permanent_services: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProtectedService {
    service: &'static str,
    reason: &'static str,
}

pub struct FirewalldBackend;

impl FirewalldBackend {
    /// Stored in persistent state_dir (/var/lib/secure-profiled) so service ownership survives reboots.
    pub fn manifest_path(paths: &SystemPaths) -> std::path::PathBuf {
        paths.state_dir.join("firewalld-owned.json")
    }

    fn load_manifest(paths: &SystemPaths) -> FirewallManifest {
        fs::read_to_string(Self::manifest_path(paths))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_manifest(paths: &SystemPaths, manifest: &FirewallManifest) -> Result<()> {
        let p = Self::manifest_path(paths);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(manifest)?)?;
        Ok(())
    }

    async fn is_available(paths: &SystemPaths) -> bool {
        if paths.dry_run_mode {
            return true;
        }
        paths.ops.is_unit_active("firewalld.service").await
    }

    /// Detects active remote management channels (SSH, Cockpit) that must remain reachable
    /// according to `preserve_ssh` / `preserve_cockpit` so switching to a restrictive zone
    /// (such as `drop` or `block`) never severs the administrator's session.
    async fn detect_protected_management_services(
        profile: &Profile,
        paths: &SystemPaths,
    ) -> Vec<ProtectedService> {
        let mut protected = Vec::new();
        if paths.dry_run_mode {
            return protected;
        }

        if profile.network.firewall.preserve_ssh {
            let ssh_unit_active = paths.ops.is_unit_active("sshd.service").await
                || paths.ops.is_unit_active("ssh.service").await
                || paths.ops.is_unit_active("sshd.socket").await;
            let remote_ssh_session = paths.ops.has_active_remote_ssh_session().await;
            let ssh_listening = paths.ops.is_tcp_port_listening(22).await;

            if remote_ssh_session || ssh_unit_active || ssh_listening {
                let reason = if remote_ssh_session {
                    "anti-lockout: active remote SSH session detected"
                } else {
                    "anti-lockout: sshd/ssh service is active"
                };
                protected.push(ProtectedService {
                    service: "ssh",
                    reason,
                });
            }
        }

        if profile.network.firewall.preserve_cockpit {
            let cockpit_active = paths.ops.is_unit_active("cockpit.socket").await
                || paths.ops.is_unit_active("cockpit.service").await;
            let cockpit_listening = paths.ops.is_tcp_port_listening(9090).await;

            if cockpit_active || cockpit_listening {
                protected.push(ProtectedService {
                    service: "cockpit",
                    reason: "anti-lockout: cockpit web console is active",
                });
            }
        }

        protected
    }

    /// Computes the effective list of firewalld services to open in the target zone:
    /// explicit `open_services` plus any auto-preserved management services (`ssh`, `cockpit`).
    async fn effective_open_services(
        profile: &Profile,
        paths: &SystemPaths,
    ) -> (Vec<String>, Vec<ProtectedService>) {
        let mut services = profile.network.firewall.open_services.clone();
        let protected = Self::detect_protected_management_services(profile, paths).await;
        for item in &protected {
            let svc_name = item.service.to_string();
            if !services.contains(&svc_name) {
                services.push(svc_name);
            }
        }
        (services, protected)
    }
}

#[async_trait]
impl SubsystemBackend for FirewalldBackend {
    fn name(&self) -> &'static str {
        "firewalld"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        let Some(target_zone) = &profile.network.firewall.default_zone else {
            return Ok(items);
        };
        if paths.dry_run_mode {
            items.push(DiffItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                current: "<dry-run>".to_string(),
                target: target_zone.clone(),
                shadowed_by: None,
            });
            return Ok(items);
        }

        if !Self::is_available(paths).await {
            items.push(DiffItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                current: "<firewalld inactive>".to_string(),
                target: if profile.network.firewall.required {
                    format!("{} (REQUIRED - will fail)", target_zone)
                } else {
                    format!("{} (skipped while inactive)", target_zone)
                },
                shadowed_by: None,
            });
            return Ok(items);
        }

        let current_zone = paths.ops.firewalld_default_zone().await?;
        if &current_zone != target_zone {
            items.push(DiffItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                current: current_zone,
                target: target_zone.clone(),
                shadowed_by: None,
            });
        }

        let active_svcs = paths
            .ops
            .firewalld_runtime_services(target_zone)
            .await
            .unwrap_or_default();
        let (effective_svcs, protected) = Self::effective_open_services(profile, paths).await;
        for svc in &effective_svcs {
            if !active_svcs.contains(svc) {
                let target_label = if let Some(p) = protected.iter().find(|p| p.service == svc) {
                    format!("enabled ({})", p.reason)
                } else {
                    "enabled".to_string()
                };
                items.push(DiffItem {
                    subsystem: "firewalld".to_string(),
                    key: format!("service:{}", svc),
                    current: "<disabled>".to_string(),
                    target: target_label,
                    shadowed_by: None,
                });
            }
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        let Some(expected_zone) = &profile.network.firewall.default_zone else {
            return Ok(items);
        };
        if paths.dry_run_mode {
            return Ok(items);
        }

        if !Self::is_available(paths).await {
            let required = profile.network.firewall.required;
            items.push(AuditItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                status: if required {
                    AuditStatus::Drift
                } else {
                    AuditStatus::Unsupported
                },
                compliant: false,
                expected: expected_zone.clone(),
                actual: "<firewalld inactive>".to_string(),
                note: Some(if required {
                    "firewalld.service is required by this profile but is not active".to_string()
                } else {
                    "firewalld.service is not active on this host".to_string()
                }),
            });
            return Ok(items);
        }

        let actual_zone = paths.ops.firewalld_default_zone().await?;
        let zone_ok = &actual_zone == expected_zone;
        items.push(AuditItem {
            subsystem: "firewalld".to_string(),
            key: "default_zone".to_string(),
            status: if zone_ok {
                AuditStatus::Pass
            } else {
                AuditStatus::Drift
            },
            compliant: zone_ok,
            expected: expected_zone.clone(),
            actual: actual_zone.clone(),
            note: None,
        });

        let active_services = paths
            .ops
            .firewalld_runtime_services(&actual_zone)
            .await
            .unwrap_or_default();
        let (effective_svcs, protected) = Self::effective_open_services(profile, paths).await;
        for svc in &effective_svcs {
            let present = active_services.contains(svc);
            let note = protected
                .iter()
                .find(|p| p.service == svc)
                .map(|p| p.reason.to_string());
            items.push(AuditItem {
                subsystem: "firewalld".to_string(),
                key: format!("service:{}", svc),
                status: if present {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Drift
                },
                compliant: present,
                expected: "enabled".to_string(),
                actual: if present {
                    "enabled".to_string()
                } else {
                    "missing".to_string()
                },
                note,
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
        if paths.dry_run_mode {
            return Ok(());
        }
        let Some(target_zone) = &profile.network.firewall.default_zone else {
            return Ok(());
        };
        if !Self::is_available(paths).await {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(());
        }
        let previous_zone = paths.ops.firewalld_default_zone().await?.trim().to_string();
        let target_zone_preexisting_services = paths
            .ops
            .firewalld_runtime_services(target_zone)
            .await
            .unwrap_or_default();
        let target_zone_preexisting_permanent_services = paths
            .ops
            .firewalld_permanent_services(target_zone)
            .await
            .unwrap_or_default();

        let snap = FirewallSnapshot {
            previous_zone,
            previous_manifest: Self::load_manifest(paths),
            target_zone: target_zone.clone(),
            target_zone_preexisting_services,
            target_zone_preexisting_permanent_services,
        };
        fs::write(
            snap_dir.join("firewalld.json"),
            serde_json::to_string_pretty(&snap)?,
        )?;
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let Some(zone) = &profile.network.firewall.default_zone else {
            return Ok(BackendOutcome::default());
        };
        if !Self::is_available(paths).await {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            warn!(
                "firewalld.service is not active; skipping firewall zone '{}' for profile '{}'",
                zone, profile.meta.name
            );
            return Ok(BackendOutcome::default());
        }

        let valid_zones = paths.ops.firewalld_zones().await.unwrap_or_default();
        if !valid_zones.is_empty() && !valid_zones.contains(zone) {
            bail!(
                "Target firewalld zone '{}' does not exist (available: {:?})",
                zone,
                valid_zones
            );
        }

        let (effective_svcs, protected) = Self::effective_open_services(profile, paths).await;
        for item in &protected {
            if !profile
                .network
                .firewall
                .open_services
                .iter()
                .any(|s| s == item.service)
            {
                info!(
                    "Keeping firewalld service '{}' open in zone '{}' ({})",
                    item.service, zone, item.reason
                );
            }
        }

        let prev_manifest = Self::load_manifest(paths);
        for old_svc in &prev_manifest.owned_services {
            if prev_manifest.managed_zone != *zone || !effective_svcs.contains(old_svc) {
                paths
                    .ops
                    .firewalld_remove_runtime_service(&prev_manifest.managed_zone, old_svc)
                    .await
                    .ok();
            }
        }

        // Enable required + anti-lockout management services in the target zone BEFORE switching
        // default_zone and fail fast on error so a failure never strands a remote administrator.
        let _ = timeout_secs;
        let existing = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .unwrap_or_default();
        let mut newly_owned = Vec::new();
        let mut newly_managed = Vec::new();
        for svc in &effective_svcs {
            let was_already_owned =
                prev_manifest.managed_zone == *zone && prev_manifest.owned_services.contains(svc);
            if !existing.contains(svc) {
                // Pass timeout=0: rollback is managed deterministically via FirewallManifest
                // and the transient systemd timer, avoiding firewalld's internal `_timeouts`
                // dict which crashes `setDefaultZone()` -> `fw.reload()` on Python 3.15.
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed enabling required firewalld service '{}' in zone '{}'",
                            svc, zone
                        )
                    })?;
                newly_owned.push(svc.clone());
            } else if was_already_owned {
                newly_owned.push(svc.clone());
            }
            newly_managed.push(svc.clone());
            Self::save_manifest(
                paths,
                &FirewallManifest {
                    managed_zone: zone.clone(),
                    owned_services: newly_owned.clone(),
                    managed_services: newly_managed.clone(),
                },
            )?;
        }

        let current_zone = paths.ops.firewalld_default_zone().await.unwrap_or_default();
        if current_zone != *zone {
            paths
                .ops
                .firewalld_set_default_zone(zone)
                .await
                .with_context(|| format!("Failed setting default firewalld zone to '{}'", zone))?;
        }

        Self::save_manifest(
            paths,
            &FirewallManifest {
                managed_zone: zone.clone(),
                owned_services: newly_owned,
                managed_services: newly_managed,
            },
        )?;

        info!("Applied runtime firewalld zone '{}'", zone);
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let Some(zone) = &profile.network.firewall.default_zone else {
            return Ok(BackendOutcome::default());
        };
        if !Self::is_available(paths).await {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(BackendOutcome::default());
        }

        let perm_services = paths
            .ops
            .firewalld_permanent_services(zone)
            .await
            .with_context(|| format!("Failed reading permanent services for zone '{}'", zone))?;
        let manifest = Self::load_manifest(paths);

        let snap_file = snap_dir.join("firewalld.json");
        if snap_file.exists() {
            let snap: FirewallSnapshot = serde_json::from_str(&fs::read_to_string(&snap_file)?)?;
            let prev_zone = &snap.previous_manifest.managed_zone;
            if !prev_zone.is_empty() && !snap.previous_manifest.owned_services.is_empty() {
                if prev_zone == zone {
                    for old_svc in &snap.previous_manifest.owned_services {
                        if !manifest.owned_services.contains(old_svc)
                            && perm_services.contains(old_svc)
                        {
                            paths
                                .ops
                                .firewalld_remove_permanent_service(zone, old_svc)
                                .await
                                .with_context(|| {
                                    format!(
                                        "Failed removing stale service '{}' from permanent zone '{}'",
                                        old_svc, zone
                                    )
                                })?;
                        }
                    }
                } else {
                    let prev_perm_services = paths
                        .ops
                        .firewalld_permanent_services(prev_zone)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed reading permanent services for previous zone '{}'",
                                prev_zone
                            )
                        })?;
                    for old_svc in &snap.previous_manifest.owned_services {
                        if prev_perm_services.contains(old_svc) {
                            paths
                                .ops
                                .firewalld_remove_permanent_service(prev_zone, old_svc)
                                .await
                                .with_context(|| {
                                    format!(
                                        "Failed removing stale service '{}' from previous permanent zone '{}'",
                                        old_svc, prev_zone
                                    )
                                })?;
                        }
                    }
                }
            }
        }

        let current_zone = paths.ops.firewalld_default_zone().await.unwrap_or_default();
        if current_zone != *zone {
            paths
                .ops
                .firewalld_set_default_zone(zone)
                .await
                .with_context(|| format!("Failed persisting default firewalld zone '{}'", zone))?;
        }

        let mut updated_manifest = manifest;
        let to_persist = if updated_manifest.managed_services.is_empty() {
            updated_manifest.owned_services.clone()
        } else {
            updated_manifest.managed_services.clone()
        };
        // Services are enabled with timeout=0 at apply time, so their runtime state is already
        // final. Never remove and re-add them here: that briefly closes e.g. `ssh`, and if the
        // re-add failed it would stay closed (rollback only restores services this tool owns).
        let runtime_services = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed reading runtime services for zone '{}'", zone))?;
        for svc in &to_persist {
            if !runtime_services.contains(svc) {
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!("Failed enabling runtime service '{}' in '{}'", svc, zone)
                    })?;
            }
            if !perm_services.contains(svc) {
                paths
                    .ops
                    .firewalld_add_permanent_service(zone, svc)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed persisting permanent firewalld service '{}' in zone '{}'",
                            svc, zone
                        )
                    })?;
                if !updated_manifest.owned_services.contains(svc) {
                    updated_manifest.owned_services.push(svc.clone());
                }
            }
        }
        Self::save_manifest(paths, &updated_manifest)?;
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let snap_file = snap_dir.join("firewalld.json");
        if snap_file.exists() {
            let snap: FirewallSnapshot = serde_json::from_str(&fs::read_to_string(snap_file)?)?;
            let current_manifest = Self::load_manifest(paths);
            for svc in &current_manifest.owned_services {
                if !snap.target_zone_preexisting_services.contains(svc) {
                    paths
                        .ops
                        .firewalld_remove_runtime_service(&current_manifest.managed_zone, svc)
                        .await
                        .ok();
                }
            }

            let current_zone = paths.ops.firewalld_default_zone().await.unwrap_or_default();
            if current_zone != snap.previous_zone {
                paths
                    .ops
                    .firewalld_set_default_zone(&snap.previous_zone)
                    .await?;
            }

            for svc in &snap.previous_manifest.owned_services {
                paths
                    .ops
                    .firewalld_add_runtime_service(&snap.previous_zone, svc, 0)
                    .await
                    .ok();
            }

            Self::save_manifest(paths, &snap.previous_manifest)?;
        }
        Ok(BackendOutcome::default())
    }
}
