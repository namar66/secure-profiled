use super::{
    atomic_write_synced_and_root, AuditItem, AuditStatus, BackendOutcome, DiffItem,
    SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;
use tracing::{info, warn};

const FIREWALLD_DBUS_READY_ATTEMPTS: usize = 300;
const FIREWALLD_DBUS_RETRY_DELAY: Duration = Duration::from_millis(100);

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
struct FirewallManifest {
    managed_zone: String,
    /// Services that did not exist in runtime `managed_zone` before secure-profiled added them.
    #[serde(alias = "owned_services")]
    owned_runtime_services: Vec<String>,
    /// Services that did not exist in permanent `managed_zone` before secure-profiled persisted them.
    #[serde(default)]
    owned_permanent_services: Vec<String>,
    /// All services required/managed in `managed_zone` (including preexisting ones).
    #[serde(default)]
    managed_services: Vec<String>,
    /// Write-ahead intent: runtime service currently being added (cleaned up on rollback even if interrupted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_runtime_add: Option<String>,
    /// Write-ahead intent: permanent service currently being added (cleaned up on rollback even if interrupted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_permanent_add: Option<String>,
    /// Non-standard ports (`<port>/<proto>`, e.g. `2222/tcp`) added to runtime `managed_zone`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    owned_runtime_ports: Vec<String>,
    /// Non-standard ports added to permanent `managed_zone`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    owned_permanent_ports: Vec<String>,
    /// All managed ports in `managed_zone` (including preexisting ones).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    managed_ports: Vec<String>,
    /// Write-ahead intent: runtime port currently being added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_runtime_port_add: Option<String>,
    /// Write-ahead intent: permanent port currently being added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_permanent_port_add: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FirewallSnapshot {
    previous_zone: String,
    previous_manifest: FirewallManifest,
    target_zone: String,
    target_zone_preexisting_services: Vec<String>,
    #[serde(default)]
    target_zone_preexisting_permanent_services: Vec<String>,
    #[serde(default)]
    target_zone_preexisting_ports: Vec<String>,
    #[serde(default)]
    target_zone_preexisting_permanent_ports: Vec<String>,
}

fn parse_port_spec<'a>(spec: &'a str, label: &str) -> Result<(&'a str, &'a str)> {
    let Some((port_str, proto)) = spec.split_once('/') else {
        bail!(
            "Invalid port specification '{}' in {} (expected '<port>/<proto>')",
            spec,
            label
        );
    };
    let port: u16 = port_str.parse().with_context(|| {
        format!(
            "Invalid port number '{}' in {} ('{}')",
            port_str, label, spec
        )
    })?;
    if port == 0 || port_str != port.to_string() {
        bail!(
            "Invalid non-canonical or zero port '{}' in {} ('{}')",
            port_str,
            label,
            spec
        );
    }
    if !matches!(proto, "tcp" | "udp") {
        bail!("Unsupported protocol '{}' in {} ('{}')", proto, label, spec);
    }
    Ok((port_str, proto))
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

    fn load_manifest(paths: &SystemPaths) -> Result<FirewallManifest> {
        let p = Self::manifest_path(paths);
        match fs::read_to_string(&p) {
            Ok(s) => serde_json::from_str::<FirewallManifest>(&s).with_context(|| {
                format!(
                    "Corrupted firewalld ownership manifest at {}; refusing to guess service ownership",
                    p.display()
                )
            }),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(FirewallManifest::default()),
            Err(e) => Err(e).with_context(|| format!("Failed reading {}", p.display())),
        }
    }

    fn save_manifest(paths: &SystemPaths, manifest: &FirewallManifest) -> Result<()> {
        let p = Self::manifest_path(paths);
        atomic_write_synced_and_root(
            &p,
            &serde_json::to_string_pretty(manifest)?,
            paths.dry_run_root_opt(),
        )
    }

    /// Strictly parses and validates `firewalld-owned.json` using the exact backend schema.
    /// Returns `Ok(warnings)` for valid manifests with non-fatal caveats (e.g. pending write-ahead
    /// entries or duplicates), or `Err` when malformed or violating schema invariants.
    pub fn validate_manifest_json(raw: &str) -> Result<Vec<String>> {
        let manifest: FirewallManifest = serde_json::from_str(raw)
            .with_context(|| "Manifest does not match FirewallManifest schema")?;
        let mut warnings = Vec::new();

        if !manifest.managed_zone.is_empty() {
            crate::validation::validate_token(
                &manifest.managed_zone,
                "firewalld manifest managed_zone",
            )?;
        } else if !manifest.owned_runtime_services.is_empty()
            || !manifest.owned_permanent_services.is_empty()
            || !manifest.managed_services.is_empty()
            || manifest.pending_runtime_add.is_some()
            || manifest.pending_permanent_add.is_some()
            || !manifest.owned_runtime_ports.is_empty()
            || !manifest.owned_permanent_ports.is_empty()
            || !manifest.managed_ports.is_empty()
            || manifest.pending_runtime_port_add.is_some()
            || manifest.pending_permanent_port_add.is_some()
        {
            bail!(
                "Manifest has empty managed_zone alongside recorded services, ports, or pending entries"
            );
        }

        for (label, list) in [
            ("owned_runtime_services", &manifest.owned_runtime_services),
            (
                "owned_permanent_services",
                &manifest.owned_permanent_services,
            ),
            ("managed_services", &manifest.managed_services),
        ] {
            let mut seen = BTreeSet::new();
            for svc in list {
                crate::validation::validate_token(svc, &format!("firewalld manifest {}", label))?;
                if !seen.insert(svc.as_str()) {
                    warnings.push(format!("duplicate service '{}' in {}", svc, label));
                }
            }
        }

        for (label, list) in [
            ("owned_runtime_ports", &manifest.owned_runtime_ports),
            ("owned_permanent_ports", &manifest.owned_permanent_ports),
            ("managed_ports", &manifest.managed_ports),
        ] {
            let mut seen = BTreeSet::new();
            for port_spec in list {
                parse_port_spec(port_spec, &format!("firewalld manifest {}", label))?;
                if !seen.insert(port_spec.as_str()) {
                    warnings.push(format!("duplicate port '{}' in {}", port_spec, label));
                }
            }
        }

        if let Some(ref svc) = manifest.pending_runtime_add {
            crate::validation::validate_token(svc, "firewalld manifest pending_runtime_add")?;
            warnings.push(format!("pending_runtime_add left set for '{}'", svc));
        }
        if let Some(ref svc) = manifest.pending_permanent_add {
            crate::validation::validate_token(svc, "firewalld manifest pending_permanent_add")?;
            warnings.push(format!("pending_permanent_add left set for '{}'", svc));
        }
        if let Some(ref port_spec) = manifest.pending_runtime_port_add {
            parse_port_spec(port_spec, "firewalld manifest pending_runtime_port_add")?;
            warnings.push(format!(
                "pending_runtime_port_add left set for '{}'",
                port_spec
            ));
        }
        if let Some(ref port_spec) = manifest.pending_permanent_port_add {
            parse_port_spec(port_spec, "firewalld manifest pending_permanent_port_add")?;
            warnings.push(format!(
                "pending_permanent_port_add left set for '{}'",
                port_spec
            ));
        }

        Ok(warnings)
    }

    async fn is_available(paths: &SystemPaths) -> bool {
        if paths.dry_run_mode {
            return true;
        }
        paths.ops.is_unit_active("firewalld.service").await
    }

    /// Fallible unit-state probe for transactional paths (TX-01): distinguishes an actually
    /// inactive/not-found `firewalld.service` from a `systemctl` spawn/timeout/query failure.
    async fn is_available_checked(paths: &SystemPaths) -> Result<bool> {
        if paths.dry_run_mode {
            return Ok(true);
        }
        let props = paths
            .ops
            .query_unit_properties("firewalld.service", &["LoadState", "ActiveState"])
            .await
            .with_context(|| "Failed querying firewalld.service state")?;
        let active_state = props
            .get("ActiveState")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Incomplete systemctl show output for firewalld.service (missing ActiveState)"
                )
            })?;
        Ok(matches!(active_state, "active" | "reloading"))
    }

    /// TX-14: D-Bus errors that are transient while firewalld (re)starts and are therefore
    /// retryable in `default_zone_for_rollback`. The allowlist is deliberately exactly these
    /// four well-known `org.freedesktop.DBus.Error.*` names: `Spawn.*` activation failures
    /// stay in separate triage and every other error (`AccessDenied`, `AuthFailed`,
    /// `InvalidArgs`, I/O failures, ...) fails closed immediately without a retry.
    ///
    /// Matching is fully typed instead of substring matching on the rendered message: the
    /// production `firewalld_default_zone` path only surfaces `zbus::Error` (the anyhow
    /// downcast also sees through any context added later), and zbus delivers D-Bus error
    /// replies whose name is defined by `zbus::fdo::Error` — which covers all four
    /// allowlisted names — as `zbus::Error::FDO`. An unrelated error that merely mentions
    /// an error name can therefore never trigger a retry.
    fn is_retryable_rollback_dbus_error(error: &anyhow::Error) -> bool {
        let Some(zbus::Error::FDO(source)) = error.downcast_ref::<zbus::Error>() else {
            return false;
        };
        matches!(
            source.as_ref(),
            zbus::fdo::Error::ServiceUnknown(_)
                | zbus::fdo::Error::NameHasNoOwner(_)
                | zbus::fdo::Error::NoReply(_)
                | zbus::fdo::Error::Disconnected(_)
        )
    }

    async fn default_zone_for_rollback(paths: &SystemPaths) -> Result<String> {
        for attempt in 1..=FIREWALLD_DBUS_READY_ATTEMPTS {
            match paths.ops.firewalld_default_zone().await {
                Ok(zone) => return Ok(zone),
                Err(error)
                    if attempt < FIREWALLD_DBUS_READY_ATTEMPTS
                        && Self::is_retryable_rollback_dbus_error(&error) =>
                {
                    if attempt == 1 {
                        warn!(
                            "firewalld D-Bus is not ready during rollback; retrying for up to 30 seconds"
                        );
                    }
                    tokio::time::sleep(FIREWALLD_DBUS_RETRY_DELAY).await;
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("firewalld D-Bus retry loop always returns")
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
            let ssh_listening = paths.ops.has_ssh_listener().await;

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

    async fn is_management_channel_actively_connected(paths: &SystemPaths, svc: &str) -> bool {
        if paths.dry_run_mode {
            return false;
        }
        match svc {
            "ssh" => paths.ops.has_active_remote_ssh_session().await,
            "cockpit" => {
                paths.ops.is_unit_active("cockpit.socket").await
                    || paths.ops.is_unit_active("cockpit.service").await
                    || paths.ops.is_tcp_port_listening(9090).await
            }
            _ => false,
        }
    }

    /// Detects verified non-22 TCP listening ports owned by a host-root SSH server executable
    /// (`sshd`, `sshd-session`, `sshd-auth`, `dropbear`) when `preserve_ssh = true`.
    /// Relies strictly on PR-1S verified host-root LISTEN evidence; never opens ports for
    /// unknown/unreadable or unprivileged sockets.
    async fn detect_protected_ssh_ports(profile: &Profile, paths: &SystemPaths) -> Vec<String> {
        if paths.dry_run_mode || !profile.network.firewall.preserve_ssh {
            return Vec::new();
        }
        let mut ports = BTreeSet::new();
        for port in paths.ops.verified_ssh_listen_ports().await {
            if port != 0 && port != 22 {
                ports.insert(format!("{}/tcp", port));
            }
        }
        ports.into_iter().collect()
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

    async fn verify_health_checks(profile: &Profile, paths: &SystemPaths) -> Result<()> {
        if profile.checks.verify_default_route {
            let has_route = paths.ops.has_default_route().await.with_context(|| {
                "Health check failed while inspecting default route after firewalld confirm"
            })?;
            if !has_route {
                bail!("Health check failed: no default route after firewalld zone switch");
            }
        }
        if let Some(host) = &profile.checks.verify_dns_host {
            paths.ops.resolve_dns_host(host).await.with_context(|| {
                format!("Health check failed resolving DNS host '{host}' after firewalld confirm")
            })?;
        }
        Ok(())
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
            if profile.network.firewall.required
                && !paths.dry_run_mode
                && !Self::is_available(paths).await
            {
                items.push(DiffItem {
                    subsystem: "firewalld".to_string(),
                    key: "service".to_string(),
                    current: "<firewalld inactive>".to_string(),
                    target: "active (REQUIRED - will fail)".to_string(),
                    shadowed_by: None,
                });
            }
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
            .with_context(|| {
                format!(
                    "Failed reading runtime services for firewalld zone '{}'",
                    target_zone
                )
            })?;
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
        if let Ok(perm_svcs) = paths.ops.firewalld_permanent_services(target_zone).await {
            for svc in &effective_svcs {
                if !perm_svcs.contains(svc) {
                    items.push(DiffItem {
                        subsystem: "firewalld".to_string(),
                        key: format!("permanent-service:{}", svc),
                        current: "<disabled>".to_string(),
                        target: "enabled (permanent)".to_string(),
                        shadowed_by: None,
                    });
                }
            }
        }
        let protected_ports = Self::detect_protected_ssh_ports(profile, paths).await;
        if !protected_ports.is_empty() {
            let active_ports = paths
                .ops
                .firewalld_runtime_ports(target_zone)
                .await
                .with_context(|| {
                    format!(
                        "Failed reading runtime ports for firewalld zone '{}'",
                        target_zone
                    )
                })?;
            for port_spec in &protected_ports {
                if !active_ports.contains(port_spec) {
                    items.push(DiffItem {
                        subsystem: "firewalld".to_string(),
                        key: format!("port:{}", port_spec),
                        current: "<closed>".to_string(),
                        target: "enabled (anti-lockout: verified non-22 SSH port)".to_string(),
                        shadowed_by: None,
                    });
                }
            }
            if let Ok(perm_ports) = paths.ops.firewalld_permanent_ports(target_zone).await {
                for port_spec in &protected_ports {
                    if !perm_ports.contains(port_spec) {
                        items.push(DiffItem {
                            subsystem: "firewalld".to_string(),
                            key: format!("permanent-port:{}", port_spec),
                            current: "<closed>".to_string(),
                            target: "enabled (permanent)".to_string(),
                            shadowed_by: None,
                        });
                    }
                }
            }
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        let Some(expected_zone) = &profile.network.firewall.default_zone else {
            if !paths.dry_run_mode && profile.network.firewall.required {
                let active = Self::is_available(paths).await;
                items.push(AuditItem {
                    subsystem: "firewalld".to_string(),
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
                        "<firewalld inactive>".to_string()
                    },
                    note: if active {
                        None
                    } else {
                        Some(
                            "firewalld.service is required by this profile but is not active"
                                .to_string(),
                        )
                    },
                });
            }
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
            .with_context(|| {
                format!(
                    "Failed reading runtime services for firewalld zone '{}'",
                    actual_zone
                )
            })?;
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
        if zone_ok {
            if let Ok(perm_services) = paths.ops.firewalld_permanent_services(expected_zone).await {
                for svc in &effective_svcs {
                    let perm_present = perm_services.contains(svc);
                    items.push(AuditItem {
                        subsystem: "firewalld".to_string(),
                        key: format!("permanent-service:{}", svc),
                        status: if perm_present {
                            AuditStatus::Pass
                        } else {
                            AuditStatus::Drift
                        },
                        compliant: perm_present,
                        expected: "enabled".to_string(),
                        actual: if perm_present {
                            "enabled".to_string()
                        } else {
                            "missing".to_string()
                        },
                        note: if perm_present {
                            None
                        } else {
                            Some(
                                "Permanent firewalld configuration is missing this service (will disappear on reload/reboot)"
                                    .to_string(),
                            )
                        },
                    });
                }
            }
        }
        let protected_ports = Self::detect_protected_ssh_ports(profile, paths).await;
        if !protected_ports.is_empty() {
            let active_ports = paths
                .ops
                .firewalld_runtime_ports(&actual_zone)
                .await
                .with_context(|| {
                    format!(
                        "Failed reading runtime ports for firewalld zone '{}'",
                        actual_zone
                    )
                })?;
            for port_spec in &protected_ports {
                let present = active_ports.contains(port_spec);
                items.push(AuditItem {
                    subsystem: "firewalld".to_string(),
                    key: format!("port:{}", port_spec),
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
                    note: Some("anti-lockout: verified non-22 SSH port".to_string()),
                });
            }
            if zone_ok {
                if let Ok(perm_ports) = paths.ops.firewalld_permanent_ports(expected_zone).await {
                    for port_spec in &protected_ports {
                        let perm_present = perm_ports.contains(port_spec);
                        items.push(AuditItem {
                            subsystem: "firewalld".to_string(),
                            key: format!("permanent-port:{}", port_spec),
                            status: if perm_present {
                                AuditStatus::Pass
                            } else {
                                AuditStatus::Drift
                            },
                            compliant: perm_present,
                            expected: "enabled".to_string(),
                            actual: if perm_present {
                                "enabled".to_string()
                            } else {
                                "missing".to_string()
                            },
                            note: if perm_present {
                                None
                            } else {
                                Some(
                                    "Permanent firewalld configuration is missing this SSH port (will disappear on reload/reboot)"
                                        .to_string(),
                                )
                            },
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
        if paths.dry_run_mode {
            return Ok(());
        }
        let Some(target_zone) = &profile.network.firewall.default_zone else {
            let previous_manifest = Self::load_manifest(paths)?;
            let has_previous_managed = !previous_manifest.managed_zone.is_empty()
                && (!previous_manifest.owned_runtime_services.is_empty()
                    || !previous_manifest.owned_permanent_services.is_empty()
                    || !previous_manifest.owned_runtime_ports.is_empty()
                    || !previous_manifest.owned_permanent_ports.is_empty());
            if !profile.network.firewall.required && !has_previous_managed {
                return Ok(());
            }
            if !Self::is_available_checked(paths).await? {
                if profile.network.firewall.required {
                    bail!(
                        "Profile '{}' requires firewalld.service, which is not active",
                        profile.meta.name
                    );
                }
                return Ok(());
            }
            if has_previous_managed {
                let previous_zone = paths
                    .ops
                    .firewalld_default_zone()
                    .await
                    .with_context(|| "Failed reading current default firewalld zone for snapshot")?
                    .trim()
                    .to_string();
                let snap = FirewallSnapshot {
                    previous_zone,
                    previous_manifest,
                    target_zone: String::new(),
                    target_zone_preexisting_services: Vec::new(),
                    target_zone_preexisting_permanent_services: Vec::new(),
                    target_zone_preexisting_ports: Vec::new(),
                    target_zone_preexisting_permanent_ports: Vec::new(),
                };
                atomic_write_synced_and_root(
                    &snap_dir.join("firewalld.json"),
                    &serde_json::to_string_pretty(&snap)?,
                    paths.dry_run_root_opt(),
                )?;
            }
            return Ok(());
        };
        if !Self::is_available_checked(paths).await? {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(());
        }
        let previous_manifest = Self::load_manifest(paths)?;
        let previous_zone = paths
            .ops
            .firewalld_default_zone()
            .await
            .with_context(|| "Failed reading current default firewalld zone for snapshot")?
            .trim()
            .to_string();
        let target_zone_preexisting_services = paths
            .ops
            .firewalld_runtime_services(target_zone)
            .await
            .with_context(|| {
                format!(
                    "Failed reading preexisting runtime services for zone '{}' during snapshot",
                    target_zone
                )
            })?;
        let target_zone_preexisting_permanent_services = paths
            .ops
            .firewalld_permanent_services(target_zone)
            .await
            .with_context(|| {
                format!(
                    "Failed reading preexisting permanent services for zone '{}' during snapshot",
                    target_zone
                )
            })?;
        let target_zone_preexisting_ports = paths
            .ops
            .firewalld_runtime_ports(target_zone)
            .await
            .with_context(|| {
                format!(
                    "Failed reading preexisting runtime ports for zone '{}' during snapshot",
                    target_zone
                )
            })?;
        let target_zone_preexisting_permanent_ports = paths
            .ops
            .firewalld_permanent_ports(target_zone)
            .await
            .with_context(|| {
                format!(
                    "Failed reading preexisting permanent ports for zone '{}' during snapshot",
                    target_zone
                )
            })?;

        let snap = FirewallSnapshot {
            previous_zone,
            previous_manifest,
            target_zone: target_zone.clone(),
            target_zone_preexisting_services,
            target_zone_preexisting_permanent_services,
            target_zone_preexisting_ports,
            target_zone_preexisting_permanent_ports,
        };
        atomic_write_synced_and_root(
            &snap_dir.join("firewalld.json"),
            &serde_json::to_string_pretty(&snap)?,
            paths.dry_run_root_opt(),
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
            let mut prev_manifest = Self::load_manifest(paths)?;
            let has_owned_runtime = !prev_manifest.managed_zone.is_empty()
                && (!prev_manifest.owned_runtime_services.is_empty()
                    || !prev_manifest.owned_runtime_ports.is_empty());
            if !profile.network.firewall.required && !has_owned_runtime {
                return Ok(BackendOutcome::default());
            }
            if !Self::is_available_checked(paths).await? {
                if profile.network.firewall.required {
                    bail!(
                        "Profile '{}' requires firewalld.service, which is not active",
                        profile.meta.name
                    );
                }
                return Ok(BackendOutcome::default());
            }
            {
                if has_owned_runtime {
                    let protected =
                        Self::detect_protected_management_services(profile, paths).await;
                    let protected_ports = Self::detect_protected_ssh_ports(profile, paths).await;
                    if !prev_manifest.owned_runtime_services.is_empty() {
                        let old_rt = paths
                            .ops
                            .firewalld_runtime_services(&prev_manifest.managed_zone)
                            .await
                            .with_context(|| {
                                format!(
                                    "Failed reading runtime services for previous managed zone '{}'",
                                    prev_manifest.managed_zone
                                )
                            })?;
                        let old_owned = prev_manifest.owned_runtime_services.clone();
                        for old_svc in &old_owned {
                            let is_protected = protected.iter().any(|p| p.service == old_svc);
                            if !is_protected && old_rt.contains(old_svc) {
                                paths
                                    .ops
                                    .firewalld_remove_runtime_service(
                                        &prev_manifest.managed_zone,
                                        old_svc,
                                    )
                                    .await
                                    .with_context(|| {
                                        format!(
                                            "Failed removing stale runtime firewalld service '{}' from zone '{}'",
                                            old_svc, prev_manifest.managed_zone
                                        )
                                    })?;
                                prev_manifest
                                    .owned_runtime_services
                                    .retain(|s| s != old_svc);
                                prev_manifest.managed_services.retain(|s| s != old_svc);
                                Self::save_manifest(paths, &prev_manifest)?;
                            }
                        }
                    }
                    if !prev_manifest.owned_runtime_ports.is_empty() {
                        let old_rt_ports = paths
                            .ops
                            .firewalld_runtime_ports(&prev_manifest.managed_zone)
                            .await
                            .with_context(|| {
                                format!(
                                    "Failed reading runtime ports for previous managed zone '{}'",
                                    prev_manifest.managed_zone
                                )
                            })?;
                        let old_owned_ports = prev_manifest.owned_runtime_ports.clone();
                        for old_port in &old_owned_ports {
                            let is_protected = protected_ports.contains(old_port);
                            if !is_protected && old_rt_ports.contains(old_port) {
                                let (port, proto) =
                                    parse_port_spec(old_port, "firewalld owned_runtime_ports")?;
                                paths
                                    .ops
                                    .firewalld_remove_runtime_port(
                                        &prev_manifest.managed_zone,
                                        port,
                                        proto,
                                    )
                                    .await
                                    .with_context(|| {
                                        format!(
                                            "Failed removing stale runtime firewalld port '{}' from zone '{}'",
                                            old_port, prev_manifest.managed_zone
                                        )
                                    })?;
                                prev_manifest.owned_runtime_ports.retain(|p| p != old_port);
                                prev_manifest.managed_ports.retain(|p| p != old_port);
                                Self::save_manifest(paths, &prev_manifest)?;
                            }
                        }
                    }
                }
            }
            return Ok(BackendOutcome::default());
        };
        if !Self::is_available_checked(paths).await? {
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
        let protected_ports = Self::detect_protected_ssh_ports(profile, paths).await;
        for port_spec in &protected_ports {
            info!(
                "Keeping verified non-22 SSH port '{}' open in zone '{}' (anti-lockout)",
                port_spec, zone
            );
        }

        let prev_manifest = Self::load_manifest(paths)?;

        // Prepare required + anti-lockout services and ports before confirm switches both runtime
        // and permanent default_zone; apply itself must not mutate the permanent default zone.
        let _ = timeout_secs;
        let existing = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed reading runtime services for zone '{}'", zone))?;
        let existing_ports = paths
            .ops
            .firewalld_runtime_ports(zone)
            .await
            .with_context(|| format!("Failed reading runtime ports for zone '{}'", zone))?;
        let preserved_perm: Vec<String> = if prev_manifest.managed_zone == *zone {
            prev_manifest.owned_permanent_services.clone()
        } else {
            Vec::new()
        };
        let preserved_perm_ports: Vec<String> = if prev_manifest.managed_zone == *zone {
            prev_manifest.owned_permanent_ports.clone()
        } else {
            Vec::new()
        };
        let mut newly_owned_runtime = Vec::new();
        let mut newly_managed = Vec::new();
        let mut newly_owned_runtime_ports = Vec::new();
        let mut newly_managed_ports = Vec::new();
        for svc in &effective_svcs {
            let was_already_owned_rt = prev_manifest.managed_zone == *zone
                && prev_manifest.owned_runtime_services.contains(svc);
            if !existing.contains(svc) {
                // Write-ahead intent before D-Bus mutation so rollback always cleans it up
                Self::save_manifest(
                    paths,
                    &FirewallManifest {
                        managed_zone: zone.clone(),
                        owned_runtime_services: newly_owned_runtime.clone(),
                        owned_permanent_services: preserved_perm.clone(),
                        managed_services: newly_managed.clone(),
                        pending_runtime_add: Some(svc.clone()),
                        pending_permanent_add: None,
                        owned_runtime_ports: newly_owned_runtime_ports.clone(),
                        owned_permanent_ports: preserved_perm_ports.clone(),
                        managed_ports: newly_managed_ports.clone(),
                        pending_runtime_port_add: None,
                        pending_permanent_port_add: None,
                    },
                )?;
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
                newly_owned_runtime.push(svc.clone());
            } else if was_already_owned_rt {
                newly_owned_runtime.push(svc.clone());
            }
            newly_managed.push(svc.clone());
            Self::save_manifest(
                paths,
                &FirewallManifest {
                    managed_zone: zone.clone(),
                    owned_runtime_services: newly_owned_runtime.clone(),
                    owned_permanent_services: preserved_perm.clone(),
                    managed_services: newly_managed.clone(),
                    pending_runtime_add: None,
                    pending_permanent_add: None,
                    owned_runtime_ports: newly_owned_runtime_ports.clone(),
                    owned_permanent_ports: preserved_perm_ports.clone(),
                    managed_ports: newly_managed_ports.clone(),
                    pending_runtime_port_add: None,
                    pending_permanent_port_add: None,
                },
            )?;
        }

        for port_spec in &protected_ports {
            let (port, proto) = parse_port_spec(port_spec, "protected SSH port")?;
            let was_already_owned_rt = prev_manifest.managed_zone == *zone
                && prev_manifest.owned_runtime_ports.contains(port_spec);
            if !existing_ports.contains(port_spec) {
                Self::save_manifest(
                    paths,
                    &FirewallManifest {
                        managed_zone: zone.clone(),
                        owned_runtime_services: newly_owned_runtime.clone(),
                        owned_permanent_services: preserved_perm.clone(),
                        managed_services: newly_managed.clone(),
                        pending_runtime_add: None,
                        pending_permanent_add: None,
                        owned_runtime_ports: newly_owned_runtime_ports.clone(),
                        owned_permanent_ports: preserved_perm_ports.clone(),
                        managed_ports: newly_managed_ports.clone(),
                        pending_runtime_port_add: Some(port_spec.clone()),
                        pending_permanent_port_add: None,
                    },
                )?;
                paths
                    .ops
                    .firewalld_add_runtime_port(zone, port, proto, 0)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed enabling protected SSH firewalld port '{}' in zone '{}'",
                            port_spec, zone
                        )
                    })?;
                newly_owned_runtime_ports.push(port_spec.clone());
            } else if was_already_owned_rt {
                newly_owned_runtime_ports.push(port_spec.clone());
            }
            newly_managed_ports.push(port_spec.clone());
            Self::save_manifest(
                paths,
                &FirewallManifest {
                    managed_zone: zone.clone(),
                    owned_runtime_services: newly_owned_runtime.clone(),
                    owned_permanent_services: preserved_perm.clone(),
                    managed_services: newly_managed.clone(),
                    pending_runtime_add: None,
                    pending_permanent_add: None,
                    owned_runtime_ports: newly_owned_runtime_ports.clone(),
                    owned_permanent_ports: preserved_perm_ports.clone(),
                    managed_ports: newly_managed_ports.clone(),
                    pending_runtime_port_add: None,
                    pending_permanent_port_add: None,
                },
            )?;
        }

        // Verify all required & anti-lockout services and ports remain active before confirm.
        let verified_svcs = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed verifying runtime services for zone '{}'", zone))?;
        for svc in &effective_svcs {
            if !verified_svcs.contains(svc) {
                // Record write-ahead intent and ownership if we had to re-create the service so
                // rollback and future profile switches stay accurate.
                Self::save_manifest(
                    paths,
                    &FirewallManifest {
                        managed_zone: zone.clone(),
                        owned_runtime_services: newly_owned_runtime.clone(),
                        owned_permanent_services: preserved_perm.clone(),
                        managed_services: newly_managed.clone(),
                        pending_runtime_add: Some(svc.clone()),
                        pending_permanent_add: None,
                        owned_runtime_ports: newly_owned_runtime_ports.clone(),
                        owned_permanent_ports: preserved_perm_ports.clone(),
                        managed_ports: newly_managed_ports.clone(),
                        pending_runtime_port_add: None,
                        pending_permanent_port_add: None,
                    },
                )?;
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed re-enabling firewalld service '{}' in zone '{}' during apply",
                            svc, zone
                        )
                    })?;
                if !newly_owned_runtime.contains(svc) {
                    newly_owned_runtime.push(svc.clone());
                }
                if !newly_managed.contains(svc) {
                    newly_managed.push(svc.clone());
                }
                Self::save_manifest(
                    paths,
                    &FirewallManifest {
                        managed_zone: zone.clone(),
                        owned_runtime_services: newly_owned_runtime.clone(),
                        owned_permanent_services: preserved_perm.clone(),
                        managed_services: newly_managed.clone(),
                        pending_runtime_add: None,
                        pending_permanent_add: None,
                        owned_runtime_ports: newly_owned_runtime_ports.clone(),
                        owned_permanent_ports: preserved_perm_ports.clone(),
                        managed_ports: newly_managed_ports.clone(),
                        pending_runtime_port_add: None,
                        pending_permanent_port_add: None,
                    },
                )?;
            }
        }
        if !protected_ports.is_empty() {
            let verified_ports = paths
                .ops
                .firewalld_runtime_ports(zone)
                .await
                .with_context(|| format!("Failed verifying runtime ports for zone '{}'", zone))?;
            for port_spec in &protected_ports {
                if !verified_ports.contains(port_spec) {
                    let (port, proto) = parse_port_spec(port_spec, "protected SSH port")?;
                    Self::save_manifest(
                        paths,
                        &FirewallManifest {
                            managed_zone: zone.clone(),
                            owned_runtime_services: newly_owned_runtime.clone(),
                            owned_permanent_services: preserved_perm.clone(),
                            managed_services: newly_managed.clone(),
                            pending_runtime_add: None,
                            pending_permanent_add: None,
                            owned_runtime_ports: newly_owned_runtime_ports.clone(),
                            owned_permanent_ports: preserved_perm_ports.clone(),
                            managed_ports: newly_managed_ports.clone(),
                            pending_runtime_port_add: Some(port_spec.clone()),
                            pending_permanent_port_add: None,
                        },
                    )?;
                    paths
                        .ops
                        .firewalld_add_runtime_port(zone, port, proto, 0)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed re-enabling firewalld port '{}' in zone '{}' during apply",
                                port_spec, zone
                            )
                        })?;
                    if !newly_owned_runtime_ports.contains(port_spec) {
                        newly_owned_runtime_ports.push(port_spec.clone());
                    }
                    if !newly_managed_ports.contains(port_spec) {
                        newly_managed_ports.push(port_spec.clone());
                    }
                    Self::save_manifest(
                        paths,
                        &FirewallManifest {
                            managed_zone: zone.clone(),
                            owned_runtime_services: newly_owned_runtime.clone(),
                            owned_permanent_services: preserved_perm.clone(),
                            managed_services: newly_managed.clone(),
                            pending_runtime_add: None,
                            pending_permanent_add: None,
                            owned_runtime_ports: newly_owned_runtime_ports.clone(),
                            owned_permanent_ports: preserved_perm_ports.clone(),
                            managed_ports: newly_managed_ports.clone(),
                            pending_runtime_port_add: None,
                            pending_permanent_port_add: None,
                        },
                    )?;
                }
            }
        }

        Self::save_manifest(
            paths,
            &FirewallManifest {
                managed_zone: zone.clone(),
                owned_runtime_services: newly_owned_runtime,
                owned_permanent_services: preserved_perm,
                managed_services: newly_managed,
                pending_runtime_add: None,
                pending_permanent_add: None,
                owned_runtime_ports: newly_owned_runtime_ports,
                owned_permanent_ports: preserved_perm_ports,
                managed_ports: newly_managed_ports,
                pending_runtime_port_add: None,
                pending_permanent_port_add: None,
            },
        )?;

        info!("Prepared runtime firewalld services for zone '{}'; default zone switch deferred to confirm", zone);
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
        let snap_file = snap_dir.join("firewalld.json");
        let Some(zone) = &profile.network.firewall.default_zone else {
            let mut manifest = Self::load_manifest(paths)?;
            if !profile.network.firewall.required
                && !snap_file.exists()
                && manifest.managed_zone.is_empty()
            {
                return Ok(BackendOutcome::default());
            }
            if !Self::is_available_checked(paths).await? {
                if profile.network.firewall.required {
                    bail!(
                        "Profile '{}' requires firewalld.service, which is not active",
                        profile.meta.name
                    );
                }
                if snap_file.exists() {
                    bail!(
                        "firewalld.service became inactive between apply and confirm for profile '{}'",
                        profile.meta.name
                    );
                }
                return Ok(BackendOutcome::default());
            }
            {
                if !manifest.managed_zone.is_empty() {
                    let has_owned_perm = !manifest.owned_permanent_services.is_empty()
                        || !manifest.owned_permanent_ports.is_empty();
                    if has_owned_perm && !snap_file.exists() {
                        bail!(
                            "Refusing to remove permanent firewalld rules for zone '{}' without snapshot ({} missing): firewalld availability changed after snapshot capture; re-run apply",
                            manifest.managed_zone,
                            snap_file.display()
                        );
                    }
                    let protected =
                        Self::detect_protected_management_services(profile, paths).await;
                    let protected_ports = Self::detect_protected_ssh_ports(profile, paths).await;
                    if !manifest.owned_permanent_services.is_empty() {
                        let prev_perm = paths
                            .ops
                            .firewalld_permanent_services(&manifest.managed_zone)
                            .await
                            .with_context(|| {
                                format!(
                                    "Failed reading permanent services for previous zone '{}'",
                                    manifest.managed_zone
                                )
                            })?;
                        let old_perm = manifest.owned_permanent_services.clone();
                        for old_svc in &old_perm {
                            let is_protected = protected.iter().any(|p| p.service == old_svc);
                            if !is_protected && prev_perm.contains(old_svc) {
                                paths
                                    .ops
                                    .firewalld_remove_permanent_service(
                                        &manifest.managed_zone,
                                        old_svc,
                                    )
                                    .await
                                    .with_context(|| {
                                        format!(
                                            "Failed removing stale permanent service '{}' from previous zone '{}'",
                                            old_svc, manifest.managed_zone
                                        )
                                    })?;
                            }
                            if !is_protected {
                                manifest.owned_permanent_services.retain(|s| s != old_svc);
                            }
                        }
                    }
                    if !manifest.owned_permanent_ports.is_empty() {
                        let prev_perm_ports = paths
                            .ops
                            .firewalld_permanent_ports(&manifest.managed_zone)
                            .await
                            .with_context(|| {
                                format!(
                                    "Failed reading permanent ports for previous zone '{}'",
                                    manifest.managed_zone
                                )
                            })?;
                        let old_perm_ports = manifest.owned_permanent_ports.clone();
                        for old_port in &old_perm_ports {
                            let is_protected = protected_ports.contains(old_port);
                            if !is_protected && prev_perm_ports.contains(old_port) {
                                let (port, proto) =
                                    parse_port_spec(old_port, "firewalld owned_permanent_ports")?;
                                paths
                                    .ops
                                    .firewalld_remove_permanent_port(
                                        &manifest.managed_zone,
                                        port,
                                        proto,
                                    )
                                    .await
                                    .with_context(|| {
                                        format!(
                                            "Failed removing stale permanent port '{}' from previous zone '{}'",
                                            old_port, manifest.managed_zone
                                        )
                                    })?;
                            }
                            if !is_protected {
                                manifest.owned_permanent_ports.retain(|p| p != old_port);
                            }
                        }
                    }
                    if manifest.owned_runtime_services.is_empty()
                        && manifest.owned_permanent_services.is_empty()
                        && manifest.owned_runtime_ports.is_empty()
                        && manifest.owned_permanent_ports.is_empty()
                    {
                        manifest.managed_zone.clear();
                        manifest.managed_services.clear();
                        manifest.managed_ports.clear();
                    }
                    Self::save_manifest(paths, &manifest)?;
                }
            }
            return Ok(BackendOutcome::default());
        };
        if !Self::is_available_checked(paths).await? {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            if snap_file.exists() {
                bail!(
                    "firewalld.service became inactive between apply and confirm for profile '{}'",
                    profile.meta.name
                );
            }
            return Ok(BackendOutcome::default());
        }

        // TX-01: Fail closed if firewalld was inactive during capture_snapshot() (no snapshot)
        // and became active before confirm — never switch default_zone without a rollback snapshot.
        if !snap_file.exists() {
            bail!(
                "Refusing to confirm firewalld zone '{}' without transaction snapshot ({} missing): firewalld became active after snapshot capture; re-run apply",
                zone,
                snap_file.display()
            );
        }
        let snap: FirewallSnapshot = serde_json::from_str(&fs::read_to_string(&snap_file)?)?;

        // TX-01 & TX-02: Always recompute effective open services and verified SSH ports during
        // confirm (e.g. if sshd/cockpit started between apply and confirm).
        let (to_persist, _protected) = Self::effective_open_services(profile, paths).await;
        let ports_to_persist = Self::detect_protected_ssh_ports(profile, paths).await;

        let perm_services = paths
            .ops
            .firewalld_permanent_services(zone)
            .await
            .with_context(|| format!("Failed reading permanent services for zone '{}'", zone))?;
        let perm_ports = paths
            .ops
            .firewalld_permanent_ports(zone)
            .await
            .with_context(|| format!("Failed reading permanent ports for zone '{}'", zone))?;
        let manifest = Self::load_manifest(paths)?;

        let mut updated_manifest = manifest;
        if updated_manifest.managed_zone != *zone {
            updated_manifest.managed_zone = zone.clone();
            updated_manifest.owned_runtime_services.clear();
            updated_manifest.owned_permanent_services.clear();
            updated_manifest.owned_runtime_ports.clear();
            updated_manifest.owned_permanent_ports.clear();
        }
        updated_manifest.managed_services = to_persist.clone();
        updated_manifest.managed_ports = ports_to_persist.clone();
        updated_manifest
            .owned_permanent_services
            .retain(|svc| to_persist.contains(svc));
        updated_manifest
            .owned_permanent_ports
            .retain(|port| ports_to_persist.contains(port));

        let runtime_services = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed reading runtime services for zone '{}'", zone))?;
        for svc in &to_persist {
            if !runtime_services.contains(svc) {
                updated_manifest.pending_runtime_add = Some(svc.clone());
                Self::save_manifest(paths, &updated_manifest)?;
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!("Failed enabling runtime service '{}' in '{}'", svc, zone)
                    })?;
                updated_manifest.pending_runtime_add = None;
                if !updated_manifest.owned_runtime_services.contains(svc) {
                    updated_manifest.owned_runtime_services.push(svc.clone());
                }
                Self::save_manifest(paths, &updated_manifest)?;
            }
            if !perm_services.contains(svc) {
                updated_manifest.pending_permanent_add = Some(svc.clone());
                Self::save_manifest(paths, &updated_manifest)?;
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
                updated_manifest.pending_permanent_add = None;
                if !updated_manifest.owned_permanent_services.contains(svc) {
                    updated_manifest.owned_permanent_services.push(svc.clone());
                }
                Self::save_manifest(paths, &updated_manifest)?;
            }
        }

        if !ports_to_persist.is_empty() {
            let runtime_ports = paths
                .ops
                .firewalld_runtime_ports(zone)
                .await
                .with_context(|| format!("Failed reading runtime ports for zone '{}'", zone))?;
            for port_spec in &ports_to_persist {
                let (port, proto) = parse_port_spec(port_spec, "protected SSH port")?;
                if !runtime_ports.contains(port_spec) {
                    updated_manifest.pending_runtime_port_add = Some(port_spec.clone());
                    Self::save_manifest(paths, &updated_manifest)?;
                    paths
                        .ops
                        .firewalld_add_runtime_port(zone, port, proto, 0)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed enabling runtime SSH port '{}' in '{}'",
                                port_spec, zone
                            )
                        })?;
                    updated_manifest.pending_runtime_port_add = None;
                    if !updated_manifest.owned_runtime_ports.contains(port_spec) {
                        updated_manifest.owned_runtime_ports.push(port_spec.clone());
                    }
                    Self::save_manifest(paths, &updated_manifest)?;
                }
                if !perm_ports.contains(port_spec) {
                    updated_manifest.pending_permanent_port_add = Some(port_spec.clone());
                    Self::save_manifest(paths, &updated_manifest)?;
                    paths
                        .ops
                        .firewalld_add_permanent_port(zone, port, proto)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed persisting permanent firewalld SSH port '{}' in zone '{}'",
                                port_spec, zone
                            )
                        })?;
                    updated_manifest.pending_permanent_port_add = None;
                    if !updated_manifest.owned_permanent_ports.contains(port_spec) {
                        updated_manifest
                            .owned_permanent_ports
                            .push(port_spec.clone());
                    }
                    Self::save_manifest(paths, &updated_manifest)?;
                }
            }
        }

        let current_zone = paths
            .ops
            .firewalld_default_zone()
            .await
            .with_context(|| "Failed reading current default firewalld zone")?;
        if current_zone != *zone {
            paths
                .ops
                .firewalld_set_default_zone(zone)
                .await
                .with_context(|| format!("Failed persisting default firewalld zone '{}'", zone))?;
        }

        let post_switch_runtime = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed verifying runtime services for zone '{}'", zone))?;
        for svc in &to_persist {
            if !post_switch_runtime.contains(svc) {
                updated_manifest.pending_runtime_add = Some(svc.clone());
                Self::save_manifest(paths, &updated_manifest)?;
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!("Failed re-enabling runtime service '{}' in '{}'", svc, zone)
                    })?;
                updated_manifest.pending_runtime_add = None;
                if !updated_manifest.owned_runtime_services.contains(svc) {
                    updated_manifest.owned_runtime_services.push(svc.clone());
                }
                Self::save_manifest(paths, &updated_manifest)?;
            }
        }
        if !ports_to_persist.is_empty() {
            let post_switch_runtime_ports = paths
                .ops
                .firewalld_runtime_ports(zone)
                .await
                .with_context(|| format!("Failed verifying runtime ports for zone '{}'", zone))?;
            for port_spec in &ports_to_persist {
                if !post_switch_runtime_ports.contains(port_spec) {
                    let (port, proto) = parse_port_spec(port_spec, "protected SSH port")?;
                    updated_manifest.pending_runtime_port_add = Some(port_spec.clone());
                    Self::save_manifest(paths, &updated_manifest)?;
                    paths
                        .ops
                        .firewalld_add_runtime_port(zone, port, proto, 0)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed re-enabling runtime SSH port '{}' in '{}'",
                                port_spec, zone
                            )
                        })?;
                    updated_manifest.pending_runtime_port_add = None;
                    if !updated_manifest.owned_runtime_ports.contains(port_spec) {
                        updated_manifest.owned_runtime_ports.push(port_spec.clone());
                    }
                    Self::save_manifest(paths, &updated_manifest)?;
                }
            }
        }

        let prev_zone = &snap.previous_manifest.managed_zone;
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_runtime_services.is_empty() {
            let prev_rt_services = paths
                .ops
                .firewalld_runtime_services(prev_zone)
                .await
                .with_context(|| {
                    format!(
                        "Failed reading runtime services for previous zone '{}'",
                        prev_zone
                    )
                })?;
            for old_svc in &snap.previous_manifest.owned_runtime_services {
                if (prev_zone != zone || !to_persist.contains(old_svc))
                    && prev_rt_services.contains(old_svc)
                {
                    paths
                        .ops
                        .firewalld_remove_runtime_service(prev_zone, old_svc)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed removing stale runtime service '{}' from previous zone '{}'",
                                old_svc, prev_zone
                            )
                        })?;
                }
            }
        }
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_runtime_ports.is_empty() {
            let prev_rt_ports = paths
                .ops
                .firewalld_runtime_ports(prev_zone)
                .await
                .with_context(|| {
                    format!(
                        "Failed reading runtime ports for previous zone '{}'",
                        prev_zone
                    )
                })?;
            for old_port in &snap.previous_manifest.owned_runtime_ports {
                if (prev_zone != zone || !ports_to_persist.contains(old_port))
                    && prev_rt_ports.contains(old_port)
                {
                    let (port, proto) =
                        parse_port_spec(old_port, "previous firewalld owned_runtime_ports")?;
                    paths
                        .ops
                        .firewalld_remove_runtime_port(prev_zone, port, proto)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed removing stale runtime port '{}' from previous zone '{}'",
                                old_port, prev_zone
                            )
                        })?;
                }
            }
        }
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_services.is_empty() {
            if prev_zone == zone {
                for old_svc in &snap.previous_manifest.owned_permanent_services {
                    if !to_persist.contains(old_svc) && perm_services.contains(old_svc) {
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
                for old_svc in &snap.previous_manifest.owned_permanent_services {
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
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_ports.is_empty() {
            if prev_zone == zone {
                for old_port in &snap.previous_manifest.owned_permanent_ports {
                    if !ports_to_persist.contains(old_port) && perm_ports.contains(old_port) {
                        let (port, proto) =
                            parse_port_spec(old_port, "previous firewalld owned_permanent_ports")?;
                        paths
                            .ops
                            .firewalld_remove_permanent_port(zone, port, proto)
                            .await
                            .with_context(|| {
                                format!(
                                    "Failed removing stale port '{}' from permanent zone '{}'",
                                    old_port, zone
                                )
                            })?;
                    }
                }
            } else {
                let prev_perm_ports = paths
                    .ops
                    .firewalld_permanent_ports(prev_zone)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed reading permanent ports for previous zone '{}'",
                            prev_zone
                        )
                    })?;
                for old_port in &snap.previous_manifest.owned_permanent_ports {
                    if prev_perm_ports.contains(old_port) {
                        let (port, proto) =
                            parse_port_spec(old_port, "previous firewalld owned_permanent_ports")?;
                        paths
                            .ops
                            .firewalld_remove_permanent_port(prev_zone, port, proto)
                            .await
                            .with_context(|| {
                                format!(
                                    "Failed removing stale port '{}' from previous permanent zone '{}'",
                                    old_port, prev_zone
                                )
                            })?;
                    }
                }
            }
        }
        Self::verify_health_checks(profile, paths).await?;
        Self::save_manifest(paths, &updated_manifest)?;
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let snap_file = snap_dir.join("firewalld.json");
        if !snap_file.exists() {
            return Ok(BackendOutcome::default());
        }

        let snap: FirewallSnapshot = serde_json::from_str(&fs::read_to_string(snap_file)?)?;
        let current_manifest = Self::load_manifest(paths)?;
        let mut errors: Vec<String> = Vec::new();

        // 1. Restore the previous default zone FIRST so removing temporary services from a
        //    restrictive zone (e.g. `drop`) can never sever active SSH/Cockpit access mid-rollback.
        let mut zone_restored = false;
        match Self::default_zone_for_rollback(paths).await {
            Ok(current_zone) => {
                if current_zone == snap.previous_zone {
                    zone_restored = true;
                } else {
                    match paths
                        .ops
                        .firewalld_set_default_zone(&snap.previous_zone)
                        .await
                    {
                        Ok(()) => zone_restored = true,
                        Err(e) => errors.push(format!(
                            "Failed restoring default zone '{}': {}",
                            snap.previous_zone, e
                        )),
                    }
                }
            }
            Err(e) => {
                errors.push(format!("Failed reading current default zone: {}", e));
                match paths
                    .ops
                    .firewalld_set_default_zone(&snap.previous_zone)
                    .await
                {
                    Ok(()) => zone_restored = true,
                    Err(set_e) => errors.push(format!(
                        "Failed restoring default zone '{}': {}",
                        snap.previous_zone, set_e
                    )),
                }
            }
        }

        // 2. Restore any runtime services and ports owned in the previous managed zone
        let prev_rt_zone = if !snap.previous_manifest.managed_zone.is_empty() {
            &snap.previous_manifest.managed_zone
        } else {
            &snap.previous_zone
        };
        if !prev_rt_zone.is_empty() && !snap.previous_manifest.owned_runtime_services.is_empty() {
            match paths.ops.firewalld_runtime_services(prev_rt_zone).await {
                Ok(prev_rt) => {
                    for svc in &snap.previous_manifest.owned_runtime_services {
                        if !prev_rt.contains(svc) {
                            if let Err(e) = paths
                                .ops
                                .firewalld_add_runtime_service(prev_rt_zone, svc, 0)
                                .await
                            {
                                errors.push(format!(
                                    "Failed restoring runtime service '{}' in '{}': {}",
                                    svc, prev_rt_zone, e
                                ));
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading runtime services for previous zone '{}': {}",
                    prev_rt_zone, e
                )),
            }
        }
        if !prev_rt_zone.is_empty() && !snap.previous_manifest.owned_runtime_ports.is_empty() {
            match paths.ops.firewalld_runtime_ports(prev_rt_zone).await {
                Ok(prev_rt_ports) => {
                    for port_spec in &snap.previous_manifest.owned_runtime_ports {
                        if !prev_rt_ports.contains(port_spec) {
                            match parse_port_spec(port_spec, "previous owned_runtime_ports") {
                                Ok((port, proto)) => {
                                    if let Err(e) = paths
                                        .ops
                                        .firewalld_add_runtime_port(prev_rt_zone, port, proto, 0)
                                        .await
                                    {
                                        errors.push(format!(
                                            "Failed restoring runtime port '{}' in '{}': {}",
                                            port_spec, prev_rt_zone, e
                                        ));
                                    }
                                }
                                Err(e) => errors.push(e.to_string()),
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading runtime ports for previous zone '{}': {}",
                    prev_rt_zone, e
                )),
            }
        }

        // 3. Revert any runtime services and ports owned (or write-ahead pending) in the target zone
        let mut preserved_in_same_zone: Vec<String> = Vec::new();
        let mut preserved_ports_in_same_zone: Vec<String> = Vec::new();
        let mut rt_to_revert = current_manifest.owned_runtime_services.clone();
        if let Some(ref pend_rt) = current_manifest.pending_runtime_add {
            if !rt_to_revert.contains(pend_rt) {
                rt_to_revert.push(pend_rt.clone());
            }
        }
        if !snap.target_zone.is_empty()
            && !current_manifest.managed_zone.is_empty()
            && !rt_to_revert.is_empty()
        {
            match paths
                .ops
                .firewalld_runtime_services(&current_manifest.managed_zone)
                .await
            {
                Ok(cur_rt) => {
                    for svc in &rt_to_revert {
                        if matches!(svc.as_str(), "ssh" | "cockpit") {
                            let zone_still_active_on_failure = !zone_restored
                                && current_manifest.managed_zone != snap.previous_zone;
                            let same_zone_live_session = current_manifest.managed_zone
                                == snap.previous_zone
                                && Self::is_management_channel_actively_connected(paths, svc).await;
                            if zone_still_active_on_failure || same_zone_live_session {
                                warn!(
                                    "Preserving runtime management service '{}' in active zone '{}' during rollback to avoid severing active session",
                                    svc, current_manifest.managed_zone
                                );
                                if same_zone_live_session {
                                    preserved_in_same_zone.push(svc.clone());
                                }
                                continue;
                            }
                        }
                        if !snap.target_zone_preexisting_services.contains(svc)
                            && cur_rt.contains(svc)
                        {
                            if let Err(e) = paths
                                .ops
                                .firewalld_remove_runtime_service(
                                    &current_manifest.managed_zone,
                                    svc,
                                )
                                .await
                            {
                                errors.push(format!(
                                    "Failed removing runtime service '{}' from '{}': {}",
                                    svc, current_manifest.managed_zone, e
                                ));
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading runtime services for zone '{}': {}",
                    current_manifest.managed_zone, e
                )),
            }
        }

        let mut rt_ports_to_revert = current_manifest.owned_runtime_ports.clone();
        if let Some(ref pend_port) = current_manifest.pending_runtime_port_add {
            if !rt_ports_to_revert.contains(pend_port) {
                rt_ports_to_revert.push(pend_port.clone());
            }
        }
        if !snap.target_zone.is_empty()
            && !current_manifest.managed_zone.is_empty()
            && !rt_ports_to_revert.is_empty()
        {
            match paths
                .ops
                .firewalld_runtime_ports(&current_manifest.managed_zone)
                .await
            {
                Ok(cur_rt_ports) => {
                    let live_ssh =
                        Self::is_management_channel_actively_connected(paths, "ssh").await;
                    for port_spec in &rt_ports_to_revert {
                        let zone_still_active_on_failure =
                            !zone_restored && current_manifest.managed_zone != snap.previous_zone;
                        let same_zone_live_session =
                            current_manifest.managed_zone == snap.previous_zone && live_ssh;
                        if zone_still_active_on_failure || same_zone_live_session {
                            warn!(
                                "Preserving runtime SSH port '{}' in active zone '{}' during rollback to avoid severing active session",
                                port_spec, current_manifest.managed_zone
                            );
                            if same_zone_live_session {
                                preserved_ports_in_same_zone.push(port_spec.clone());
                            }
                            continue;
                        }
                        if !snap.target_zone_preexisting_ports.contains(port_spec)
                            && cur_rt_ports.contains(port_spec)
                        {
                            match parse_port_spec(port_spec, "owned_runtime_ports") {
                                Ok((port, proto)) => {
                                    if let Err(e) = paths
                                        .ops
                                        .firewalld_remove_runtime_port(
                                            &current_manifest.managed_zone,
                                            port,
                                            proto,
                                        )
                                        .await
                                    {
                                        errors.push(format!(
                                            "Failed removing runtime port '{}' from '{}': {}",
                                            port_spec, current_manifest.managed_zone, e
                                        ));
                                    }
                                }
                                Err(e) => errors.push(e.to_string()),
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading runtime ports for zone '{}': {}",
                    current_manifest.managed_zone, e
                )),
            }
        }

        // 4. Revert any permanent services and ports added (or write-ahead pending) during a partial `confirm`
        let mut perm_to_revert = current_manifest.owned_permanent_services.clone();
        if let Some(ref pend_perm) = current_manifest.pending_permanent_add {
            if !perm_to_revert.contains(pend_perm) {
                perm_to_revert.push(pend_perm.clone());
            }
        }
        if !snap.target_zone.is_empty()
            && !current_manifest.managed_zone.is_empty()
            && !perm_to_revert.is_empty()
        {
            match paths
                .ops
                .firewalld_permanent_services(&current_manifest.managed_zone)
                .await
            {
                Ok(cur_perm) => {
                    for svc in &perm_to_revert {
                        if !snap
                            .target_zone_preexisting_permanent_services
                            .contains(svc)
                            && cur_perm.contains(svc)
                        {
                            if let Err(e) = paths
                                .ops
                                .firewalld_remove_permanent_service(
                                    &current_manifest.managed_zone,
                                    svc,
                                )
                                .await
                            {
                                errors.push(format!(
                                    "Failed removing permanent service '{}' from '{}': {}",
                                    svc, current_manifest.managed_zone, e
                                ));
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading permanent services for zone '{}': {}",
                    current_manifest.managed_zone, e
                )),
            }
        }

        let mut perm_ports_to_revert = current_manifest.owned_permanent_ports.clone();
        if let Some(ref pend_perm_port) = current_manifest.pending_permanent_port_add {
            if !perm_ports_to_revert.contains(pend_perm_port) {
                perm_ports_to_revert.push(pend_perm_port.clone());
            }
        }
        if !snap.target_zone.is_empty()
            && !current_manifest.managed_zone.is_empty()
            && !perm_ports_to_revert.is_empty()
        {
            match paths
                .ops
                .firewalld_permanent_ports(&current_manifest.managed_zone)
                .await
            {
                Ok(cur_perm_ports) => {
                    for port_spec in &perm_ports_to_revert {
                        if !snap
                            .target_zone_preexisting_permanent_ports
                            .contains(port_spec)
                            && cur_perm_ports.contains(port_spec)
                        {
                            match parse_port_spec(port_spec, "owned_permanent_ports") {
                                Ok((port, proto)) => {
                                    if let Err(e) = paths
                                        .ops
                                        .firewalld_remove_permanent_port(
                                            &current_manifest.managed_zone,
                                            port,
                                            proto,
                                        )
                                        .await
                                    {
                                        errors.push(format!(
                                            "Failed removing permanent port '{}' from '{}': {}",
                                            port_spec, current_manifest.managed_zone, e
                                        ));
                                    }
                                }
                                Err(e) => errors.push(e.to_string()),
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading permanent ports for zone '{}': {}",
                    current_manifest.managed_zone, e
                )),
            }
        }

        // 5. Re-add any permanent services and ports from `previous_manifest` that `confirm` had removed
        let prev_zone = &snap.previous_manifest.managed_zone;
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_services.is_empty() {
            match paths.ops.firewalld_permanent_services(prev_zone).await {
                Ok(cur_prev_perm) => {
                    for svc in &snap.previous_manifest.owned_permanent_services {
                        if !cur_prev_perm.contains(svc) {
                            if let Err(e) = paths
                                .ops
                                .firewalld_add_permanent_service(prev_zone, svc)
                                .await
                            {
                                errors.push(format!(
                                    "Failed restoring permanent service '{}' in '{}': {}",
                                    svc, prev_zone, e
                                ));
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading permanent services for previous zone '{}': {}",
                    prev_zone, e
                )),
            }
        }
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_ports.is_empty() {
            match paths.ops.firewalld_permanent_ports(prev_zone).await {
                Ok(cur_prev_perm_ports) => {
                    for port_spec in &snap.previous_manifest.owned_permanent_ports {
                        if !cur_prev_perm_ports.contains(port_spec) {
                            match parse_port_spec(port_spec, "previous owned_permanent_ports") {
                                Ok((port, proto)) => {
                                    if let Err(e) = paths
                                        .ops
                                        .firewalld_add_permanent_port(prev_zone, port, proto)
                                        .await
                                    {
                                        errors.push(format!(
                                            "Failed restoring permanent port '{}' in '{}': {}",
                                            port_spec, prev_zone, e
                                        ));
                                    }
                                }
                                Err(e) => errors.push(e.to_string()),
                            }
                        }
                    }
                }
                Err(e) => errors.push(format!(
                    "Failed reading permanent ports for previous zone '{}': {}",
                    prev_zone, e
                )),
            }
        }

        if !errors.is_empty() {
            bail!("{}", errors.join("; "));
        }

        // 6. Post-rollback verification: confirm live zone, runtime & permanent services and ports
        let verified_zone = paths
            .ops
            .firewalld_default_zone()
            .await
            .with_context(|| "Post-rollback firewalld zone verification failed")?;
        if verified_zone != snap.previous_zone {
            bail!(
                "Post-rollback verification failed: expected default zone '{}', got '{}'",
                snap.previous_zone,
                verified_zone
            );
        }
        if !prev_rt_zone.is_empty() && !snap.previous_manifest.owned_runtime_services.is_empty() {
            let verified_rt = paths
                .ops
                .firewalld_runtime_services(prev_rt_zone)
                .await
                .with_context(|| "Post-rollback runtime services verification failed")?;
            for svc in &snap.previous_manifest.owned_runtime_services {
                if !verified_rt.contains(svc) {
                    bail!(
                        "Post-rollback verification failed: runtime service '{}' missing from zone '{}'",
                        svc,
                        prev_rt_zone
                    );
                }
            }
        }
        if !prev_rt_zone.is_empty() && !snap.previous_manifest.owned_runtime_ports.is_empty() {
            let verified_rt_ports = paths
                .ops
                .firewalld_runtime_ports(prev_rt_zone)
                .await
                .with_context(|| "Post-rollback runtime ports verification failed")?;
            for port_spec in &snap.previous_manifest.owned_runtime_ports {
                if !verified_rt_ports.contains(port_spec) {
                    bail!(
                        "Post-rollback verification failed: runtime port '{}' missing from zone '{}'",
                        port_spec,
                        prev_rt_zone
                    );
                }
            }
        }
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_services.is_empty() {
            let verified_perm = paths
                .ops
                .firewalld_permanent_services(prev_zone)
                .await
                .with_context(|| "Post-rollback permanent services verification failed")?;
            for svc in &snap.previous_manifest.owned_permanent_services {
                if !verified_perm.contains(svc) {
                    bail!(
                        "Post-rollback verification failed: permanent service '{}' missing from zone '{}'",
                        svc,
                        prev_zone
                    );
                }
            }
        }
        if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_ports.is_empty() {
            let verified_perm_ports = paths
                .ops
                .firewalld_permanent_ports(prev_zone)
                .await
                .with_context(|| "Post-rollback permanent ports verification failed")?;
            for port_spec in &snap.previous_manifest.owned_permanent_ports {
                if !verified_perm_ports.contains(port_spec) {
                    bail!(
                        "Post-rollback verification failed: permanent port '{}' missing from zone '{}'",
                        port_spec,
                        prev_zone
                    );
                }
            }
        }

        let mut clean_prev_manifest = snap.previous_manifest;
        clean_prev_manifest.pending_runtime_add = None;
        clean_prev_manifest.pending_permanent_add = None;
        clean_prev_manifest.pending_runtime_port_add = None;
        clean_prev_manifest.pending_permanent_port_add = None;
        if !preserved_in_same_zone.is_empty() || !preserved_ports_in_same_zone.is_empty() {
            clean_prev_manifest.managed_zone = snap.previous_zone.clone();
            for svc in preserved_in_same_zone {
                if !clean_prev_manifest.owned_runtime_services.contains(&svc) {
                    clean_prev_manifest.owned_runtime_services.push(svc);
                }
            }
            for port_spec in preserved_ports_in_same_zone {
                if !clean_prev_manifest.owned_runtime_ports.contains(&port_spec) {
                    clean_prev_manifest.owned_runtime_ports.push(port_spec);
                }
            }
        }
        Self::save_manifest(paths, &clean_prev_manifest)?;
        Ok(BackendOutcome::default())
    }
}

#[cfg(test)]
mod tx14_classifier_tests {
    //! Unit coverage for the TX-14 retry classifier
    //! `FirewalldBackend::is_retryable_rollback_dbus_error`. The integration tests in
    //! `tests/firewalld_scenarios.rs` prove the observable retry contract (call counts);
    //! these tests pin the classifier's typed matching rules: allowlisted
    //! `zbus::fdo::Error` variants retry even when wrapped in anyhow context, while
    //! plain-string or lookalike errors that merely contain a canonical D-Bus error name
    //! must never retry.

    use super::FirewalldBackend;

    fn classify(error: &anyhow::Error) -> bool {
        FirewalldBackend::is_retryable_rollback_dbus_error(error)
    }

    fn fdo_error(error: zbus::fdo::Error) -> anyhow::Error {
        anyhow::Error::new(zbus::Error::from(error))
    }

    #[test]
    fn allowlisted_variants_wrapped_in_anyhow_context_are_retryable() {
        let allowlisted = [
            zbus::fdo::Error::ServiceUnknown("The name is not activatable".to_string()),
            zbus::fdo::Error::NameHasNoOwner("The name has no owner".to_string()),
            zbus::fdo::Error::NoReply(
                "Message recipient disconnected from message bus without replying".to_string(),
            ),
            zbus::fdo::Error::Disconnected("Connection is closed".to_string()),
        ];
        for variant in allowlisted {
            // Anyhow context layers must not hide the typed zbus error from the downcast.
            let error = fdo_error(variant).context("Failed reading current default firewalld zone");
            assert!(
                classify(&error),
                "allowlisted variant wrapped in context must be retryable: {error:?}"
            );
        }
    }

    #[test]
    fn plain_string_with_canonical_service_unknown_text_is_not_retryable() {
        // Strict typed contract: the canonical ServiceUnknown text as a plain anyhow
        // message (no `zbus::Error` inside) must not trigger a retry, with or without
        // an added context layer.
        let error = anyhow::anyhow!(
            "org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable"
        );
        assert!(!classify(&error));
        let wrapped = error.context("Failed reading current default firewalld zone");
        assert!(!classify(&wrapped));
    }

    #[test]
    fn typed_lookalike_description_mentioning_service_unknown_is_not_retryable() {
        // A typed but non-allowlisted variant whose description contains the canonical
        // ServiceUnknown text must not retry: matching is by variant, never substring.
        let error = fdo_error(zbus::fdo::Error::Failed(
            "org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable".to_string(),
        ));
        assert!(!classify(&error));
    }

    #[test]
    fn permanent_and_spawn_variants_are_not_retryable() {
        let not_retryable = [
            zbus::fdo::Error::AccessDenied("Access denied".to_string()),
            zbus::fdo::Error::AuthFailed("Authentication failed".to_string()),
            zbus::fdo::Error::InvalidArgs("Invalid arguments".to_string()),
            zbus::fdo::Error::SpawnFailed("Could not spawn firewalld".to_string()),
            zbus::fdo::Error::NoServer("No server is running".to_string()),
            zbus::fdo::Error::TimedOut("Connection timed out".to_string()),
        ];
        for variant in not_retryable {
            let rendered = format!("{variant:?}");
            let error = fdo_error(variant);
            assert!(
                !classify(&error),
                "non-allowlisted variant must not be retryable: {rendered}"
            );
        }
    }

    #[test]
    fn non_dbus_errors_are_not_retryable() {
        let io_error = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "ECONNREFUSED",
        ));
        assert!(!classify(&io_error));

        let zbus_io = anyhow::Error::new(zbus::Error::InputOutput(std::sync::Arc::new(
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "ECONNREFUSED"),
        )));
        assert!(!classify(&zbus_io));
    }
}
