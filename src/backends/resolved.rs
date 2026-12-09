use super::{
    atomic_write_synced, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome, DiffItem,
    SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Result};
use async_trait::async_trait;
use std::fs;
use std::path::Path;
use tracing::warn;

pub struct ResolvedBackend;

const MANAGED_REL: &str = "systemd/resolved.conf.d/80-secure-profiled-managed.conf";
const PENDING_REL: &str = "systemd/resolved.conf.d/85-secure-profiled-pending.conf";

impl ResolvedBackend {
    fn has_any_setting(profile: &Profile) -> bool {
        let r = &profile.network.resolved;
        r.dnssec.is_some()
            || r.dns_over_tls.is_some()
            || r.llmnr.is_some()
            || r.multicast_dns.is_some()
    }

    fn render(profile: &Profile) -> String {
        let mut lines = vec![
            format!("# Managed by secure-profiled (profile: {})", profile.meta.name),
            "[Resolve]".to_string(),
        ];
        if let Some(v) = &profile.network.resolved.dnssec {
            lines.push(format!("DNSSEC={}", v));
        }
        if let Some(v) = &profile.network.resolved.dns_over_tls {
            lines.push(format!("DNSOverTLS={}", v));
        }
        if let Some(v) = &profile.network.resolved.llmnr {
            lines.push(format!("LLMNR={}", v));
        }
        if let Some(v) = &profile.network.resolved.multicast_dns {
            lines.push(format!("MulticastDNS={}", v));
        }
        lines.join("\n") + "\n"
    }

    async fn is_available(paths: &SystemPaths) -> bool {
        if paths.dry_run_mode {
            return true;
        }
        paths.ops.is_unit_active("systemd-resolved.service").await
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
        if !Self::has_any_setting(profile) {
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
        let etc_file = paths.etc_root.join(MANAGED_REL);
        let current_content = fs::read_to_string(&etc_file).unwrap_or_default();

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
        if !Self::has_any_setting(profile) {
            return Ok(Vec::new());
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
        let etc_file = paths.etc_root.join(MANAGED_REL);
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
                ("DNSOverTLS", profile.network.resolved.dns_over_tls.as_deref()),
                ("LLMNR", profile.network.resolved.llmnr.as_deref()),
                ("MulticastDNS", profile.network.resolved.multicast_dns.as_deref()),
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
                            Some("Live D-Bus property overridden by higher-priority drop-in".to_string())
                        },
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
        if Self::has_any_setting(profile) && !Self::is_available(paths).await {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(());
        }
        let etc_file = paths.etc_root.join(MANAGED_REL);
        if etc_file.exists() {
            fs::copy(&etc_file, snap_dir.join("resolved-etc.conf"))?;
        }
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        if !Self::has_any_setting(profile) {
            return Ok(BackendOutcome::default());
        }
        if !Self::is_available(paths).await {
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
        let run_pending = paths.run_root.join(PENDING_REL);
        atomic_write_synced(&run_pending, &Self::render(profile))?;
        Self::reload_resolved(paths).await?;
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        if !Self::has_any_setting(profile) {
            return Ok(BackendOutcome::default());
        }
        if !Self::is_available(paths).await {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(BackendOutcome::default());
        }
        let etc_file = paths.etc_root.join(MANAGED_REL);
        atomic_write_synced(&etc_file, &Self::render(profile))?;
        relabel_if_selinux(paths, &etc_file).await;

        let run_pending = paths.run_root.join(PENDING_REL);
        if run_pending.exists() {
            fs::remove_file(&run_pending).ok();
            if let Some(parent) = run_pending.parent() {
                fs::remove_dir(parent).ok();
            }
        }
        Self::reload_resolved(paths).await?;
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let run_pending = paths.run_root.join(PENDING_REL);
        let had_pending = run_pending.exists();
        if had_pending {
            fs::remove_file(&run_pending)?;
            if let Some(parent) = run_pending.parent() {
                fs::remove_dir(parent).ok();
            }
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        let etc_bak = snap_dir.join("resolved-etc.conf");
        let mut changed = had_pending;
        if etc_bak.exists() {
            let orig = fs::read_to_string(&etc_bak)?;
            if fs::read_to_string(&etc_file).ok().as_deref() != Some(orig.as_str()) {
                atomic_write_synced(&etc_file, &orig)?;
                relabel_if_selinux(paths, &etc_file).await;
                changed = true;
            }
        } else if etc_file.exists() {
            fs::remove_file(&etc_file)?;
            if let Some(parent) = etc_file.parent() {
                fs::remove_dir(parent).ok();
            }
            changed = true;
        }

        if changed {
            Self::reload_resolved(paths).await?;
        }
        Ok(BackendOutcome::default())
    }
}
