mod fake_host_common;

use anyhow::{bail, Context, Result};
use fake_host_common::setup_host_env;
use secure_profiled::backends::{AuditStatus, SystemPaths};
use secure_profiled::posture::{evaluate_posture_report, PostureStatus};
use secure_profiled::profile::Profile;
use secure_profiled::{build_loader, build_tx_manager_with_ops, AppConfig};
use std::fs;
use std::sync::Arc;

fn install_target_units(profile: &Profile, cfg: &AppConfig) -> Result<()> {
    let unit_dir = cfg.etc_root.join("systemd/system");
    fs::create_dir_all(&unit_dir)?;
    for target in profile
        .services
        .hardening
        .targets
        .iter()
        .chain(profile.services.hardening.optional_targets.iter())
    {
        let candidates: Vec<&str> = match target.as_str() {
            "@ssh-server" => vec!["sshd.service", "ssh.service"],
            "@web-server" => vec!["nginx.service", "httpd.service", "apache2.service"],
            "@time-sync" => vec!["chronyd.service", "systemd-timesyncd.service"],
            _ if target.starts_with('@') => bail!("unknown unit alias '{target}'"),
            _ => vec![target.as_str()],
        };
        for unit in candidates {
            fs::write(unit_dir.join(unit), format!("[Unit]\nDescription={unit}\n"))?;
        }
    }
    Ok(())
}

async fn check_profile(name: &str) -> Result<String> {
    let (_tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader
        .load_resolved(name)
        .with_context(|| format!("lint failed for '{name}'"))?;
    install_target_units(&profile, &cfg)?;

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let initial_diff = mgr
        .diff(&profile)
        .await
        .with_context(|| format!("initial diff failed for '{name}'"))?;
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(60))
        .await
        .with_context(|| format!("apply failed for '{name}'"))?;
    mgr.confirm(Some(&tx.transaction_id))
        .await
        .with_context(|| format!("confirm failed for '{name}'"))?;

    let remaining_diff = mgr
        .diff(&profile)
        .await
        .with_context(|| format!("post-confirm diff failed for '{name}'"))?;
    let supported_diff: Vec<String> = remaining_diff
        .iter()
        .filter(|item| !(item.subsystem == "sysctl" && item.current == "<unsupported>"))
        .map(|item| {
            format!(
                "{}:{}: '{}' -> '{}'",
                item.subsystem, item.key, item.current, item.target
            )
        })
        .collect();
    if !supported_diff.is_empty() {
        bail!(
            "post-confirm diff for '{name}' contains supported changes: {}",
            supported_diff.join("; ")
        );
    }

    let audit = mgr
        .audit(&profile)
        .await
        .with_context(|| format!("audit failed for '{name}'"))?;
    let drift: Vec<String> = audit
        .iter()
        .filter(|item| item.status == AuditStatus::Drift)
        .map(|item| {
            format!(
                "{}:{}: expected '{}', actual '{}'",
                item.subsystem, item.key, item.expected, item.actual
            )
        })
        .collect();
    if !drift.is_empty() {
        bail!("audit drift for '{name}': {}", drift.join("; "));
    }
    let unsupported = audit
        .iter()
        .filter(|item| item.status == AuditStatus::Unsupported)
        .count();

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let posture = evaluate_posture_report(&paths, Some(&profile))
        .await
        .with_context(|| format!("posture failed for '{name}'"))?;
    if posture.active_profile.as_deref() != Some(name) {
        bail!(
            "posture active profile for '{name}' was {:?}",
            posture.active_profile
        );
    }
    if posture.items.is_empty() {
        bail!("posture for '{name}' returned no controls");
    }
    let status_count = |status| {
        posture
            .items
            .iter()
            .filter(|item| item.status == status)
            .count()
    };
    if posture.summary.secured != status_count(PostureStatus::Secured)
        || posture.summary.expected != status_count(PostureStatus::Expected)
        || posture.summary.vulnerable != status_count(PostureStatus::Vulnerable)
        || posture.summary.unsupported != status_count(PostureStatus::Unsupported)
    {
        bail!("posture summary for '{name}' does not match its controls");
    }
    if posture.summary.baseline_score.is_none() || posture.summary.profile_score.is_none() {
        bail!("posture for '{name}' returned no score");
    }

    Ok(format!(
        "{name}: initial_diff={}, audit={} ({unsupported} unsupported), posture={}, baseline={:?}, profile={:?}",
        initial_diff.len(),
        audit.len(),
        posture.items.len(),
        posture.summary.baseline_score,
        posture.summary.profile_score,
    ))
}

#[tokio::test]
async fn every_bundled_profile_passes_lint_apply_confirm_diff_audit_and_posture() {
    let (_tmp, cfg, _host) = setup_host_env();
    let names = build_loader(&cfg).list_profiles().unwrap();
    for expected in [
        "base",
        "cis-server-l1",
        "cis-server-l2",
        "cis-workstation-l1",
        "container-host",
        "desktop-gaming",
        "developer-workstation",
        "laptop-mobile",
        "server-hardened",
    ] {
        assert!(names.iter().any(|name| name == expected));
    }

    let mut failures = Vec::new();
    for name in names {
        match check_profile(&name).await {
            Ok(summary) => eprintln!("PASS {summary}"),
            Err(error) => failures.push(format!("{error:#}")),
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
