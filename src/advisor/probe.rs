use crate::backends::{atomic_write_synced_and_root, SystemPaths};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::time::Duration;

pub(crate) const PROBE_DROPIN_NAME: &str = "90-secure-profiled-probe.conf";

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

pub(crate) async fn apply_and_test_probe_set(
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
    atomic_write_synced_and_root(
        &probe_path,
        &render_probe_dropin(directives),
        paths.dry_run_root_opt(),
    )?;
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

pub(crate) async fn cleanup_probe_dropin(paths: &SystemPaths, unit: &str) -> Result<()> {
    let probe_path = paths
        .run_root
        .join(format!("systemd/system/{}.d/{}", unit, PROBE_DROPIN_NAME));
    let mut errs = Vec::new();
    if probe_path.exists() {
        if let Err(e) = crate::dry_run::remove_file_with_root(paths.dry_run_root_opt(), &probe_path)
        {
            errs.push(format!(
                "Failed removing temporary probe drop-in {}; unit may still run with probe overrides: {}",
                probe_path.display(),
                e
            ));
        } else if let Some(parent) = probe_path.parent() {
            crate::dry_run::remove_dir_with_root(paths.dry_run_root_opt(), parent).ok();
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
