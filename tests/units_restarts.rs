//! Verifies which services get restarted, using a fake `systemctl` on PATH.
//! Lives in its own test binary because it mutates PATH.

use async_trait::async_trait;
use secure_profiled::backends::units::SystemdUnitsBackend;
use secure_profiled::backends::{
    AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use secure_profiled::profile::Profile;
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct FailingApply;

#[async_trait]
impl SubsystemBackend for FailingApply {
    fn name(&self) -> &'static str {
        "failing-apply"
    }
    async fn diff(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<DiffItem>> {
        Ok(vec![])
    }
    async fn audit(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<AuditItem>> {
        Ok(vec![])
    }
    async fn capture_snapshot(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    async fn apply_runtime(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: u64,
    ) -> anyhow::Result<BackendOutcome> {
        anyhow::bail!("simulated failure of an earlier backend")
    }
    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
}

struct Host {
    _tmp: TempDir,
    cfg: AppConfig,
    log: PathBuf,
    state: PathBuf,
}

fn host() -> Host {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::set_permissions(
        root,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        signatures_dir: root.join("signatures"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        facts_export: true,
        facts_mode: 0o640,
        facts_group: None,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_root: root.to_path_buf(),
        dry_run_mode: false,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    let sys = cfg.etc_root.join("systemd/system");
    fs::create_dir_all(&sys).unwrap();
    for u in ["nginx.service", "postgresql.service", "chronyd.service"] {
        fs::write(sys.join(u), "").unwrap();
    }
    let log = root.join("systemctl.log");
    fs::write(&log, "").unwrap();
    let state = root.join("systemctl-state");
    fs::create_dir_all(&state).unwrap();
    std::env::set_var("FAKE_SYSTEMCTL_STATE", &state);
    std::env::remove_var("FAKE_SYSTEMCTL_FAIL_RESET");
    Host {
        _tmp: tmp,
        cfg,
        log,
        state,
    }
}

impl Host {
    fn paths(&self) -> SystemPaths {
        SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            self.cfg.dry_run_root.clone(),
            false,
        )
    }
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }
    fn call_count(&self, call: &str) -> usize {
        self.calls()
            .iter()
            .filter(|line| line.as_str() == call)
            .count()
    }
    fn restarts(&self, unit: &str) -> usize {
        self.call_count(&format!("try-restart {unit}"))
    }
    fn set_active(&self, unit: &str, active: bool) {
        let active_path = self.state.join(format!("{unit}.active"));
        let failed_path = self.state.join(format!("{unit}.failed"));
        fs::remove_file(&active_path).ok();
        fs::remove_file(&failed_path).ok();
        if active {
            fs::write(active_path, "").unwrap();
        }
    }
    fn set_failed(&self, unit: &str) {
        fs::remove_file(self.state.join(format!("{unit}.active"))).ok();
        fs::write(self.state.join(format!("{unit}.failed")), "").unwrap();
    }
    fn is_active(&self, unit: &str) -> bool {
        self.state.join(format!("{unit}.active")).exists()
    }
    fn manager(&self, backends: Vec<Box<dyn SubsystemBackend>>) -> TransactionManager {
        TransactionManager::new(self.cfg.state_dir.clone(), self.paths(), backends, false)
    }
}

#[tokio::test]
async fn service_restarts_and_rollback_preserve_unit_state() {
    let bin = TempDir::new().unwrap();
    let script = bin.path().join("systemctl");
    fs::write(
        &script,
        r#"#!/bin/sh
state=$FAKE_SYSTEMCTL_STATE
unit=
for arg in "$@"; do
    unit=$arg
done
if [ "$1" = "is-active" ]; then
    [ -f "$state/$unit.active" ]
    exit
fi
if [ "$1" = "show" ]; then
    if [ -f "$state/$unit.failed" ]; then
        active=failed
    elif [ -f "$state/$unit.active" ]; then
        active=active
    else
        active=inactive
    fi
    printf 'LoadState=loaded\nActiveState=%s\n' "$active"
    exit 0
fi
echo "$@" >> "$FAKE_SYSTEMCTL_LOG"
case "$1" in
    reset-failed)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESET:-}" = "$unit" ]; then
            exit 1
        fi
        rm -f "$state/$unit.failed"
        ;;
    try-restart)
        if [ -f "$state/$unit.active" ]; then
            rm -f "$state/$unit.failed"
        fi
        ;;
    restart)
        rm -f "$state/$unit.failed"
        : > "$state/$unit.active"
        ;;
esac
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var(
        "PATH",
        format!(
            "{}:{}",
            bin.path().display(),
            std::env::var("PATH").unwrap()
        ),
    );

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("server-hardened")
        .unwrap();
    let mgr = h.manager(vec![Box::new(FailingApply), Box::new(SystemdUnitsBackend)]);
    assert!(mgr.begin_apply(&p, &toml, sha, Some(30)).await.is_err());
    assert!(
        h.calls().is_empty(),
        "rollback of an untouched backend must not call systemctl, got {:?}",
        h.calls()
    );

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("server-hardened")
        .unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    assert_eq!(h.restarts("nginx.service"), 1);
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();
    assert_eq!(
        h.restarts("nginx.service"),
        1,
        "confirm must not restart nginx again"
    );
    assert!(h
        .cfg
        .etc_root
        .join("systemd/system/nginx.service.d/80-secure-profiled-managed.conf")
        .exists());
    assert!(!h
        .cfg
        .run_root
        .join("systemd/system/nginx.service.d/85-secure-profiled-pending.conf")
        .exists());

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("server-hardened")
        .unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    mgr.rollback(Some(&tx.transaction_id)).await.unwrap();
    assert_eq!(
        h.restarts("nginx.service"),
        2,
        "apply + rollback each try-restart nginx once"
    );
    assert!(!h
        .cfg
        .run_root
        .join("systemd/system/nginx.service.d/85-secure-profiled-pending.conf")
        .exists());

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    h.set_active("nginx.service", true);
    h.set_active("postgresql.service", false);
    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("server-hardened")
        .unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    h.set_failed("nginx.service");
    h.set_failed("postgresql.service");
    mgr.rollback(Some(&tx.transaction_id)).await.unwrap();
    assert!(h.is_active("nginx.service"));
    assert!(!h.is_active("postgresql.service"));
    assert_eq!(h.call_count("reset-failed --quiet nginx.service"), 1);
    assert_eq!(h.call_count("restart nginx.service"), 1);
    assert_eq!(h.call_count("reset-failed --quiet postgresql.service"), 1);
    assert_eq!(h.call_count("try-restart postgresql.service"), 2);
    assert_eq!(h.call_count("restart postgresql.service"), 0);
    assert!(!h.state.join("postgresql.service.failed").exists());

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    h.set_active("nginx.service", true);
    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("server-hardened")
        .unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    h.set_failed("nginx.service");
    std::env::set_var("FAKE_SYSTEMCTL_FAIL_RESET", "nginx.service");
    let err = mgr.rollback(Some(&tx.transaction_id)).await.unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("Failed resetting failed state for nginx.service")
            && message.contains("RECOVERY_REQUIRED"),
        "unexpected rollback error: {message}"
    );
    assert_eq!(h.call_count("restart nginx.service"), 0);
}
