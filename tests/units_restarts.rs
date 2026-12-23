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
    Host {
        _tmp: tmp,
        cfg,
        log,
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
    fn restarts(&self, unit: &str) -> usize {
        let needle = format!("try-restart {}", unit);
        self.calls().iter().filter(|l| **l == needle).count()
    }
    fn manager(&self, backends: Vec<Box<dyn SubsystemBackend>>) -> TransactionManager {
        TransactionManager::new(self.cfg.state_dir.clone(), self.paths(), backends, false)
    }
}

#[tokio::test]
async fn service_restarts_are_limited_to_what_changed() {
    let bin = TempDir::new().unwrap();
    let script = bin.path().join("systemctl");
    fs::write(
        &script,
        "#!/bin/sh\necho \"$@\" >> \"$FAKE_SYSTEMCTL_LOG\"\nexit 0\n",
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
        "apply + rollback each restart nginx once"
    );
    assert!(!h
        .cfg
        .run_root
        .join("systemd/system/nginx.service.d/85-secure-profiled-pending.conf")
        .exists());
}
