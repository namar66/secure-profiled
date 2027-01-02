use async_trait::async_trait;
use secure_profiled::backends::units::SystemdUnitsBackend;
use secure_profiled::backends::{
    AuditItem, AuditStatus, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use secure_profiled::profile::Profile;
use secure_profiled::sys_ops::LiveSystemOps;
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use tempfile::TempDir;
use tokio::sync::{Mutex, MutexGuard};

static ENV_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

async fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().await
}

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
    systemctl: PathBuf,
}

fn host(systemctl: &Path) -> Host {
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
    for variable in [
        "FAKE_SYSTEMCTL_FAIL_RESET",
        "FAKE_SYSTEMCTL_FAIL_QUERY",
        "FAKE_SYSTEMCTL_FAIL_RESTART",
        "FAKE_SYSTEMCTL_MASKED",
        "FAKE_SYSTEMCTL_NOT_FOUND",
        "FAKE_SYSTEMCTL_BAD_LOAD",
        "FAKE_SYSTEMCTL_OMIT_ACTIVE",
        "FAKE_SYSTEMCTL_OMIT_LOAD",
    ] {
        std::env::remove_var(variable);
    }
    Host {
        _tmp: tmp,
        cfg,
        log,
        state,
        systemctl: systemctl.to_path_buf(),
    }
}

impl Host {
    fn paths(&self) -> SystemPaths {
        let mut paths = SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            self.cfg.dry_run_root.clone(),
            false,
        );
        paths.ops = Arc::new(LiveSystemOps::with_systemctl_binary(self.systemctl.clone()));
        paths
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

fn fake_systemctl() -> (TempDir, PathBuf) {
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
echo "$@" >> "$FAKE_SYSTEMCTL_LOG"
if [ "$1" = "show" ]; then
    if [ "${FAKE_SYSTEMCTL_FAIL_QUERY:-}" = "$unit" ]; then
        exit 1
    fi
    load=loaded
    if [ "${FAKE_SYSTEMCTL_MASKED:-}" = "$unit" ]; then
        load=masked
    fi
    if [ "${FAKE_SYSTEMCTL_NOT_FOUND:-}" = "$unit" ]; then
        load=not-found
    fi
    if [ "${FAKE_SYSTEMCTL_BAD_LOAD:-}" = "$unit" ]; then
        load=bad-setting
    fi
    if [ -f "$state/$unit.failed" ]; then
        active=failed
    elif [ -f "$state/$unit.active" ]; then
        active=active
    else
        active=inactive
    fi
    if [ "${FAKE_SYSTEMCTL_OMIT_LOAD:-}" = "$unit" ]; then
        printf 'ActiveState=%s\n' "$active"
        exit 0
    fi
    if [ "${FAKE_SYSTEMCTL_OMIT_ACTIVE:-}" = "$unit" ]; then
        printf 'LoadState=%s\n' "$load"
        exit 0
    fi
    printf 'LoadState=%s\nActiveState=%s\n' "$load" "$active"
    exit 0
fi
case "$1" in
    reset-failed)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESET:-}" = "$unit" ]; then
            exit 1
        fi
        rm -f "$state/$unit.failed"
        ;;
    try-restart)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESTART:-}" = "$unit" ]; then
            exit 1
        fi
        if [ -f "$state/$unit.active" ]; then
            rm -f "$state/$unit.failed"
        fi
        ;;
    restart)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESTART:-}" = "$unit" ]; then
            exit 1
        fi
        rm -f "$state/$unit.failed"
        : > "$state/$unit.active"
        ;;
esac
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    (bin, script)
}

fn write_profile(host: &Host, name: &str, targets: &[&str], optional: &[&str]) {
    fn array(values: &[&str]) -> String {
        format!(
            "[{}]",
            values
                .iter()
                .map(|value| format!("\"{value}\""))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }

    let content = format!(
        "[meta]\nname = \"{name}\"\n\n[services.hardening]\ntargets = {}\noptional_targets = {}\n\n[services.hardening.directives]\nPrivateTmp = true\n",
        array(targets),
        array(optional)
    );
    fs::write(
        host.cfg.etc_profiles_dir.join(format!("{name}.toml")),
        content,
    )
    .unwrap();
}

#[tokio::test]
async fn service_restarts_and_rollback_preserve_unit_state() {
    let _env = env_guard().await;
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
echo "$@" >> "$FAKE_SYSTEMCTL_LOG"
if [ "$1" = "show" ]; then
    if [ "${FAKE_SYSTEMCTL_FAIL_QUERY:-}" = "$unit" ]; then
        exit 1
    fi
    load=loaded
    if [ "${FAKE_SYSTEMCTL_MASKED:-}" = "$unit" ]; then
        load=masked
    fi
    if [ "${FAKE_SYSTEMCTL_NOT_FOUND:-}" = "$unit" ]; then
        load=not-found
    fi
    if [ "${FAKE_SYSTEMCTL_BAD_LOAD:-}" = "$unit" ]; then
        load=bad-setting
    fi
    if [ -f "$state/$unit.failed" ]; then
        active=failed
    elif [ -f "$state/$unit.active" ]; then
        active=active
    else
        active=inactive
    fi
    if [ "${FAKE_SYSTEMCTL_OMIT_LOAD:-}" = "$unit" ]; then
        printf 'ActiveState=%s\n' "$active"
        exit 0
    fi
    if [ "${FAKE_SYSTEMCTL_OMIT_ACTIVE:-}" = "$unit" ]; then
        printf 'LoadState=%s\n' "$load"
        exit 0
    fi
    printf 'LoadState=%s\nActiveState=%s\n' "$load" "$active"
    exit 0
fi
case "$1" in
    reset-failed)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESET:-}" = "$unit" ]; then
            exit 1
        fi
        rm -f "$state/$unit.failed"
        ;;
    try-restart)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESTART:-}" = "$unit" ]; then
            exit 1
        fi
        if [ -f "$state/$unit.active" ]; then
            rm -f "$state/$unit.failed"
        fi
        ;;
    restart)
        if [ "${FAKE_SYSTEMCTL_FAIL_RESTART:-}" = "$unit" ]; then
            exit 1
        fi
        rm -f "$state/$unit.failed"
        : > "$state/$unit.active"
        ;;
esac
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let h = host(&script);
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

    let h = host(&script);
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

    let h = host(&script);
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

    let h = host(&script);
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

    let h = host(&script);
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

#[tokio::test]
async fn restart_errors_are_aggregated_and_later_units_continue() {
    let _env = env_guard().await;
    let (_bin, script) = fake_systemctl();
    let h = host(&script);
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let units = [
        "a-query.service",
        "b-reset.service",
        "c-masked.service",
        "d-not-found.service",
        "e-restart.service",
        "z-success.service",
    ];
    write_profile(&h, "tx09-aggregate", &[], &units);
    for unit in units.iter().copied() {
        fs::write(h.cfg.etc_root.join("systemd/system").join(unit), "").unwrap();
    }

    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("tx09-aggregate")
        .unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    fs::write(&h.log, "").unwrap();

    std::env::set_var("FAKE_SYSTEMCTL_FAIL_QUERY", "a-query.service");
    h.set_failed("b-reset.service");
    std::env::set_var("FAKE_SYSTEMCTL_FAIL_RESET", "b-reset.service");
    std::env::set_var("FAKE_SYSTEMCTL_MASKED", "c-masked.service");
    std::env::set_var("FAKE_SYSTEMCTL_NOT_FOUND", "d-not-found.service");
    std::env::set_var("FAKE_SYSTEMCTL_FAIL_RESTART", "e-restart.service");

    let error = mgr.rollback(Some(&tx.transaction_id)).await.unwrap_err();
    let message = format!("{error:#}");
    for expected in [
        "Failed querying properties for a-query.service",
        "Failed resetting failed state for b-reset.service",
        "Failed running systemctl try-restart for unit e-restart.service",
        "RECOVERY_REQUIRED",
    ] {
        assert!(
            message.contains(expected),
            "missing '{expected}' in aggregated error: {message}"
        );
    }

    for unit in [
        "a-query.service",
        "b-reset.service",
        "c-masked.service",
        "d-not-found.service",
    ] {
        assert_eq!(h.call_count(&format!("try-restart {unit}")), 0, "{unit}");
        assert_eq!(h.call_count(&format!("restart {unit}")), 0, "{unit}");
    }
    assert_eq!(h.call_count("try-restart e-restart.service"), 1);
    assert_eq!(h.call_count("try-restart z-success.service"), 1);
    let calls = h.calls();
    let failed_position = calls
        .iter()
        .position(|call| call == "try-restart e-restart.service")
        .unwrap();
    let success_position = calls
        .iter()
        .position(|call| call == "try-restart z-success.service")
        .unwrap();
    assert!(failed_position < success_position);
    assert!(h.cfg.state_dir.join("units-dirty.json").exists());
}

#[tokio::test]
async fn masked_required_and_optional_targets_are_not_configured() {
    let _env = env_guard().await;
    let (_bin, script) = fake_systemctl();
    let h = host(&script);
    let required = "secure-profiled-tx09-required-masked.service";
    let optional = "secure-profiled-tx09-optional-masked.service";
    write_profile(&h, "tx09-masked", &[required], &[optional]);
    for unit in [required, optional] {
        std::os::unix::fs::symlink(
            "/dev/null",
            h.cfg.etc_root.join("systemd/system").join(unit),
        )
        .unwrap();
    }

    let (p, _, _) = build_loader(&h.cfg).load_resolved("tx09-masked").unwrap();
    let paths = h.paths();
    let items = SystemdUnitsBackend.audit(&p, &paths).await.unwrap();
    let required_item = items
        .iter()
        .find(|item| item.key == required)
        .expect("masked required target must be reported");
    assert_eq!(required_item.status, AuditStatus::Unsupported);
    assert!(!required_item.compliant);
    assert!(!items.iter().any(|item| item.key == optional));
}

#[tokio::test]
async fn invalid_query_states_are_errors_and_later_units_continue() {
    let _env = env_guard().await;
    let (_bin, script) = fake_systemctl();
    let h = host(&script);
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let units = [
        "a-bad-load.service",
        "b-no-active.service",
        "c-no-load.service",
        "z-success.service",
    ];
    write_profile(&h, "tx09-invalid-states", &[], &units);
    for unit in units.iter().copied() {
        fs::write(h.cfg.etc_root.join("systemd/system").join(unit), "").unwrap();
    }
    let (p, toml, sha) = build_loader(&h.cfg)
        .load_resolved("tx09-invalid-states")
        .unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    fs::write(&h.log, "").unwrap();

    std::env::set_var("FAKE_SYSTEMCTL_BAD_LOAD", "a-bad-load.service");
    std::env::set_var("FAKE_SYSTEMCTL_OMIT_ACTIVE", "b-no-active.service");
    std::env::set_var("FAKE_SYSTEMCTL_OMIT_LOAD", "c-no-load.service");
    let error = mgr.rollback(Some(&tx.transaction_id)).await.unwrap_err();
    let message = format!("{error:#}");
    for expected in [
        "unexpected LoadState 'bad-setting'",
        "b-no-active.service: missing ActiveState",
        "c-no-load.service: missing LoadState",
        "RECOVERY_REQUIRED",
    ] {
        assert!(
            message.contains(expected),
            "missing '{expected}' in error: {message}"
        );
    }
    for unit in [
        "a-bad-load.service",
        "b-no-active.service",
        "c-no-load.service",
    ] {
        assert_eq!(h.call_count(&format!("try-restart {unit}")), 0);
        assert_eq!(h.call_count(&format!("restart {unit}")), 0);
    }
    assert_eq!(h.call_count("try-restart z-success.service"), 1);
}

#[tokio::test]
async fn unit_io_errors_abort_before_stale_cleanup() {
    let _env = env_guard().await;
    let (_bin, script) = fake_systemctl();
    let h = host(&script);
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let bad_unit = "secure-profiled-tx09-dangling.service";
    write_profile(&h, "tx09-io-error", &[], &[bad_unit]);
    std::os::unix::fs::symlink(
        "missing-target",
        h.cfg.etc_root.join("systemd/system").join(bad_unit),
    )
    .unwrap();

    let stale_dropin = h
        .cfg
        .etc_root
        .join("systemd/system/stale.service.d/80-secure-profiled-managed.conf");
    fs::create_dir_all(stale_dropin.parent().unwrap()).unwrap();
    fs::write(&stale_dropin, "original\n").unwrap();
    let snap = TempDir::new().unwrap();
    fs::write(
        snap.path().join("units-manifest.json"),
        r#"{
  "previous_units": ["stale.service"],
  "new_units": [],
  "previously_active_units": []
}"#,
    )
    .unwrap();

    let (p, _, _) = build_loader(&h.cfg).load_resolved("tx09-io-error").unwrap();
    let paths = h.paths();
    let error = SystemdUnitsBackend
        .persist_confirmed(&p, &paths, snap.path())
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("Failed resolving unit symlink") && message.contains(bad_unit),
        "unexpected error: {message}"
    );
    assert_eq!(fs::read_to_string(&stale_dropin).unwrap(), "original\n");
    assert!(
        h.calls().is_empty(),
        "unexpected systemctl calls: {:?}",
        h.calls()
    );
}
