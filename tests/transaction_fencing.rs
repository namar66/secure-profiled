use async_trait::async_trait;
use secure_profiled::backends::{
    AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use secure_profiled::profile::Profile;
use secure_profiled::transaction::{TransactionManager, TransactionOutcome, TransactionPhase};
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::Notify;

fn setup_test_env() -> (TempDir, AppConfig) {
    let tmp = TempDir::new().expect("create tempdir");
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
        dry_run_mode: true,
        enable_watchdog: false,
    };

    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();
    (tmp, cfg)
}

fn manager_with_backend(cfg: &AppConfig, backend: Box<dyn SubsystemBackend>) -> TransactionManager {
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        true,
    );
    TransactionManager::new(cfg.state_dir.clone(), paths, vec![backend], false)
}

struct NoopBackend;

#[async_trait]
impl SubsystemBackend for NoopBackend {
    fn name(&self) -> &'static str {
        "noop"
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
        Ok(BackendOutcome::default())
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

struct SlowApplyBackend {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    rollbacks: Arc<AtomicUsize>,
    fail_on_rollback: Option<usize>,
}

#[async_trait]
impl SubsystemBackend for SlowApplyBackend {
    fn name(&self) -> &'static str {
        "slow-apply"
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
        self.entered.notify_one();
        self.release.notified().await;
        Ok(BackendOutcome::default())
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
        let call = self.rollbacks.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_on_rollback == Some(call) {
            anyhow::bail!("simulated rollback failure on call {call}");
        }
        Ok(BackendOutcome::default())
    }
}

struct BlockingPersistBackend {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    persist_calls: Arc<AtomicUsize>,
}

#[async_trait]
impl SubsystemBackend for BlockingPersistBackend {
    fn name(&self) -> &'static str {
        "blocking-persist"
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
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        let call = self.persist_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 1 {
            self.entered.notify_one();
            self.release.notified().await;
        }
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_revert_cannot_overwrite_newer_confirmed_transaction() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (profile1, toml1, sha1) = loader.load_resolved("base").unwrap();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let rollbacks = Arc::new(AtomicUsize::new(0));
    let mgr1 = Arc::new(manager_with_backend(
        &cfg,
        Box::new(SlowApplyBackend {
            entered: entered.clone(),
            release: release.clone(),
            rollbacks: rollbacks.clone(),
            fail_on_rollback: None,
        }),
    ));

    let apply_mgr = mgr1.clone();
    let apply = tokio::spawn(async move {
        apply_mgr
            .begin_apply(&profile1, &toml1, sha1, Some(30))
            .await
    });
    entered.notified().await;
    mgr1.rollback(None).await.unwrap();
    let tx1 = mgr1
        .load_state()
        .unwrap()
        .last_transaction
        .unwrap()
        .transaction_id;

    let (profile2, toml2, sha2) = loader.load_resolved("desktop-gaming").unwrap();
    let mgr2 = manager_with_backend(&cfg, Box::new(NoopBackend));
    let tx2 = mgr2
        .begin_apply(&profile2, &toml2, sha2, Some(30))
        .await
        .unwrap();
    mgr2.confirm(Some(&tx2.transaction_id)).await.unwrap();

    release.notify_one();
    let apply_error = apply.await.unwrap().unwrap_err();
    assert!(
        apply_error.to_string().contains("not reverting"),
        "unexpected late-apply error: {apply_error}"
    );
    assert_eq!(rollbacks.load(Ordering::SeqCst), 1);
    assert_ne!(tx1, tx2.transaction_id);

    let state = mgr2.load_state().unwrap();
    assert_eq!(state.active_profile.as_deref(), Some("desktop-gaming"));
    assert!(state.pending_transaction.is_none());
    let last = state.last_transaction.unwrap();
    assert_eq!(last.transaction_id, tx2.transaction_id);
    assert_eq!(last.outcome, TransactionOutcome::Confirmed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_late_revert_restores_retryable_recovery_transaction() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader.load_resolved("base").unwrap();
    let expected_sha = sha.clone();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let rollbacks = Arc::new(AtomicUsize::new(0));
    let mgr = Arc::new(manager_with_backend(
        &cfg,
        Box::new(SlowApplyBackend {
            entered: entered.clone(),
            release: release.clone(),
            rollbacks: rollbacks.clone(),
            fail_on_rollback: Some(2),
        }),
    ));

    let apply_mgr = mgr.clone();
    let apply =
        tokio::spawn(async move { apply_mgr.begin_apply(&profile, &toml, sha, Some(30)).await });
    entered.notified().await;
    mgr.rollback(None).await.unwrap();
    let tx_id = mgr
        .load_state()
        .unwrap()
        .last_transaction
        .unwrap()
        .transaction_id;

    release.notify_one();
    let apply_error = apply.await.unwrap().unwrap_err();
    assert!(
        apply_error.to_string().contains("RECOVERY_REQUIRED"),
        "unexpected late-revert error: {apply_error}"
    );

    let state = mgr.load_state().unwrap();
    assert!(state.recovery_required);
    let pending = state
        .pending_transaction
        .expect("retryable pending transaction");
    assert_eq!(pending.transaction_id, tx_id);
    assert_eq!(pending.target_profile, "base");
    assert_eq!(pending.target_sha256, expected_sha);
    assert_eq!(pending.timeout_secs, 30);
    assert_eq!(pending.phase, TransactionPhase::RecoveryRequired);

    mgr.rollback(Some(&tx_id)).await.unwrap();
    let recovered = mgr.load_state().unwrap();
    assert!(!recovered.recovery_required);
    assert!(recovered.pending_transaction.is_none());
    assert_eq!(rollbacks.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_confirm_has_only_one_persist_owner() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (profile, toml, sha) = loader.load_resolved("base").unwrap();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let persist_calls = Arc::new(AtomicUsize::new(0));
    let mgr = Arc::new(manager_with_backend(
        &cfg,
        Box::new(BlockingPersistBackend {
            entered: entered.clone(),
            release: release.clone(),
            persist_calls: persist_calls.clone(),
        }),
    ));
    let tx = mgr
        .begin_apply(&profile, &toml, sha, Some(30))
        .await
        .unwrap();

    let confirm_mgr = mgr.clone();
    let tx_id = tx.transaction_id.clone();
    let first = tokio::spawn(async move { confirm_mgr.confirm(Some(&tx_id)).await });
    entered.notified().await;
    let during_phase = mgr
        .load_state()
        .unwrap()
        .pending_transaction
        .map(|pending| pending.phase);

    let second = mgr.confirm(Some(&tx.transaction_id)).await;
    release.notify_one();
    let first = first.await.unwrap();

    assert_eq!(during_phase, Some(TransactionPhase::Confirming));
    let second_error = second.unwrap_err();
    assert!(
        second_error.to_string().contains("Confirming"),
        "unexpected second-confirm error: {second_error}"
    );
    first.unwrap();
    assert_eq!(persist_calls.load(Ordering::SeqCst), 1);

    let state = mgr.load_state().unwrap();
    assert!(state.pending_transaction.is_none());
    assert_eq!(state.active_profile.as_deref(), Some("base"));
    assert_eq!(
        state.last_transaction.unwrap().outcome,
        TransactionOutcome::Confirmed
    );
}
