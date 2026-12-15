//! A rollback that finishes while `apply_runtime` is still running (e.g. the watchdog timer)
//! must not leave late-applied changes behind.
use async_trait::async_trait;
use secure_profiled::backends::{
    AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use secure_profiled::profile::Profile;
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

struct Slow(u64);
struct Marker(PathBuf);

#[async_trait]
impl SubsystemBackend for Slow {
    fn name(&self) -> &'static str {
        "slow"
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
    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn apply_runtime(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: u64,
    ) -> anyhow::Result<BackendOutcome> {
        tokio::time::sleep(Duration::from_millis(self.0)).await;
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
}

#[async_trait]
impl SubsystemBackend for Marker {
    fn name(&self) -> &'static str {
        "marker"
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
    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn apply_runtime(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: u64,
    ) -> anyhow::Result<BackendOutcome> {
        fs::write(&self.0, "applied")?;
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        fs::remove_file(&self.0).ok();
        Ok(BackendOutcome::default())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_during_apply_reverts_late_changes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        signatures_dir: root.join("signatures"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        facts_export: true,
        facts_mode: 0o644,
        facts_group: None,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: true,
        enable_watchdog: false,
    };
    let (p, toml, sha) = build_loader(&cfg).load_resolved("base").unwrap();
    let marker = root.join("applied.marker");
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        true,
    );
    let mgr = Arc::new(TransactionManager::new(
        cfg.state_dir.clone(),
        paths,
        vec![Box::new(Slow(600)), Box::new(Marker(marker.clone()))],
        false,
    ));

    let m2 = mgr.clone();
    let apply = tokio::spawn(async move { m2.begin_apply(&p, &toml, sha, Some(30)).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let rb = mgr.rollback(None).await;
    let ap = apply.await.unwrap();

    let st = mgr.load_state().unwrap();
    assert!(rb.is_ok(), "watchdog rollback should succeed: {:?}", rb);
    assert!(ap.is_err(), "the interrupted apply must report failure");
    assert!(
        !marker.exists(),
        "runtime change was applied AFTER the rollback and nothing tracks it any more"
    );
    assert!(st.pending_transaction.is_none());
}
