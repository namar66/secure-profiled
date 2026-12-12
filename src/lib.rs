pub mod advisor;
pub mod audit_log;
pub mod backends;
pub mod capabilities;
pub mod polkit;
pub mod posture;
pub mod profile;
pub mod signing;
pub mod sys_ops;
pub mod transaction;
pub mod validation;

use crate::backends::{
    firewalld::FirewalldBackend, resolved::ResolvedBackend, sysctl::SysctlBackend,
    units::SystemdUnitsBackend, SubsystemBackend, SystemPaths,
};
use crate::profile::ProfileLoader;
use crate::signing::SignaturePolicy;
use crate::sys_ops::{LiveSystemOps, SystemOps};
use crate::transaction::TransactionManager;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub profiles_dir: PathBuf,
    pub etc_profiles_dir: PathBuf,
    pub signatures_dir: PathBuf,
    pub trusted_keys_dir: PathBuf,
    pub vendor_trusted_keys_dir: PathBuf,
    pub signature_policy: SignaturePolicy,
    pub state_dir: PathBuf,
    pub run_root: PathBuf,
    pub etc_root: PathBuf,
    pub dry_run_mode: bool,
    pub enable_watchdog: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            profiles_dir: PathBuf::from("/usr/lib/secure-profiled/profiles"),
            etc_profiles_dir: PathBuf::from("/etc/secure-profiled/profiles"),
            signatures_dir: PathBuf::from("/etc/secure-profiled/signatures"),
            trusted_keys_dir: PathBuf::from("/etc/secure-profiled/trusted-keys.d"),
            vendor_trusted_keys_dir: PathBuf::from("/usr/share/secure-profiled/trusted-keys.d"),
            signature_policy: SignaturePolicy::Off,
            state_dir: PathBuf::from("/var/lib/secure-profiled"),
            run_root: PathBuf::from("/run"),
            etc_root: PathBuf::from("/etc"),
            dry_run_mode: false,
            enable_watchdog: true,
        }
    }
}

pub fn build_loader(cfg: &AppConfig) -> ProfileLoader {
    ProfileLoader::with_signing_and_sig_dirs(
        vec![cfg.etc_profiles_dir.clone(), cfg.profiles_dir.clone()],
        vec![
            cfg.trusted_keys_dir.clone(),
            cfg.vendor_trusted_keys_dir.clone(),
        ],
        vec![cfg.signatures_dir.clone()],
        cfg.signature_policy,
    )
}

pub fn build_tx_manager(cfg: &AppConfig) -> TransactionManager {
    build_tx_manager_with_ops(cfg, Arc::new(LiveSystemOps))
}

pub fn build_tx_manager_with_ops(
    cfg: &AppConfig,
    ops: Arc<dyn SystemOps>,
) -> TransactionManager {
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: cfg.dry_run_mode,
        ops,
    };
    let backends: Vec<Box<dyn SubsystemBackend>> = vec![
        Box::new(ResolvedBackend),
        Box::new(FirewalldBackend),
        Box::new(SystemdUnitsBackend),
        Box::new(SysctlBackend),
    ];
    TransactionManager::new(cfg.state_dir.clone(), paths, backends, cfg.enable_watchdog)
}
