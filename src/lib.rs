pub mod advisor;
pub mod audit_log;
pub mod backends;
pub mod capabilities;
pub mod dbus_service;
pub mod dry_run;
pub mod facts;
#[cfg(feature = "oscap")]
pub mod oscap;
pub mod polkit;
pub mod ports;
pub mod posture;
pub mod profile;
pub mod profile_review;
pub mod repair;
pub mod signing;
pub mod sys_ops;
pub mod sysctl_catalog;
mod system_command;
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
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn default_signature_policy() -> SignaturePolicy {
    match option_env!("SECURE_PROFILED_DEFAULT_SIGNATURE_POLICY") {
        Some(raw) if !raw.trim().is_empty() => raw
            .parse::<SignaturePolicy>()
            .expect("Invalid SECURE_PROFILED_DEFAULT_SIGNATURE_POLICY at build time"),
        _ => SignaturePolicy::Warn,
    }
}

pub fn default_facts_export() -> bool {
    match option_env!("SECURE_PROFILED_DEFAULT_FACTS_EXPORT") {
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "" => true,
            "false" | "0" | "no" => false,
            other => panic!("Invalid SECURE_PROFILED_DEFAULT_FACTS_EXPORT '{}'", other),
        },
        None => true,
    }
}

pub fn parse_facts_mode(raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if digits.is_empty() || digits.len() > 4 || !digits.chars().all(|c| ('0'..='7').contains(&c)) {
        bail!(
            "Invalid facts file mode '{}': expected octal permissions such as 0640, 0600, or 0644",
            raw
        );
    }
    let mode =
        u32::from_str_radix(digits, 8).with_context(|| format!("Invalid octal mode '{}'", raw))?;
    if mode > 0o777 {
        bail!(
            "Invalid facts file mode '{:04o}': special permission bits (setuid/setgid/sticky) are not allowed",
            mode
        );
    }
    if mode & 0o400 == 0 {
        bail!(
            "Invalid facts file mode '{:04o}': owner read bit must remain enabled",
            mode
        );
    }
    if mode & 0o133 != 0 {
        bail!(
            "Invalid facts file mode '{:04o}': execute bits and group/world write bits are not allowed",
            mode
        );
    }
    Ok(mode)
}

pub fn default_facts_mode() -> u32 {
    match option_env!("SECURE_PROFILED_DEFAULT_FACTS_MODE") {
        Some(raw) if !raw.trim().is_empty() => {
            parse_facts_mode(raw).expect("Invalid SECURE_PROFILED_DEFAULT_FACTS_MODE at build time")
        }
        _ => 0o640,
    }
}

pub fn default_facts_mode_str() -> String {
    format!("{:04o}", default_facts_mode())
}

pub fn validate_facts_group_name(group: &str) -> Result<()> {
    if group.is_empty()
        || group.len() > 64
        || group.starts_with('-')
        || !group
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!(
            "Invalid group name '{}': only [a-zA-Z0-9_.-] characters are allowed",
            group
        );
    }
    Ok(())
}

pub fn default_facts_group() -> Option<String> {
    match option_env!("SECURE_PROFILED_DEFAULT_FACTS_GROUP") {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                validate_facts_group_name(trimmed)
                    .expect("Invalid SECURE_PROFILED_DEFAULT_FACTS_GROUP at build time");
                Some(trimmed.to_string())
            }
        }
        None => None,
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub profiles_dir: PathBuf,
    pub etc_profiles_dir: PathBuf,
    pub signatures_dir: PathBuf,
    pub trusted_keys_dir: PathBuf,
    pub vendor_trusted_keys_dir: PathBuf,
    pub signature_policy: SignaturePolicy,
    pub facts_export: bool,
    pub facts_mode: u32,
    pub facts_group: Option<String>,
    pub state_dir: PathBuf,
    pub run_root: PathBuf,
    pub etc_root: PathBuf,
    pub dry_run_root: PathBuf,
    pub dry_run_mode: bool,
    pub enable_watchdog: bool,
}

pub fn ensure_dry_run_paths_allowed<'a, I>(root: &Path, paths: I) -> Result<()>
where
    I: IntoIterator<Item = (&'a str, &'a Path)>,
{
    let root = crate::dry_run::DryRunRoot::create(root)?;
    for (label, path) in paths {
        if path.starts_with("/etc") {
            bail!(
                "Refusing persistent /etc write in --session-bus dry-run mode: {} resolves to {}",
                label,
                path.display()
            );
        }
        root.validate_path(path).with_context(|| {
            format!(
                "Refusing persistent system write in --session-bus dry-run mode: {} resolves to {}",
                label,
                path.display()
            )
        })?;
    }
    Ok(())
}

pub fn validate_dry_run_output_path(root: &Path, path: &Path) -> Result<()> {
    let root = crate::dry_run::DryRunRoot::create(root)?;
    root.validate_path(path).with_context(|| {
        format!(
            "Refusing persistent write in dry-run mode: {} is outside root '{}'",
            path.display(),
            root.path().display()
        )
    })
}

impl AppConfig {
    pub fn dry_run_root_opt(&self) -> Option<&Path> {
        self.dry_run_mode.then_some(self.dry_run_root.as_path())
    }

    pub fn validate_dry_run_output_path(&self, path: &Path) -> Result<()> {
        if !self.dry_run_mode {
            return Ok(());
        }
        validate_dry_run_output_path(&self.dry_run_root, path)
    }

    pub fn validate_dry_run_paths(&self) -> Result<()> {
        if !self.dry_run_mode {
            return Ok(());
        }
        self.validate_session_bus_paths()
    }

    pub fn validate_session_bus_paths(&self) -> Result<()> {
        ensure_dry_run_paths_allowed(
            &self.dry_run_root,
            [
                ("etc_root", self.etc_root.as_path()),
                ("run_root", self.run_root.as_path()),
                ("state_dir", self.state_dir.as_path()),
                ("etc_profiles_dir", self.etc_profiles_dir.as_path()),
                ("signatures_dir", self.signatures_dir.as_path()),
                ("trusted_keys_dir", self.trusted_keys_dir.as_path()),
            ],
        )
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            profiles_dir: PathBuf::from("/usr/lib/secure-profiled/profiles"),
            etc_profiles_dir: PathBuf::from("/etc/secure-profiled/profiles"),
            signatures_dir: PathBuf::from("/etc/secure-profiled/signatures"),
            trusted_keys_dir: PathBuf::from("/etc/secure-profiled/trusted-keys.d"),
            vendor_trusted_keys_dir: PathBuf::from("/usr/share/secure-profiled/trusted-keys.d"),
            signature_policy: default_signature_policy(),
            facts_export: default_facts_export(),
            facts_mode: default_facts_mode(),
            facts_group: default_facts_group(),
            state_dir: PathBuf::from("/var/lib/secure-profiled"),
            run_root: PathBuf::from("/run"),
            etc_root: PathBuf::from("/etc"),
            dry_run_root: crate::dry_run::default_dry_run_root(),
            dry_run_mode: false,
            enable_watchdog: true,
        }
    }
}

pub fn build_loader(cfg: &AppConfig) -> ProfileLoader {
    build_loader_with_policy(cfg, cfg.signature_policy)
}

pub fn build_loader_with_policy(
    cfg: &AppConfig,
    signature_policy: SignaturePolicy,
) -> ProfileLoader {
    ProfileLoader::with_roots_and_signing(
        vec![
            signing::ProfileSearchRoot::etc(cfg.etc_profiles_dir.clone()),
            signing::ProfileSearchRoot::vendor(cfg.profiles_dir.clone()),
        ],
        vec![
            cfg.trusted_keys_dir.clone(),
            cfg.vendor_trusted_keys_dir.clone(),
        ],
        vec![cfg.signatures_dir.clone()],
        signature_policy,
    )
}

pub fn build_tx_manager(cfg: &AppConfig) -> TransactionManager {
    build_tx_manager_with_ops(cfg, Arc::new(LiveSystemOps::default()))
}

pub fn build_tx_manager_with_ops(cfg: &AppConfig, ops: Arc<dyn SystemOps>) -> TransactionManager {
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_root: cfg.dry_run_root.clone(),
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
        .with_signature_policy(cfg.signature_policy)
}
