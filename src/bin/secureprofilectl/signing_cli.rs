use anyhow::Result;
use std::path::{Path, PathBuf};
use zbus::Connection;

use crate::SecureProfileManagerProxy;
use secure_profiled::audit_log::{AuditActor, AuditLogger};
use secure_profiled::signing::{
    detached_sig_target, generate_keypair_with_root, sign_profile_to_sig_path_with_root,
};
use secure_profiled::{build_loader, AppConfig};

pub(crate) async fn run_keygen(
    cfg: &AppConfig,
    offline: bool,
    session_bus: bool,
    private_key: &Path,
    public_key: &Path,
) -> Result<()> {
    if cfg.dry_run_mode {
        cfg.validate_dry_run_output_path(private_key)?;
        cfg.validate_dry_run_output_path(public_key)?;
    }
    let fp = if offline {
        let res = generate_keypair_with_root(private_key, public_key, cfg.dry_run_root_opt())?;
        AuditLogger::with_dry_run_root(
            cfg.state_dir.clone(),
            cfg.dry_run_root_opt().map(|root| root.to_path_buf()),
        )
        .append(
            &AuditActor::current_process_async("offline-cli").await,
            "keygen",
            "<keys>",
            None,
            "success",
            Some(format!("Generated keypair {}", res)),
        );
        res
    } else {
        let conn = if session_bus {
            Connection::session().await?
        } else {
            Connection::system().await?
        };
        let proxy = SecureProfileManagerProxy::new(&conn).await?;
        proxy
            .generate_keypair(
                &private_key.to_string_lossy(),
                &public_key.to_string_lossy(),
            )
            .await?
    };
    println!("Generated Ed25519 signing keypair (key_id: {})", fp);
    println!("  - private key : {}", private_key.display());
    println!("  - public key  : {}", public_key.display());
    Ok(())
}

pub(crate) async fn run_sign(
    cfg: &AppConfig,
    offline: bool,
    session_bus: bool,
    profile: &str,
    private_key: &Path,
) -> Result<()> {
    if offline {
        let candidate = PathBuf::from(profile);
        let explicit_path =
            (profile.contains('/') || profile.ends_with(".toml")) && candidate.is_file();
        let toml_path = if explicit_path {
            candidate
        } else {
            let loader = build_loader(cfg);
            loader.find_profile_file_public(profile)?
        };
        let target_sig = detached_sig_target(&toml_path, &cfg.profiles_dir, &cfg.signatures_dir);
        if cfg.dry_run_mode {
            cfg.validate_dry_run_output_path(&target_sig)?;
        }
        let sig_path = sign_profile_to_sig_path_with_root(
            &toml_path,
            private_key,
            &target_sig,
            cfg.dry_run_root_opt(),
        )?;
        AuditLogger::with_dry_run_root(
            cfg.state_dir.clone(),
            cfg.dry_run_root_opt().map(|root| root.to_path_buf()),
        )
        .append(
            &AuditActor::current_process_async("offline-cli").await,
            "sign",
            profile,
            None,
            "success",
            Some(format!("Signed -> {}", sig_path.display())),
        );
        println!("Signed {} -> {}", toml_path.display(), sig_path.display());
    } else {
        let conn = if session_bus {
            Connection::session().await?
        } else {
            Connection::system().await?
        };
        let candidate = PathBuf::from(profile);
        let explicit_path =
            (profile.contains('/') || profile.ends_with(".toml")) && candidate.is_file();
        let target_arg = if explicit_path {
            std::fs::canonicalize(&candidate)
                .unwrap_or(candidate)
                .to_string_lossy()
                .to_string()
        } else {
            profile.to_string()
        };
        let proxy = SecureProfileManagerProxy::new(&conn).await?;
        let sig_path = proxy
            .sign_profile(&target_arg, &private_key.to_string_lossy())
            .await?;
        println!("Signed '{}' -> {}", profile, sig_path);
    }
    Ok(())
}

pub(crate) fn run_verify(cfg: &AppConfig, profile: &str, json: bool) -> Result<()> {
    let loader = build_loader(cfg);
    let rep = loader.verify_profile_signatures(profile)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        println!(
            "OK: Verified Ed25519 signatures for '{}' ({} file(s), key_ids: {})",
            rep.profile,
            rep.checked_files.len(),
            rep.key_ids.join(", ")
        );
    }
    Ok(())
}
