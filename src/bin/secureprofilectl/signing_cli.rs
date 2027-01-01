use anyhow::{bail, Result};
use std::path::{Component, Path, PathBuf};
use zbus::Connection;

use crate::SecureProfileManagerProxy;
use secure_profiled::audit_log::{AuditActor, AuditLogger};
use secure_profiled::signing::{
    detached_sig_target_for_loaded, generate_keypair_with_root,
    open_and_read_beneath_opened_root_pinned, open_and_validate_profile_roots,
    open_and_validate_sig_dirs, open_managed_toml_from_opened_roots, should_create_sig_parents,
    sig_path_for, sign_file_with_context_and_opened_sig_dir, sign_loaded_file_with_opened_sig_dir,
    targets_central_sig_dir, LoadedSignedFile, OpenedProfileRoot, PinnedReadFile,
    ProfileSearchRoot, SignatureContext, SignatureOrigin,
};
use secure_profiled::{build_loader, AppConfig};

pub(crate) struct SignCliArgs<'a> {
    pub profile: &'a str,
    pub private_key: &'a Path,
    pub profile_name: Option<&'a str>,
    pub override_for: Option<&'a str>,
    pub layer: Option<&'a str>,
    pub origin: Option<SignatureOrigin>,
    pub sig_out: Option<&'a Path>,
}

fn parse_explicit_context(args: &SignCliArgs<'_>) -> Result<Option<SignatureContext>> {
    let any_override = args.override_for.is_some() || args.layer.is_some() || args.origin.is_some();
    if args.profile_name.is_some() && any_override {
        bail!("Cannot combine --profile-name with --override-for/--layer/--origin");
    }
    if let Some(name) = args.profile_name {
        return Ok(Some(SignatureContext::profile(name)?));
    }
    if any_override {
        let Some(target) = args.override_for else {
            bail!("--override-for <PROFILE> is required when signing an override drop-in");
        };
        let Some(layer) = args.layer else {
            bail!("--layer <FILENAME.toml> is required when signing an override drop-in");
        };
        let Some(origin) = args.origin else {
            bail!("--origin <etc|vendor> is required when signing an override drop-in");
        };
        return Ok(Some(SignatureContext::override_layer(
            target, layer, origin,
        )?));
    }
    Ok(None)
}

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
    args: &SignCliArgs<'_>,
) -> Result<()> {
    let explicit_ctx = parse_explicit_context(args)?;

    if offline {
        let candidate = PathBuf::from(args.profile);
        let explicit_path = args.profile.contains('/') || args.profile.ends_with(".toml");

        let (toml_path, signed_ctx, sig_path) = if explicit_path {
            if candidate
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                bail!("Refusing path '{}' containing '..'", candidate.display());
            }
            let abs_candidate = if candidate.is_absolute() {
                candidate.clone()
            } else {
                std::env::current_dir()?.join(&candidate)
            };
            let opened_roots = open_and_validate_profile_roots(&[
                ProfileSearchRoot::etc(&cfg.etc_profiles_dir),
                ProfileSearchRoot::vendor(&cfg.profiles_dir),
            ])?;
            let inside_managed = opened_roots.iter().any(|root| {
                abs_candidate.starts_with(&root.logical_path)
                    || abs_candidate.starts_with(&root.canonical_path)
            });

            if inside_managed {
                let loaded = open_managed_toml_from_opened_roots(&candidate, &opened_roots)?;
                if let Some(ref req_ctx) = explicit_ctx {
                    if req_ctx != &loaded.context {
                        bail!(
                            "Explicit signing context ({}) disagrees with managed path '{}' ({})",
                            req_ctx,
                            loaded.path.display(),
                            loaded.context
                        );
                    }
                }
                let (target_sig, create_parents) = match args.sig_out {
                    Some(out) => (out.to_path_buf(), false),
                    None => {
                        let sig = detached_sig_target_for_loaded(
                            &loaded,
                            &cfg.profiles_dir,
                            &cfg.signatures_dir,
                        )?;
                        let create = should_create_sig_parents(&sig, &cfg.signatures_dir);
                        (sig, create)
                    }
                };
                if cfg.dry_run_mode {
                    cfg.validate_dry_run_output_path(&target_sig)?;
                }
                // F-02 / R5-B: open central `signatures_dir` FD whenever `target_sig` actually
                // targets `cfg.signatures_dir` (including explicit `--sig-out <signatures_dir>/...`
                // where `create_parents == false`), failing closed if an explicit central output
                // directory is missing at gate time.
                let uses_central_sig_dir =
                    targets_central_sig_dir(&target_sig, &cfg.signatures_dir);
                let opened_sig_dirs = if cfg.dry_run_root_opt().is_none() && uses_central_sig_dir {
                    let dirs =
                        open_and_validate_sig_dirs(std::slice::from_ref(&cfg.signatures_dir))?;
                    if !create_parents && dirs.is_empty() {
                        bail!(
                            "Central signature directory '{}' does not exist for explicit --sig-out '{}'",
                            cfg.signatures_dir.display(),
                            target_sig.display()
                        );
                    }
                    dirs
                } else {
                    Vec::new()
                };
                let sig_p = sign_loaded_file_with_opened_sig_dir(
                    &loaded,
                    args.private_key,
                    &target_sig,
                    opened_sig_dirs.first(),
                    cfg.dry_run_root_opt(),
                    create_parents,
                )?;
                (loaded.path, loaded.context, sig_p)
            } else {
                // Out-of-root offline signing (D2, C1): never guess context from path suffix;
                // require explicit --profile-name or --override-for/--layer/--origin flags.
                let Some(ctx) = explicit_ctx else {
                    bail!(
                        "Refusing to infer signing context for out-of-root path '{}'; pass --profile-name <NAME> or --override-for <NAME> --layer <FILE.toml> --origin <etc|vendor>",
                        candidate.display()
                    );
                };
                let (target_sig, create_parents) = match args.sig_out {
                    Some(out) => (out.to_path_buf(), false),
                    None => (sig_path_for(&candidate), false),
                };
                if cfg.dry_run_mode {
                    cfg.validate_dry_run_output_path(&target_sig)?;
                }
                // F-02 / R5-B: if an out-of-root `--sig-out` explicitly targets `cfg.signatures_dir`,
                // require a validated pinned `OpenedSignatureDir` FD (never fall back to unpinned
                // path open if `signatures_dir` was missing at gate time!).
                let uses_central_sig_dir =
                    targets_central_sig_dir(&target_sig, &cfg.signatures_dir);
                let opened_sig_dirs = if cfg.dry_run_root_opt().is_none() && uses_central_sig_dir {
                    let dirs =
                        open_and_validate_sig_dirs(std::slice::from_ref(&cfg.signatures_dir))?;
                    if !create_parents && dirs.is_empty() {
                        bail!(
                            "Central signature directory '{}' does not exist for explicit --sig-out '{}'",
                            cfg.signatures_dir.display(),
                            target_sig.display()
                        );
                    }
                    dirs
                } else {
                    Vec::new()
                };
                let sig_p = sign_file_with_context_and_opened_sig_dir(
                    &candidate,
                    &ctx,
                    args.private_key,
                    &target_sig,
                    opened_sig_dirs.first(),
                    cfg.dry_run_root_opt(),
                    create_parents,
                )?;
                (candidate, ctx, sig_p)
            }
        } else {
            let ctx = SignatureContext::profile(args.profile)?;
            if let Some(ref req_ctx) = explicit_ctx {
                if req_ctx != &ctx {
                    bail!(
                        "Explicit signing context ({}) disagrees with profile name '{}'",
                        req_ctx,
                        args.profile
                    );
                }
            }
            let opened_roots = open_and_validate_profile_roots(&[
                ProfileSearchRoot::etc(&cfg.etc_profiles_dir),
                ProfileSearchRoot::vendor(&cfg.profiles_dir),
            ])?;
            let rel = PathBuf::from(format!("{}.toml", args.profile));
            let mut found: Option<(&OpenedProfileRoot, PinnedReadFile)> = None;
            for root in &opened_roots {
                if let Some(pinned_read) = open_and_read_beneath_opened_root_pinned(root, &rel)? {
                    found = Some((root, pinned_read));
                    break;
                }
            }
            let Some((found_root, pinned_read)) = found else {
                bail!("Profile '{}' not found in search directories", args.profile);
            };
            let path = pinned_read.path.clone();
            let loaded = LoadedSignedFile::from_opened_root_with_parent(
                found_root,
                pinned_read.leaf_parent_fd,
                rel,
                pinned_read.path,
                pinned_read.bytes,
                ctx.clone(),
            );
            let (target_sig, create_parents) = match args.sig_out {
                Some(out) => (out.to_path_buf(), false),
                None => {
                    let sig = detached_sig_target_for_loaded(
                        &loaded,
                        &cfg.profiles_dir,
                        &cfg.signatures_dir,
                    )?;
                    let create = should_create_sig_parents(&sig, &cfg.signatures_dir);
                    (sig, create)
                }
            };
            if cfg.dry_run_mode {
                cfg.validate_dry_run_output_path(&target_sig)?;
            }
            // F-02 / R5-B: open central `signatures_dir` FD whenever `target_sig` targets
            // `cfg.signatures_dir` (independent of `create_parents`), failing closed if an
            // explicit central `--sig-out` (`create_parents=false`) finds no existing directory.
            let uses_central_sig_dir = targets_central_sig_dir(&target_sig, &cfg.signatures_dir);
            let opened_sig_dirs = if cfg.dry_run_root_opt().is_none() && uses_central_sig_dir {
                let dirs = open_and_validate_sig_dirs(std::slice::from_ref(&cfg.signatures_dir))?;
                if !create_parents && dirs.is_empty() {
                    bail!(
                        "Central signature directory '{}' does not exist for explicit --sig-out '{}'",
                        cfg.signatures_dir.display(),
                        target_sig.display()
                    );
                }
                dirs
            } else {
                Vec::new()
            };
            let sig_p = sign_loaded_file_with_opened_sig_dir(
                &loaded,
                args.private_key,
                &target_sig,
                opened_sig_dirs.first(),
                cfg.dry_run_root_opt(),
                create_parents,
            )?;
            (path, ctx, sig_p)
        };

        AuditLogger::with_dry_run_root(
            cfg.state_dir.clone(),
            cfg.dry_run_root_opt().map(|root| root.to_path_buf()),
        )
        .append(
            &AuditActor::current_process_async("offline-cli").await,
            "sign",
            &signed_ctx.target_profile,
            None,
            "success",
            Some(format!("Signed ({}) -> {}", signed_ctx, sig_path.display())),
        );
        println!(
            "Signed {} ({}) -> {}",
            toml_path.display(),
            signed_ctx,
            sig_path.display()
        );
    } else {
        if explicit_ctx.is_some() || args.sig_out.is_some() {
            bail!(
                "--profile-name, --override-for/--layer/--origin, and --sig-out are only supported with --offline"
            );
        }
        let conn = if session_bus {
            Connection::session().await?
        } else {
            Connection::system().await?
        };
        let candidate = PathBuf::from(args.profile);
        let explicit_path =
            (args.profile.contains('/') || args.profile.ends_with(".toml")) && candidate.is_file();
        let target_arg = if explicit_path {
            if candidate.is_absolute() {
                candidate.to_string_lossy().to_string()
            } else {
                std::env::current_dir()?
                    .join(&candidate)
                    .to_string_lossy()
                    .to_string()
            }
        } else {
            args.profile.to_string()
        };
        let proxy = SecureProfileManagerProxy::new(&conn).await?;
        let sig_path = proxy
            .sign_profile(&target_arg, &args.private_key.to_string_lossy())
            .await?;
        println!("Signed '{}' -> {}", args.profile, sig_path);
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
        for warning in &rep.warnings {
            println!("WARNING: {}", warning);
        }
    }
    Ok(())
}
