use ed25519_dalek::Signer;
use secure_profiled::backends::SystemPaths;
use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
use secure_profiled::dry_run::DryRunRoot;
use secure_profiled::repair::{run_repair, CheckHealth, RepairOptions};
use secure_profiled::signing::{
    build_v2_transcript, detached_sig_target, generate_keypair, key_fingerprint, load_signing_key,
    load_trusted_keys, open_and_read_beneath_opened_root, open_and_validate_profile_roots,
    open_managed_toml_with_context, open_out_of_root_toml_single_read, sig_path_for,
    sign_file_with_context, sign_payload_with_context, sign_profile_file,
    verify_detached_signature_for_context, DetachedSignature, ProfileSearchRoot, SignatureContext,
    SignatureOrigin, SignaturePolicy, SignatureRole, MAX_SIGNED_PAYLOAD_BYTES,
};
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_legacy_v1_sig(toml_path: &Path, priv_key: &Path, sig_out: &Path) {
    let sk = load_signing_key(priv_key).unwrap();
    let vk = sk.verifying_key();
    let payload = fs::read(toml_path).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let file_sha256 = format!("{:x}", hasher.finalize());
    let sig = sk.sign(&payload);
    let detached = DetachedSignature {
        version: 1,
        algorithm: "ed25519".to_string(),
        role: None,
        target_profile: None,
        relative_layer: None,
        origin: None,
        key_id: key_fingerprint(&vk),
        public_key_hex: encode_hex(vk.as_bytes()),
        file_sha256,
        signature_hex: encode_hex(&sig.to_bytes()),
    };
    fs::write(
        sig_out,
        serde_json::to_string_pretty(&detached).unwrap() + "\n",
    )
    .unwrap();
}

struct TestEnv {
    _tmp: TempDir,
    cfg: AppConfig,
    priv_key: PathBuf,
}

fn setup_env(policy: SignaturePolicy) -> TestEnv {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let vendor_dir = root.join("vendor-profiles");
    let etc_dir = root.join("etc-profiles");
    let sigs_dir = root.join("signatures");
    let trusted_keys = root.join("trusted-keys.d");
    let vendor_keys = root.join("vendor-trusted-keys.d");
    let state_dir = root.join("state");
    let run_root = root.join("run");
    let etc_root = root.join("etc");
    let priv_dir = root.join("priv");
    for d in [
        &vendor_dir,
        &etc_dir,
        &sigs_dir,
        &trusted_keys,
        &vendor_keys,
        &state_dir,
        &run_root,
        &etc_root,
        &priv_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let priv_key = priv_dir.join("admin.key");
    let pub_key = trusted_keys.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    let cfg = AppConfig {
        profiles_dir: vendor_dir,
        etc_profiles_dir: etc_dir,
        signatures_dir: sigs_dir,
        trusted_keys_dir: trusted_keys,
        vendor_trusted_keys_dir: vendor_keys,
        state_dir,
        run_root,
        etc_root,
        signature_policy: policy,
        ..AppConfig::default()
    };
    TestEnv {
        _tmp: tmp,
        cfg,
        priv_key,
    }
}

#[test]
fn sec10_v2_roundtrip_cross_root_replay_transplant_reordering_and_cross_role() {
    let env = setup_env(SignaturePolicy::Enforce);

    // Create two profiles: `p` (vendor) and `other` (etc)
    let p_vendor = env.cfg.profiles_dir.join("p.toml");
    fs::write(
        &p_vendor,
        "[meta]\nname = \"p\"\ndescription = \"Vendor p\"\n[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n",
    )
    .unwrap();
    let p_sig = detached_sig_target(&p_vendor, &env.cfg.profiles_dir, &env.cfg.signatures_dir);
    sign_file_with_context(
        &p_vendor,
        &SignatureContext::profile("p").unwrap(),
        &env.priv_key,
        &p_sig,
        None,
        true,
    )
    .unwrap();

    // Verify exact v2 JSON fields for Profile
    let p_sig_json: DetachedSignature =
        serde_json::from_str(&fs::read_to_string(&p_sig).unwrap()).unwrap();
    assert_eq!(p_sig_json.version, 2);
    assert_eq!(p_sig_json.role, Some(SignatureRole::Profile));
    assert_eq!(p_sig_json.origin, None);
    assert_eq!(p_sig_json.target_profile.as_deref(), Some("p"));
    assert_eq!(p_sig_json.relative_layer.as_deref(), Some("p.toml"));
    assert_eq!(p_sig_json.public_key_hex.len(), 64);
    assert_eq!(p_sig_json.signature_hex.len(), 128);

    // D1 setup:
    //   vendor/overrides.d/p.d/99-z.toml (signed as origin=vendor, relaxing kptr_restrict=1)
    //   etc/overrides.d/p.d/10-a.toml    (signed as origin=etc, restrictive kptr_restrict=2)
    let vendor_ov_dir = env.cfg.profiles_dir.join("overrides.d/p.d");
    let etc_ov_dir = env.cfg.etc_profiles_dir.join("overrides.d/p.d");
    fs::create_dir_all(&vendor_ov_dir).unwrap();
    fs::create_dir_all(&etc_ov_dir).unwrap();

    let vendor_99 = vendor_ov_dir.join("99-z.toml");
    fs::write(
        &vendor_99,
        "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 1\n",
    )
    .unwrap();
    let vendor_99_sig =
        detached_sig_target(&vendor_99, &env.cfg.profiles_dir, &env.cfg.signatures_dir);
    sign_file_with_context(
        &vendor_99,
        &SignatureContext::override_layer("p", "99-z.toml", SignatureOrigin::Vendor).unwrap(),
        &env.priv_key,
        &vendor_99_sig,
        None,
        true,
    )
    .unwrap();

    let etc_10 = etc_ov_dir.join("10-a.toml");
    fs::write(&etc_10, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();
    sign_file_with_context(
        &etc_10,
        &SignatureContext::override_layer("p", "10-a.toml", SignatureOrigin::Etc).unwrap(),
        &env.priv_key,
        &sig_path_for(&etc_10),
        None,
        false,
    )
    .unwrap();

    // Normal load: vendor 99-z merges before etc 10-a -> restrictive 2 wins, verify passes!
    let loader = build_loader(&env.cfg);
    let (prof, _, _) = loader.load_resolved("p").unwrap();
    assert_eq!(
        prof.kernel.sysctl.get("kernel.kptr_restrict"),
        Some(&secure_profiled::profile::SysctlRule::ExactInt(2))
    );
    let rep = loader.verify_profile_signatures("p").unwrap();
    assert!(rep.verified);
    assert!(rep.legacy_v1_files.is_empty());

    // D1 ATTACK: copy vendor 99-z.toml + its valid v2 signature into etc/overrides.d/p.d/99-z.toml
    // so it would merge AFTER etc 10-a and weaken kptr_restrict to 1. Must FAIL CLOSED on origin!
    let forged_etc_99 = etc_ov_dir.join("99-z.toml");
    fs::copy(&vendor_99, &forged_etc_99).unwrap();
    fs::copy(&vendor_99_sig, sig_path_for(&forged_etc_99)).unwrap();
    let d1_load_err = loader
        .load_resolved("p")
        .expect_err("D1 cross-root override replay must fail in load_resolved");
    assert!(
        format!("{d1_load_err:#}").contains("v2 signature context mismatch"),
        "unexpected D1 error: {d1_load_err:#}"
    );
    let d1_ver_err = loader
        .verify_profile_signatures("p")
        .expect_err("D1 cross-root override replay must fail in verify_profile_signatures");
    assert!(format!("{d1_ver_err:#}").contains("v2 signature context mismatch"));
    fs::remove_file(&forged_etc_99).unwrap();
    fs::remove_file(sig_path_for(&forged_etc_99)).unwrap();

    // SAME-PROFILE REORDERING ATTACK: rename etc/overrides.d/p.d/10-a.toml -> 99-z.toml
    let reordered = etc_ov_dir.join("99-z.toml");
    fs::copy(&etc_10, &reordered).unwrap();
    fs::copy(sig_path_for(&etc_10), sig_path_for(&reordered)).unwrap();
    assert!(
        loader.load_resolved("p").is_err(),
        "same-profile override reordering must fail closed"
    );
    fs::remove_file(&reordered).unwrap();
    fs::remove_file(sig_path_for(&reordered)).unwrap();

    // CROSS-PROFILE TRANSPLANT ATTACK: copy p's override into other's overrides.d/other.d/10-a.toml
    let other_prof = env.cfg.etc_profiles_dir.join("other.toml");
    fs::write(&other_prof, "[meta]\nname = \"other\"\n").unwrap();
    sign_profile_file(&other_prof, &env.priv_key).unwrap();
    let other_ov_dir = env.cfg.etc_profiles_dir.join("overrides.d/other.d");
    fs::create_dir_all(&other_ov_dir).unwrap();
    let transplanted = other_ov_dir.join("10-a.toml");
    fs::copy(&etc_10, &transplanted).unwrap();
    fs::copy(sig_path_for(&etc_10), sig_path_for(&transplanted)).unwrap();
    assert!(
        loader.load_resolved("other").is_err(),
        "cross-profile override transplant must fail closed"
    );
    assert!(loader.verify_profile_signatures("other").is_err());
    fs::remove_file(&transplanted).unwrap();
    fs::remove_file(sig_path_for(&transplanted)).unwrap();

    // CROSS-ROLE CONFUSION ATTACK 1: copy v2-signed whole Profile into overrides.d/other.d/
    let prof_as_ov = other_ov_dir.join("10-other.toml");
    fs::copy(&other_prof, &prof_as_ov).unwrap();
    fs::copy(sig_path_for(&other_prof), sig_path_for(&prof_as_ov)).unwrap();
    assert!(
        loader.load_resolved("other").is_err(),
        "v2 Profile placed in overrides.d must fail closed"
    );
    fs::remove_file(&prof_as_ov).unwrap();
    fs::remove_file(sig_path_for(&prof_as_ov)).unwrap();

    // CROSS-ROLE CONFUSION ATTACK 2: copy v2-signed Override as a whole Profile
    let ov_with_meta = other_ov_dir.join("20-with-meta.toml");
    fs::write(&ov_with_meta, "[meta]\nname = \"asprof\"\n").unwrap();
    sign_file_with_context(
        &ov_with_meta,
        &SignatureContext::override_layer("other", "20-with-meta.toml", SignatureOrigin::Etc)
            .unwrap(),
        &env.priv_key,
        &sig_path_for(&ov_with_meta),
        None,
        false,
    )
    .unwrap();
    let ov_as_prof = env.cfg.etc_profiles_dir.join("asprof.toml");
    fs::copy(&ov_with_meta, &ov_as_prof).unwrap();
    fs::copy(sig_path_for(&ov_with_meta), sig_path_for(&ov_as_prof)).unwrap();
    assert!(
        loader.load_resolved("asprof").is_err(),
        "v2 Override placed as whole Profile must fail closed"
    );
}

#[test]
fn sec10_v2_1_and_c1_ambiguous_roots_symlinks_and_pinned_fd_confinement() {
    let env = setup_env(SignaturePolicy::Off);
    let root = env._tmp.path();

    // 1. Identical etc == vendor root -> fail closed
    assert!(open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&env.cfg.etc_profiles_dir),
        ProfileSearchRoot::vendor(&env.cfg.etc_profiles_dir),
    ])
    .is_err());

    // 2. Symlink-equivalent etc -> vendor root -> fail closed
    let sym_etc = root.join("sym-etc-to-vendor");
    symlink(&env.cfg.profiles_dir, &sym_etc).unwrap();
    assert!(open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&sym_etc),
        ProfileSearchRoot::vendor(&env.cfg.profiles_dir),
    ])
    .is_err());

    // 3. Nested root (etc inside vendor) -> fail closed
    let nested = env.cfg.profiles_dir.join("nested-etc");
    fs::create_dir_all(&nested).unwrap();
    assert!(open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&nested),
        ProfileSearchRoot::vendor(&env.cfg.profiles_dir),
    ])
    .is_err());
    fs::remove_dir(&nested).unwrap();

    // 4. Duplicate origin (two Etc roots) -> fail closed
    let etc2 = root.join("etc-profiles-2");
    fs::create_dir_all(&etc2).unwrap();
    assert!(open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&env.cfg.etc_profiles_dir),
        ProfileSearchRoot::etc(&etc2),
    ])
    .is_err());

    // 5. Missing optional root (NotFound) is skipped, but unreadable root (EACCES) fails closed
    let missing_etc = root.join("does-not-exist-etc");
    let opened = open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&missing_etc),
        ProfileSearchRoot::vendor(&env.cfg.profiles_dir),
    ])
    .unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].origin, SignatureOrigin::Vendor);

    if rustix::process::geteuid().as_raw() != 0 {
        let locked_root = root.join("locked-root");
        fs::create_dir_all(&locked_root).unwrap();
        fs::set_permissions(&locked_root, fs::Permissions::from_mode(0o000)).unwrap();
        let eacces_res = open_and_validate_profile_roots(&[
            ProfileSearchRoot::etc(&locked_root),
            ProfileSearchRoot::vendor(&env.cfg.profiles_dir),
        ]);
        fs::set_permissions(&locked_root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            eacces_res.is_err(),
            "EACCES opening configured profile root must fail closed"
        );
    }

    // 6. V2-2: Symlinked overrides.d, <profile>.d, and .toml inside root must fail closed
    let base = env.cfg.etc_profiles_dir.join("symtest.toml");
    fs::write(&base, "[meta]\nname = \"symtest\"\n").unwrap();
    let outside = root.join("outside-ov");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("10-evil.toml"), "[kernel.sysctl]\n").unwrap();
    let ov_parent = env.cfg.etc_profiles_dir.join("overrides.d");
    fs::create_dir_all(&ov_parent).unwrap();
    symlink(&outside, ov_parent.join("symtest.d")).unwrap();
    let loader = build_loader(&env.cfg);
    assert!(
        loader.load_resolved("symtest").is_err(),
        "symlinked overrides.d/<profile>.d must fail closed in loader"
    );
    assert!(
        open_managed_toml_with_context(
            &ov_parent.join("symtest.d/10-evil.toml"),
            &env.cfg.etc_profiles_dir,
            &env.cfg.profiles_dir,
        )
        .is_err(),
        "symlinked overrides.d/<profile>.d must fail closed in managed signer"
    );
    fs::remove_file(ov_parent.join("symtest.d")).unwrap();

    // 7. C1 root-parent-swap: reading via already-opened OpenedProfileRoot stays pinned to the
    //    original directory FD even if the pathname is renamed and replaced by an attacker dir.
    let swap_root = root.join("swap-root");
    let swapped_away = root.join("swap-root-orig");
    fs::create_dir_all(&swap_root).unwrap();
    fs::write(
        swap_root.join("pinned.toml"),
        "[meta]\nname = \"pinned\"\n# original\n",
    )
    .unwrap();
    let pinned_roots =
        open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&swap_root)]).unwrap();
    fs::rename(&swap_root, &swapped_away).unwrap();
    fs::create_dir_all(&swap_root).unwrap();
    fs::write(
        swap_root.join("pinned.toml"),
        "[meta]\nname = \"pinned\"\n# attacker\n",
    )
    .unwrap();
    let (_p, bytes) = open_and_read_beneath_opened_root(&pinned_roots[0], Path::new("pinned.toml"))
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8(bytes).unwrap().contains("# original"),
        "opened root FD must remain pinned after pathname swap"
    );

    // 8. C1 out-of-root parent symlink refusal
    let real_stage = root.join("real-stage");
    fs::create_dir_all(&real_stage).unwrap();
    fs::write(real_stage.join("s.toml"), "[meta]\nname = \"s\"\n").unwrap();
    let link_stage = root.join("link-stage");
    symlink(&real_stage, &link_stage).unwrap();
    assert!(
        open_out_of_root_toml_single_read(&link_stage.join("s.toml")).is_err(),
        "out-of-root read must refuse symlinked parent directory"
    );
}

#[test]
fn sec10_v1_override_rejected_downgrade_upgrade_strict_json_and_no_fallback() {
    let env = setup_env(SignaturePolicy::Enforce);
    let trusted = load_trusted_keys(std::slice::from_ref(&env.cfg.trusted_keys_dir)).unwrap();

    // 1. v1 override rejected immediately in Enforce; warns and verified=false in Warn
    let p_path = env.cfg.etc_profiles_dir.join("ovp.toml");
    fs::write(&p_path, "[meta]\nname = \"ovp\"\n").unwrap();
    sign_profile_file(&p_path, &env.priv_key).unwrap();
    let ov_dir = env.cfg.etc_profiles_dir.join("overrides.d/ovp.d");
    fs::create_dir_all(&ov_dir).unwrap();
    let ov_file = ov_dir.join("10-legacy.toml");
    fs::write(&ov_file, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();
    write_legacy_v1_sig(&ov_file, &env.priv_key, &sig_path_for(&ov_file));

    let enforce_err = build_loader(&env.cfg)
        .load_resolved("ovp")
        .expect_err("v1 override must be rejected under Enforce");
    assert!(
        format!("{enforce_err:#}").contains("Legacy v1 signature")
            && format!("{enforce_err:#}").contains("re-sign as v2"),
        "unexpected v1 override error: {enforce_err:#}"
    );

    let mut warn_cfg = env.cfg.clone();
    warn_cfg.signature_policy = SignaturePolicy::Warn;
    assert!(
        build_loader(&warn_cfg).load_resolved("ovp").is_ok(),
        "Warn policy logs warning without blocking"
    );
    assert!(
        build_loader(&warn_cfg)
            .verify_profile_signatures("ovp")
            .is_err(),
        "verify_profile_signatures always enforces and rejects v1 override"
    );

    // 2. Copying a v1-signed whole Profile into overrides.d/ must ALSO fail closed
    let v1_prof = env.cfg.etc_profiles_dir.join("v1whole.toml");
    fs::write(&v1_prof, "[meta]\nname = \"v1whole\"\n").unwrap();
    write_legacy_v1_sig(&v1_prof, &env.priv_key, &sig_path_for(&v1_prof));
    fs::copy(&v1_prof, &ov_file).unwrap();
    fs::copy(sig_path_for(&v1_prof), sig_path_for(&ov_file)).unwrap();
    assert!(build_loader(&env.cfg).load_resolved("ovp").is_err());
    fs::remove_file(&ov_file).unwrap();
    fs::remove_file(sig_path_for(&ov_file)).unwrap();

    // 3. Cryptographic downgrade (v2 -> v1) & upgrade (v1 -> v2) attempts both fail
    let p_bytes = fs::read(&p_path).unwrap();
    let v2_sig_path = sig_path_for(&p_path);
    let mut downgraded: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&v2_sig_path).unwrap()).unwrap();
    downgraded["version"] = serde_json::json!(1);
    downgraded.as_object_mut().unwrap().remove("role");
    downgraded.as_object_mut().unwrap().remove("target_profile");
    downgraded.as_object_mut().unwrap().remove("relative_layer");
    let bad_sig = env._tmp.path().join("downgraded.sig");
    fs::write(&bad_sig, serde_json::to_string_pretty(&downgraded).unwrap()).unwrap();
    assert!(verify_detached_signature_for_context(
        &SignatureContext::profile("ovp").unwrap(),
        &p_path,
        &p_bytes,
        &bad_sig,
        &trusted,
    )
    .is_err());

    let v1_bytes = fs::read(&v1_prof).unwrap();
    let mut upgraded: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(sig_path_for(&v1_prof)).unwrap()).unwrap();
    upgraded["version"] = serde_json::json!(2);
    upgraded["role"] = serde_json::json!("profile");
    upgraded["target_profile"] = serde_json::json!("v1whole");
    upgraded["relative_layer"] = serde_json::json!("v1whole.toml");
    let up_sig = env._tmp.path().join("upgraded.sig");
    fs::write(&up_sig, serde_json::to_string_pretty(&upgraded).unwrap()).unwrap();
    assert!(verify_detached_signature_for_context(
        &SignatureContext::profile("v1whole").unwrap(),
        &v1_prof,
        &v1_bytes,
        &up_sig,
        &trusted,
    )
    .is_err());

    // 4. Strict JSON checks: unknown field, mixed v1+v2, key_id mismatch, public_key_hex mismatch,
    //    unsupported version 0 / 3, payload > MAX_SIGNED_PAYLOAD_BYTES
    let orig_v2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&v2_sig_path).unwrap()).unwrap();
    for mut mutated in [
        {
            let mut v = orig_v2.clone();
            v["unknown_extra"] = serde_json::json!("injected");
            v
        },
        {
            let mut v = orig_v2.clone();
            v["origin"] = serde_json::json!("etc");
            v
        },
        {
            let mut v = orig_v2.clone();
            v["key_id"] = serde_json::json!("0000000000000000");
            v
        },
        {
            let mut v = orig_v2.clone();
            v["public_key_hex"] = serde_json::json!("00".repeat(32));
            v
        },
        {
            let mut v = orig_v2.clone();
            v["version"] = serde_json::json!(3);
            v
        },
        {
            let mut v = orig_v2.clone();
            v["version"] = serde_json::json!(0);
            v
        },
    ] {
        let m_path = env._tmp.path().join("mutated.sig");
        fs::write(&m_path, serde_json::to_string_pretty(&mutated).unwrap()).unwrap();
        assert!(
            verify_detached_signature_for_context(
                &SignatureContext::profile("ovp").unwrap(),
                &p_path,
                &p_bytes,
                &m_path,
                &trusted,
            )
            .is_err(),
            "mutated signature must be rejected: {:?}",
            mutated
        );
        mutated["version"] = serde_json::json!(1);
    }

    // Mixed v1 JSON with v2 role field -> rejected
    let mut mixed_v1: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(sig_path_for(&v1_prof)).unwrap()).unwrap();
    mixed_v1["role"] = serde_json::json!("profile");
    let mixed_path = env._tmp.path().join("mixed-v1.sig");
    fs::write(
        &mixed_path,
        serde_json::to_string_pretty(&mixed_v1).unwrap(),
    )
    .unwrap();
    assert!(verify_detached_signature_for_context(
        &SignatureContext::profile("v1whole").unwrap(),
        &v1_prof,
        &v1_bytes,
        &mixed_path,
        &trusted,
    )
    .is_err());

    // Payload exceeding MAX_SIGNED_PAYLOAD_BYTES -> rejected
    let oversized = vec![b'a'; usize::try_from(MAX_SIGNED_PAYLOAD_BYTES).unwrap() + 1];
    assert!(build_v2_transcript(&SignatureContext::profile("ovp").unwrap(), &oversized).is_err());

    // 5. D3 NO FALLBACK: vendor profile has valid lower-priority v1 sidecar, but higher-priority
    //    signatures_dir contains an invalid v2 signature -> must fail closed without falling back.
    let vbase = env.cfg.profiles_dir.join("nofallback.toml");
    fs::write(&vbase, "[meta]\nname = \"nofallback\"\n").unwrap();
    write_legacy_v1_sig(&vbase, &env.priv_key, &sig_path_for(&vbase));
    // Sanity: before invalid override sig, valid v1 sidecar loads
    assert!(build_loader(&env.cfg).load_resolved("nofallback").is_ok());
    // Now install an invalid v2 sig (signed by rogue key) in signatures_dir
    let rogue_priv = env._tmp.path().join("rogue2.key");
    let rogue_pub = env._tmp.path().join("rogue2.pub");
    generate_keypair(&rogue_priv, &rogue_pub).unwrap();
    let high_prio_sig = detached_sig_target(&vbase, &env.cfg.profiles_dir, &env.cfg.signatures_dir);
    let rogue_sk = load_signing_key(&rogue_priv).unwrap();
    let bad_v2 = sign_payload_with_context(
        &SignatureContext::profile("nofallback").unwrap(),
        &fs::read(&vbase).unwrap(),
        &rogue_sk,
    )
    .unwrap();
    fs::write(
        &high_prio_sig,
        serde_json::to_string_pretty(&bad_v2).unwrap(),
    )
    .unwrap();
    assert!(
        build_loader(&env.cfg).load_resolved("nofallback").is_err(),
        "invalid higher-priority v2 signature must never fall back to valid v1 sidecar"
    );
}

#[test]
fn sec10_d4_resolve_candidate_profile_enforces_signatures_across_policies() {
    let env = setup_env(SignaturePolicy::Enforce);

    // Unsigned parent profile
    let parent_path = env.cfg.etc_profiles_dir.join("cand-parent.toml");
    fs::write(&parent_path, "[meta]\nname = \"cand-parent\"\n").unwrap();
    let child_toml = "[meta]\nname = \"cand-child\"\ninherits = \"cand-parent\"\n";

    // 1. Unsigned parent -> Enforce fails closed, Warn & Off pass
    assert!(
        build_loader(&env.cfg)
            .resolve_candidate_profile("cand-child", child_toml)
            .is_err(),
        "Enforce must reject candidate inheriting unsigned parent"
    );
    let mut warn_cfg = env.cfg.clone();
    warn_cfg.signature_policy = SignaturePolicy::Warn;
    assert!(build_loader(&warn_cfg)
        .resolve_candidate_profile("cand-child", child_toml)
        .is_ok());
    let mut off_cfg = env.cfg.clone();
    off_cfg.signature_policy = SignaturePolicy::Off;
    assert!(build_loader(&off_cfg)
        .resolve_candidate_profile("cand-child", child_toml)
        .is_ok());

    // 2. Sign parent as v2 -> Enforce passes
    sign_profile_file(&parent_path, &env.priv_key).unwrap();
    assert!(build_loader(&env.cfg)
        .resolve_candidate_profile("cand-child", child_toml)
        .is_ok());

    // 3. Add a v1-signed override drop-in for cand-child -> Enforce fails, Warn & Off pass
    let ov_dir = env.cfg.etc_profiles_dir.join("overrides.d/cand-child.d");
    fs::create_dir_all(&ov_dir).unwrap();
    let ov = ov_dir.join("10-ov.toml");
    fs::write(&ov, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();
    write_legacy_v1_sig(&ov, &env.priv_key, &sig_path_for(&ov));
    assert!(
        build_loader(&env.cfg)
            .resolve_candidate_profile("cand-child", child_toml)
            .is_err(),
        "Enforce must reject candidate with v1 override drop-in"
    );
    assert!(build_loader(&warn_cfg)
        .resolve_candidate_profile("cand-child", child_toml)
        .is_ok());
    assert!(build_loader(&off_cfg)
        .resolve_candidate_profile("cand-child", child_toml)
        .is_ok());

    // 4. Re-sign drop-in as v2 with matching context -> Enforce passes
    sign_file_with_context(
        &ov,
        &SignatureContext::override_layer("cand-child", "10-ov.toml", SignatureOrigin::Etc)
            .unwrap(),
        &env.priv_key,
        &sig_path_for(&ov),
        None,
        false,
    )
    .unwrap();
    assert!(build_loader(&env.cfg)
        .resolve_candidate_profile("cand-child", child_toml)
        .is_ok());
}

#[tokio::test]
async fn sec10_v2_4_and_d5_bundled_profiles_permanent_legacy_v1_fixture_mixed_chains_and_observability(
) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // (a) All 9 bundled vendor profiles pass Enforce against keys/namar66-2026.pub, and
    //     legacy_v1_files dynamically matches the bundled .toml.sig files currently on version 1
    //     (works both before and after Phase 2 re-signing!).
    let bundled_tmp = TempDir::new().unwrap();
    let empty_etc = bundled_tmp.path().join("empty-etc");
    let empty_sigs = bundled_tmp.path().join("empty-sigs");
    fs::create_dir_all(&empty_etc).unwrap();
    fs::create_dir_all(&empty_sigs).unwrap();
    let bundled_cfg = AppConfig {
        profiles_dir: manifest_dir.join("profiles"),
        etc_profiles_dir: empty_etc,
        signatures_dir: empty_sigs,
        trusted_keys_dir: manifest_dir.join("keys"),
        vendor_trusted_keys_dir: manifest_dir.join("keys"),
        signature_policy: SignaturePolicy::Enforce,
        ..AppConfig::default()
    };
    let bundled_loader = build_loader(&bundled_cfg);
    let mut bundled_names = bundled_loader.list_profiles().unwrap();
    bundled_names.sort();
    assert_eq!(bundled_names.len(), 9, "expected 9 bundled vendor profiles");
    for name in &bundled_names {
        let rep = bundled_loader.verify_profile_signatures(name).unwrap();
        assert!(rep.verified, "bundled profile '{}' must verify", name);
        let sig_raw = fs::read_to_string(
            manifest_dir
                .join("profiles")
                .join(format!("{}.toml.sig", name)),
        )
        .unwrap();
        let sig_val: serde_json::Value = serde_json::from_str(&sig_raw).unwrap();
        let expected_v1 = sig_val["version"].as_u64() == Some(1);
        let is_in_legacy = rep
            .legacy_v1_files
            .iter()
            .any(|p| p.ends_with(&format!("{}.toml", name)));
        assert_eq!(
            is_in_legacy, expected_v1,
            "bundled profile '{}' legacy_v1_files mismatch: {:?}",
            name, rep.legacy_v1_files
        );
    }

    // (b) Permanent versioned legacy-v1 fixture (`tests/fixtures/legacy-v1/`) ALWAYS verifies
    //     under Enforce AND surfaces deprecation warning in verify (text + JSON) and repair!
    let fix_dir = manifest_dir.join("tests/fixtures/legacy-v1");
    let fix_tmp = TempDir::new().unwrap();
    let froot = fix_tmp.path();
    let f_vendor = froot.join("vendor");
    let f_etc = froot.join("etc-profiles");
    let f_sigs = froot.join("sigs");
    let f_keys = froot.join("keys");
    let f_state = froot.join("state");
    let f_run = froot.join("run");
    let f_etc_root = froot.join("etc");
    for d in [
        &f_vendor,
        &f_etc,
        &f_sigs,
        &f_keys,
        &f_state,
        &f_run,
        &f_etc_root,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let copied_pub = f_keys.join("legacy-test.pub");
    fs::copy(fix_dir.join("legacy-test.pub"), &copied_pub).unwrap();
    fs::set_permissions(&copied_pub, fs::Permissions::from_mode(0o644)).unwrap();
    fs::copy(
        fix_dir.join("legacy-base.toml"),
        f_vendor.join("legacy-base.toml"),
    )
    .unwrap();
    fs::copy(
        fix_dir.join("legacy-base.toml.sig"),
        f_vendor.join("legacy-base.toml.sig"),
    )
    .unwrap();

    let fix_cfg = AppConfig {
        profiles_dir: f_vendor.clone(),
        etc_profiles_dir: f_etc.clone(),
        signatures_dir: f_sigs.clone(),
        trusted_keys_dir: f_keys.clone(),
        vendor_trusted_keys_dir: f_keys.clone(),
        state_dir: f_state.clone(),
        run_root: f_run.clone(),
        etc_root: f_etc_root.clone(),
        signature_policy: SignaturePolicy::Enforce,
        ..AppConfig::default()
    };
    let fix_loader = build_loader(&fix_cfg);
    assert!(fix_loader.load_resolved("legacy-base").is_ok());
    let fix_rep = fix_loader.verify_profile_signatures("legacy-base").unwrap();
    assert!(fix_rep.verified);
    assert_eq!(fix_rep.legacy_v1_files.len(), 1);
    assert!(fix_rep
        .warnings
        .iter()
        .any(|w| w.contains("Deprecated v1 signature")));

    // Text and JSON CLI `verify` both surface the legacy v1 warning
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let text_verify = Command::new(ctl)
        .args([
            "--offline",
            "--profiles-dir",
            f_vendor.to_str().unwrap(),
            "--etc-profiles-dir",
            f_etc.to_str().unwrap(),
            "--signatures-dir",
            f_sigs.to_str().unwrap(),
            "--trusted-keys-dir",
            f_keys.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            f_keys.to_str().unwrap(),
            "--signature-policy",
            "enforce",
            "verify",
            "legacy-base",
        ])
        .output()
        .unwrap();
    assert!(text_verify.status.success());
    let text_stdout = String::from_utf8_lossy(&text_verify.stdout);
    assert!(
        text_stdout.contains("WARNING: Deprecated v1 signature"),
        "text verify must surface v1 deprecation warning: {}",
        text_stdout
    );

    let json_verify = Command::new(ctl)
        .args([
            "--offline",
            "--profiles-dir",
            f_vendor.to_str().unwrap(),
            "--etc-profiles-dir",
            f_etc.to_str().unwrap(),
            "--signatures-dir",
            f_sigs.to_str().unwrap(),
            "--trusted-keys-dir",
            f_keys.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            f_keys.to_str().unwrap(),
            "--signature-policy",
            "enforce",
            "verify",
            "legacy-base",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(json_verify.status.success());
    let parsed_json: serde_json::Value = serde_json::from_slice(&json_verify.stdout).unwrap();
    assert_eq!(parsed_json["verified"], serde_json::json!(true));
    assert_eq!(parsed_json["legacy_v1_files"].as_array().unwrap().len(), 1);

    // `repair` diagnostic scan surfaces legacy v1 warning as CheckHealth::Warn on "signatures"
    fs::write(
        f_state.join("state.json"),
        serde_json::to_string_pretty(&secure_profiled::transaction::ActiveState {
            active_profile: Some("legacy-base".to_string()),
            signature_policy: Some(SignaturePolicy::Enforce),
            ..Default::default()
        })
        .unwrap(),
    )
    .unwrap();
    let paths = SystemPaths::live(
        fix_cfg.state_dir.clone(),
        fix_cfg.run_root.clone(),
        fix_cfg.etc_root.clone(),
        fix_cfg.dry_run_root.clone(),
        false,
    );
    let mgr = build_tx_manager(&fix_cfg);
    let repair_rep = run_repair(&fix_cfg, &mgr, &paths, &RepairOptions::default())
        .await
        .unwrap();
    assert_eq!(repair_rep.signatures, CheckHealth::Warn);
    assert!(repair_rep
        .findings
        .iter()
        .any(|f| f.component == "signatures"
            && f.status == CheckHealth::Warn
            && f.message.contains("legacy v1 warning")));

    // (c) Mixed v1/v2 chains: v1-parent -> v2-child AND v2-parent -> v1-child
    let mix_env = setup_env(SignaturePolicy::Enforce);
    let v1_parent = mix_env.cfg.profiles_dir.join("mix-v1-parent.toml");
    fs::write(&v1_parent, "[meta]\nname = \"mix-v1-parent\"\n").unwrap();
    write_legacy_v1_sig(&v1_parent, &mix_env.priv_key, &sig_path_for(&v1_parent));
    let v2_child = mix_env.cfg.etc_profiles_dir.join("mix-v2-child.toml");
    fs::write(
        &v2_child,
        "[meta]\nname = \"mix-v2-child\"\ninherits = \"mix-v1-parent\"\n",
    )
    .unwrap();
    sign_profile_file(&v2_child, &mix_env.priv_key).unwrap();
    let mix_loader = build_loader(&mix_env.cfg);
    let rep1 = mix_loader
        .verify_profile_signatures("mix-v2-child")
        .unwrap();
    assert!(rep1.verified);
    assert_eq!(rep1.legacy_v1_files.len(), 1);
    assert!(rep1.legacy_v1_files[0].ends_with("mix-v1-parent.toml"));

    let v2_parent = mix_env.cfg.profiles_dir.join("mix-v2-parent.toml");
    fs::write(&v2_parent, "[meta]\nname = \"mix-v2-parent\"\n").unwrap();
    sign_profile_file(&v2_parent, &mix_env.priv_key).unwrap();
    let v1_child = mix_env.cfg.etc_profiles_dir.join("mix-v1-child.toml");
    fs::write(
        &v1_child,
        "[meta]\nname = \"mix-v1-child\"\ninherits = \"mix-v2-parent\"\n",
    )
    .unwrap();
    write_legacy_v1_sig(&v1_child, &mix_env.priv_key, &sig_path_for(&v1_child));
    let rep2 = mix_loader
        .verify_profile_signatures("mix-v1-child")
        .unwrap();
    assert!(rep2.verified);
    assert_eq!(rep2.legacy_v1_files.len(), 1);
    assert!(rep2.legacy_v1_files[0].ends_with("mix-v1-child.toml"));
}

#[test]
fn sec10_d2_and_c2_cli_out_of_root_sig_out_and_wizard_sign_guards() {
    let env = setup_env(SignaturePolicy::Enforce);
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let common_args = [
        "--offline",
        "--no-watchdog",
        "--signature-policy",
        "enforce",
        "--facts-export",
        "false",
        "--profiles-dir",
        env.cfg.profiles_dir.to_str().unwrap(),
        "--etc-profiles-dir",
        env.cfg.etc_profiles_dir.to_str().unwrap(),
        "--signatures-dir",
        env.cfg.signatures_dir.to_str().unwrap(),
        "--trusted-keys-dir",
        env.cfg.trusted_keys_dir.to_str().unwrap(),
        "--vendor-trusted-keys-dir",
        env.cfg.vendor_trusted_keys_dir.to_str().unwrap(),
        "--state-dir",
        env.cfg.state_dir.to_str().unwrap(),
        "--run-root",
        env.cfg.run_root.to_str().unwrap(),
        "--etc-root",
        env.cfg.etc_root.to_str().unwrap(),
    ];

    let staging = env._tmp.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    let staged_prof = staging.join("staged.toml");
    fs::write(&staged_prof, "[meta]\nname = \"staged\"\n").unwrap();

    // 1. Out-of-root offline sign WITHOUT explicit context flags -> fail closed
    let no_ctx = Command::new(ctl)
        .args(common_args)
        .args([
            "sign",
            staged_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !no_ctx.status.success(),
        "out-of-root sign without explicit context must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&no_ctx.stderr).contains("Refusing to infer signing context"),
        "stderr={}",
        String::from_utf8_lossy(&no_ctx.stderr)
    );

    // 2. C2: --sig-out with missing parent directory -> fail closed (no mkdirat!)
    let missing_parent_sig = env._tmp.path().join("nonexistent-dir/staged.toml.sig");
    let no_parent = Command::new(ctl)
        .args(common_args)
        .args([
            "sign",
            staged_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--profile-name",
            "staged",
            "--sig-out",
            missing_parent_sig.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_parent.status.success());
    assert!(
        !env._tmp.path().join("nonexistent-dir").exists(),
        "--sig-out must never create missing parent directories"
    );

    // 3. --sig-out with non-.sig extension or symlink target -> fail closed
    let bad_ext = staging.join("staged.txt");
    let bad_ext_cmd = Command::new(ctl)
        .args(common_args)
        .args([
            "sign",
            staged_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--profile-name",
            "staged",
            "--sig-out",
            bad_ext.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_ext_cmd.status.success());

    let sym_sig = staging.join("sym.sig");
    symlink(staging.join("victim.sig"), &sym_sig).unwrap();
    let sym_sig_cmd = Command::new(ctl)
        .args(common_args)
        .args([
            "sign",
            staged_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--profile-name",
            "staged",
            "--sig-out",
            sym_sig.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!sym_sig_cmd.status.success());

    // 4. Out-of-root offline sign WITH explicit --profile-name and --sig-out -> succeeds (v2)
    let explicit_sig_out = staging.join("staged.toml.sig");
    let ok_prof = Command::new(ctl)
        .args(common_args)
        .args([
            "sign",
            staged_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--profile-name",
            "staged",
            "--sig-out",
            explicit_sig_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok_prof.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_prof.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_prof.stdout);
    assert!(stdout.contains("role=profile target_profile=staged relative_layer=staged.toml"));
    let sig_parsed: DetachedSignature =
        serde_json::from_str(&fs::read_to_string(&explicit_sig_out).unwrap()).unwrap();
    assert_eq!(sig_parsed.version, 2);
    assert_eq!(sig_parsed.role, Some(SignatureRole::Profile));
    assert_eq!(sig_parsed.origin, None);

    // 5. Out-of-root offline override sign WITH --override-for --layer --origin --sig-out -> v2
    let staged_ov = staging.join("10-local.toml");
    fs::write(
        &staged_ov,
        "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n",
    )
    .unwrap();
    let ov_sig_out = staging.join("10-local.toml.sig");
    let ok_ov = Command::new(ctl)
        .args(common_args)
        .args([
            "sign",
            staged_ov.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--override-for",
            "staged",
            "--layer",
            "10-local.toml",
            "--origin",
            "etc",
            "--sig-out",
            ov_sig_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok_ov.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok_ov.stderr)
    );
    let ov_parsed: DetachedSignature =
        serde_json::from_str(&fs::read_to_string(&ov_sig_out).unwrap()).unwrap();
    assert_eq!(ov_parsed.version, 2);
    assert_eq!(ov_parsed.role, Some(SignatureRole::Override));
    assert_eq!(ov_parsed.origin, Some(SignatureOrigin::Etc));
    assert_eq!(
        ov_parsed.relative_layer.as_deref(),
        Some("overrides.d/staged.d/10-local.toml")
    );

    // 6. Wizard --sign rejects override-shaped --out and wrong-stem --out BEFORE writing disk
    let base_parent = env.cfg.etc_profiles_dir.join("base.toml");
    fs::write(&base_parent, "[meta]\nname = \"base\"\n").unwrap();
    sign_profile_file(&base_parent, &env.priv_key).unwrap();

    let bad_wiz_ov_out = env
        .cfg
        .etc_profiles_dir
        .join("overrides.d/base.d/10-wiz.toml");
    let wiz_ov_cmd = Command::new(ctl)
        .args(common_args)
        .args([
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "mywiz",
            "--role",
            "server",
            "--inherits",
            "base",
            "--sign",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--out",
            bad_wiz_ov_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wiz_ov_cmd.status.success());
    assert!(!bad_wiz_ov_out.exists());

    let bad_wiz_stem_out = env.cfg.etc_profiles_dir.join("different-name.toml");
    let wiz_stem_cmd = Command::new(ctl)
        .args(common_args)
        .args([
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "mywiz",
            "--role",
            "server",
            "--inherits",
            "base",
            "--sign",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--out",
            bad_wiz_stem_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wiz_stem_cmd.status.success());
    assert!(!bad_wiz_stem_out.exists());
}

#[tokio::test]
async fn sec10_dbus_sign_profile_and_save_custom_profile_emit_v2_and_reject_noncanonical() {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::RwLock;

    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let _dry_root = DryRunRoot::create(tmp.path()).unwrap();
    let root = tmp.path();

    let vendor_dir = root.join("vendor-profiles");
    let etc_root = root.join("etc");
    let sp_etc = etc_root.join("secure-profiled");
    let etc_prof_dir = sp_etc.join("profiles");
    let sigs_dir = sp_etc.join("signatures");
    let trusted_keys = sp_etc.join("trusted-keys.d");
    let vendor_keys = root.join("vendor-trusted-keys.d");
    let state_dir = root.join("state");
    let run_root = root.join("run");
    for d in [
        &vendor_dir,
        &etc_prof_dir,
        &sigs_dir,
        &trusted_keys,
        &vendor_keys,
        &state_dir,
        &run_root,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let priv_key = sp_etc.join("signing.key");
    let pub_key = trusted_keys.join("admin.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();

    let cfg = AppConfig {
        profiles_dir: vendor_dir.clone(),
        etc_profiles_dir: etc_prof_dir.clone(),
        signatures_dir: sigs_dir.clone(),
        trusted_keys_dir: trusted_keys.clone(),
        vendor_trusted_keys_dir: vendor_keys.clone(),
        state_dir: state_dir.clone(),
        run_root: run_root.clone(),
        etc_root: etc_root.clone(),
        dry_run_root: root.to_path_buf(),
        dry_run_mode: true,
        signature_policy: SignaturePolicy::Enforce,
        ..AppConfig::default()
    };

    let mgr = build_tx_manager(&cfg);
    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(mgr)),
    );

    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SignProfile")
        .build(&())
        .unwrap();
    let hdr = msg.header();

    // 1. SaveCustomProfile(..., sign=true) writes a v2 Profile signature
    let saved_path = svc
        .save_custom_profile(
            hdr.clone(),
            "dbus-prof".to_string(),
            "[meta]\nname = \"dbus-prof\"\ndescription = \"D-Bus v2\"\n".to_string(),
            true,
        )
        .await
        .unwrap();
    let saved_sig: DetachedSignature =
        serde_json::from_str(&fs::read_to_string(sig_path_for(Path::new(&saved_path))).unwrap())
            .unwrap();
    assert_eq!(saved_sig.version, 2);
    assert_eq!(saved_sig.role, Some(SignatureRole::Profile));
    assert_eq!(saved_sig.origin, None);
    assert_eq!(saved_sig.target_profile.as_deref(), Some("dbus-prof"));

    // 2. SignProfile on managed override drop-in writes v2 Override signature with origin=etc
    let ov_dir = etc_prof_dir.join("overrides.d/dbus-prof.d");
    fs::create_dir_all(&ov_dir).unwrap();
    let ov_path = ov_dir.join("10-dbus.toml");
    fs::write(&ov_path, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();
    let ov_sig_str = svc
        .sign_profile(
            hdr.clone(),
            ov_path.to_string_lossy().to_string(),
            priv_key.to_string_lossy().to_string(),
        )
        .await
        .unwrap();
    let ov_sig: DetachedSignature =
        serde_json::from_str(&fs::read_to_string(&ov_sig_str).unwrap()).unwrap();
    assert_eq!(ov_sig.version, 2);
    assert_eq!(ov_sig.role, Some(SignatureRole::Override));
    assert_eq!(ov_sig.origin, Some(SignatureOrigin::Etc));
    assert_eq!(
        ov_sig.relative_layer.as_deref(),
        Some("overrides.d/dbus-prof.d/10-dbus.toml")
    );
    assert!(
        build_loader(&cfg)
            .verify_profile_signatures("dbus-prof")
            .unwrap()
            .verified
    );

    // 3. SignProfile refuses non-canonical nested path under etc_profiles_dir
    let bad_nested_dir = etc_prof_dir.join("nested/sub");
    fs::create_dir_all(&bad_nested_dir).unwrap();
    let bad_nested = bad_nested_dir.join("weird.toml");
    fs::write(&bad_nested, "[meta]\nname = \"weird\"\n").unwrap();
    assert!(
        svc.sign_profile(
            hdr.clone(),
            bad_nested.to_string_lossy().to_string(),
            priv_key.to_string_lossy().to_string(),
        )
        .await
        .is_err(),
        "D-Bus SignProfile must reject non-canonical nested path"
    );
}
