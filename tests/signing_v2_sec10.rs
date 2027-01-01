use ed25519_dalek::Signer;
use secure_profiled::advisor::{
    sign_wizard_profile_verified, sign_wizard_profile_verified_in_target,
    validate_wizard_output_path, validate_wizard_sign_output_path,
};
use secure_profiled::backends::{PreRenameLeafConflict, SafeDirectFileTarget, SystemPaths};
use secure_profiled::dbus_service::{SecureProfileService, OBJECT_PATH};
use secure_profiled::dry_run::DryRunRoot;
use secure_profiled::repair::{run_repair, CheckHealth, RepairOptions};
use secure_profiled::signing::{
    build_v2_transcript, detached_sig_target, detached_sig_target_for_loaded,
    detached_sig_target_strict, enforce_policy_on_loaded_contexts,
    enforce_policy_on_loaded_contexts_with_sig_dir_warnings, generate_keypair, key_fingerprint,
    load_signing_key, load_trusted_keys, located_sig_name, located_sig_name_strict,
    open_and_read_beneath_opened_root, open_and_validate_profile_roots, open_and_validate_sig_dirs,
    open_managed_toml_from_opened_roots, open_managed_toml_with_context,
    open_out_of_root_parent_dir, open_out_of_root_toml_single_read,
    read_out_of_root_toml_from_parent, resolve_detached_sig_file_with_vendor_root, sig_path_for,
    sign_file_with_context, sign_loaded_file_into_target_with_previous,
    sign_loaded_file_with_central_sig_dir, sign_loaded_file_with_key,
    sign_loaded_file_with_opened_sig_dir, sign_payload_with_context, sign_profile_file,
    targets_central_sig_dir, verify_detached_signature_for_context, verify_payload_signature,
    DetachedSignature, LoadedSignedFile, ProfileSearchRoot, SignatureContext, SignatureOrigin,
    SignaturePolicy, SignatureRole, MAX_SIGNED_PAYLOAD_BYTES,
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

    // 4. Strict JSON checks: unknown field, explicit null/present origin on v2 Profile,
    //    mixed v1+v2 (including explicit null keys), key_id mismatch, public_key_hex mismatch,
    //    unsupported version 0 / 3, payload > MAX_SIGNED_PAYLOAD_BYTES
    let orig_v2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&v2_sig_path).unwrap()).unwrap();
    for mutated in [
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
            v["origin"] = serde_json::Value::Null;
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
    }

    // Mixed v1 JSON with v2 fields (both concrete string and explicit JSON null) -> rejected
    let orig_v1: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(sig_path_for(&v1_prof)).unwrap()).unwrap();
    for (field, val) in [
        ("role", serde_json::json!("profile")),
        ("role", serde_json::Value::Null),
        ("target_profile", serde_json::Value::Null),
        ("relative_layer", serde_json::Value::Null),
        ("origin", serde_json::Value::Null),
    ] {
        let mut mixed_v1 = orig_v1.clone();
        mixed_v1[field] = val;
        let mixed_path = env._tmp.path().join("mixed-v1.sig");
        fs::write(
            &mixed_path,
            serde_json::to_string_pretty(&mixed_v1).unwrap(),
        )
        .unwrap();
        let err = verify_detached_signature_for_context(
            &SignatureContext::profile("v1whole").unwrap(),
            &v1_prof,
            &v1_bytes,
            &mixed_path,
            &trusted,
        )
        .expect_err("mixed v1 JSON with v2/null fields must be rejected");
        assert!(
            format!("{err:#}").contains("v2 context fields"),
            "unexpected error for field {field}: {err:#}"
        );
    }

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
    let no_parent_stderr = String::from_utf8_lossy(&no_parent.stderr);
    assert!(
        no_parent_stderr.contains("Failed opening parent directory component"),
        "expected missing-parent failure, got: {no_parent_stderr}"
    );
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
    assert!(
        String::from_utf8_lossy(&bad_ext_cmd.stderr).contains("without '.sig' extension"),
        "stderr={}",
        String::from_utf8_lossy(&bad_ext_cmd.stderr)
    );
    assert!(!bad_ext.exists());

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
    assert!(
        String::from_utf8_lossy(&sym_sig_cmd.stderr).contains("symlink"),
        "stderr={}",
        String::from_utf8_lossy(&sym_sig_cmd.stderr)
    );
    assert!(!staging.join("victim.sig").exists());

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
            "--out",
            bad_wiz_ov_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wiz_ov_cmd.status.success());
    let wiz_ov_stderr = String::from_utf8_lossy(&wiz_ov_cmd.stderr);
    assert!(
        wiz_ov_stderr.contains("override-shaped path"),
        "expected override-shaped path error, got: {wiz_ov_stderr}"
    );
    assert!(!bad_wiz_ov_out.exists());
    assert!(!env.cfg.etc_profiles_dir.join("mywiz.toml").exists());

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
            "--out",
            bad_wiz_stem_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wiz_stem_cmd.status.success());
    let wiz_stem_stderr = String::from_utf8_lossy(&wiz_stem_cmd.stderr);
    assert!(
        wiz_stem_stderr.contains("output filename must be 'mywiz.toml'"),
        "expected wrong-stem error, got: {wiz_stem_stderr}"
    );
    assert!(!bad_wiz_stem_out.exists());
    assert!(!env.cfg.etc_profiles_dir.join("mywiz.toml").exists());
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

#[test]
fn sec10_r1_v2_to_v1_transcript_replay_rejected_and_independent_kat() {
    let env = setup_env(SignaturePolicy::Enforce);
    let trusted = load_trusted_keys(std::slice::from_ref(&env.cfg.trusted_keys_dir)).unwrap();
    let sk = load_signing_key(&env.priv_key).unwrap();
    let vk = sk.verifying_key();

    // 1. Independent known-answer v2 transcript check (manually constructed bytes without
    //    calling build_v2_transcript) for both Profile and Override contexts.
    let kat_payload = b"[meta]\nname = \"kat\"\n";
    let mut expected_prof_tx = Vec::new();
    expected_prof_tx.extend_from_slice(b"secure-profiled-sig-v2\0");
    expected_prof_tx.extend_from_slice(&7u32.to_be_bytes());
    expected_prof_tx.extend_from_slice(b"profile");
    expected_prof_tx.extend_from_slice(&0u32.to_be_bytes());
    expected_prof_tx.extend_from_slice(&3u32.to_be_bytes());
    expected_prof_tx.extend_from_slice(b"kat");
    expected_prof_tx.extend_from_slice(&8u32.to_be_bytes());
    expected_prof_tx.extend_from_slice(b"kat.toml");
    expected_prof_tx.extend_from_slice(&u64::try_from(kat_payload.len()).unwrap().to_be_bytes());
    expected_prof_tx.extend_from_slice(kat_payload);

    let prof_ctx = SignatureContext::profile("kat").unwrap();
    assert_eq!(
        build_v2_transcript(&prof_ctx, kat_payload).unwrap(),
        expected_prof_tx
    );

    let kat_sig_raw = sk.sign(&expected_prof_tx);
    let mut kat_hasher = Sha256::new();
    kat_hasher.update(kat_payload);
    let kat_detached = DetachedSignature {
        version: 2,
        algorithm: "ed25519".to_string(),
        role: Some(SignatureRole::Profile),
        target_profile: Some("kat".to_string()),
        relative_layer: Some("kat.toml".to_string()),
        origin: None,
        key_id: key_fingerprint(&vk),
        public_key_hex: encode_hex(vk.as_bytes()),
        file_sha256: format!("{:x}", kat_hasher.finalize()),
        signature_hex: encode_hex(&kat_sig_raw.to_bytes()),
    };
    let kat_path = env.cfg.etc_profiles_dir.join("kat.toml");
    fs::write(&kat_path, kat_payload).unwrap();
    let kat_sig_path = sig_path_for(&kat_path);
    fs::write(
        &kat_sig_path,
        serde_json::to_string_pretty(&kat_detached).unwrap(),
    )
    .unwrap();
    let verified = verify_detached_signature_for_context(
        &prof_ctx,
        &kat_path,
        kat_payload,
        &kat_sig_path,
        &trusted,
    )
    .unwrap();
    assert_eq!(verified.version, 2);

    // Override KAT
    let ov_payload = b"[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n";
    let mut expected_ov_tx = Vec::new();
    expected_ov_tx.extend_from_slice(b"secure-profiled-sig-v2\0");
    expected_ov_tx.extend_from_slice(&8u32.to_be_bytes());
    expected_ov_tx.extend_from_slice(b"override");
    expected_ov_tx.extend_from_slice(&3u32.to_be_bytes());
    expected_ov_tx.extend_from_slice(b"etc");
    expected_ov_tx.extend_from_slice(&3u32.to_be_bytes());
    expected_ov_tx.extend_from_slice(b"kat");
    let rel_ov = b"overrides.d/kat.d/10-hard.toml";
    expected_ov_tx.extend_from_slice(&u32::try_from(rel_ov.len()).unwrap().to_be_bytes());
    expected_ov_tx.extend_from_slice(rel_ov);
    expected_ov_tx.extend_from_slice(&u64::try_from(ov_payload.len()).unwrap().to_be_bytes());
    expected_ov_tx.extend_from_slice(ov_payload);
    let ov_ctx =
        SignatureContext::override_layer("kat", "10-hard.toml", SignatureOrigin::Etc).unwrap();
    assert_eq!(
        build_v2_transcript(&ov_ctx, ov_payload).unwrap(),
        expected_ov_tx
    );

    // 2. R1 message-shifting attack: pass payload = T = build_v2_transcript(ctx, P) with
    //    version = 1, file_sha256 = sha256(T), stripped v2 fields, and the real v2 signature S.
    //    Must be rejected across ALL public verification / enforcement APIs.
    let mut tx_hasher = Sha256::new();
    tx_hasher.update(&expected_prof_tx);
    let forged_v1 = DetachedSignature {
        version: 1,
        algorithm: "ed25519".to_string(),
        role: None,
        target_profile: None,
        relative_layer: None,
        origin: None,
        key_id: kat_detached.key_id.clone(),
        public_key_hex: kat_detached.public_key_hex.clone(),
        file_sha256: format!("{:x}", tx_hasher.finalize()),
        signature_hex: kat_detached.signature_hex.clone(),
    };
    let replay_toml = env._tmp.path().join("kat.toml");
    fs::write(&replay_toml, &expected_prof_tx).unwrap();
    let replay_sig = sig_path_for(&replay_toml);
    fs::write(
        &replay_sig,
        serde_json::to_string_pretty(&forged_v1).unwrap(),
    )
    .unwrap();

    let err_detached = verify_detached_signature_for_context(
        &prof_ctx,
        &replay_toml,
        &expected_prof_tx,
        &replay_sig,
        &trusted,
    )
    .expect_err("R1 v2->v1 transcript replay must fail in verify_detached_signature_for_context");
    assert!(
        format!("{err_detached:#}").contains("v2 domain-separated transcript"),
        "unexpected error: {err_detached:#}"
    );

    let err_compat = verify_payload_signature(&replay_toml, &expected_prof_tx, &trusted)
        .expect_err("R1 v2->v1 transcript replay must fail in verify_payload_signature");
    assert!(
        format!("{err_compat:#}").contains("v2 domain-separated transcript"),
        "unexpected error: {err_compat:#}"
    );

    let loaded_replay = LoadedSignedFile::new(
        replay_toml.clone(),
        expected_prof_tx.clone(),
        prof_ctx.clone(),
    );
    let err_policy = enforce_policy_on_loaded_contexts(
        "kat",
        std::slice::from_ref(&loaded_replay),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        &[],
        None,
    )
    .expect_err("R1 v2->v1 transcript replay must fail in enforce_policy_on_loaded_contexts");
    assert!(
        format!("{err_policy:#}").contains("v2 domain-separated transcript"),
        "unexpected error: {err_policy:#}"
    );

    // 3. Non-TOML or wrong-meta.name v1-signed payload must also be rejected before v1 accept.
    let bad_v1_toml = env._tmp.path().join("mismatch.toml");
    fs::write(&bad_v1_toml, "[meta]\nname = \"other\"\n").unwrap();
    write_legacy_v1_sig(&bad_v1_toml, &env.priv_key, &sig_path_for(&bad_v1_toml));
    let err_meta = verify_detached_signature_for_context(
        &SignatureContext::profile("mismatch").unwrap(),
        &bad_v1_toml,
        &fs::read(&bad_v1_toml).unwrap(),
        &sig_path_for(&bad_v1_toml),
        &trusted,
    )
    .expect_err("legacy v1 verification must enforce meta.name == expected_ctx.target_profile");
    assert!(
        format!("{err_meta:#}").contains("meta.name"),
        "unexpected error: {err_meta:#}"
    );
}

#[tokio::test]
async fn sec10_r2_wizard_verified_signing_rejects_post_write_substitution() {
    let env = setup_env(SignaturePolicy::Enforce);
    let paths = SystemPaths::live(
        env.cfg.state_dir.clone(),
        env.cfg.run_root.clone(),
        env.cfg.etc_root.clone(),
        env.cfg.dry_run_root.clone(),
        env.cfg.dry_run_mode,
    );
    let target = env.cfg.etc_profiles_dir.join("wizsub.toml");
    let target_sig = detached_sig_target(&target, &env.cfg.profiles_dir, &env.cfg.signatures_dir);

    let validated_toml = "[meta]\nname = \"wizsub\"\ndescription = \"validated\"\n";
    let safe_target = SafeDirectFileTarget::open(&target, None).unwrap();
    safe_target
        .atomic_write(validated_toml.as_bytes(), 0o644, None)
        .unwrap();

    // Simulate concurrent attacker substitution (same meta.name, different settings) during
    // restorecon().await before signing runs.
    let substituted_toml = "[meta]\nname = \"wizsub\"\ndescription = \"attacker-substituted\"\n";
    fs::write(&target, substituted_toml).unwrap();

    let err = sign_wizard_profile_verified(
        &paths,
        "wizsub",
        &target,
        validated_toml.as_bytes(),
        &safe_target,
        &env.priv_key,
        &target_sig,
        false,
    )
    .await
    .expect_err("R2: substituted on-disk wizard file must fail closed before signing");
    assert!(
        format!("{err:#}").contains("does not match the validated profile bytes"),
        "unexpected error: {err:#}"
    );
    assert!(
        !target_sig.exists(),
        "no signature must be written when on-disk content was substituted"
    );

    // Restore exact validated content -> verified signing succeeds with v2 signature.
    safe_target
        .atomic_write(validated_toml.as_bytes(), 0o644, None)
        .unwrap();
    let sig_path = sign_wizard_profile_verified(
        &paths,
        "wizsub",
        &target,
        validated_toml.as_bytes(),
        &safe_target,
        &env.priv_key,
        &target_sig,
        false,
    )
    .await
    .unwrap();
    assert_eq!(sig_path, target_sig);
    assert!(
        build_loader(&env.cfg)
            .verify_profile_signatures("wizsub")
            .unwrap()
            .verified
    );
}

#[test]
fn sec10_r3_dry_run_open_existing_parent_never_recreates_removed_parent() {
    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let _dry_root = DryRunRoot::create(tmp.path()).unwrap();

    let sub = tmp.path().join("existing-parent");
    fs::create_dir_all(&sub).unwrap();
    let sig_path = sub.join("test.toml.sig");

    // Open descriptor-pinned no-create target in dry-run mode.
    let target = SafeDirectFileTarget::open_existing_parent(&sig_path, Some(tmp.path())).unwrap();

    // Remove the parent directory before atomic_write -> must fail and NEVER recreate `sub`.
    fs::remove_dir(&sub).unwrap();
    let err = target
        .atomic_write_default_mode(b"{}\n")
        .expect_err("R3: dry-run open_existing_parent must fail if parent was removed");
    assert!(
        !sub.exists(),
        "removed parent must never be recreated: {err:#}"
    );

    // Even if an attacker replaces the removed parent with a symlink to another dir, the pinned
    // unlinked dir FD must refuse the write and leave the attacker dir untouched.
    let attacker = tmp.path().join("attacker");
    fs::create_dir_all(&attacker).unwrap();
    symlink(&attacker, &sub).unwrap();
    assert!(target.atomic_write_default_mode(b"{}\n").is_err());
    assert!(!attacker.join("test.toml.sig").exists());
}

#[test]
fn sec10_r5_parent_swap_out_of_root_pinned_central_sig_and_logical_nesting() {
    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();

    // 1. Out-of-root parent-swap test: pin parent FD first, rename directory and replace path
    //    with a symlink to an attacker directory -> read stays pinned to the original dir FD.
    let stage = root.join("stage-orig");
    let stage_moved = root.join("stage-moved");
    let attacker_dir = root.join("stage-attacker");
    fs::create_dir_all(&stage).unwrap();
    fs::create_dir_all(&attacker_dir).unwrap();
    fs::write(
        stage.join("staged.toml"),
        "[meta]\nname = \"staged\"\n# original-out-of-root\n",
    )
    .unwrap();
    fs::write(
        attacker_dir.join("staged.toml"),
        "[meta]\nname = \"staged\"\n# attacker-swapped\n",
    )
    .unwrap();

    let stage_file = stage.join("staged.toml");
    let (parent_fd, fname) = open_out_of_root_parent_dir(&stage_file).unwrap();
    fs::rename(&stage, &stage_moved).unwrap();
    symlink(&attacker_dir, &stage).unwrap();
    let bytes = read_out_of_root_toml_from_parent(&parent_fd, &fname, &stage_file).unwrap();
    assert!(
        String::from_utf8(bytes)
            .unwrap()
            .contains("# original-out-of-root"),
        "out-of-root pinned parent FD must ignore post-open parent symlink swap"
    );

    // 2. Loader/verifier root-swap + pinned central signature hash H0 test:
    //    Vendor profile `vswap.toml` has a valid local sidecar, PLUS an INVALID higher-priority
    //    central v2 signature in `signatures_dir` under hash H0 = located_sig_name(vendor/vswap).
    //    After reading payload via pinned root FD, attacker renames vendor -> vendor-moved and
    //    symlinks vendor -> other_dir (whose hash H1 != H0 has no invalid central sig and has a
    //    valid local sidecar). Verifier MUST stay pinned to H0 and fail closed!
    let vendor_swap = root.join("vendor-swap");
    let vendor_moved = root.join("vendor-swap-moved");
    let vendor_other = root.join("vendor-swap-other");
    fs::create_dir_all(&vendor_swap).unwrap();
    fs::create_dir_all(&vendor_other).unwrap();
    let v_toml = vendor_swap.join("vswap.toml");
    let v_payload = "[meta]\nname = \"vswap\"\n";
    fs::write(&v_toml, v_payload).unwrap();
    // Valid local sidecar in both original and attacker target dirs
    sign_profile_file(&v_toml, &env.priv_key).unwrap();
    fs::copy(&v_toml, vendor_other.join("vswap.toml")).unwrap();
    fs::copy(sig_path_for(&v_toml), vendor_other.join("vswap.toml.sig")).unwrap();

    // Invalid higher-priority central v2 signature under H0 (rogue key)
    let rogue_priv = root.join("r5-rogue.key");
    let rogue_pub = root.join("r5-rogue.pub");
    generate_keypair(&rogue_priv, &rogue_pub).unwrap();
    let h0_sig = detached_sig_target(&v_toml, &vendor_swap, &env.cfg.signatures_dir);
    let rogue_sk = load_signing_key(&rogue_priv).unwrap();
    let bad_h0 = sign_payload_with_context(
        &SignatureContext::profile("vswap").unwrap(),
        v_payload.as_bytes(),
        &rogue_sk,
    )
    .unwrap();
    fs::write(&h0_sig, serde_json::to_string_pretty(&bad_h0).unwrap()).unwrap();

    let opened_roots =
        open_and_validate_profile_roots(&[ProfileSearchRoot::vendor(&vendor_swap)]).unwrap();
    let loaded = open_managed_toml_from_opened_roots(&v_toml, &opened_roots).unwrap();

    // Swap vendor_swap pathname to symlink -> vendor_other BEFORE signature enforcement!
    fs::rename(&vendor_swap, &vendor_moved).unwrap();
    symlink(&vendor_other, &vendor_swap).unwrap();

    let err = enforce_policy_on_loaded_contexts(
        "vswap",
        std::slice::from_ref(&loaded),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        std::slice::from_ref(&env.cfg.signatures_dir),
        Some(&vendor_swap),
    )
    .expect_err(
        "R5: post-read vendor root swap must NOT bypass invalid central signature under H0",
    );
    assert!(
        format!("{err:#}").contains("not trusted"),
        "expected untrusted H0 central signature failure, got: {err:#}"
    );

    // 3. Logical nesting check: etc = root/log-a, vendor = root/log-a/link -> root/log-b
    let log_a = root.join("log-a");
    let log_b = root.join("log-b");
    fs::create_dir_all(&log_a).unwrap();
    fs::create_dir_all(&log_b).unwrap();
    let nested_link = log_a.join("link-to-b");
    symlink(&log_b, &nested_link).unwrap();
    let nest_err = open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&log_a),
        ProfileSearchRoot::vendor(&nested_link),
    ])
    .expect_err("logically nested symlink roots must be rejected");
    assert!(
        format!("{nest_err:#}").contains("logically nested"),
        "unexpected error: {nest_err:#}"
    );
}

#[tokio::test]
async fn sec10_r6_eacces_during_overwrite_protection_fails_closed() {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::RwLock;

    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }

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

    // Active profile `active-child` inherits `parent-etc` (both in /etc/profiles).
    fs::write(
        etc_prof_dir.join("parent-etc.toml"),
        "[meta]\nname = \"parent-etc\"\ndescription = \"orig\"\n",
    )
    .unwrap();
    fs::write(
        etc_prof_dir.join("active-child.toml"),
        "[meta]\nname = \"active-child\"\ninherits = \"parent-etc\"\n",
    )
    .unwrap();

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
        signature_policy: SignaturePolicy::Off,
        ..AppConfig::default()
    };

    let mgr = build_tx_manager(&cfg);
    // Mark `active-child` as active in transaction state.
    let state_json = serde_json::json!({
        "active_profile": "active-child",
        "active_profile_sha256": null,
        "last_applied_at": null,
        "pending_transaction": null,
        "last_snapshot_id": null
    });
    fs::write(
        state_dir.join("state.json"),
        serde_json::to_string_pretty(&state_json).unwrap(),
    )
    .unwrap();

    let loader = build_loader(&cfg);
    assert_eq!(
        loader.inheritance_chain_checked("active-child").unwrap(),
        vec!["active-child".to_string(), "parent-etc".to_string()]
    );

    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        cfg.clone(),
        loader,
        Arc::new(RwLock::new(mgr)),
    );
    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&())
        .unwrap();
    let hdr = msg.header();

    // Make vendor_dir unreadable (EACCES): inheritance_chain_checked AND SaveCustomProfile must
    // fail closed rather than emptying the protected chain and overwriting `parent-etc.toml`.
    fs::set_permissions(&vendor_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let checked_res = build_loader(&cfg).inheritance_chain_checked("active-child");
    let save_res = svc
        .save_custom_profile(
            hdr.clone(),
            "parent-etc".to_string(),
            "[meta]\nname = \"parent-etc\"\ndescription = \"overwritten\"\n".to_string(),
            false,
        )
        .await;
    fs::set_permissions(&vendor_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        checked_res.is_err(),
        "R6: inheritance_chain_checked must fail closed on vendor root EACCES"
    );
    assert!(
        save_res.is_err(),
        "R6: SaveCustomProfile must refuse overwrite when vendor root returns EACCES"
    );
    assert!(
        fs::read_to_string(etc_prof_dir.join("parent-etc.toml"))
            .unwrap()
            .contains("orig"),
        "protected parent-etc.toml must remain untouched"
    );
}

#[test]
fn sec10_r8_wizard_sign_guard_preflight_before_build_and_online_path() {
    let env = setup_env(SignaturePolicy::Enforce);
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");

    // Deliberately do NOT pass --offline (exercises the online path) and pass a nonexistent
    // --inherits parent so if build_wizard_profile() ran before the guard, it would fail with
    // "not found in search directories" instead of the --sign output-path guard error!
    let wrong_stem_in_etc = env.cfg.etc_profiles_dir.join("wrong-stem.toml");
    let out = Command::new(ctl)
        .args([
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
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "preflight-prof",
            "--role",
            "server",
            "--inherits",
            "definitely-nonexistent-parent",
            "--sign",
            "--out",
            wrong_stem_in_etc.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("output filename must be 'preflight-prof.toml'"),
        "R8: --sign guard must trigger BEFORE build_wizard_profile/probe/D-Bus; stderr={stderr}"
    );
    assert!(!wrong_stem_in_etc.exists());
    assert!(!env
        .cfg
        .etc_profiles_dir
        .join("preflight-prof.toml")
        .exists());
}

#[tokio::test]
async fn sec10_r9_real_io_oversize_4mib_ceiling_enforced() {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::RwLock;

    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let _dry_root = DryRunRoot::create(tmp.path()).unwrap();
    let root = tmp.path();

    let vendor_dir = root.join("vendor");
    let etc_root = root.join("etc");
    let sp_etc = etc_root.join("secure-profiled");
    let etc_prof_dir = sp_etc.join("profiles");
    let sigs_dir = sp_etc.join("signatures");
    let trusted_keys = sp_etc.join("trusted-keys.d");
    let vendor_keys = root.join("vendor-keys");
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

    let oversize_path = etc_prof_dir.join("huge.toml");
    let mut oversize_bytes = b"[meta]\nname = \"huge\"\n# ".to_vec();
    let target_len = usize::try_from(MAX_SIGNED_PAYLOAD_BYTES).unwrap() + 1;
    oversize_bytes.resize(target_len, b'A');
    fs::write(&oversize_path, &oversize_bytes).unwrap();

    // 1. Root-pinned descriptor read rejects > 4 MiB
    let opened = open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&etc_prof_dir)]).unwrap();
    assert!(
        open_and_read_beneath_opened_root(&opened[0], Path::new("huge.toml")).is_err(),
        "R9: open_and_read_beneath_opened_root must reject > 4 MiB file"
    );

    // 2. Out-of-root descriptor read rejects > 4 MiB
    assert!(
        open_out_of_root_toml_single_read(&oversize_path).is_err(),
        "R9: open_out_of_root_toml_single_read must reject > 4 MiB file"
    );

    // 3. SafeDirectFileTarget::read_existing rejects > 4 MiB (live & dry-run)
    assert!(
        SafeDirectFileTarget::open(&oversize_path, None)
            .unwrap()
            .read_existing()
            .is_err(),
        "R9: live SafeDirectFileTarget::read_existing must reject > 4 MiB file"
    );
    assert!(
        SafeDirectFileTarget::open(&oversize_path, Some(root))
            .unwrap()
            .read_existing()
            .is_err(),
        "R9: dry-run SafeDirectFileTarget::read_existing must reject > 4 MiB file"
    );

    // 4. D-Bus SaveCustomProfile refuses unbounded backup read of > 4 MiB existing target
    let cfg = AppConfig {
        profiles_dir: vendor_dir,
        etc_profiles_dir: etc_prof_dir,
        signatures_dir: sigs_dir,
        trusted_keys_dir: trusted_keys,
        vendor_trusted_keys_dir: vendor_keys,
        state_dir,
        run_root,
        etc_root,
        dry_run_root: root.to_path_buf(),
        dry_run_mode: true,
        signature_policy: SignaturePolicy::Off,
        ..AppConfig::default()
    };
    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager(&cfg))),
    );
    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&())
        .unwrap();
    let save_err = svc
        .save_custom_profile(
            msg.header().clone(),
            "huge".to_string(),
            "[meta]\nname = \"huge\"\n".to_string(),
            false,
        )
        .await
        .expect_err("R9: D-Bus SaveCustomProfile must reject > 4 MiB existing target backup");
    assert!(
        format!("{save_err:#}").contains("oversized"),
        "unexpected error: {save_err:#}"
    );
}

#[test]
fn sec10_r10_bare_relative_path_preserves_vendor_precedence() {
    let env = setup_env(SignaturePolicy::Enforce);
    let cwd = std::env::current_dir().unwrap();
    let bare = Path::new("p.toml");
    let abs = cwd.join("p.toml");

    // 1. Bare relative path hashes identically to CWD/p.toml and routes into signatures_dir
    //    when CWD is the vendor root.
    assert_eq!(located_sig_name(bare), located_sig_name(&abs));
    let target_bare = detached_sig_target(bare, &cwd, &env.cfg.signatures_dir);
    let target_abs = detached_sig_target(&abs, &cwd, &env.cfg.signatures_dir);
    assert_eq!(target_bare, target_abs);
    assert!(target_bare.starts_with(&env.cfg.signatures_dir));

    // 2. resolve_detached_sig_file_with_vendor_root prefers signatures_dir for bare `p.toml`
    //    when CWD is the vendor root.
    fs::write(&target_bare, "{}").unwrap();
    let resolved = resolve_detached_sig_file_with_vendor_root(
        bare,
        std::slice::from_ref(&env.cfg.signatures_dir),
        Some(&cwd),
    )
    .unwrap();
    assert_eq!(resolved, target_bare);

    // 3. E2E CLI subprocess running with current_dir = vendor_dir signing bare `relvend.toml`
    //    writes its signature into signatures_dir (not as a local vendor sidecar).
    let rel_vendor = env.cfg.profiles_dir.join("relvend.toml");
    fs::write(&rel_vendor, "[meta]\nname = \"relvend\"\n").unwrap();
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let cli_out = Command::new(ctl)
        .current_dir(&env.cfg.profiles_dir)
        .args([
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
            "sign",
            "relvend.toml",
            "--private-key",
            env.priv_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let expected_central =
        detached_sig_target(&rel_vendor, &env.cfg.profiles_dir, &env.cfg.signatures_dir);
    assert!(
        expected_central.exists(),
        "bare relative vendor path must sign into signatures_dir"
    );
    assert!(
        !sig_path_for(&rel_vendor).exists(),
        "bare relative vendor path must NOT write a sidecar into vendor root"
    );
}

#[test]
fn sec10_r5b_pinned_sig_dir_and_pinned_signer_output_resist_swaps() {
    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();

    // 1. Central signatures_dir rename + empty directory replacement after open_and_validate_sig_dirs:
    //    verifier MUST remain pinned to the original sig_dir FD and fail closed against the
    //    invalid higher-priority central v2 signature instead of falling back to the local sidecar.
    let vendor_dir = root.join("r5b-vendor");
    let sig_dir = root.join("r5b-sigs");
    let sig_dir_old = root.join("r5b-sigs-old");
    fs::create_dir_all(&vendor_dir).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();

    let v_toml = vendor_dir.join("cent.toml");
    let v_payload = "[meta]\nname = \"cent\"\n";
    fs::write(&v_toml, v_payload).unwrap();
    sign_profile_file(&v_toml, &env.priv_key).unwrap();

    let rogue_priv = root.join("r5b-rogue.key");
    let rogue_pub = root.join("r5b-rogue.pub");
    generate_keypair(&rogue_priv, &rogue_pub).unwrap();
    let rogue_sk = load_signing_key(&rogue_priv).unwrap();
    let central_sig = detached_sig_target_strict(&v_toml, &vendor_dir, &sig_dir).unwrap();
    let bad_v2 = sign_payload_with_context(
        &SignatureContext::profile("cent").unwrap(),
        v_payload.as_bytes(),
        &rogue_sk,
    )
    .unwrap();
    fs::write(&central_sig, serde_json::to_string_pretty(&bad_v2).unwrap()).unwrap();

    let opened_roots =
        open_and_validate_profile_roots(&[ProfileSearchRoot::vendor(&vendor_dir)]).unwrap();
    let opened_sig_dirs = open_and_validate_sig_dirs(std::slice::from_ref(&sig_dir)).unwrap();
    let loaded = open_managed_toml_from_opened_roots(&v_toml, &opened_roots).unwrap();

    // Rename sig_dir -> sig_dir_old and create a brand-new empty real directory at sig_dir.
    fs::rename(&sig_dir, &sig_dir_old).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();

    let err = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
        "cent",
        std::slice::from_ref(&loaded),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        &opened_sig_dirs,
        &[],
        std::slice::from_ref(&sig_dir),
        Some(&vendor_dir),
    )
    .expect_err(
        "R5-B: renaming sig_dir to a new empty dir must NOT bypass pinned invalid central sig",
    );
    assert!(
        format!("{err:#}").contains("not trusted"),
        "unexpected error: {err:#}"
    );

    // 2. Pinned signer output identity for vendor central target + ACTUAL central write into
    //    pinned OpenedSignatureDir FD after renaming sig_dir -> sig_dir_moved + empty sig_dir:
    let vendor_moved = root.join("r5b-vendor-moved");
    let vendor_other = root.join("r5b-vendor-other");
    fs::create_dir_all(&vendor_other).unwrap();
    let expected_h0 = detached_sig_target_strict(&v_toml, &vendor_dir, &sig_dir).unwrap();
    let pinned_write_sig_dir = open_and_validate_sig_dirs(std::slice::from_ref(&sig_dir)).unwrap();
    fs::rename(&vendor_dir, &vendor_moved).unwrap();
    symlink(&vendor_other, &vendor_dir).unwrap();
    let pinned_target = detached_sig_target_for_loaded(&loaded, &vendor_dir, &sig_dir).unwrap();
    assert_eq!(
        pinned_target, expected_h0,
        "R5-B: pinned vendor signer target must stay bound to original H0 after root swap"
    );
    let sig_dir_moved = root.join("r5b-sigs-write-moved");
    fs::rename(&sig_dir, &sig_dir_moved).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();
    sign_loaded_file_with_opened_sig_dir(
        &loaded,
        &env.priv_key,
        &pinned_target,
        pinned_write_sig_dir.first(),
        None,
        false,
    )
    .unwrap();
    let target_fname = pinned_target.file_name().unwrap();
    assert!(
        sig_dir_moved.join(target_fname).exists(),
        "R5-B: central signer write must land inside pinned OpenedSignatureDir FD"
    );
    assert!(
        !sig_dir.join(target_fname).exists(),
        "R5-B: replacement empty sig_dir must NOT receive central signer write"
    );

    // 3. Pinned signer local sidecar write beneath opened /etc root FD (both top-level profile
    //    AND nested override drop-in whose `overrides.d/<profile>.d` directory is swapped):
    let etc_dir = root.join("r5b-etc");
    let etc_moved = root.join("r5b-etc-moved");
    let attacker_dir = root.join("r5b-attacker");
    let ov_dir = etc_dir.join("overrides.d/localp.d");
    fs::create_dir_all(&ov_dir).unwrap();
    fs::create_dir_all(&attacker_dir).unwrap();
    let e_toml = etc_dir.join("localp.toml");
    fs::write(&e_toml, "[meta]\nname = \"localp\"\n").unwrap();
    let ov_toml = ov_dir.join("10-pin.toml");
    fs::write(&ov_toml, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();

    let etc_roots = open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&etc_dir)]).unwrap();
    let loaded_etc = open_managed_toml_from_opened_roots(&e_toml, &etc_roots).unwrap();
    let loaded_ov = open_managed_toml_from_opened_roots(&ov_toml, &etc_roots).unwrap();
    let sidecar_target =
        detached_sig_target_for_loaded(&loaded_etc, &vendor_other, &sig_dir).unwrap();
    assert_eq!(sidecar_target, sig_path_for(&e_toml));
    let ov_sidecar_target =
        detached_sig_target_for_loaded(&loaded_ov, &vendor_other, &sig_dir).unwrap();
    assert_eq!(ov_sidecar_target, sig_path_for(&ov_toml));

    // Replace nested override directory `overrides.d/localp.d` with a brand-new real directory
    // before signing and verifying -> pinned `leaf_parent_fd` must keep both write and verify
    // anchored to the original directory!
    let ov_moved = etc_dir.join("overrides.d/localp.d-moved");
    fs::rename(&ov_dir, &ov_moved).unwrap();
    fs::create_dir_all(&ov_dir).unwrap();
    sign_loaded_file_with_key(&loaded_ov, &env.priv_key, &ov_sidecar_target, None, false).unwrap();
    assert!(
        ov_moved.join("10-pin.toml.sig").exists(),
        "R5-B: nested override sidecar write must land inside pinned leaf_parent_fd"
    );
    assert!(
        !ov_dir.join("10-pin.toml.sig").exists(),
        "R5-B: replacement nested override dir must NOT receive signer output"
    );
    let ov_verify = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
        "localp",
        std::slice::from_ref(&loaded_ov),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        &[],
        &[],
        &[],
        Some(&vendor_other),
    )
    .unwrap();
    assert!(ov_verify.verified);

    fs::rename(&etc_dir, &etc_moved).unwrap();
    symlink(&attacker_dir, &etc_dir).unwrap();

    sign_loaded_file_with_key(&loaded_etc, &env.priv_key, &sidecar_target, None, false).unwrap();
    assert!(
        etc_moved.join("localp.toml.sig").exists(),
        "R5-B: pinned sidecar write must land in original opened root FD"
    );
    assert!(
        !attacker_dir.join("localp.toml.sig").exists(),
        "R5-B: swapped symlink target must NEVER receive signer output"
    );
}

#[test]
fn sec10_r8a_wizard_preflight_rejects_parent_dir_before_build_and_probe() {
    let env = setup_env(SignaturePolicy::Enforce);
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");

    // Unit-level checks on validate_wizard_output_path & validate_wizard_sign_output_path
    let dotdot_path = env
        .cfg
        .etc_profiles_dir
        .join("sub")
        .join("..")
        .join("myprof.toml");
    assert!(validate_wizard_output_path(&dotdot_path).is_err());
    assert!(validate_wizard_sign_output_path("myprof", &dotdot_path).is_err());

    // End-to-end CLI checks BOTH with `--sign` AND without `--sign`: pass a nonexistent
    // `--inherits` parent so if `build_wizard_profile()` or probing ran before preflight, it
    // would fail with "not found in search directories" instead of the `..` preflight error.
    for with_sign in [true, false] {
        let mut cmd = Command::new(ctl);
        cmd.args([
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
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "myprof",
            "--role",
            "server",
            "--inherits",
            "definitely-nonexistent-parent",
            "--probe-units",
            "--out",
            dotdot_path.to_str().unwrap(),
        ]);
        if with_sign {
            cmd.arg("--sign");
        }
        let out = cmd.output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("containing '..'"),
            "R8-A (with_sign={with_sign}): '..' must be rejected BEFORE build/probe; stderr={stderr}"
        );
        assert!(!env.cfg.etc_profiles_dir.join("myprof.toml").exists());
    }
}

#[test]
fn sec10_r4a_readme_phase2_script_enforces_checks_under_pythonoptimize() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(manifest_dir.join("README.md")).unwrap();

    // Extract the Phase-2 bash block right after "Reproducible Phase 2 re-signing"
    let marker = "Reproducible Phase 2 re-signing";
    let start_pos = readme
        .find(marker)
        .expect("README.md must contain Phase-2 re-signing section");
    let after_marker = &readme[start_pos..];
    let fence_start = after_marker
        .find("```bash\n")
        .expect("Phase-2 section must contain ```bash block")
        + "```bash\n".len();
    let after_fence = &after_marker[fence_start..];
    let fence_end = after_fence
        .find("\n```")
        .expect("Phase-2 bash block must be closed");
    let script = &after_fence[..fence_end];

    // Static guards: must NOT rely on `assert ` and MUST use `python3 -E`
    assert!(
        !script.contains("assert "),
        "R4-A: Phase-2 README script must not rely on Python assert statements"
    );
    assert!(
        script.contains("python3 -E -c"),
        "R4-A: Phase-2 README script must invoke python3 -E"
    );

    // Execute the exact README Phase-2 script against a temp copy of profiles + temp keypair
    // with PYTHONOPTIMIZE=1!
    let tmp = TempDir::new().unwrap();
    let repo_copy = tmp.path().join("repo");
    fs::create_dir_all(repo_copy.join("profiles")).unwrap();
    fs::create_dir_all(repo_copy.join("keys")).unwrap();
    for entry in fs::read_dir(manifest_dir.join("profiles")).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            fs::copy(&path, repo_copy.join("profiles").join(entry.file_name())).unwrap();
        }
    }
    let priv_key = tmp.path().join("phase2.key");
    let pub_key = repo_copy.join("keys/phase2.pub");
    generate_keypair(&priv_key, &pub_key).unwrap();
    fs::set_permissions(&pub_key, fs::Permissions::from_mode(0o644)).unwrap();

    let ctl = Path::new(env!("CARGO_BIN_EXE_secureprofilectl"));
    let ctl_dir = ctl.parent().unwrap();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{}", ctl_dir.display(), orig_path);

    let adapted_script = script
        .replace(
            "REPO=\"/abs/path/to/secure-profiled\"",
            &format!("REPO=\"{}\"", repo_copy.display()),
        )
        .replace(
            "PRIV_KEY=\"/abs/path/to/namar66-2026.key\"",
            &format!("PRIV_KEY=\"{}\"", priv_key.display()),
        );

    let run = Command::new("bash")
        .arg("-c")
        .arg(&adapted_script)
        .env("PATH", &new_path)
        .env("PYTHONOPTIMIZE", "1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "R4-A: README Phase-2 script failed under PYTHONOPTIMIZE=1:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    // Negative check under PYTHONOPTIMIZE=1: mutate one signature to `"origin": null` and run
    // the exact signature verification snippet from README -> MUST fail non-zero!
    let base_sig = repo_copy.join("profiles/base.toml.sig");
    let mut bad_sig: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&base_sig).unwrap()).unwrap();
    bad_sig["origin"] = serde_json::Value::Null;
    fs::write(&base_sig, serde_json::to_string_pretty(&bad_sig).unwrap()).unwrap();

    // Extract the verification loop (starting at `verified_count=0`) and run it alone under
    // PYTHONOPTIMIZE=1 against the mutated signature.
    let verify_idx = adapted_script
        .find("verified_count=0")
        .expect("README script must contain verified_count=0");
    let header_idx = adapted_script
        .find("signed_count=0")
        .expect("README script must contain signed_count=0");
    let verify_only_script = format!(
        "{}\n{}",
        &adapted_script[..header_idx],
        &adapted_script[verify_idx..]
    );
    let bad_run = Command::new("bash")
        .arg("-c")
        .arg(&verify_only_script)
        .env("PATH", &new_path)
        .env("PYTHONOPTIMIZE", "1")
        .output()
        .unwrap();
    assert!(
        !bad_run.status.success(),
        "R4-A: README Phase-2 verifier MUST fail on explicit origin:null even under PYTHONOPTIMIZE=1"
    );
    assert!(
        String::from_utf8_lossy(&bad_run.stderr).contains("Invalid v2 signature metadata"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_run.stderr)
    );

    // Also prove BOTH extracted Python snippets genuinely fail under active bytecode optimization
    // (`python3 -O -c`, where `-E` does NOT strip `-O`!) for:
    //  1) first snippet with explicit `"origin": null`,
    //  2) second snippet with `verified: false`,
    //  3) second snippet with non-empty `legacy_v1_files`,
    //  4) second snippet with missing `legacy_v1_files` key.
    let extract_py_snippets = |src: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = src;
        while let Some(pos) = rest.find("python3 -E -c '") {
            let after = &rest[pos + "python3 -E -c '".len()..];
            let end = after.find('\'').expect("closing quote for python snippet");
            out.push(after[..end].to_string());
            rest = &after[end + 1..];
        }
        out
    };
    let py_snippets = extract_py_snippets(script);
    assert_eq!(
        py_snippets.len(),
        2,
        "README Phase-2 script must have exactly 2 python3 -E -c verification blocks"
    );

    let opt_sig_fail = Command::new("python3")
        .args([
            "-O",
            "-c",
            &py_snippets[0],
            base_sig.to_str().unwrap(),
            "base",
        ])
        .output()
        .unwrap();
    assert!(
        !opt_sig_fail.status.success(),
        "R4-A: first Python check must fail under active `python3 -O`"
    );
    assert!(
        String::from_utf8_lossy(&opt_sig_fail.stderr).contains("Invalid v2 signature metadata"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&opt_sig_fail.stderr)
    );

    // Positive control under active `python3 -O`: valid v2 signature without `origin` and valid
    // verification JSON both exit 0.
    let good_sig = repo_copy.join("profiles/server-hardened.toml.sig");
    let opt_sig_ok = Command::new("python3")
        .args([
            "-O",
            "-c",
            &py_snippets[0],
            good_sig.to_str().unwrap(),
            "server-hardened",
        ])
        .output()
        .unwrap();
    assert!(
        opt_sig_ok.status.success(),
        "R4-A positive control under `python3 -O` must succeed: {}",
        String::from_utf8_lossy(&opt_sig_ok.stderr)
    );
    let opt_rep_ok = Command::new("python3")
        .args([
            "-O",
            "-c",
            &py_snippets[1],
            r#"{"verified": true, "legacy_v1_files": []}"#,
        ])
        .output()
        .unwrap();
    assert!(
        opt_rep_ok.status.success(),
        "R4-A positive verify control under `python3 -O` must succeed: {}",
        String::from_utf8_lossy(&opt_rep_ok.stderr)
    );

    for bad_verify_json in [
        r#"{"verified": false, "legacy_v1_files": []}"#,
        r#"{"verified": true, "legacy_v1_files": ["/etc/secure-profiled/profiles/base.toml"]}"#,
        r#"{"verified": true}"#,
    ] {
        let opt_rep_fail = Command::new("python3")
            .args(["-O", "-c", &py_snippets[1], bad_verify_json])
            .output()
            .unwrap();
        assert!(
            !opt_rep_fail.status.success(),
            "R4-A: second Python check must fail under active `python3 -O` for {bad_verify_json}"
        );
        let stderr = String::from_utf8_lossy(&opt_rep_fail.stderr);
        assert!(
            stderr.contains("Verification failed or legacy v1 remained"),
            "R4-A: must hit explicit guard (not KeyError) for {bad_verify_json}; stderr={stderr}"
        );
    }
}

#[test]
fn sec10_r10a_strict_sig_name_and_target_propagate_canonicalize_errors() {
    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let locked = tmp.path().join("locked");
    let sub = locked.join("sub");
    let vendor = tmp.path().join("vendor");
    let sigs = tmp.path().join("sigs");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&vendor).unwrap();
    fs::create_dir_all(&sigs).unwrap();

    let locked_file = sub.join("p.toml");
    fs::write(&locked_file, "[meta]\nname = \"p\"\n").unwrap();
    let normal_file = vendor.join("p.toml");
    fs::write(&normal_file, "[meta]\nname = \"p\"\n").unwrap();

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let name_res = located_sig_name_strict(&locked_file);
    let target_parent_res = detached_sig_target_strict(&locked_file, &vendor, &sigs);
    let target_vendor_res = detached_sig_target_strict(&normal_file, &sub, &sigs);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        name_res.is_err(),
        "R10-A: located_sig_name_strict must propagate EACCES"
    );
    assert!(
        target_parent_res.is_err(),
        "R10-A: detached_sig_target_strict must propagate parent EACCES instead of falling back to sidecar"
    );
    assert!(
        target_vendor_res.is_err(),
        "R10-A: detached_sig_target_strict must propagate vendor_root EACCES instead of falling back to sidecar"
    );
}

#[test]
fn sec10_r3b_dry_run_open_existing_parent_pins_read_write_and_rollback() {
    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let _dry_root = DryRunRoot::create(tmp.path()).unwrap();

    let sub = tmp.path().join("sub");
    let sub_old = tmp.path().join("sub-old");
    fs::create_dir_all(&sub).unwrap();
    let file_path = sub.join("a.toml");
    fs::write(&file_path, "original-A").unwrap();

    let target = SafeDirectFileTarget::open_existing_parent(&file_path, Some(tmp.path())).unwrap();

    // Rename `sub` -> `sub-old` and create a replacement directory `sub` with different content.
    fs::rename(&sub, &sub_old).unwrap();
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("a.toml"), "replacement-B").unwrap();

    // R3-B: read_existing MUST read from the pinned `sub-old` FD, NOT the recreated `sub`!
    let prev = target.read_existing().unwrap().unwrap();
    assert_eq!(prev.content, b"original-A");

    // atomic_write and rollback MUST likewise operate strictly on pinned `sub-old`.
    target.atomic_write(b"updated-A", 0o644, None).unwrap();
    assert_eq!(fs::read(sub_old.join("a.toml")).unwrap(), b"updated-A");
    assert_eq!(fs::read(sub.join("a.toml")).unwrap(), b"replacement-B");

    target.rollback_if_unchanged(Some(&prev), None).unwrap();
    assert_eq!(fs::read(sub_old.join("a.toml")).unwrap(), b"original-A");
    assert_eq!(fs::read(sub.join("a.toml")).unwrap(), b"replacement-B");

    // R3-B metadata security invariant: group-writable (0660), world-writable (0646), 0666,
    // non-regular directory, AND FIFO (`O_NONBLOCK` must reject immediately without hanging!)
    // inside the pinned dry-run parent MUST be refused by read_existing().
    for bad_mode in [0o660u32, 0o646u32, 0o666u32] {
        fs::set_permissions(sub_old.join("a.toml"), fs::Permissions::from_mode(bad_mode)).unwrap();
        let perm_err = target
            .read_existing()
            .expect_err("R3-B: pinned dry-run read_existing must reject group/world-writable file");
        assert!(
            format!("{perm_err:#}").contains("not group/world-writable"),
            "unexpected error for mode {:04o}: {perm_err:#}",
            bad_mode
        );
    }
    fs::set_permissions(sub_old.join("a.toml"), fs::Permissions::from_mode(0o644)).unwrap();

    fs::remove_file(sub_old.join("a.toml")).unwrap();
    fs::create_dir(sub_old.join("a.toml")).unwrap();
    let nonreg_err = target
        .read_existing()
        .expect_err("R3-B: pinned dry-run read_existing must reject non-regular directory entry");
    assert!(
        format!("{nonreg_err:#}").contains("must be a regular file"),
        "unexpected error: {nonreg_err:#}"
    );
    fs::remove_dir(sub_old.join("a.toml")).unwrap();

    // Real FIFO (named pipe): without O_NONBLOCK, opening O_RDONLY would block forever waiting
    // for a writer! With O_NONBLOCK, read_existing() returns immediately and rejects non-regular.
    rustix::fs::mknodat(
        rustix::fs::CWD,
        sub_old.join("a.toml"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let fifo_err = target
        .read_existing()
        .expect_err("R3-B: pinned dry-run read_existing must reject FIFO without blocking");
    assert!(
        format!("{fifo_err:#}").contains("must be a regular file"),
        "unexpected error for FIFO: {fifo_err:#}"
    );
}

#[tokio::test]
async fn sec10_n1_signed_save_target_error_and_post_write_failure_rollback_cleanly() {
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
    fs::write(vendor_dir.join("base.toml"), "[meta]\nname = \"base\"\n").unwrap();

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
        signature_policy: SignaturePolicy::Off,
        ..AppConfig::default()
    };

    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        cfg.clone(),
        build_loader(&cfg),
        Arc::new(RwLock::new(build_tx_manager(&cfg))),
    );
    let msg = zbus::message::Message::method_call(OBJECT_PATH, "SaveCustomProfile")
        .build(&())
        .unwrap();
    let hdr = msg.header();

    // 1. D-Bus SaveCustomProfile (F-03 pre-write signature snapshot gate): pre-existing profile
    //    (0640) + a directory at `.toml.sig` fails when snapshotting `sig_target.read_existing()`
    //    BEFORE mutating the profile (zero mutation of existing profile, mode 0640 preserved!).
    //    (True post-rename signature `sync_all` failure rollback of BOTH profile AND signature is
    //    additionally proved by `dbus_service::tests::f03_dbus_save_custom_profile_post_rename_sig_sync_failure_rolls_back_profile_and_sig`.)
    let existing = etc_prof_dir.join("rb-exist.toml");
    let orig_bytes = "[meta]\nname = \"rb-exist\"\ndescription = \"original\"\n";
    fs::write(&existing, orig_bytes).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o640)).unwrap();
    fs::create_dir(sig_path_for(&existing)).unwrap();

    let dbus_exist_err = svc
        .save_custom_profile(
            hdr.clone(),
            "rb-exist".to_string(),
            "[meta]\nname = \"rb-exist\"\ndescription = \"modified\"\n".to_string(),
            true,
        )
        .await
        .expect_err("F-03: non-regular existing .toml.sig must fail cleanly");
    assert!(
        format!("{dbus_exist_err:#}").contains("Failed reading existing signature"),
        "F-03: pre-write signature snapshot must catch non-regular .toml.sig before write, got: {dbus_exist_err:#}"
    );
    assert_eq!(fs::read_to_string(&existing).unwrap(), orig_bytes);
    assert_eq!(
        fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o640
    );

    // 2. D-Bus SaveCustomProfile on brand-new profile with directory at `.toml.sig`:
    //    pre-write signature snapshot rejects before creating the brand-new profile!
    let fresh = etc_prof_dir.join("rb-fresh.toml");
    fs::create_dir(sig_path_for(&fresh)).unwrap();
    let dbus_fresh_err = svc
        .save_custom_profile(
            hdr.clone(),
            "rb-fresh".to_string(),
            "[meta]\nname = \"rb-fresh\"\ndescription = \"fresh\"\n".to_string(),
            true,
        )
        .await
        .expect_err("F-03: non-regular .toml.sig on fresh profile must fail cleanly");
    assert!(
        format!("{dbus_fresh_err:#}").contains("Failed reading existing signature"),
        "F-03: pre-write signature snapshot must catch non-regular .toml.sig, got: {dbus_fresh_err:#}"
    );
    assert!(
        !fresh.exists(),
        "N1/F-03: brand-new D-Bus profile must not exist after rejected signed save"
    );

    // 3. D-Bus SaveCustomProfile: pre-write `detached_sig_target_strict` EACCES on vendor parent
    //    must fail BEFORE touching existing profile!
    if rustix::process::geteuid().as_raw() != 0 {
        let locked_parent = root.join("n1-locked");
        let locked_vendor = locked_parent.join("vendor");
        fs::create_dir_all(&locked_vendor).unwrap();
        let mut locked_cfg = cfg.clone();
        locked_cfg.profiles_dir = locked_vendor.clone();
        let locked_svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            true,
            locked_cfg.clone(),
            build_loader(&locked_cfg),
            Arc::new(RwLock::new(build_tx_manager(&locked_cfg))),
        );
        let pre_existing = etc_prof_dir.join("rb-eacces.toml");
        fs::write(
            &pre_existing,
            "[meta]\nname = \"rb-eacces\"\ndescription = \"keep\"\n",
        )
        .unwrap();
        fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000)).unwrap();
        let eacces_res = locked_svc
            .save_custom_profile(
                hdr.clone(),
                "rb-eacces".to_string(),
                "[meta]\nname = \"rb-eacces\"\ndescription = \"overwrite\"\n".to_string(),
                true,
            )
            .await;
        fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(eacces_res.is_err());
        assert!(
            fs::read_to_string(&pre_existing).unwrap().contains("keep"),
            "N1: D-Bus strict target resolution error must happen BEFORE writing profile"
        );
    }

    // 4. Direct CLI wizard `--offline --sign`: pre-existing profile (0640) + symlink at `.toml.sig`
    //    -> original bytes & mode 0640 restored; brand-new profile -> removed on rollback!
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let cli_exist = etc_prof_dir.join("cli-exist.toml");
    let cli_orig = "[meta]\nname = \"cli-exist\"\ndescription = \"cli-keep\"\n";
    fs::write(&cli_exist, cli_orig).unwrap();
    fs::set_permissions(&cli_exist, fs::Permissions::from_mode(0o640)).unwrap();
    symlink(root.join("cli-victim.sig"), sig_path_for(&cli_exist)).unwrap();

    let cli_rb_exist = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            vendor_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            etc_prof_dir.to_str().unwrap(),
            "--signatures-dir",
            sigs_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            trusted_keys.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            vendor_keys.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--run-root",
            run_root.to_str().unwrap(),
            "--etc-root",
            etc_root.to_str().unwrap(),
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "cli-exist",
            "--role",
            "server",
            "--inherits",
            "base",
            "--sign",
        ])
        .output()
        .unwrap();
    assert!(!cli_rb_exist.status.success());
    assert_eq!(fs::read_to_string(&cli_exist).unwrap(), cli_orig);
    assert_eq!(
        fs::metadata(&cli_exist).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let cli_fresh = etc_prof_dir.join("cli-fresh.toml");
    symlink(root.join("cli-victim2.sig"), sig_path_for(&cli_fresh)).unwrap();
    let cli_rb_fresh = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            vendor_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            etc_prof_dir.to_str().unwrap(),
            "--signatures-dir",
            sigs_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            trusted_keys.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            vendor_keys.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--run-root",
            run_root.to_str().unwrap(),
            "--etc-root",
            etc_root.to_str().unwrap(),
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "cli-fresh",
            "--role",
            "server",
            "--inherits",
            "base",
            "--sign",
        ])
        .output()
        .unwrap();
    assert!(!cli_rb_fresh.status.success());
    assert!(
        !cli_fresh.exists(),
        "N1: brand-new direct CLI wizard profile must be removed on signing rollback"
    );
}

#[test]
fn sec10_n2_post_open_vendor_to_etc_swap_never_reclassifies_etc_file() {
    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();

    let etc_dir = root.join("n2-etc");
    let vendor_dir = root.join("n2-vendor");
    let vendor_old = root.join("n2-vendor-old");
    let sig_dir = root.join("n2-sigs");
    fs::create_dir_all(&etc_dir).unwrap();
    fs::create_dir_all(&vendor_dir).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();

    let p_toml = etc_dir.join("etcprof.toml");
    let payload = b"[meta]\nname = \"etcprof\"\n";
    fs::write(&p_toml, payload).unwrap();

    // Local sidecar in E is INVALID (signed by untrusted rogue key).
    let rogue_priv = root.join("n2-rogue.key");
    let rogue_pub = root.join("n2-rogue.pub");
    generate_keypair(&rogue_priv, &rogue_pub).unwrap();
    sign_profile_file(&p_toml, &rogue_priv).unwrap();

    // Central sig dir S holds a VALID trusted v2 signature for the exact same payload/context
    // under hash H(E).
    let sk = load_signing_key(&env.priv_key).unwrap();
    let valid_central =
        sign_payload_with_context(&SignatureContext::profile("etcprof").unwrap(), payload, &sk)
            .unwrap();
    let central_h_e = sig_dir.join(located_sig_name_strict(&p_toml).unwrap());
    fs::write(
        &central_h_e,
        serde_json::to_string_pretty(&valid_central).unwrap(),
    )
    .unwrap();

    let opened_roots = open_and_validate_profile_roots(&[
        ProfileSearchRoot::etc(&etc_dir),
        ProfileSearchRoot::vendor(&vendor_dir),
    ])
    .unwrap();
    let opened_sig_dirs = open_and_validate_sig_dirs(std::slice::from_ref(&sig_dir)).unwrap();
    let loaded = open_managed_toml_from_opened_roots(&p_toml, &opened_roots).unwrap();

    // Post-open swap: rename V -> V-old and symlink V -> E!
    fs::rename(&vendor_dir, &vendor_old).unwrap();
    symlink(&etc_dir, &vendor_dir).unwrap();

    // 1. Verifier MUST preserve Etc local-first precedence and FAIL CLOSED on invalid local sidecar.
    let err = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
        "etcprof",
        std::slice::from_ref(&loaded),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        &opened_sig_dirs,
        &[],
        std::slice::from_ref(&sig_dir),
        Some(&vendor_dir),
    )
    .expect_err("N2: post-open V -> E swap must NOT reclassify Etc file to vendor central-first");
    assert!(
        format!("{err:#}").contains("not trusted"),
        "expected invalid local sidecar failure, got: {err:#}"
    );

    // 2. Signer target MUST likewise remain local sidecar E/etcprof.toml.sig (never central S).
    let target = detached_sig_target_for_loaded(&loaded, &vendor_dir, &sig_dir).unwrap();
    assert_eq!(
        target,
        sig_path_for(&p_toml),
        "N2: post-open V -> E swap must NOT reclassify Etc signer target to central sig_dir"
    );
}

#[test]
fn sec10_n3_wizard_filesystem_preflight_rejects_symlinks_before_build_and_probe() {
    let env = setup_env(SignaturePolicy::Enforce);
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let root = env._tmp.path();

    // 1. Existing final symlink (and dangling symlink) at target_path -> rejected BEFORE
    //    build_wizard_profile() / --probe-units (even with nonexistent --inherits!).
    let victim = root.join("victim.toml");
    fs::write(&victim, "keep-victim").unwrap();
    let final_sym = env.cfg.etc_profiles_dir.join("symprof.toml");
    symlink(&victim, &final_sym).unwrap();

    for offline_flag in [false, true] {
        let mut cmd = Command::new(ctl);
        if offline_flag {
            cmd.arg("--offline");
        }
        cmd.args([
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
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "symprof",
            "--role",
            "server",
            "--inherits",
            "definitely-nonexistent-parent",
            "--probe-units",
            "--sign",
        ]);
        let out = cmd.output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("symlink"),
            "N3 (offline={offline_flag}): final symlink must be rejected BEFORE build/probe; stderr={stderr}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-victim");
    }

    // 2. Symlink in parent directory component -> rejected BEFORE build/probe!
    let real_parent = root.join("n3-real-parent");
    fs::create_dir_all(&real_parent).unwrap();
    let link_parent = root.join("n3-link-parent");
    symlink(&real_parent, &link_parent).unwrap();
    let parent_sym_out = link_parent.join("symprof.toml");

    let out_parent = Command::new(ctl)
        .args([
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
            "wizard",
            "--non-interactive",
            "--acknowledge-one-way",
            "--name",
            "symprof",
            "--role",
            "server",
            "--inherits",
            "definitely-nonexistent-parent",
            "--probe-units",
            "--out",
            parent_sym_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out_parent.status.success());
    let stderr_parent = String::from_utf8_lossy(&out_parent.stderr);
    assert!(
        stderr_parent.contains("failed filesystem preflight")
            && (stderr_parent.contains("symlink") || stderr_parent.contains("Not a directory"))
            && !stderr_parent.contains("not found in search directories"),
        "N3: parent symlink must be rejected BEFORE build/probe; stderr={stderr_parent}"
    );
    assert!(!real_parent.join("symprof.toml").exists());

    // 3. Direct SafeDirectFileTarget::preflight_readonly_or_open_existing unit checks
    assert!(SafeDirectFileTarget::preflight_readonly_or_open_existing(&final_sym, None).is_err());
    assert!(
        SafeDirectFileTarget::preflight_readonly_or_open_existing(&parent_sym_out, None).is_err()
    );
    let missing_ancestor_target = root.join("not-created-yet/newprof.toml");
    assert!(
        SafeDirectFileTarget::preflight_readonly_or_open_existing(&missing_ancestor_target, None)
            .unwrap()
            .is_none(),
        "missing ancestor must return Ok(None) without creating directories"
    );
    assert!(!root.join("not-created-yet").exists());
}

#[test]
fn sec10_n4_sig_dir_open_error_warns_under_warn_and_blocks_under_enforce() {
    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();

    let p_toml = env.cfg.etc_profiles_dir.join("n4prof.toml");
    fs::write(&p_toml, "[meta]\nname = \"n4prof\"\n").unwrap();
    sign_profile_file(&p_toml, &env.priv_key).unwrap();

    // Symlinked central signatures_dir triggers a non-ENOENT error in open_and_validate_sig_dirs
    // regardless of whether tests run as root or non-root.
    let real_sigs = root.join("n4-real-sigs");
    let sym_sigs = root.join("n4-sym-sigs");
    fs::create_dir_all(&real_sigs).unwrap();
    symlink(&real_sigs, &sym_sigs).unwrap();

    let mut enforce_cfg = env.cfg.clone();
    enforce_cfg.signatures_dir = sym_sigs.clone();
    enforce_cfg.signature_policy = SignaturePolicy::Enforce;

    let mut warn_cfg = enforce_cfg.clone();
    warn_cfg.signature_policy = SignaturePolicy::Warn;

    // Under Enforce: load_resolved, load_inherited_base, resolve_candidate_profile, and
    // verify_profile_signatures MUST all fail closed.
    let enforce_loader = build_loader(&enforce_cfg);
    assert!(enforce_loader.load_resolved("n4prof").is_err());
    assert!(enforce_loader.load_inherited_base("n4prof").is_err());
    assert!(enforce_loader
        .resolve_candidate_profile(
            "n4child",
            "[meta]\nname = \"n4child\"\ninherits = \"n4prof\"\n"
        )
        .is_err());
    assert!(enforce_loader.verify_profile_signatures("n4prof").is_err());

    // Under Warn: load_resolved, load_inherited_base, and resolve_candidate_profile MUST continue
    // non-blocking, while enforce_policy_on_loaded_contexts records the warning and verified=false.
    let warn_loader = build_loader(&warn_cfg);
    assert!(
        warn_loader.load_resolved("n4prof").is_ok(),
        "N4: Warn policy must not abort load_resolved on sig_dir open error"
    );
    assert!(
        warn_loader.load_inherited_base("n4prof").is_ok(),
        "N4: Warn policy must not abort load_inherited_base on sig_dir open error"
    );
    assert!(
        warn_loader
            .resolve_candidate_profile(
                "n4child",
                "[meta]\nname = \"n4child\"\ninherits = \"n4prof\"\n"
            )
            .is_ok(),
        "N4: Warn policy must not abort resolve_candidate_profile on sig_dir open error"
    );

    let loaded =
        open_managed_toml_with_context(&p_toml, &warn_cfg.etc_profiles_dir, &warn_cfg.profiles_dir)
            .unwrap();
    let warn_rep = enforce_policy_on_loaded_contexts(
        "n4prof",
        std::slice::from_ref(&loaded),
        SignaturePolicy::Warn,
        std::slice::from_ref(&warn_cfg.trusted_keys_dir),
        std::slice::from_ref(&sym_sigs),
        Some(&warn_cfg.profiles_dir),
    )
    .unwrap();
    assert!(
        !warn_rep.verified,
        "N4: report.verified must be false when sig_dir open warned"
    );
    assert!(
        warn_rep
            .warnings
            .iter()
            .any(|w| w.contains("central signature directory")),
        "N4: expected sig_dir open warning in report.warnings: {:?}",
        warn_rep.warnings
    );
}

#[tokio::test]
async fn sec10_f01_pinned_sibling_target_and_parent_identity_guard() {
    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();
    let paths = SystemPaths::live(
        env.cfg.state_dir.clone(),
        env.cfg.run_root.clone(),
        env.cfg.etc_root.clone(),
        env.cfg.dry_run_root.clone(),
        env.cfg.dry_run_mode,
    );

    // 1. Parent swap between preflight and write: verify_parent_unchanged() MUST fail closed.
    let gen_dir = root.join("f01-parent");
    let gen_old = root.join("f01-parent-old");
    fs::create_dir_all(&gen_dir).unwrap();
    let target = gen_dir.join("genprof.toml");
    let pinned = SafeDirectFileTarget::preflight_readonly_or_open_existing(&target, None)
        .unwrap()
        .expect("existing parent must return pinned SafeDirectFileTarget");
    assert!(pinned.verify_parent_unchanged().is_ok());

    fs::rename(&gen_dir, &gen_old).unwrap();
    fs::create_dir_all(&gen_dir).unwrap();
    let swap_err = pinned
        .verify_parent_unchanged()
        .expect_err("F-01: parent swap between preflight and write must fail closed");
    assert!(
        format!("{swap_err:#}").contains("changed identity (dev/ino)"),
        "unexpected error: {swap_err:#}"
    );

    // 2. True between-write-and-sign swap using production `sign_wizard_profile_verified_in_target`:
    //    Write profile into pinned parent `gen2_dir`, swap `gen2_dir -> gen2_old` AFTER profile
    //    write and BEFORE signing -> BOTH profile AND `.toml.sig` land in the EXACT SAME pinned
    //    parent directory FD (`gen2_old`), never split across generations!
    let gen2_dir = root.join("f01-parent-between");
    let gen2_old = root.join("f01-parent-between-old");
    fs::create_dir_all(&gen2_dir).unwrap();
    let target2 = gen2_dir.join("genprof2.toml");
    let target2_sig = sig_path_for(&target2);
    let pinned2 = SafeDirectFileTarget::preflight_readonly_or_open_existing(&target2, None)
        .unwrap()
        .expect("existing parent must return pinned SafeDirectFileTarget");
    let sig_target2 = pinned2.sibling_target(target2_sig.clone()).unwrap();
    let content = b"[meta]\nname = \"genprof2\"\ndescription = \"pinned-gen\"\n";
    let written_id2 = pinned2
        .atomic_write_with_rollback_tracked(content, 0o644, None, None)
        .unwrap();
    // Swap parent AFTER profile write and BEFORE signing!
    fs::rename(&gen2_dir, &gen2_old).unwrap();
    fs::create_dir_all(&gen2_dir).unwrap();
    sign_wizard_profile_verified_in_target(
        &paths,
        "genprof2",
        &target2,
        content,
        written_id2,
        &pinned2,
        &env.priv_key,
        &sig_target2,
        &target2_sig,
        None,
    )
    .await
    .unwrap();
    // Pre-sign leaf `(dev, ino)` continuity guard with a REAL on-disk inode replacement:
    // atomically replace `gen2_old/genprof2.toml` with a brand-new inode carrying the EXACT SAME
    // content, then call `sign_wizard_profile_verified_in_target` -> MUST fail closed on
    // `leaf identity (dev/ino)` AND leave the existing `.toml.sig` bytes untouched!
    let existing_sig_bytes = fs::read(gen2_old.join("genprof2.toml.sig")).unwrap();
    let replacement_tmp = gen2_old.join(".genprof2-replaced.tmp");
    fs::write(&replacement_tmp, content).unwrap();
    fs::rename(&replacement_tmp, gen2_old.join("genprof2.toml")).unwrap();
    let leaf_mismatch_err = sign_wizard_profile_verified_in_target(
        &paths,
        "genprof2",
        &target2,
        content,
        written_id2,
        &pinned2,
        &env.priv_key,
        &sig_target2,
        &target2_sig,
        None,
    )
    .await
    .expect_err("F-01: real pre-sign leaf inode replacement must fail closed");
    assert!(
        format!("{leaf_mismatch_err:#}").contains("leaf identity (dev/ino)"),
        "unexpected leaf mismatch error: {leaf_mismatch_err:#}"
    );
    assert_eq!(
        fs::read(gen2_old.join("genprof2.toml.sig")).unwrap(),
        existing_sig_bytes,
        "F-01: existing signature must remain unchanged when pre-sign leaf identity check fails"
    );
    assert!(
        gen2_old.join("genprof2.toml").exists() && gen2_old.join("genprof2.toml.sig").exists(),
        "F-01: profile and sidecar signature must land in the exact same pinned parent generation"
    );
    assert!(
        !gen2_dir.join("genprof2.toml").exists() && !gen2_dir.join("genprof2.toml.sig").exists(),
        "F-01: replacement parent generation must receive neither profile nor signature"
    );

    // 3. Dry-run `SafeDirectFileTarget::open(..., Some(dry_root))` (`create_parents = true`):
    //    MUST pin parent_dir up front so `verify_parent_unchanged()` detects a parent swap AND
    //    profile + `sibling_target` sidecar via production `sign_wizard_profile_verified_in_target`
    //    land in the exact same pinned dry-run parent FD!
    let dr_tmp = TempDir::new().unwrap();
    let dr_root = dr_tmp.path().to_path_buf();
    fs::set_permissions(&dr_root, fs::Permissions::from_mode(0o700)).unwrap();
    let _dr = DryRunRoot::create(&dr_root).unwrap();
    let dr_parent = dr_root.join("etc/secure-profiled/profiles");
    let dr_parent_old = dr_root.join("etc/secure-profiled/profiles-old");
    let dr_target = dr_parent.join("drprof.toml");
    let dr_sig = sig_path_for(&dr_target);
    let dr_pinned = SafeDirectFileTarget::open(&dr_target, Some(&dr_root)).unwrap();
    let dr_sig_target = dr_pinned.sibling_target(dr_sig.clone()).unwrap();
    assert!(dr_pinned.verify_parent_unchanged().is_ok());

    let dr_content = b"[meta]\nname = \"drprof\"\ndescription = \"dry-run-pinned\"\n";
    let dr_written_id = dr_pinned
        .atomic_write_with_rollback_tracked(dr_content, 0o644, None, None)
        .unwrap();
    // Swap dry-run parent directory BETWEEN profile write and sibling sidecar write!
    fs::rename(&dr_parent, &dr_parent_old).unwrap();
    fs::create_dir_all(&dr_parent).unwrap();
    let dr_swap_err = dr_pinned
        .verify_parent_unchanged()
        .expect_err("F-01: dry-run SafeDirectFileTarget::open must detect parent swap");
    assert!(format!("{dr_swap_err:#}").contains("changed identity (dev/ino)"));

    let dr_paths = SystemPaths::live(
        env.cfg.state_dir.clone(),
        env.cfg.run_root.clone(),
        env.cfg.etc_root.clone(),
        dr_root.clone(),
        true,
    );
    sign_wizard_profile_verified_in_target(
        &dr_paths,
        "drprof",
        &dr_target,
        dr_content,
        dr_written_id,
        &dr_pinned,
        &env.priv_key,
        &dr_sig_target,
        &dr_sig,
        None,
    )
    .await
    .unwrap();
    assert!(
        dr_parent_old.join("drprof.toml").exists()
            && dr_parent_old.join("drprof.toml.sig").exists(),
        "F-01: dry-run profile + sidecar must land in the exact same pinned parent generation"
    );
    assert!(
        !dr_parent.join("drprof.toml").exists() && !dr_parent.join("drprof.toml.sig").exists(),
        "F-01: replacement dry-run parent must receive neither profile nor signature"
    );

    // 4. Out-of-root `sign_file_with_context`: writes local sidecar via the payload's pinned FD
    //    and verifies cleanly.
    let oor_dir = root.join("f01-oor");
    fs::create_dir_all(&oor_dir).unwrap();
    let oor_toml = oor_dir.join("staged.toml");
    fs::write(&oor_toml, "[meta]\nname = \"staged\"\n").unwrap();
    let oor_sig = sig_path_for(&oor_toml);
    sign_file_with_context(
        &oor_toml,
        &SignatureContext::profile("staged").unwrap(),
        &env.priv_key,
        &oor_sig,
        None,
        false,
    )
    .unwrap();
    assert!(oor_sig.exists());

    // 5. Real direct-CLI production path (`secureprofilectl --offline wizard --sign --out ...`):
    //    generates + signs a valid v2 profile + sidecar through the real CLI binary!
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let base_toml = env.cfg.profiles_dir.join("base.toml");
    fs::write(
        &base_toml,
        "[meta]\nname = \"base\"\ndescription = \"base\"\n",
    )
    .unwrap();
    sign_profile_file(&base_toml, &env.priv_key).unwrap();
    let cli_key_dir = env.cfg.etc_root.join("secure-profiled");
    fs::create_dir_all(&cli_key_dir).unwrap();
    let cli_priv_key = cli_key_dir.join("signing.key");
    fs::copy(&env.priv_key, &cli_priv_key).unwrap();
    fs::set_permissions(&cli_priv_key, fs::Permissions::from_mode(0o600)).unwrap();
    let cli_out = env.cfg.etc_profiles_dir.join("f01cli.toml");
    let out = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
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
            "wizard",
            "--name",
            "f01cli",
            "--role",
            "server",
            "--sign",
            "--acknowledge-one-way",
            "--out",
            cli_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "F-01 direct-CLI wizard --offline --sign failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(cli_out.exists() && sig_path_for(&cli_out).exists());
    let loaded_cli = build_loader(&env.cfg)
        .verify_profile_signatures("f01cli")
        .unwrap();
    assert!(loaded_cli.verified);
}

#[tokio::test]
async fn sec10_f02_unused_broken_signatures_dir_does_not_block_signing() {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::RwLock;

    let env = setup_env(SignaturePolicy::Off);
    let root = env._tmp.path();
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");

    // Create a broken/symlinked `signatures_dir` that `open_and_validate_sig_dirs` would reject.
    let real_sigs = root.join("f02-real-sigs");
    let broken_sigs = root.join("f02-sym-sigs");
    fs::create_dir_all(&real_sigs).unwrap();
    symlink(&real_sigs, &broken_sigs).unwrap();

    // Prepare local /etc profile, vendor profile, and out-of-root staged profile.
    let etc_prof = env.cfg.etc_profiles_dir.join("f02etc.toml");
    fs::write(&etc_prof, "[meta]\nname = \"f02etc\"\n").unwrap();
    let vendor_prof = env.cfg.profiles_dir.join("f02vend.toml");
    fs::write(&vendor_prof, "[meta]\nname = \"f02vend\"\n").unwrap();
    let staging = root.join("f02-staging");
    fs::create_dir_all(&staging).unwrap();
    let out_of_root = staging.join("f02stage.toml");
    fs::write(&out_of_root, "[meta]\nname = \"f02stage\"\n").unwrap();
    let explicit_out_sig = staging.join("f02vend-explicit.toml.sig");

    // 1. CLI offline signing under ALL policies (`off`, `warn`, `enforce`) for:
    //    - local /etc sidecar by path,
    //    - local /etc sidecar by profile name,
    //    - out-of-root file,
    //    - vendor file with explicit `--sig-out` (not targeting signatures_dir).
    for policy_str in ["off", "warn", "enforce"] {
        let base_args = [
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            policy_str,
            "--facts-export",
            "false",
            "--profiles-dir",
            env.cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            env.cfg.etc_profiles_dir.to_str().unwrap(),
            "--signatures-dir",
            broken_sigs.to_str().unwrap(),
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

        for extra in [
            vec![
                "sign",
                etc_prof.to_str().unwrap(),
                "--private-key",
                env.priv_key.to_str().unwrap(),
            ],
            vec![
                "sign",
                "f02etc",
                "--private-key",
                env.priv_key.to_str().unwrap(),
            ],
            vec![
                "sign",
                out_of_root.to_str().unwrap(),
                "--private-key",
                env.priv_key.to_str().unwrap(),
                "--profile-name",
                "f02stage",
            ],
            vec![
                "sign",
                vendor_prof.to_str().unwrap(),
                "--private-key",
                env.priv_key.to_str().unwrap(),
                "--sig-out",
                explicit_out_sig.to_str().unwrap(),
            ],
        ] {
            let out = Command::new(ctl)
                .args(base_args)
                .args(&extra)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "F-02 (policy={policy_str}, args={extra:?}): unused broken signatures_dir must NOT block signing; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // 2. D-Bus SignProfile signing local /etc profile by path AND by profile name must NOT fail
    //    on an unreadable (`chmod 0000`) unused `signatures_dir`!
    if rustix::process::geteuid().as_raw() != 0 {
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let _dry_root = DryRunRoot::create(root).unwrap();
        let dbus_key_dir = env.cfg.etc_root.join("secure-profiled");
        fs::create_dir_all(&dbus_key_dir).unwrap();
        let dbus_priv_key = dbus_key_dir.join("signing.key");
        fs::copy(&env.priv_key, &dbus_priv_key).unwrap();
        fs::set_permissions(&dbus_priv_key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&real_sigs, fs::Permissions::from_mode(0o000)).unwrap();
        let mut dbus_cfg = env.cfg.clone();
        dbus_cfg.signatures_dir = real_sigs.clone();
        dbus_cfg.dry_run_root = root.to_path_buf();
        dbus_cfg.dry_run_mode = true;
        dbus_cfg.signature_policy = SignaturePolicy::Warn;
        let svc = SecureProfileService::new(
            Arc::new(OnceLock::new()),
            true,
            dbus_cfg.clone(),
            build_loader(&dbus_cfg),
            Arc::new(RwLock::new(build_tx_manager(&dbus_cfg))),
        );
        let msg = zbus::message::Message::method_call(OBJECT_PATH, "SignProfile")
            .build(&())
            .unwrap();
        let hdr = msg.header();
        let r1 = svc
            .sign_profile(
                hdr.clone(),
                etc_prof.to_string_lossy().to_string(),
                dbus_priv_key.to_string_lossy().to_string(),
            )
            .await;
        let r2 = svc
            .sign_profile(
                hdr.clone(),
                "f02etc".to_string(),
                dbus_priv_key.to_string_lossy().to_string(),
            )
            .await;
        fs::set_permissions(&real_sigs, fs::Permissions::from_mode(0o700)).unwrap();
        r1.expect(
            "F-02: D-Bus SignProfile by path for /etc sidecar must ignore unused EACCES signatures_dir",
        );
        r2.expect(
            "F-02: D-Bus SignProfile by name for /etc sidecar must ignore unused EACCES signatures_dir",
        );
    }

    // 3. F-02 / R5-B regression guard: explicit `--sig-out <cfg.signatures_dir>/...` has
    //    `create_parents == false`, yet STILL targets `cfg.signatures_dir`!
    //    a) `targets_central_sig_dir` MUST return `true` for central `--sig-out` (including
    //       normalized `./` path aliases!) and `false` for local sidecar / external `--sig-out`.
    let explicit_central_sig = broken_sigs.join("explicit-central.toml.sig");
    let explicit_central_alias = broken_sigs.join(".").join("explicit-central.toml.sig");
    assert!(targets_central_sig_dir(&explicit_central_sig, &broken_sigs));
    assert!(targets_central_sig_dir(
        &explicit_central_alias,
        &broken_sigs
    ));
    assert!(!targets_central_sig_dir(
        &sig_path_for(&etc_prof),
        &broken_sigs
    ));
    assert!(!targets_central_sig_dir(&explicit_out_sig, &broken_sigs));

    //    b) CLI with explicit `--sig-out` pointing inside broken/symlinked `signatures_dir` MUST
    //       fail closed (proving `open_and_validate_sig_dirs` ran despite `create_parents=false`!).
    let explicit_central_out = Command::new(ctl)
        .args([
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
            broken_sigs.to_str().unwrap(),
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
            "sign",
            vendor_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            explicit_central_sig.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !explicit_central_out.status.success(),
        "F-02 / R5-B: explicit --sig-out inside symlinked signatures_dir must fail closed"
    );

    //    c) With valid `signatures_dir` swapped after opening `OpenedSignatureDir`, managed
    //       explicit-central write (`create_parents = false`) MUST still write through the pinned
    //       `OpenedSignatureDir` FD into the original generation!
    let swap_sigs = root.join("f02-swap-sigs");
    let swap_sigs_old = root.join("f02-swap-sigs-old");
    fs::create_dir_all(&swap_sigs).unwrap();
    let opened_central = open_and_validate_sig_dirs(std::slice::from_ref(&swap_sigs)).unwrap();
    let opened_roots =
        open_and_validate_profile_roots(&[ProfileSearchRoot::vendor(&env.cfg.profiles_dir)])
            .unwrap();
    let loaded_vend = open_managed_toml_from_opened_roots(&vendor_prof, &opened_roots).unwrap();
    fs::rename(&swap_sigs, &swap_sigs_old).unwrap();
    fs::create_dir_all(&swap_sigs).unwrap();
    let explicit_swap_sig = swap_sigs.join(".").join("explicit-pinned.toml.sig");
    sign_loaded_file_with_opened_sig_dir(
        &loaded_vend,
        &env.priv_key,
        &explicit_swap_sig,
        opened_central.first(),
        None,
        false,
    )
    .unwrap();
    assert!(
        swap_sigs_old.join("explicit-pinned.toml.sig").exists(),
        "F-02 / R5-B: explicit central --sig-out (including `./` alias, create_parents=false) must write through pinned OpenedSignatureDir FD"
    );
    assert!(
        !swap_sigs.join("explicit-pinned.toml.sig").exists(),
        "F-02 / R5-B: replacement signatures_dir must not receive the pinned explicit central signature"
    );

    //    d) Out-of-root CLI input with explicit `--sig-out` targeting broken/symlinked
    //       `signatures_dir` MUST also invoke `open_and_validate_sig_dirs` and fail closed!
    let oor_central_sig = broken_sigs.join("oor-central.toml.sig");
    let oor_central_out = Command::new(ctl)
        .args([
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
            broken_sigs.to_str().unwrap(),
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
            "sign",
            out_of_root.to_str().unwrap(),
            "--profile-name",
            "f02stage",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            oor_central_sig.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !oor_central_out.status.success(),
        "F-02 / R5-B: out-of-root explicit --sig-out inside symlinked signatures_dir must fail closed"
    );

    //    e) Missing-at-gate explicit central `--sig-out` (`create_parents = false`):
    //       when `signatures_dir` does not exist at gate time, BOTH managed AND out-of-root CLI
    //       runs MUST fail closed immediately with explicit missing-central-dir error (never
    //       falling back to unpinned path open)!
    let missing_sigs = root.join("f02-nonexistent-sigs");
    let missing_central_sig = missing_sigs.join("explicit.toml.sig");
    for extra_args in [
        vec![
            "sign",
            vendor_prof.to_str().unwrap(),
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            missing_central_sig.to_str().unwrap(),
        ],
        vec![
            "sign",
            out_of_root.to_str().unwrap(),
            "--profile-name",
            "f02stage",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            missing_central_sig.to_str().unwrap(),
        ],
    ] {
        let missing_out = Command::new(ctl)
            .args([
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
                missing_sigs.to_str().unwrap(),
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
            ])
            .args(&extra_args)
            .output()
            .unwrap();
        assert!(
            !missing_out.status.success(),
            "F-02: missing-at-gate explicit central --sig-out must fail closed"
        );
        assert!(
            String::from_utf8_lossy(&missing_out.stderr)
                .contains("does not exist for explicit --sig-out"),
            "F-02: expected explicit central gate error, got: {}",
            String::from_utf8_lossy(&missing_out.stderr)
        );
    }
}

#[tokio::test]
async fn sec10_f04_online_preflight_tolerates_client_eacces_while_direct_fails_closed() {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::RwLock;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. Observable symlink is STILL rejected fast even with `allow_eacces = true` (online mode).
    let real_file = root.join("real.toml");
    fs::write(&real_file, "[meta]\nname = \"x\"\n").unwrap();
    let sym_file = root.join("sym.toml");
    symlink(&real_file, &sym_file).unwrap();
    assert!(
        SafeDirectFileTarget::preflight_readonly_or_open_existing_opts(&sym_file, None, true)
            .is_err(),
        "F-04: observable final symlink must still fail fast in online mode"
    );

    // 2. Unreadable root-owned ancestor (simulated with chmod 0000 when non-root):
    //    online mode (`allow_eacces = true`) returns Ok(None) while direct/offline (`false`)
    //    fails closed — verified in BOTH live AND dry-run modes!
    if rustix::process::geteuid().as_raw() != 0 {
        let locked = root.join("root-only-etc");
        let nested = locked.join("profiles");
        fs::create_dir_all(&nested).unwrap();
        let target = nested.join("custom.toml");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let online_res =
            SafeDirectFileTarget::preflight_readonly_or_open_existing_opts(&target, None, true);
        let direct_res =
            SafeDirectFileTarget::preflight_readonly_or_open_existing_opts(&target, None, false);

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            online_res.unwrap().is_none(),
            "F-04: online preflight must tolerate client-side EACCES on daemon-owned ancestor"
        );
        assert!(
            direct_res.is_err(),
            "F-04: direct/offline preflight must still fail closed on EACCES"
        );

        // Dry-run allow_eacces parity check:
        let dr_tmp = TempDir::new().unwrap();
        let dr_root = dr_tmp.path().to_path_buf();
        let dr_locked = dr_root.join("locked");
        let dr_nested = dr_locked.join("profiles");
        fs::create_dir_all(&dr_nested).unwrap();
        fs::set_permissions(&dr_root, fs::Permissions::from_mode(0o700)).unwrap();
        let _dr = DryRunRoot::create(&dr_root).unwrap();
        let dr_target = dr_nested.join("custom.toml");
        fs::set_permissions(&dr_locked, fs::Permissions::from_mode(0o000)).unwrap();
        let dr_online = SafeDirectFileTarget::preflight_readonly_or_open_existing_opts(
            &dr_target,
            Some(&dr_root),
            true,
        );
        let dr_direct = SafeDirectFileTarget::preflight_readonly_or_open_existing_opts(
            &dr_target,
            Some(&dr_root),
            false,
        );
        fs::set_permissions(&dr_locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(dr_online.unwrap().is_none());
        assert!(dr_direct.is_err());
    }

    // 3. In-process daemon service method test for `PreflightCustomProfileSave` (wire D-Bus
    //    deferred to `TODO-bet1-test.md` section 1.4) (F-04):
    //    Validates the DAEMON's OWN target before client `build_wizard_profile()` / `--probe-units`!
    //    a) Config/namespace mismatch: client's view is clean, but daemon's `etc_profiles_dir`
    //       contains a symlinked target -> daemon preflight MUST fail closed BEFORE probe runs!
    let d_tmp = TempDir::new().unwrap();
    let d_root = d_tmp.path().to_path_buf();
    fs::set_permissions(&d_root, fs::Permissions::from_mode(0o700)).unwrap();
    let _dr = DryRunRoot::create(&d_root).unwrap();
    let d_vendor = d_root.join("vendor");
    let d_etc_root = d_root.join("etc");
    let d_sp_etc = d_etc_root.join("secure-profiled");
    let d_etc_prof = d_sp_etc.join("profiles");
    let d_sigs = d_sp_etc.join("signatures");
    let d_keys = d_sp_etc.join("trusted-keys.d");
    let d_vkeys = d_root.join("vkeys");
    let d_state = d_root.join("state");
    let d_run = d_root.join("run");
    for d in [
        &d_vendor,
        &d_etc_prof,
        &d_sigs,
        &d_keys,
        &d_vkeys,
        &d_state,
        &d_run,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let d_priv = d_sp_etc.join("signing.key");
    let d_pub = d_keys.join("admin.pub");
    generate_keypair(&d_priv, &d_pub).unwrap();
    let d_cfg = AppConfig {
        profiles_dir: d_vendor,
        etc_profiles_dir: d_etc_prof.clone(),
        signatures_dir: d_sigs,
        trusted_keys_dir: d_keys,
        vendor_trusted_keys_dir: d_vkeys,
        state_dir: d_state,
        run_root: d_run,
        etc_root: d_etc_root,
        dry_run_root: d_root.clone(),
        dry_run_mode: true,
        signature_policy: SignaturePolicy::Off,
        ..AppConfig::default()
    };
    let svc = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        d_cfg.clone(),
        build_loader(&d_cfg),
        Arc::new(RwLock::new(build_tx_manager(&d_cfg))),
    );
    let msg = zbus::message::Message::method_call(OBJECT_PATH, "PreflightCustomProfileSave")
        .build(&())
        .unwrap();
    let hdr = msg.header();

    // Symlink at daemon target (pointing inside `d_root` so it exercises BOTH dry-run
    // confinement AND `SafeDirectFileTarget::preflight_readonly_or_open_existing` symlink check!)
    // -> daemon preflight rejects the symlinked target.
    let inside_other = d_etc_prof.join("other-real.toml");
    fs::write(&inside_other, "[meta]\nname = \"other-real\"\n").unwrap();
    symlink(&inside_other, d_etc_prof.join("badtarget.toml")).unwrap();
    let pre_err = svc
        .preflight_custom_profile_save(hdr.clone(), "badtarget".to_string(), true)
        .await
        .expect_err("F-04: daemon preflight must reject symlinked daemon target");
    assert!(
        format!("{pre_err:#}").contains("failed filesystem preflight")
            || format!("{pre_err:#}").contains("symlink")
            || format!("{pre_err:#}").contains("outside root"),
        "unexpected daemon preflight error: {pre_err:#}"
    );

    // Valid daemon target -> daemon preflight succeeds and returns daemon's canonical target path,
    // even if a separate client-side directory is chmod 0000 (client/daemon privilege separation)!
    let daemon_target = svc
        .preflight_custom_profile_save(hdr.clone(), "goodtarget".to_string(), true)
        .await
        .expect("F-04: daemon preflight must succeed on clean daemon target");
    assert_eq!(
        PathBuf::from(daemon_target),
        d_etc_prof.join("goodtarget.toml")
    );

    // Fail-closed vendor metadata check (`symlink_metadata`):
    // a) if daemon's `profiles_dir` returns `EACCES`, `preflight_custom_profile_save` MUST fail
    //    closed;
    // b) if daemon's `profiles_dir` contains a dangling vendor symlink, `preflight_custom_profile_save`
    //    MUST ALSO fail closed (refuse vendor shadow)!
    symlink(
        d_root.join("nonexistent-target.toml"),
        d_cfg.profiles_dir.join("danglingvend.toml"),
    )
    .unwrap();
    let dangling_err = svc
        .preflight_custom_profile_save(hdr.clone(), "danglingvend".to_string(), false)
        .await
        .expect_err("F-04: dangling vendor symlink must fail closed in preflight");
    assert!(
        format!("{dangling_err:#}").contains("belongs to a vendor profile"),
        "unexpected dangling vendor error: {dangling_err:#}"
    );
    if rustix::process::geteuid().as_raw() != 0 {
        fs::set_permissions(&d_cfg.profiles_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let vendor_eacces = svc
            .preflight_custom_profile_save(hdr, "goodtarget".to_string(), true)
            .await;
        fs::set_permissions(&d_cfg.profiles_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = vendor_eacces.expect_err(
            "F-04: preflight_custom_profile_save must fail closed when vendor profiles_dir returns EACCES",
        );
        assert!(
            format!("{err:#}").contains("vendor profile directory")
                || format!("{err:#}").contains("could not be verified"),
            "unexpected vendor EACCES error: {err:#}"
        );
    }

    // 4. Relative `--out profiles/vendname.toml` alias (F-04): from CWD `<etc_root>/secure-profiled`,
    //    `--out profiles/vendname.toml` resolves to `etc_profiles_dir/vendname.toml` and MUST NOT
    //    bypass direct vendor/active overwrite guards!
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");
    let alias_env = setup_env(SignaturePolicy::Off);
    fs::write(
        alias_env.cfg.profiles_dir.join("vendname.toml"),
        "[meta]\nname = \"vendname\"\ndescription = \"vendor\"\n",
    )
    .unwrap();
    let etc_parent = alias_env
        .cfg
        .etc_profiles_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let rel_dir_name = alias_env
        .cfg
        .etc_profiles_dir
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    let rel_out = format!("{rel_dir_name}/vendname.toml");
    let alias_out = Command::new(ctl)
        .current_dir(&etc_parent)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            alias_env.cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            alias_env.cfg.etc_profiles_dir.to_str().unwrap(),
            "--signatures-dir",
            alias_env.cfg.signatures_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            alias_env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            alias_env.cfg.vendor_trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            alias_env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            alias_env.cfg.run_root.to_str().unwrap(),
            "--etc-root",
            alias_env.cfg.etc_root.to_str().unwrap(),
            "wizard",
            "--name",
            "vendname",
            "--role",
            "server",
            "--acknowledge-one-way",
            "--out",
            &rel_out,
        ])
        .output()
        .unwrap();
    assert!(
        !alias_out.status.success(),
        "F-04: relative --out alias must NOT bypass direct vendor overwrite guard; stderr={}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&alias_out.stderr).contains("belongs to a vendor profile"),
        "F-04: expected vendor guard error for relative --out alias, got: {}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    assert!(!alias_env
        .cfg
        .etc_profiles_dir
        .join("vendname.toml")
        .exists());

    // 5. F-04 unsigned wrong-stem AND nested override `--out` inside `etc_profiles_dir`:
    //    MUST fail closed BEFORE `build_wizard_profile()` (even with nonexistent `--inherits`,
    //    proving preflight rejects BEFORE build/probe!) and leave active/nested targets untouched.
    let active_file = alias_env.cfg.etc_profiles_dir.join("active-child.toml");
    fs::write(&active_file, "[meta]\nname = \"active-child\"\n").unwrap();
    let wrong_stem_out = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            alias_env.cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            alias_env.cfg.etc_profiles_dir.to_str().unwrap(),
            "--signatures-dir",
            alias_env.cfg.signatures_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            alias_env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            alias_env.cfg.vendor_trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            alias_env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            alias_env.cfg.run_root.to_str().unwrap(),
            "--etc-root",
            alias_env.cfg.etc_root.to_str().unwrap(),
            "wizard",
            "--name",
            "fresh",
            "--role",
            "server",
            "--inherits",
            "nonexistent-parent-proves-pre-build",
            "--out",
            active_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wrong_stem_out.status.success());
    let ws_stderr = String::from_utf8_lossy(&wrong_stem_out.stderr);
    assert!(
        ws_stderr.contains("managed profile output must be")
            && !ws_stderr.contains("not found in search directories"),
        "F-04: wrong-stem unsigned --out must fail before build/probe, got: {ws_stderr}"
    );
    assert_eq!(
        fs::read_to_string(&active_file).unwrap(),
        "[meta]\nname = \"active-child\"\n"
    );

    let nested_ov = alias_env
        .cfg
        .etc_profiles_dir
        .join("overrides.d/child.d/10-gen.toml");
    let nested_out = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            alias_env.cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            alias_env.cfg.etc_profiles_dir.to_str().unwrap(),
            "--signatures-dir",
            alias_env.cfg.signatures_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            alias_env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            alias_env.cfg.vendor_trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            alias_env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            alias_env.cfg.run_root.to_str().unwrap(),
            "--etc-root",
            alias_env.cfg.etc_root.to_str().unwrap(),
            "wizard",
            "--name",
            "child",
            "--role",
            "server",
            "--inherits",
            "nonexistent-parent-proves-pre-build",
            "--out",
            nested_ov.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!nested_out.status.success());
    let nest_stderr = String::from_utf8_lossy(&nested_out.stderr);
    assert!(
        nest_stderr.contains("managed profile output must be")
            && !nest_stderr.contains("not found in search directories"),
        "F-04: nested unsigned --out must fail before build/probe, got: {nest_stderr}"
    );
    assert!(!nested_ov.exists());

    // 6. F-04 direct `--sign` signature target symlink preflight BEFORE `build_wizard_profile()`:
    //    with valid signing key and nonexistent `--inherits`, a symlinked `.toml.sig` MUST fail on
    //    signature filesystem preflight BEFORE build/probe tries to load `nonexistent-parent`!
    let key_dir = alias_env.cfg.etc_root.join("secure-profiled");
    fs::create_dir_all(&key_dir).unwrap();
    let priv_k = key_dir.join("signing.key");
    fs::copy(&alias_env.priv_key, &priv_k).unwrap();
    fs::set_permissions(&priv_k, fs::Permissions::from_mode(0o600)).unwrap();
    let sig_preflight_prof = alias_env.cfg.etc_profiles_dir.join("sigpre.toml");
    let sig_outside = alias_env._tmp.path().join("outside.sig");
    fs::write(&sig_outside, "outside").unwrap();
    symlink(&sig_outside, sig_path_for(&sig_preflight_prof)).unwrap();
    let sig_pre_out = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            alias_env.cfg.profiles_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            alias_env.cfg.etc_profiles_dir.to_str().unwrap(),
            "--signatures-dir",
            alias_env.cfg.signatures_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            alias_env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--vendor-trusted-keys-dir",
            alias_env.cfg.vendor_trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            alias_env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            alias_env.cfg.run_root.to_str().unwrap(),
            "--etc-root",
            alias_env.cfg.etc_root.to_str().unwrap(),
            "wizard",
            "--name",
            "sigpre",
            "--role",
            "server",
            "--sign",
            "--inherits",
            "nonexistent-parent-proves-pre-build",
            "--out",
            sig_preflight_prof.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!sig_pre_out.status.success());
    let sp_stderr = String::from_utf8_lossy(&sig_pre_out.stderr);
    assert!(
        sp_stderr.contains("signature output path")
            && sp_stderr.contains("failed filesystem preflight")
            && !sp_stderr.contains("not found in search directories"),
        "F-04: direct --sign must reject symlinked .sig BEFORE build/probe, got: {sp_stderr}"
    );
}

#[test]
fn sec10_f06_from_opened_root_nested_override_compat_read_and_write() {
    let env = setup_env(SignaturePolicy::Enforce);
    let etc_dir = &env.cfg.etc_profiles_dir;
    let ov_dir = etc_dir.join("overrides.d/nestp.d");
    fs::create_dir_all(&ov_dir).unwrap();
    let rel = PathBuf::from("overrides.d/nestp.d/10-compat.toml");
    let full = etc_dir.join(&rel);
    let payload = b"[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n";
    fs::write(&full, payload).unwrap();

    let opened = open_and_validate_profile_roots(&[ProfileSearchRoot::etc(etc_dir)]).unwrap();
    let ctx =
        SignatureContext::override_layer("nestp", "10-compat.toml", SignatureOrigin::Etc).unwrap();

    // 1. Construct directly via `LoadedSignedFile::from_opened_root` with nested rel_path!
    let loaded =
        LoadedSignedFile::from_opened_root(&opened[0], rel, full.clone(), payload.to_vec(), ctx)
            .unwrap();

    let sig_target = sig_path_for(&full);
    sign_loaded_file_with_key(&loaded, &env.priv_key, &sig_target, None, false).unwrap();

    assert!(
        ov_dir.join("10-compat.toml.sig").exists(),
        "F-06: nested from_opened_root must write sidecar inside overrides.d/nestp.d/"
    );
    assert!(
        !etc_dir.join("10-compat.toml.sig").exists(),
        "F-06: nested from_opened_root must NEVER write sidecar into root/"
    );

    let rep = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
        "nestp",
        std::slice::from_ref(&loaded),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        &[],
        &[],
        &[],
        Some(&env.cfg.profiles_dir),
    )
    .unwrap();
    assert!(
        rep.verified,
        "F-06: nested from_opened_root must verify sidecar inside overrides.d/nestp.d/"
    );

    // 2. Fail-closed constructor semantics (F-06): when `overrides.d/symp.d` is a symlink (or
    //    missing), `LoadedSignedFile::from_opened_root` fails closed IMMEDIATELY at construction
    //    time instead of dropping the error to `None`!
    let sym_outside = env._tmp.path().join("f06-outside-ov");
    fs::create_dir_all(&sym_outside).unwrap();
    symlink(&sym_outside, etc_dir.join("overrides.d/symp.d")).unwrap();
    let sym_rel = PathBuf::from("overrides.d/symp.d/10-sym.toml");
    let sym_full = etc_dir.join(&sym_rel);
    let sym_ctx =
        SignatureContext::override_layer("symp", "10-sym.toml", SignatureOrigin::Etc).unwrap();
    let sym_err = LoadedSignedFile::from_opened_root(
        &opened[0],
        sym_rel,
        sym_full,
        payload.to_vec(),
        sym_ctx,
    )
    .expect_err("F-06: symlinked nested parent must fail closed immediately in from_opened_root");
    assert!(
        format!("{sym_err:#}").contains("Failed pinning nested parent"),
        "unexpected F-06 symlink error: {sym_err:#}"
    );

    // 3. Vendor nested override constructed via `from_opened_root` follows central-first precedence.
    let vend_dir = &env.cfg.profiles_dir;
    let vend_ov = vend_dir.join("overrides.d/vnest.d");
    fs::create_dir_all(&vend_ov).unwrap();
    let v_rel = PathBuf::from("overrides.d/vnest.d/10-vend.toml");
    let v_full = vend_dir.join(&v_rel);
    fs::write(&v_full, payload).unwrap();
    let opened_v = open_and_validate_profile_roots(&[ProfileSearchRoot::vendor(vend_dir)]).unwrap();
    let v_ctx =
        SignatureContext::override_layer("vnest", "10-vend.toml", SignatureOrigin::Vendor).unwrap();
    let v_loaded = LoadedSignedFile::from_opened_root(
        &opened_v[0],
        v_rel,
        v_full.clone(),
        payload.to_vec(),
        v_ctx,
    )
    .unwrap();
    let v_central_sig =
        detached_sig_target_for_loaded(&v_loaded, vend_dir, &env.cfg.signatures_dir).unwrap();
    sign_loaded_file_with_key(&v_loaded, &env.priv_key, &v_central_sig, None, true).unwrap();
    let opened_sigs =
        open_and_validate_sig_dirs(std::slice::from_ref(&env.cfg.signatures_dir)).unwrap();
    let v_rep = enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
        "vnest",
        std::slice::from_ref(&v_loaded),
        SignaturePolicy::Enforce,
        std::slice::from_ref(&env.cfg.trusted_keys_dir),
        &opened_sigs,
        &[],
        std::slice::from_ref(&env.cfg.signatures_dir),
        Some(vend_dir),
    )
    .unwrap();
    assert!(
        v_rep.verified,
        "F-06: vendor nested override via from_opened_root must verify central signature"
    );
}

#[tokio::test]
async fn sec10_r9_central_aliases_vendor_ancestor_and_prerename_conflict_audit() {
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Arc, OnceLock};
    use tokio::sync::RwLock;

    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");

    // 1. F-02: `--signatures-dir "$T/a/../central"` + `--sig-out "$T/central/x.sig"` MUST fail
    //    closed (never fall open to `uses_central_sig_dir = false`!).
    let central_real = root.join("r9-central-real");
    fs::create_dir_all(&central_real).unwrap();
    fs::create_dir_all(root.join("r9-a")).unwrap();
    let traversal_sigs = root.join("r9-a/../r9-central-real");
    let oor_toml = root.join("r9-oor.toml");
    fs::write(&oor_toml, "[meta]\nname = \"r9-oor\"\n").unwrap();
    let sig_traversal_out = central_real.join("r9-oor.toml.sig");
    let out_trav = Command::new(ctl)
        .args([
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
            traversal_sigs.to_str().unwrap(),
            "--trusted-keys-dir",
            env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            env.cfg.run_root.to_str().unwrap(),
            "sign",
            oor_toml.to_str().unwrap(),
            "--profile-name",
            "r9-oor",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            sig_traversal_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let trav_stderr = String::from_utf8_lossy(&out_trav.stderr);
    assert!(
        !out_trav.status.success(),
        "F-02: '..' in --signatures-dir MUST fail closed instead of bypassing central FD gate"
    );
    assert!(
        trav_stderr.contains("cannot be normalized") || trav_stderr.contains("'..'"),
        "F-02: expected real normalization rejection (not clap parse error), got stderr: {trav_stderr}"
    );
    assert!(
        !sig_traversal_out.exists(),
        "F-02: signature must not be written when --signatures-dir contains '..'"
    );

    // 2. F-02: physical symlink alias (`--signatures-dir link` -> `real`, `--sig-out real/x.sig`)
    //    MUST classify as central and fail closed via `open_and_validate_sig_dirs`!
    let link_sigs = root.join("r9-central-link");
    symlink(&central_real, &link_sigs).unwrap();
    let sig_alias_out = central_real.join("r9-alias.toml.sig");
    let out_alias = Command::new(ctl)
        .args([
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
            link_sigs.to_str().unwrap(),
            "--trusted-keys-dir",
            env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            env.cfg.run_root.to_str().unwrap(),
            "sign",
            oor_toml.to_str().unwrap(),
            "--profile-name",
            "r9-oor",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            sig_alias_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let alias_stderr = String::from_utf8_lossy(&out_alias.stderr);
    assert!(
        !out_alias.status.success(),
        "F-02: symlinked --signatures-dir aliasing physical --sig-out parent MUST fail closed"
    );
    assert!(
        alias_stderr.contains("symlink") || alias_stderr.contains("signature directory"),
        "F-02: expected real symlinked central-dir rejection (not clap parse error), got stderr: {alias_stderr}"
    );
    assert!(
        !sig_alias_out.exists(),
        "F-02: signature must not be written when symlinked --signatures-dir aliases --sig-out"
    );

    // 3. F-02: profile-name CLI branch with missing central `signatures_dir` + explicit `--sig-out`
    //    AND direct helper API refusal (`opened_sig_dir = None`, `create_parents = false`).
    let named_prof = env.cfg.etc_profiles_dir.join("r9-named.toml");
    fs::write(&named_prof, "[meta]\nname = \"r9-named\"\n").unwrap();
    let missing_central = root.join("r9-missing-central");
    let missing_sig_out = missing_central.join("r9-named.toml.sig");
    let out_named = Command::new(ctl)
        .args([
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
            missing_central.to_str().unwrap(),
            "--trusted-keys-dir",
            env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            env.cfg.run_root.to_str().unwrap(),
            "sign",
            "r9-named",
            "--private-key",
            env.priv_key.to_str().unwrap(),
            "--sig-out",
            missing_sig_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_named.status.success(),
        "F-02: profile-name CLI branch must fail closed when explicit central sig dir is missing"
    );
    let opened_roots =
        open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&env.cfg.etc_profiles_dir)])
            .unwrap();
    let loaded_named = open_managed_toml_from_opened_roots(&named_prof, &opened_roots).unwrap();
    let helper_err = sign_loaded_file_with_central_sig_dir(
        &loaded_named,
        &env.priv_key,
        &central_real.join("r9-helper.toml.sig"),
        None,
        Some(&central_real),
        None,
        false,
    )
    .expect_err(
        "F-02: helper API must refuse live explicit central write without OpenedSignatureDir",
    );
    assert!(
        format!("{helper_err:#}").contains("Refusing unpinned live central signature write"),
        "unexpected helper error: {helper_err:#}"
    );
    assert!(!central_real.join("r9-helper.toml.sig").exists());

    // 4. F-04: dangling vendor ANCESTOR (`/tmp/.../dangling-anc/profiles`) MUST fail closed in
    //    BOTH offline CLI wizard AND in-process daemon preflight/save (recording failure audit)!
    let dangling_anc = root.join("r9-dangling-vendor-anc");
    symlink(root.join("r9-nonexistent-vendor-target"), &dangling_anc).unwrap();
    let nested_vendor_dir = dangling_anc.join("profiles");
    let wiz_out = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            nested_vendor_dir.to_str().unwrap(),
            "--etc-profiles-dir",
            env.cfg.etc_profiles_dir.to_str().unwrap(),
            "--signatures-dir",
            env.cfg.signatures_dir.to_str().unwrap(),
            "--trusted-keys-dir",
            env.cfg.trusted_keys_dir.to_str().unwrap(),
            "--state-dir",
            env.cfg.state_dir.to_str().unwrap(),
            "--run-root",
            env.cfg.run_root.to_str().unwrap(),
            "wizard",
            "--non-interactive",
            "--name",
            "r9-dangling-test",
            "--role",
            "server",
        ])
        .output()
        .unwrap();
    assert!(
        !wiz_out.status.success(),
        "F-04: offline CLI wizard must fail closed on dangling vendor ancestor symlink"
    );
    let wiz_stderr = String::from_utf8_lossy(&wiz_out.stderr);
    assert!(
        wiz_stderr.contains("dangling or unreadable symlink"),
        "unexpected dangling vendor ancestor CLI stderr: {wiz_stderr}"
    );
    assert!(!env
        .cfg
        .etc_profiles_dir
        .join("r9-dangling-test.toml")
        .exists());

    // In-process daemon service test for dangling vendor ancestor + failure audit + dangling stale sig cleanup.
    let d_tmp = TempDir::new().unwrap();
    let d_root = d_tmp.path().to_path_buf();
    fs::set_permissions(&d_root, fs::Permissions::from_mode(0o700)).unwrap();
    let _dr = DryRunRoot::create(&d_root).unwrap();
    let d_etc_root = d_root.join("etc");
    let d_sp_etc = d_etc_root.join("secure-profiled");
    let d_etc_prof = d_sp_etc.join("profiles");
    let d_sigs = d_sp_etc.join("signatures");
    let d_keys = d_sp_etc.join("trusted-keys.d");
    let d_vkeys = d_root.join("vkeys");
    let d_state = d_root.join("state");
    let d_run = d_root.join("run");
    for d in [&d_etc_prof, &d_sigs, &d_keys, &d_vkeys, &d_state, &d_run] {
        fs::create_dir_all(d).unwrap();
    }
    let d_cfg_dangling = AppConfig {
        etc_root: d_etc_root.clone(),
        profiles_dir: nested_vendor_dir.clone(),
        etc_profiles_dir: d_etc_prof.clone(),
        signatures_dir: d_sigs.clone(),
        trusted_keys_dir: d_keys.clone(),
        vendor_trusted_keys_dir: d_vkeys.clone(),
        state_dir: d_state.clone(),
        run_root: d_run.clone(),
        dry_run_mode: true,
        dry_run_root: d_root.clone(),
        enable_watchdog: false,
        signature_policy: SignaturePolicy::Off,
        ..AppConfig::default()
    };
    let svc_dangling = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        d_cfg_dangling.clone(),
        build_loader(&d_cfg_dangling),
        Arc::new(RwLock::new(build_tx_manager(&d_cfg_dangling))),
    );
    let dummy_msg = zbus::message::Message::method_call(OBJECT_PATH, "PreflightCustomProfileSave")
        .build(&())
        .unwrap();
    let hdr = dummy_msg.header();
    let pf_err = svc_dangling
        .preflight_custom_profile_save(hdr.clone(), "r9-dangling-d".to_string(), false)
        .await
        .expect_err("F-04: daemon preflight must fail closed on dangling vendor ancestor");
    assert!(
        pf_err
            .to_string()
            .contains("dangling or unreadable symlink"),
        "unexpected daemon dangling ancestor error: {pf_err}"
    );
    let save_err = svc_dangling
        .save_custom_profile(
            hdr.clone(),
            "r9-dangling-d".to_string(),
            "[meta]\nname = \"r9-dangling-d\"\n".to_string(),
            false,
        )
        .await
        .expect_err("F-04: daemon save must fail closed on dangling vendor ancestor");
    assert!(
        save_err
            .to_string()
            .contains("dangling or unreadable symlink"),
        "unexpected daemon save dangling ancestor error: {save_err}"
    );
    let audit_log_path = d_state.join("audit.jsonl");
    let audit_contents = fs::read_to_string(&audit_log_path).unwrap();
    assert!(
        audit_contents.contains("\"action\":\"wizard_save\"")
            && audit_contents.contains("\"outcome\":\"failed\"")
            && audit_contents.contains("r9-dangling-d"),
        "F-03/audit: early daemon save failure must append structured failed audit record, got: {audit_contents}"
    );

    // 5. F-03: pre-rename signature conflict returns typed `PreRenameLeafConflict`, profile rolls
    //    back cleanly preserving bytes + mode + uid/gid, while concurrent signature `S2` stays intact!
    let p_path = env.cfg.etc_profiles_dir.join("r9-conflict.toml");
    let s_path = sig_path_for(&p_path);
    fs::write(
        &p_path,
        "[meta]\nname = \"r9-conflict\"\ndescription = \"P0\"\n",
    )
    .unwrap();
    fs::set_permissions(&p_path, fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(&s_path, "{\"version\":2,\"sig\":\"S0\"}\n").unwrap();
    let orig_meta = fs::metadata(&p_path).unwrap();

    let p_target = SafeDirectFileTarget::open(&p_path, None).unwrap();
    let p_prev = p_target.read_existing().unwrap();
    let s_target = p_target.sibling_target(s_path.clone()).unwrap();
    let s_prev = s_target.read_existing().unwrap();

    let p1_bytes = b"[meta]\nname = \"r9-conflict\"\ndescription = \"P1\"\n";
    let written_p_id = p_target
        .atomic_write_with_rollback_tracked(p1_bytes, 0o640, None, p_prev.as_ref())
        .unwrap();
    // Concurrent external writer replaces signature `S0` with brand-new inode `S2` BEFORE sign rename!
    let s2_tmp = env.cfg.etc_profiles_dir.join(".r9-s2.tmp");
    fs::write(&s2_tmp, "{\"version\":2,\"sig\":\"S2-concurrent\"}\n").unwrap();
    fs::rename(&s2_tmp, &s_path).unwrap();

    let loaded_p1 = LoadedSignedFile::new(
        p_path.clone(),
        p1_bytes.to_vec(),
        SignatureContext::profile("r9-conflict").unwrap(),
    );
    let sign_err = sign_loaded_file_into_target_with_previous(
        &loaded_p1,
        &env.priv_key,
        &s_target,
        &s_path,
        s_prev.as_ref(),
    )
    .expect_err("F-03: pre-rename signature leaf conflict must fail");
    assert!(
        sign_err
            .chain()
            .any(|c| c.downcast_ref::<PreRenameLeafConflict>().is_some()),
        "F-03: pre-rename signature conflict must attach PreRenameLeafConflict marker: {sign_err:#}"
    );
    p_target
        .rollback_if_unchanged(p_prev.as_ref(), Some(written_p_id))
        .unwrap();
    assert_eq!(
        fs::read_to_string(&p_path).unwrap(),
        "[meta]\nname = \"r9-conflict\"\ndescription = \"P0\"\n"
    );
    let restored_meta = fs::metadata(&p_path).unwrap();
    assert_eq!(restored_meta.permissions().mode() & 0o777, 0o640);
    assert_eq!(restored_meta.uid(), orig_meta.uid());
    assert_eq!(restored_meta.gid(), orig_meta.gid());
    assert_eq!(
        fs::read_to_string(&s_path).unwrap(),
        "{\"version\":2,\"sig\":\"S2-concurrent\"}\n",
        "F-03: concurrent signature S2 must remain untouched when pre-rename conflict aborts signing"
    );

    // 6. Unsigned daemon save detects a dangling `.toml.sig` symlink via `symlink_metadata`
    //    (unlike `exists()` which misses dangling symlinks!): because `DryRunRoot::remove_file`
    //    refuses symlinks, save MUST return an error and record a `"failed"` audit entry (NEVER
    //    a `"success"` audit entry when stale-sig cleanup fails!), whereas a regular stale `.sig`
    //    is removed cleanly with `"success"`.
    let d_vendor_ok = d_root.join("vendor-ok");
    fs::create_dir_all(&d_vendor_ok).unwrap();
    let d_cfg_ok = AppConfig {
        etc_root: d_etc_root,
        profiles_dir: d_vendor_ok,
        etc_profiles_dir: d_etc_prof.clone(),
        signatures_dir: d_sigs,
        trusted_keys_dir: d_keys,
        vendor_trusted_keys_dir: d_vkeys,
        state_dir: d_state.clone(),
        run_root: d_run,
        dry_run_mode: true,
        dry_run_root: d_root,
        enable_watchdog: false,
        signature_policy: SignaturePolicy::Off,
        ..AppConfig::default()
    };
    let svc_ok = SecureProfileService::new(
        Arc::new(OnceLock::new()),
        true,
        d_cfg_ok.clone(),
        build_loader(&d_cfg_ok),
        Arc::new(RwLock::new(build_tx_manager(&d_cfg_ok))),
    );
    let stale_dangling_sig = d_etc_prof.join("r9-stale-sym.toml.sig");
    symlink(root.join("no-such-sig-target"), &stale_dangling_sig).unwrap();
    assert!(fs::symlink_metadata(&stale_dangling_sig).is_ok());
    let sym_stale_err = svc_ok
        .save_custom_profile(
            hdr.clone(),
            "r9-stale-sym".to_string(),
            "[meta]\nname = \"r9-stale-sym\"\n".to_string(),
            false,
        )
        .await
        .expect_err("unsigned daemon save must fail (not audit success) when dangling stale .sig symlink cannot be removed");
    assert!(
        sym_stale_err
            .to_string()
            .contains("removing stale signature"),
        "unexpected dangling stale-sig error: {sym_stale_err}"
    );
    let audit_after_sym = fs::read_to_string(d_state.join("audit.jsonl")).unwrap();
    assert!(
        audit_after_sym.lines().any(|l| l.contains("r9-stale-sym")
            && l.contains("\"outcome\":\"failed\"")
            && l.contains("removing stale signature")),
        "stale-sig cleanup failure must log failed audit: {audit_after_sym}"
    );
    assert!(
        !audit_after_sym
            .lines()
            .any(|l| l.contains("r9-stale-sym") && l.contains("\"outcome\":\"success\"")),
        "stale-sig cleanup failure must NEVER log success audit: {audit_after_sym}"
    );

    // Regular stale `.toml.sig` IS cleanly removed on unsigned daemon save.
    let stale_reg_sig = d_etc_prof.join("r9-stale-reg.toml.sig");
    fs::write(&stale_reg_sig, "{\"version\":2}\n").unwrap();
    svc_ok
        .save_custom_profile(
            hdr,
            "r9-stale-reg".to_string(),
            "[meta]\nname = \"r9-stale-reg\"\n".to_string(),
            false,
        )
        .await
        .expect("unsigned daemon save should remove regular stale .sig file");
    assert!(
        fs::symlink_metadata(&stale_reg_sig).is_err(),
        "unsigned daemon save must unlink regular stale .sig file"
    );
}

#[test]
fn sec10_r10_central_alias_swap_no_fallback_and_unsigned_dry_run_noent() {
    let env = setup_env(SignaturePolicy::Enforce);
    let root = env._tmp.path();
    let ctl = env!("CARGO_BIN_EXE_secureprofilectl");

    // 1. F-02(a): create a REAL symlink alias `alias_sigs -> orig_sigs`, classify it as central
    //    and open a validated `OpenedSignatureDir` FD for `orig_sigs`, then replace the symlink
    //    `alias_sigs` with a brand-new real directory B and attempt signing through the SAME
    //    `alias_sigs/...` path -> MUST fail closed with `"Refusing unpinned fallback"` and write
    //    neither into replacement B nor into `orig_sigs`!
    let orig_sigs = root.join("r10-orig-sigs");
    let alias_sigs = root.join("r10-alias-sigs");
    fs::create_dir_all(&orig_sigs).unwrap();
    symlink(&orig_sigs, &alias_sigs).unwrap();
    let opened_osd = open_and_validate_sig_dirs(std::slice::from_ref(&orig_sigs)).unwrap();
    let named_prof = env.cfg.etc_profiles_dir.join("r10-swap.toml");
    fs::write(&named_prof, "[meta]\nname = \"r10-swap\"\n").unwrap();
    let opened_roots =
        open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&env.cfg.etc_profiles_dir)])
            .unwrap();
    let loaded = open_managed_toml_from_opened_roots(&named_prof, &opened_roots).unwrap();
    let swapped_sig_path = alias_sigs.join("r10-swap.toml.sig");
    // Before swap, `alias_sigs` is classified as central (physical alias to `orig_sigs`).
    assert!(secure_profiled::signing::targets_central_sig_dir_checked(
        &swapped_sig_path,
        &orig_sigs
    )
    .unwrap());
    // Replace symlink `alias_sigs` with a brand-new real directory B!
    fs::remove_file(&alias_sigs).unwrap();
    fs::create_dir_all(&alias_sigs).unwrap();
    let swap_err = sign_loaded_file_with_central_sig_dir(
        &loaded,
        &env.priv_key,
        &swapped_sig_path,
        opened_osd.first(),
        Some(&orig_sigs),
        None,
        false,
    )
    .expect_err("F-02: post-open alias swap with Some(osd) must NEVER fall back to unpinned write");
    assert!(
        format!("{swap_err:#}").contains("Refusing unpinned fallback"),
        "unexpected alias-swap error: {swap_err:#}"
    );
    assert!(
        !swapped_sig_path.exists(),
        "F-02: replacement directory B must NOT receive signature via unpinned fallback"
    );
    assert!(
        !orig_sigs.join("r10-swap.toml.sig").exists(),
        "F-02: mismatched alias target must fail closed without writing"
    );

    // 2. F-03(c): replacing `.sig` with a symlink after snapshot MUST return typed
    //    `PreRenameLeafConflict` in BOTH live AND dry-run modes so joint save/sign NEVER reports
    //    a false-clean revert of both profile and signature.
    let live_sig = root.join("r10-live-sym.toml.sig");
    let live_prof = root.join("r10-live-sym.toml");
    let outside = root.join("r10-outside");
    fs::write(&live_prof, "[meta]\nname = \"r10-live-sym\"\n").unwrap();
    fs::write(&live_sig, "{\"version\":2}\n").unwrap();
    fs::write(&outside, "untouched").unwrap();
    let live_target = SafeDirectFileTarget::open(&live_sig, None).unwrap();
    let live_prev = live_target.read_existing().unwrap();
    fs::remove_file(&live_sig).unwrap();
    symlink(&outside, &live_sig).unwrap();
    let live_err = live_target
        .atomic_write_with_rollback_tracked(b"new-sig", 0o644, None, live_prev.as_ref())
        .expect_err("F-03(c): live symlinked sig after snapshot must fail");
    assert!(
        live_err
            .chain()
            .any(|c| c.downcast_ref::<PreRenameLeafConflict>().is_some()),
        "F-03(c): live symlink conflict must carry PreRenameLeafConflict: {live_err:#}"
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");

    // 3. Direct unsigned dry-run CLI wizard (`--session-bus` + `--dry-run-root` + `--etc-root`
    //    so `dry_run_mode == true` and `dry_run_root_opt() == Some(dr_root)`, truly exercising
    //    `DryRunRoot::remove_file` / `rustix::io::Errno::NOENT` hermetically against host `/etc`)!
    let dr_tmp = TempDir::new().unwrap();
    let dr_root = dr_tmp.path();
    fs::set_permissions(dr_root, fs::Permissions::from_mode(0o700)).unwrap();
    let _dr = DryRunRoot::create(dr_root).unwrap();
    let dr_etc_root = dr_root.join("etc");
    let dr_etc_prof = dr_etc_root.join("secure-profiled/profiles");
    let dr_vendor = dr_root.join("vendor");
    let dr_sigs = dr_etc_root.join("secure-profiled/signatures");
    let dr_keys = dr_etc_root.join("secure-profiled/trusted-keys.d");
    let dr_state = dr_root.join("state");
    let dr_run = dr_root.join("run");
    for d in [
        &dr_etc_prof,
        &dr_vendor,
        &dr_sigs,
        &dr_keys,
        &dr_state,
        &dr_run,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    // Also exercise dry-run symlink replacement `.sig` -> `PreRenameLeafConflict`!
    let dr_sym_sig = dr_etc_prof.join("r10-dr-sym.toml.sig");
    fs::write(&dr_sym_sig, "{\"version\":2}\n").unwrap();
    let dr_sym_target = SafeDirectFileTarget::open(&dr_sym_sig, Some(dr_root)).unwrap();
    let dr_sym_prev = dr_sym_target.read_existing().unwrap();
    fs::remove_file(&dr_sym_sig).unwrap();
    symlink(&outside, &dr_sym_sig).unwrap();
    let dr_sym_err = dr_sym_target
        .atomic_write_with_rollback_tracked(b"new-dr-sig", 0o644, None, dr_sym_prev.as_ref())
        .expect_err("F-03(c): dry-run symlinked sig after snapshot must fail");
    assert!(
        dr_sym_err
            .chain()
            .any(|c| c.downcast_ref::<PreRenameLeafConflict>().is_some()),
        "F-03(c): dry-run symlink conflict must carry PreRenameLeafConflict: {dr_sym_err:#}"
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");

    let dr_out_prof = dr_etc_prof.join("r10-dr-unsigned.toml");
    let dr_absent_sig = dr_etc_prof.join("r10-dr-unsigned.toml.sig");
    fs::write(
        dr_vendor.join("base.toml"),
        "[meta]\nname = \"base\"\ndescription = \"base\"\n",
    )
    .unwrap();
    assert!(!dr_absent_sig.exists());
    let dr_wiz = Command::new(ctl)
        .args([
            "--offline",
            "--no-watchdog",
            "--session-bus",
            "--dry-run-root",
            dr_root.to_str().unwrap(),
            "--etc-root",
            dr_etc_root.to_str().unwrap(),
            "--signature-policy",
            "off",
            "--facts-export",
            "false",
            "--profiles-dir",
            dr_vendor.to_str().unwrap(),
            "--etc-profiles-dir",
            dr_etc_prof.to_str().unwrap(),
            "--signatures-dir",
            dr_sigs.to_str().unwrap(),
            "--trusted-keys-dir",
            dr_keys.to_str().unwrap(),
            "--state-dir",
            dr_state.to_str().unwrap(),
            "--run-root",
            dr_run.to_str().unwrap(),
            "wizard",
            "--non-interactive",
            "--name",
            "r10-dr-unsigned",
            "--role",
            "server",
            "--acknowledge-one-way",
            "--out",
            dr_out_prof.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dr_wiz.status.success(),
        "direct unsigned dry-run wizard with absent stale .sig must succeed; stderr={}",
        String::from_utf8_lossy(&dr_wiz.stderr)
    );
    assert!(dr_out_prof.exists());
    let dr_audit = fs::read_to_string(dr_state.join("audit.jsonl")).unwrap();
    assert!(
        dr_audit.lines().any(|l| l.contains("r10-dr-unsigned")
            && l.contains("\"action\":\"wizard_save\"")
            && l.contains("\"outcome\":\"success\"")),
        "direct unsigned dry-run wizard must record success audit: {dr_audit}"
    );
    assert!(
        !dr_audit
            .lines()
            .any(|l| l.contains("r10-dr-unsigned") && l.contains("\"outcome\":\"failed\"")),
        "absent stale .sig must NOT record failed audit: {dr_audit}"
    );
    assert!(!dr_absent_sig.exists());
}

#[tokio::test]
async fn sec10_r11_aliased_sidecar_uses_pinned_sibling_fd_on_parent_swap() {
    // Isolate process-wide CWD inside a subprocess so this test never races with parallel tests.
    let child_root = std::env::var_os("SEC10_R11_RELATIVE_CHILD_ROOT");
    let Some(root_os) = child_root else {
        let env = setup_env(SignaturePolicy::Enforce);
        let root = env._tmp.path();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sec10_r11_aliased_sidecar_uses_pinned_sibling_fd_on_parent_swap",
                "--nocapture",
            ])
            .current_dir(root)
            .env("SEC10_R11_RELATIVE_CHILD_ROOT", root)
            .env("SEC10_R11_PRIV_KEY", &env.priv_key)
            .env("SEC10_R11_KEYS_DIR", &env.cfg.trusted_keys_dir)
            .status()
            .expect("failed spawning isolated relative-alias subprocess");
        assert!(
            status.success(),
            "F-01: isolated relative-alias subprocess failed with {status}"
        );
        return;
    };

    let root = PathBuf::from(root_os);
    let priv_key = PathBuf::from(std::env::var_os("SEC10_R11_PRIV_KEY").unwrap());
    let keys_dir = PathBuf::from(std::env::var_os("SEC10_R11_KEYS_DIR").unwrap());
    let prof_dir = root.join("r11-profiles");
    let prof_old = root.join("r11-profiles-old");
    fs::create_dir_all(&prof_dir).unwrap();

    // Exact original regression shape:
    //   CWD         = <root>
    //   target_path = <root>/r11-profiles/relp.toml   (absolute)
    //   target_sig  = r11-profiles/relp.toml.sig      (genuinely RELATIVE!)
    // Old lexical `target_sig == sig_path_for(target_path)` evaluated to `false` here and fell
    // back to legacy pathname open into replacement directory Q; `same_normalized_path()` MUST
    // resolve both to the same absolute path and write strictly through the pinned sibling FD!
    let target_path = prof_dir.join("relp.toml");
    let rel_target_sig = PathBuf::from("r11-profiles/relp.toml.sig");
    assert!(target_path.is_absolute());
    assert!(rel_target_sig.is_relative());
    assert_ne!(
        rel_target_sig,
        sig_path_for(&target_path),
        "sanity: old lexical Path equality MUST be false for relative alias vs absolute sidecar"
    );

    let payload = b"[meta]\nname = \"relp\"\ndescription = \"pinned-payload\"\n";
    fs::write(&target_path, payload).unwrap();

    let safe_target = SafeDirectFileTarget::open(&target_path, None).unwrap();
    // Simulate parent swap `P -> P-old` + replacement directory `Q` at the original pathname:
    fs::rename(&prof_dir, &prof_old).unwrap();
    fs::create_dir_all(&prof_dir).unwrap();

    let paths = SystemPaths::live(
        root.join("state"),
        root.join("run"),
        root.join("etc"),
        root.clone(),
        false,
    );
    sign_wizard_profile_verified(
        &paths,
        "relp",
        &target_path,
        payload,
        &safe_target,
        &priv_key,
        &rel_target_sig,
        false,
    )
    .await
    .expect("F-01: relative local sidecar must sign through pinned sibling FD");

    let old_prof = prof_old.join("relp.toml");
    let old_sig = prof_old.join("relp.toml.sig");
    assert!(
        old_sig.exists(),
        "F-01: signature MUST land inside pinned original parent P-old"
    );
    assert!(
        !prof_dir.join("relp.toml.sig").exists(),
        "F-01: replacement directory Q must NEVER receive signature via legacy pathname fallback"
    );
    let trusted = load_trusted_keys(std::slice::from_ref(&keys_dir)).unwrap();
    let key_id = secure_profiled::signing::verify_file_signature(&old_prof, &trusted).expect(
        "F-01: signature written into P-old must be cryptographically valid for P-old/relp.toml",
    );
    assert!(!key_id.is_empty());
}
