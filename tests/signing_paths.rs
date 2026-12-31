//! Regression tests for D-Bus `SignProfile` path confinement (N-4).

use secure_profiled::signing::canonical_toml_within;
use std::fs;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

#[test]
fn accepts_toml_inside_root() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("profiles");
    fs::create_dir_all(&root).unwrap();
    let f = root.join("a.toml");
    fs::write(&f, "x=1").unwrap();
    let got = canonical_toml_within(&f, &[root.as_path()]).unwrap();
    assert_eq!(got, fs::canonicalize(&f).unwrap());
}

#[test]
fn rejects_dotdot_escape_that_passes_lexical_starts_with() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("etc/profiles");
    let outside = tmp.path().join("var-tmp");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let evil = outside.join("evil.toml");
    fs::write(&evil, "x=1").unwrap();

    let sneaky = root.join("..").join("..").join("var-tmp").join("evil.toml");
    // The lexical check used before the fix accepts this path:
    assert!(sneaky.starts_with(&root));
    assert!(canonical_toml_within(&sneaky, &[root.as_path()]).is_err());
}

#[test]
fn rejects_symlink_pointing_outside_root() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("profiles");
    fs::create_dir_all(&root).unwrap();
    let outside = tmp.path().join("secret.toml");
    fs::write(&outside, "x=1").unwrap();
    let link = root.join("link.toml");
    symlink(&outside, &link).unwrap();
    assert!(canonical_toml_within(&link, &[root.as_path()]).is_err());
}

#[test]
fn rejects_non_toml_and_directories() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("profiles");
    fs::create_dir_all(root.join("sub.toml")).unwrap();
    fs::write(root.join("signing.key"), "k").unwrap();
    assert!(canonical_toml_within(&root.join("signing.key"), &[root.as_path()]).is_err());
    assert!(canonical_toml_within(&root.join("sub.toml"), &[root.as_path()]).is_err());
}

// ---- N-8: signatures are keyed by location, not by bare file name ----

use secure_profiled::signing::{detached_sig_target, located_sig_name, resolve_detached_sig_file};

#[test]
fn same_basename_in_different_dirs_gets_distinct_signature_names() {
    let tmp = TempDir::new().unwrap();
    let vendor = tmp.path().join("vendor");
    let etc = tmp.path().join("etc");
    fs::create_dir_all(&vendor).unwrap();
    fs::create_dir_all(&etc).unwrap();
    let v = vendor.join("server-hardened.toml");
    let e = etc.join("server-hardened.toml");
    fs::write(&v, "x=1").unwrap();
    fs::write(&e, "x=1").unwrap();
    assert_ne!(located_sig_name(&v), located_sig_name(&e));
}

#[test]
fn vendor_files_sign_into_signatures_dir_and_local_files_next_to_themselves() {
    let tmp = TempDir::new().unwrap();
    let vendor = tmp.path().join("vendor");
    let etc = tmp.path().join("etc");
    let sigs = tmp.path().join("signatures");
    fs::create_dir_all(&vendor).unwrap();
    fs::create_dir_all(&etc).unwrap();
    let v = vendor.join("p.toml");
    let e = etc.join("p.toml");
    fs::write(&v, "x=1").unwrap();
    fs::write(&e, "x=1").unwrap();

    let tv = detached_sig_target(&v, &vendor, &sigs);
    let te = detached_sig_target(&e, &vendor, &sigs);
    assert!(tv.starts_with(&sigs));
    assert_eq!(te, etc.join("p.toml.sig"));

    // A vendor signature must never be picked up for the local copy.
    fs::create_dir_all(&sigs).unwrap();
    fs::write(&tv, "{}").unwrap();
    assert_eq!(
        resolve_detached_sig_file(&v, std::slice::from_ref(&sigs)).unwrap(),
        tv
    );
    assert_eq!(
        resolve_detached_sig_file(&e, std::slice::from_ref(&sigs)).unwrap(),
        etc.join("p.toml.sig")
    );
}

#[test]
fn symlinked_vendor_root_is_still_recognised_as_vendor() {
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("usr-lib");
    fs::create_dir_all(&real).unwrap();
    let link = tmp.path().join("lib");
    symlink(&real, &link).unwrap();
    let f = real.join("p.toml");
    fs::write(&f, "x=1").unwrap();
    let sigs = tmp.path().join("signatures");
    assert!(detached_sig_target(&f, &link, &sigs).starts_with(&sigs));
    assert!(detached_sig_target(&link.join("p.toml"), &real, &sigs).starts_with(&sigs));
}

#[test]
fn local_signature_takes_precedence_over_stale_signatures_dir_entry() {
    let tmp = TempDir::new().unwrap();
    let etc = tmp.path().join("etc");
    let sigs = tmp.path().join("signatures");
    fs::create_dir_all(&etc).unwrap();
    fs::create_dir_all(&sigs).unwrap();

    let local_toml = etc.join("custom.toml");
    fs::write(&local_toml, "x=2").unwrap();

    let stale_sig = sigs.join(located_sig_name(&local_toml).unwrap());
    fs::write(&stale_sig, "stale").unwrap();
    let fresh_local_sig = etc.join("custom.toml.sig");
    fs::write(&fresh_local_sig, "fresh").unwrap();

    assert_eq!(
        resolve_detached_sig_file(&local_toml, std::slice::from_ref(&sigs)).unwrap(),
        fresh_local_sig
    );
}

#[test]
fn vendor_signatures_dir_takes_precedence_over_bundled_vendor_sig_and_detects_dangling_symlink() {
    use secure_profiled::signing::{
        generate_keypair, resolve_detached_sig_file_with_vendor_root, sign_profile_file,
        sign_profile_to_sig_path, SignaturePolicy,
    };
    use secure_profiled::{build_loader, AppConfig};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let vendor_real = root.join("usr-lib-profiles");
    let vendor_link = root.join("lib-profiles");
    let etc_profiles = root.join("etc-profiles");
    let sigs = root.join("signatures");
    let trusted_keys = root.join("trusted-keys.d");
    let vendor_keys = root.join("vendor-trusted-keys.d");
    let untrusted_keys = root.join("untrusted-keys");
    for d in [
        &vendor_real,
        &etc_profiles,
        &sigs,
        &trusted_keys,
        &vendor_keys,
        &untrusted_keys,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    symlink(&vendor_real, &vendor_link).unwrap();

    // Generate an untrusted "old upstream" key and an org-trusted internal key
    let old_priv = untrusted_keys.join("upstream.key");
    let old_pub = untrusted_keys.join("upstream.pub");
    generate_keypair(&old_priv, &old_pub).unwrap();

    let org_priv = untrusted_keys.join("org.key");
    let org_pub = trusted_keys.join("org.pub");
    generate_keypair(&org_priv, &org_pub).unwrap();

    // Vendor base profile with bundled .toml.sig signed by untrusted upstream key
    let vendor_base = vendor_real.join("base.toml");
    fs::write(
        &vendor_base,
        "[meta]\nname = \"base\"\ndescription = \"Vendor base\"\n",
    )
    .unwrap();
    sign_profile_file(&vendor_base, &old_priv).unwrap();
    assert!(vendor_real.join("base.toml.sig").exists());

    // Local child profile inheriting vendor base, signed next to itself with org key
    let local_child = etc_profiles.join("child.toml");
    fs::write(
        &local_child,
        "[meta]\nname = \"child\"\ndescription = \"Child\"\ninherits = \"base\"\n",
    )
    .unwrap();
    sign_profile_file(&local_child, &org_priv).unwrap();

    let cfg = AppConfig {
        profiles_dir: vendor_link.clone(),
        etc_profiles_dir: etc_profiles.clone(),
        signatures_dir: sigs.clone(),
        trusted_keys_dir: trusted_keys.clone(),
        vendor_trusted_keys_dir: vendor_keys.clone(),
        signature_policy: SignaturePolicy::Enforce,
        ..AppConfig::default()
    };

    // Before local re-signing: fails against untrusted bundled vendor .toml.sig
    let loader = build_loader(&cfg);
    assert!(loader.load_resolved("base").is_err());
    assert!(loader.load_resolved("child").is_err());

    // Re-sign vendor base into /etc/secure-profiled/signatures/ with org key
    let target_sig = detached_sig_target(&vendor_base, &vendor_link, &sigs);
    assert!(target_sig.starts_with(&sigs));
    sign_profile_to_sig_path(&vendor_base, &org_priv, &target_sig).unwrap();

    // SEC-06: vendor profile prefers signatures_dir over bundled vendor .toml.sig (including symlinked vendor_root)
    assert_eq!(
        resolve_detached_sig_file_with_vendor_root(
            &vendor_link.join("base.toml"),
            std::slice::from_ref(&sigs),
            Some(&vendor_link),
        )
        .unwrap(),
        target_sig
    );
    // Local /etc profile still prefers sidecar .toml.sig over stale signatures_dir entry
    let stale_child_sig = sigs.join(located_sig_name(&local_child).unwrap());
    fs::write(&stale_child_sig, "stale").unwrap();
    assert_eq!(
        resolve_detached_sig_file_with_vendor_root(
            &local_child,
            std::slice::from_ref(&sigs),
            Some(&vendor_link),
        )
        .unwrap(),
        etc_profiles.join("child.toml.sig")
    );

    // End-to-end ProfileLoader under Enforce loads both base and child cleanly
    assert!(loader.load_resolved("base").is_ok());
    assert!(loader.load_resolved("child").is_ok());

    // Dangling symlink in signatures_dir is detected via symlink_metadata() (fail closed)
    fs::remove_file(&target_sig).unwrap();
    symlink("/nonexistent/dangling.sig", &target_sig).unwrap();
    assert_eq!(
        resolve_detached_sig_file_with_vendor_root(
            &vendor_base,
            std::slice::from_ref(&sigs),
            Some(&vendor_real),
        )
        .unwrap(),
        target_sig
    );
    assert!(loader.load_resolved("base").is_err());
}

#[test]
fn resolve_detached_sig_file_propagates_eacces_without_lower_priority_fallback() {
    use secure_profiled::signing::{
        generate_keypair, resolve_detached_sig_file_with_vendor_root, sign_profile_file,
        sign_profile_to_sig_path, SignaturePolicy,
    };
    use secure_profiled::{build_loader, AppConfig};
    use std::os::unix::fs::PermissionsExt;

    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let vendor = root.join("usr-lib-profiles");
    let etc_profiles = root.join("etc-profiles");
    let sigs = root.join("signatures");
    let trusted_keys = root.join("trusted-keys.d");
    let vendor_keys = root.join("vendor-trusted-keys.d");
    let priv_dir = root.join("priv");
    for d in [
        &vendor,
        &etc_profiles,
        &sigs,
        &trusted_keys,
        &vendor_keys,
        &priv_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let key_priv = priv_dir.join("k.key");
    let key_pub = trusted_keys.join("k.pub");
    generate_keypair(&key_priv, &key_pub).unwrap();

    // 1. Vendor profile has a valid bundled .toml.sig; making sigs dir unreadable (EACCES)
    //    must fail closed rather than falling back to the lower-priority bundled vendor .toml.sig.
    let vendor_base = vendor.join("base.toml");
    fs::write(
        &vendor_base,
        "[meta]\nname = \"base\"\ndescription = \"Vendor\"\n",
    )
    .unwrap();
    sign_profile_file(&vendor_base, &key_priv).unwrap();

    let cfg = AppConfig {
        profiles_dir: vendor.clone(),
        etc_profiles_dir: etc_profiles.clone(),
        signatures_dir: sigs.clone(),
        trusted_keys_dir: trusted_keys.clone(),
        vendor_trusted_keys_dir: vendor_keys.clone(),
        signature_policy: SignaturePolicy::Enforce,
        ..AppConfig::default()
    };
    let loader = build_loader(&cfg);
    assert!(loader.load_resolved("base").is_ok());

    fs::set_permissions(&sigs, fs::Permissions::from_mode(0o000)).unwrap();
    let vendor_res = resolve_detached_sig_file_with_vendor_root(
        &vendor_base,
        std::slice::from_ref(&sigs),
        Some(&vendor),
    );
    let load_res = loader.load_resolved("base");
    fs::set_permissions(&sigs, fs::Permissions::from_mode(0o700)).unwrap();

    let err = vendor_res.expect_err("EACCES on higher-priority sig_dir must fail closed");
    assert!(
        format!("{err:#}")
            .to_ascii_lowercase()
            .contains("permission")
            || format!("{err:#}").contains("Failed inspecting detached signature candidate"),
        "unexpected EACCES error: {err:#}"
    );
    assert!(
        load_res.is_err(),
        "ProfileLoader must not fall back to bundled vendor .toml.sig on sig_dir EACCES"
    );

    // 2. Local /etc profile has a valid sig_dir entry; EACCES on higher-priority local sidecar
    //    directory must fail closed rather than falling back to sig_dirs.
    let local_dir = etc_profiles.join("locked");
    fs::create_dir_all(&local_dir).unwrap();
    let local_prof = local_dir.join("local.toml");
    fs::write(
        &local_prof,
        "[meta]\nname = \"local\"\ndescription = \"Local\"\n",
    )
    .unwrap();
    let fallback_sig = sigs.join(located_sig_name(&local_prof).unwrap());
    sign_profile_to_sig_path(&local_prof, &key_priv, &fallback_sig).unwrap();

    fs::set_permissions(&local_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let local_res = resolve_detached_sig_file_with_vendor_root(
        &local_prof,
        std::slice::from_ref(&sigs),
        Some(&vendor),
    );
    fs::set_permissions(&local_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        local_res.is_err(),
        "EACCES inspecting higher-priority local sidecar must not fall back to sig_dirs"
    );
}
