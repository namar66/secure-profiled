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
        resolve_detached_sig_file(&v, std::slice::from_ref(&sigs)),
        tv
    );
    assert_eq!(
        resolve_detached_sig_file(&e, std::slice::from_ref(&sigs)),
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
        resolve_detached_sig_file(&local_toml, std::slice::from_ref(&sigs)),
        fresh_local_sig
    );
}
