//! Regression tests for issues found during code review.

use secure_profiled::backends::firewalld::FirewalldBackend;
use secure_profiled::backends::SystemPaths;
use secure_profiled::profile::SysctlRule;
use secure_profiled::validation::{is_irreversible_sysctl, validate_profile, validate_sysctl_key};
use secure_profiled::{build_loader, AppConfig};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn env() -> (TempDir, AppConfig) {
    let tmp = TempDir::new().unwrap();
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
    (tmp, cfg)
}

#[test]
fn meta_name_with_control_characters_is_rejected() {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join("inj.toml"),
        "[meta]\nname = \"x)\\nkernel.core_pattern = |/tmp/evil\\n#\"\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("inj").is_err());
}

#[test]
fn meta_name_must_match_file_name() {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join("one.toml"),
        "[meta]\nname = \"two\"\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("one").is_err());

    fs::write(
        cfg.etc_profiles_dir.join("child.toml"),
        "[meta]\ninherits = \"base\"\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("child").is_err());
}

#[test]
fn dangerous_kernel_sysctl_keys_are_rejected() {
    assert!(validate_sysctl_key("kernel.core_pattern").is_err());
    assert!(validate_sysctl_key("kernel.modprobe").is_err());
    assert!(validate_sysctl_key("kernel.poweroff_cmd").is_err());
    assert!(validate_sysctl_key("net.ipv4.tcp_fastopen_key").is_err());
    assert!(validate_sysctl_key("kernel.core_pattern").is_err());
    assert!(validate_sysctl_key("kernel.modprobe").is_err());
    assert!(validate_sysctl_key("kernel.hotplug").is_err());
    assert!(validate_sysctl_key("kernel.poweroff_cmd").is_err());
    assert!(validate_sysctl_key("net.ipv6.conf.eth0.stable_secret").is_err());
    assert!(validate_sysctl_key("net.ipv6.conf.all.stable_secret").is_err());
    assert!(validate_sysctl_key("fs.binfmt_misc.status").is_err());
    assert!(validate_sysctl_key("kernel.kptr_restrict").is_ok());
    assert!(validate_sysctl_key("kernel.yama.ptrace_scope").is_ok());
    assert!(validate_sysctl_key("net.mptcp.enabled").is_ok());
    assert!(validate_sysctl_key("dev.tty.ldisc_autoload").is_ok());
    assert!(validate_sysctl_key("dev.tty.legacy_tiocsti").is_ok());
    assert!(validate_sysctl_key("kernel.io_uring_disabled").is_ok());
    assert!(validate_sysctl_key("vm.unprivileged_userfaultfd").is_ok());
    assert!(validate_sysctl_key("vm.memfd_noexec").is_ok());
    assert!(validate_sysctl_key("vm.mmap_rnd_bits").is_ok());
    assert!(validate_sysctl_key("crypto.af_alg_restrict").is_ok());
    assert!(validate_sysctl_key("abi.vsyscall32").is_ok());
    assert!(validate_sysctl_key("user.max_net_namespaces").is_ok());
}

#[test]
fn insecure_network_sysctl_values_are_rejected() {
    let (_tmp, cfg) = env();
    let check = |name: &str, key: &str, value: &str| {
        fs::write(
            cfg.etc_profiles_dir.join(format!("{}.toml", name)),
            format!(
                "[meta]\nname = \"{}\"\n[kernel.sysctl]\n\"{}\" = {}\n",
                name, key, value
            ),
        )
        .unwrap();
        build_loader(&cfg).load_resolved(name)
    };

    assert!(check("bad-forward", "net.ipv4.ip_forward", "1").is_err());
    assert!(check(
        "bad-redirect",
        "net.ipv4.conf.all.accept_redirects",
        "\" 1 \""
    )
    .is_err());
    assert!(check(
        "bad-forward-range",
        "net.ipv6.conf.all.forwarding",
        "{ one_of = [0, 1] }"
    )
    .is_err());
    assert!(check("bad-rp-filter", "net.ipv4.conf.all.rp_filter", "0").is_err());
    assert!(check("bad-bpf-string", "net.core.bpf_jit_harden", "\"0\"").is_err());
    assert!(check("bad-bpf-bool", "kernel.unprivileged_bpf_disabled", "false").is_err());
    assert!(check(
        "bad-bpf-range",
        "kernel.unprivileged_bpf_disabled",
        "{ max = 0 }"
    )
    .is_err());
    assert!(check("bad-rfc1337", "net.ipv4.tcp_rfc1337", "0").is_err());
    assert!(check(
        "bad-icmp-broadcast",
        "net.ipv4.icmp_echo_ignore_broadcasts",
        "0"
    )
    .is_err());

    assert!(check("good-forward", "net.ipv4.ip_forward", "0").is_ok());
    assert!(check("good-ra", "net.ipv6.conf.all.accept_ra", "1").is_ok());
    assert!(check("good-rp-filter", "net.ipv4.conf.all.rp_filter", "2").is_ok());
    assert!(check("good-mmap-range", "vm.mmap_min_addr", "{ min = 65536 }").is_ok());
    assert!(check("good-map-range", "vm.max_map_count", "{ min = 1048576 }").is_ok());
    assert!(check(
        "good-namespace-range",
        "user.max_user_namespaces",
        "{ max = 64 }"
    )
    .is_ok());
    assert!(check(
        "good-userfaultfd-bool",
        "vm.unprivileged_userfaultfd",
        "false"
    )
    .is_ok());
}

#[test]
fn dry_run_rejects_system_and_independent_writable_paths() {
    let (_tmp, mut cfg) = env();
    assert!(cfg.validate_dry_run_paths().is_ok());

    cfg.etc_profiles_dir = PathBuf::from("/etc/secure-profiled/profiles");
    assert!(cfg.validate_dry_run_paths().is_err());

    cfg.etc_profiles_dir = _tmp.path().join("etc-profiles");
    for path in [
        "/", "/usr", "/boot", "/sys", "/proc", "/root", "/home", "/var/log",
    ] {
        cfg.run_root = PathBuf::from(path);
        assert!(cfg.validate_dry_run_paths().is_err(), "accepted {}", path);
    }

    cfg.run_root = PathBuf::from("/tmp/../etc");
    assert!(cfg.validate_dry_run_paths().is_err());

    // Symlink pointing to /etc with nonexistent nested subdirectories must be rejected.
    let link_etc = _tmp.path().join("link-etc");
    std::os::unix::fs::symlink("/etc", &link_etc).unwrap();
    cfg.run_root = link_etc.join("nonexistent/nested/dir");
    assert!(cfg.validate_dry_run_paths().is_err());

    let link_run = _tmp.path().join("link-run");
    std::os::unix::fs::symlink("/run", &link_run).unwrap();
    cfg.run_root = link_run.join("nonexistent/facts");
    assert!(cfg.validate_dry_run_paths().is_err());

    let link_varlib = _tmp.path().join("link-varlib");
    std::os::unix::fs::symlink("/var/lib", &link_varlib).unwrap();
    cfg.run_root = link_varlib.join("nonexistent/state");
    assert!(cfg.validate_dry_run_paths().is_err());
}

#[test]
fn dry_run_output_paths_are_confined_to_temporary_roots() {
    let tmp = TempDir::new().unwrap();
    fs::set_permissions(
        tmp.path(),
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let nested = tmp.path().join("nested/output.toml");
    assert!(secure_profiled::validate_dry_run_output_path(tmp.path(), &nested).is_ok());

    for path in [
        "/",
        "/etc/secure-profiled/profiles/test.toml",
        "/usr/lib/secure-profiled/profiles/test.toml",
        "/boot/test.toml",
        "/sys/test.toml",
        "/proc/test.toml",
        "/root/test.toml",
        "/home/test.toml",
        "/var/log/test.toml",
        "relative/output.toml",
        "/tmp/../etc/output.toml",
    ] {
        assert!(
            secure_profiled::validate_dry_run_output_path(
                tmp.path(),
                PathBuf::from(path).as_path()
            )
            .is_err(),
            "unexpectedly accepted {}",
            path
        );
    }

    let link = tmp.path().join("link-etc");
    std::os::unix::fs::symlink("/etc", &link).unwrap();
    assert!(
        secure_profiled::validate_dry_run_output_path(tmp.path(), &link.join("output.toml"))
            .is_err()
    );

    for (name, target) in [
        ("dangling-etc", "/etc/secure-profiled-nonexistent-dir"),
        (
            "dangling-var-lib",
            "/var/lib/secure-profiled-nonexistent-dir",
        ),
        ("dangling-run", "/run/secure-profiled-nonexistent-dir"),
    ] {
        let dlink = tmp.path().join(name);
        std::os::unix::fs::symlink(target, &dlink).unwrap();
        assert!(
            secure_profiled::validate_dry_run_output_path(tmp.path(), &dlink.join("output.toml"))
                .is_err(),
            "unexpectedly accepted dangling symlink {} -> {}",
            dlink.display(),
            target
        );
    }
}

#[test]
fn profile_hash_is_deterministic() {
    let (_tmp, cfg) = env();
    let loader = build_loader(&cfg);
    let hashes: HashSet<String> = (0..20)
        .map(|_| loader.load_resolved("desktop-gaming").unwrap().2)
        .collect();
    assert_eq!(
        hashes.len(),
        1,
        "canonical TOML must not depend on HashMap order"
    );
}

#[test]
fn irreversible_sysctl_table_matches_kernel_semantics() {
    let bpf = "kernel.unprivileged_bpf_disabled";
    assert!(
        is_irreversible_sysctl(bpf, "0", "1"),
        "writing 1 locks the knob"
    );
    assert!(is_irreversible_sysctl(bpf, "2", "1"));
    assert!(!is_irreversible_sysctl(bpf, "0", "2"), "2 stays changeable");
    assert!(!is_irreversible_sysctl(bpf, "2", "0"));
    assert!(!is_irreversible_sysctl(bpf, "1", "1"));

    let ptrace = "kernel.yama.ptrace_scope";
    assert!(is_irreversible_sysctl(ptrace, "1", "3"));
    assert!(!is_irreversible_sysctl(ptrace, "1", "2"));

    assert!(is_irreversible_sysctl(
        "kernel.kexec_load_disabled",
        "0",
        "1"
    ));
    assert!(is_irreversible_sysctl("kernel.modules_disabled", "0", "1"));
    assert!(is_irreversible_sysctl("vm.memfd_noexec", "0", "1"));
    assert!(is_irreversible_sysctl("vm.memfd_noexec", "1", "2"));
    assert!(!is_irreversible_sysctl("vm.memfd_noexec", "2", "1"));
}

#[test]
fn base_profile_accepts_locked_and_default_bpf_values() {
    let (_tmp, cfg) = env();
    let (p, _, _) = build_loader(&cfg).load_resolved("base").unwrap();
    let rule = &p.kernel.sysctl["kernel.unprivileged_bpf_disabled"];
    assert!(rule.is_compliant("2"));
    assert!(
        rule.is_compliant("1"),
        "1 is stricter than 2 and must not count as drift"
    );
    assert!(!rule.is_compliant("0"));
    assert_eq!(
        rule.target_string(),
        "2",
        "never write the one-way value by default"
    );
}

#[test]
fn legacy_range_rules_load_but_strict_candidate_validation_rejects_them() {
    let (_tmp, cfg) = env();
    for (name, key, rule) in [
        (
            "legacy-aslr-range",
            "kernel.randomize_va_space",
            "{ min = 1 }",
        ),
        (
            "legacy-kexec-range",
            "kernel.kexec_load_disabled",
            "{ max = 1 }",
        ),
        (
            "legacy-kexec-min-zero",
            "kernel.kexec_load_disabled",
            "{ min = 0 }",
        ),
        (
            "legacy-kexec-max-zero",
            "kernel.kexec_load_disabled",
            "{ max = 0 }",
        ),
    ] {
        let raw = format!(
            "[meta]\nname = \"{}\"\n[kernel.sysctl]\n\"{}\" = {}\n",
            name, key, rule
        );
        fs::write(cfg.etc_profiles_dir.join(format!("{}.toml", name)), &raw).unwrap();
        let loader = build_loader(&cfg);
        let (profile, _, _) = loader
            .load_resolved(name)
            .unwrap_or_else(|e| panic!("legacy profile {name} failed to load: {e:#}"));
        assert!(matches!(
            profile.kernel.sysctl[key],
            SysctlRule::Min { .. } | SysctlRule::Max { .. }
        ));
        let parsed: secure_profiled::profile::Profile = toml::from_str(&raw).unwrap();
        assert!(validate_profile(&parsed).is_err());
        let err = loader.validate_candidate_profile(name, &raw).unwrap_err();
        assert!(
            err.to_string().contains("Range rules are not allowed"),
            "strict candidate validation accepted {name}: {err:#}"
        );
    }
}

#[test]
fn legacy_range_compliance_uses_finite_key_domain() {
    let aslr = SysctlRule::Min { min: 1 };
    for allowed in ["1", "2"] {
        assert!(aslr.is_compliant_for_key("kernel.randomize_va_space", allowed));
    }
    for outside in ["-1", "0", "3", "4"] {
        assert!(!aslr.is_compliant_for_key("kernel.randomize_va_space", outside));
    }

    let kexec_max = SysctlRule::Max { max: 1 };
    for allowed in ["0", "1"] {
        assert!(kexec_max.is_compliant_for_key("kernel.kexec_load_disabled", allowed));
    }
    for outside in ["-1", "2"] {
        assert!(!kexec_max.is_compliant_for_key("kernel.kexec_load_disabled", outside));
    }

    let kexec_min = SysctlRule::Min { min: 0 };
    for allowed in ["0", "1"] {
        assert!(kexec_min.is_compliant_for_key("kernel.kexec_load_disabled", allowed));
    }
    for outside in ["-1", "2"] {
        assert!(!kexec_min.is_compliant_for_key("kernel.kexec_load_disabled", outside));
    }

    let mmap_min = SysctlRule::Min { min: 65536 };
    assert!(mmap_min.is_compliant_for_key("vm.mmap_min_addr", "65537"));
    assert!(!mmap_min.is_compliant_for_key("vm.mmap_min_addr", "65535"));
}

#[test]
fn legacy_range_compatibility_preserves_sysctl_safety_floor() {
    let (_tmp, cfg) = env();
    for (name, key, rule) in [
        (
            "legacy-aslr-target",
            "kernel.randomize_va_space",
            "{ min = 3 }",
        ),
        (
            "legacy-aslr-zero",
            "kernel.randomize_va_space",
            "{ max = 2 }",
        ),
        (
            "legacy-kexec-negative-min",
            "kernel.kexec_load_disabled",
            "{ min = -1 }",
        ),
        (
            "legacy-kexec-negative-max",
            "kernel.kexec_load_disabled",
            "{ max = -1 }",
        ),
        (
            "legacy-kexec-above-catalog-min",
            "kernel.kexec_load_disabled",
            "{ min = 2 }",
        ),
        (
            "legacy-kexec-above-catalog-max",
            "kernel.kexec_load_disabled",
            "{ max = 2 }",
        ),
        (
            "legacy-kptr-above-catalog",
            "kernel.kptr_restrict",
            "{ min = 3 }",
        ),
        ("legacy-bpf-zero", "net.core.bpf_jit_harden", "{ max = 2 }"),
        (
            "legacy-unprivileged-bpf-zero",
            "kernel.unprivileged_bpf_disabled",
            "{ max = 2 }",
        ),
        (
            "legacy-ptrace-zero",
            "kernel.yama.ptrace_scope",
            "{ max = 3 }",
        ),
        (
            "legacy-perf-zero",
            "kernel.perf_event_paranoid",
            "{ max = 3 }",
        ),
        ("legacy-fifos-zero", "fs.protected_fifos", "{ max = 2 }"),
        ("legacy-rfc1337-zero", "net.ipv4.tcp_rfc1337", "{ max = 1 }"),
        (
            "legacy-icmp-zero",
            "net.ipv4.icmp_echo_ignore_broadcasts",
            "{ max = 1 }",
        ),
        ("legacy-sysrq-range", "kernel.sysrq", "{ max = 176 }"),
        ("legacy-sysrq-exact", "kernel.sysrq", "1"),
    ] {
        let raw = format!(
            "[meta]\nname = \"{}\"\n[kernel.sysctl]\n\"{}\" = {}\n",
            name, key, rule
        );
        fs::write(cfg.etc_profiles_dir.join(format!("{}.toml", name)), raw).unwrap();
        assert!(
            build_loader(&cfg).load_resolved(name).is_err(),
            "unsafe or non-compatible rule was accepted for {name}: {key} = {rule}"
        );
    }
}

#[test]
fn child_sysctl_rule_replaces_parent_rule_instead_of_mixing_shapes() {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join("strict-rp-filter.toml"),
        "[meta]\nname = \"strict-rp-filter\"\ninherits = \"base\"\n[kernel.sysctl]\n\"net.ipv4.conf.all.rp_filter\" = { min = 2 }\n",
    )
    .unwrap();
    let (p, _, _) = build_loader(&cfg)
        .load_resolved("strict-rp-filter")
        .unwrap();
    let rule = &p.kernel.sysctl["net.ipv4.conf.all.rp_filter"];
    assert!(rule.is_compliant("2"));
    assert!(
        !rule.is_compliant("1"),
        "child's min rule must win over the parent's rule"
    );
}

#[test]
fn firewalld_manifest_lives_in_persistent_state_dir() {
    let (_tmp, cfg) = env();
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_root.clone(),
        true,
    );
    let manifest = FirewalldBackend::manifest_path(&paths);
    assert!(manifest.starts_with(&cfg.state_dir));
    assert!(!manifest.starts_with(&cfg.run_root));
}

#[test]
fn cis_benchmark_profiles_resolve_and_validate_cleanly() {
    let (_tmp, cfg) = env();
    let loader = build_loader(&cfg);

    for name in ["cis-workstation-l1", "cis-server-l1", "cis-server-l2"] {
        let (prof, _toml, sha) = loader
            .load_resolved(name)
            .unwrap_or_else(|e| panic!("CIS profile '{}' failed validation: {}", name, e));
        assert_eq!(prof.meta.name, name);
        assert!(!sha.is_empty());
        assert!(prof.meta.check_selinux_enforcing);
    }

    let (srv_l2, _, _) = loader.load_resolved("cis-server-l2").unwrap();
    assert_eq!(
        srv_l2.network.firewall.default_zone.as_deref(),
        Some("drop")
    );
    assert_eq!(srv_l2.network.resolved.dns_over_tls.as_deref(), Some("yes"));
    assert_eq!(
        srv_l2.kernel.sysctl["net.ipv4.conf.all.log_martians"].target_string(),
        "1"
    );
}

#[test]
fn ed25519_profile_signing_and_enforce_policy_verification() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (tmp, mut cfg) = env();
    let root = tmp.path();
    let priv_key = root.join("admin.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    let key_id = generate_keypair(&priv_key, &pub_key).unwrap();
    assert_eq!(key_id.len(), 16);

    // Copy `base.toml` and `cis-server-l1.toml` into `etc_profiles_dir` so we can sign them
    let vendor_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let base_copy = cfg.etc_profiles_dir.join("base.toml");
    let cis_copy = cfg.etc_profiles_dir.join("cis-server-l1.toml");
    fs::copy(vendor_dir.join("base.toml"), &base_copy).unwrap();
    fs::copy(vendor_dir.join("cis-server-l1.toml"), &cis_copy).unwrap();
    cfg.profiles_dir = root.join("empty-vendor");
    cfg.signature_policy = SignaturePolicy::Enforce;

    // Unsigned profile must fail under Enforce
    assert!(build_loader(&cfg).load_resolved("cis-server-l1").is_err());

    // Sign only child without parent `base.toml` -> must still fail (full inheritance chain checked!)
    sign_profile_file(&cis_copy, &priv_key).unwrap();
    assert!(build_loader(&cfg).load_resolved("cis-server-l1").is_err());

    // Sign parent `base.toml` -> now full chain verifies!
    sign_profile_file(&base_copy, &priv_key).unwrap();
    let loader = build_loader(&cfg);
    let rep = loader.verify_profile_signatures("cis-server-l1").unwrap();
    assert!(rep.verified);
    assert_eq!(rep.checked_files.len(), 2);
    assert_eq!(rep.key_ids, vec![key_id]);
    assert!(loader.load_resolved("cis-server-l1").is_ok());

    // Tampering with signed profile content must immediately fail SHA-256 / signature check
    use std::io::Write;
    fs::OpenOptions::new()
        .append(true)
        .open(&cis_copy)
        .unwrap()
        .write_all(
            b"
# tampered
",
        )
        .unwrap();
    assert!(loader.load_resolved("cis-server-l1").is_err());
}

// ---------------------------------------------------------------------------------------------
// Signing hardening
// ---------------------------------------------------------------------------------------------

#[test]
fn keygen_refuses_to_overwrite_existing_keys() {
    use secure_profiled::signing::generate_keypair;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let (key, publ) = (
        tmp.path().join("signing.key"),
        tmp.path().join("local-admin.pub"),
    );
    generate_keypair(&key, &publ).unwrap();
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (key_before, pub_before) = (fs::read(&key).unwrap(), fs::read(&publ).unwrap());

    // A second run must not silently replace the only trusted key (that would invalidate every
    // existing signature under `enforce`).
    assert!(generate_keypair(&key, &publ).is_err());
    assert_eq!(fs::read(&key).unwrap(), key_before);
    assert_eq!(fs::read(&publ).unwrap(), pub_before);

    // An existing public key blocks generation without leaving a private key behind.
    let (key2, pub2) = (tmp.path().join("other.key"), tmp.path().join("other.pub"));
    fs::write(&pub2, "existing").unwrap();
    assert!(generate_keypair(&key2, &pub2).is_err());
    assert!(!key2.exists());
}

#[test]
fn signing_key_accessible_by_others_is_rejected() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file};
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let (key, publ) = (tmp.path().join("k"), tmp.path().join("k.pub"));
    generate_keypair(&key, &publ).unwrap();
    let profile = tmp.path().join("p.toml");
    fs::write(&profile, "[meta]\nname = \"p\"\n").unwrap();
    assert!(sign_profile_file(&profile, &key).is_ok());

    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let err = sign_profile_file(&profile, &key).unwrap_err().to_string();
    assert!(err.contains("chmod 600"), "unexpected error: {err}");
}

#[test]
fn enforce_rejects_unsigned_dropins_and_untrusted_keys() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (tmp, mut cfg) = env();
    let root = tmp.path();
    let trusted_priv = root.join("trusted.key");
    generate_keypair(&trusted_priv, &cfg.trusted_keys_dir.join("admin.pub")).unwrap();
    let rogue_priv = root.join("rogue.key");
    generate_keypair(&rogue_priv, &root.join("rogue.pub")).unwrap(); // not in trusted-keys.d

    let vendor = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let base = cfg.etc_profiles_dir.join("base.toml");
    fs::copy(vendor.join("base.toml"), &base).unwrap();
    cfg.profiles_dir = root.join("empty-vendor");
    cfg.signature_policy = SignaturePolicy::Enforce;

    // Signed only by a key that is not trusted.
    sign_profile_file(&base, &rogue_priv).unwrap();
    assert!(
        build_loader(&cfg).load_resolved("base").is_err(),
        "untrusted signer accepted"
    );

    sign_profile_file(&base, &trusted_priv).unwrap();
    assert!(build_loader(&cfg).load_resolved("base").is_ok());

    // An unsigned override drop-in must be rejected as well, then accepted once signed as v2.
    let dropin_dir = cfg.etc_profiles_dir.join("overrides.d/base.d");
    fs::create_dir_all(&dropin_dir).unwrap();
    let dropin = dropin_dir.join("10-local.toml");
    fs::write(&dropin, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();
    assert!(
        build_loader(&cfg).load_resolved("base").is_err(),
        "unsigned drop-in accepted"
    );
    let override_ctx = secure_profiled::signing::SignatureContext::override_layer(
        "base",
        "10-local.toml",
        secure_profiled::signing::SignatureOrigin::Etc,
    )
    .unwrap();
    secure_profiled::signing::sign_file_with_context(
        &dropin,
        &override_ctx,
        &trusted_priv,
        &secure_profiled::signing::sig_path_for(&dropin),
        None,
        false,
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("base").is_ok());
}

#[test]
fn signature_verification_covers_the_bytes_that_were_parsed() {
    use secure_profiled::signing::{
        generate_keypair, load_trusted_keys, sign_profile_file, verify_payload_signature,
    };

    let tmp = TempDir::new().unwrap();
    let (key, publ) = (tmp.path().join("k"), tmp.path().join("k.pub"));
    generate_keypair(&key, &publ).unwrap();
    let profile = tmp.path().join("p.toml");
    fs::write(&profile, "[meta]\nname = \"p\"\n").unwrap();
    sign_profile_file(&profile, &key).unwrap();
    let keys = load_trusted_keys(&[tmp.path().to_path_buf()]).unwrap();

    let signed = fs::read(&profile).unwrap();
    assert!(verify_payload_signature(&profile, &signed, &keys).is_ok());
    // The file on disk still carries the valid signature, but the bytes handed to the verifier
    // differ (e.g. the file was swapped after it was read for parsing): must fail.
    assert!(verify_payload_signature(&profile, b"[meta]\nname = \"evil\"\n", &keys).is_err());
}

// ---------------------------------------------------------------------------------------------
// sshd lockout guard
// ---------------------------------------------------------------------------------------------

fn load_inline(name: &str, body: &str) -> anyhow::Result<()> {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join(format!("{name}.toml")),
        format!("[meta]\nname = \"{name}\"\n{body}"),
    )
    .unwrap();
    build_loader(&cfg).load_resolved(name).map(|_| ())
}

#[test]
fn hardening_sshd_with_lockout_directives_is_refused() {
    for (directive, why) in [
        ("NoNewPrivileges = true", "sudo"),
        ("ProtectHome = \"yes\"", "authorized_keys"),
        ("ProtectHome = \"read-only\"", "authorized_keys"),
    ] {
        let body = format!(
            "[services.hardening]\ntargets = [\"@ssh-server\"]\n[services.hardening.directives]\n{directive}\n"
        );
        let err = load_inline("lockout", &body).unwrap_err().to_string();
        assert!(err.contains(why), "{directive}: unexpected error {err}");
    }

    // An override for only one of the two alias members is not enough: the other still inherits it.
    let one_override = "[services.hardening]\ntargets = [\"@ssh-server\"]\n[services.hardening.directives]\nNoNewPrivileges = true\n[services.overrides.\"sshd.service\"]\nNoNewPrivileges = false\n";
    assert!(load_inline("half", one_override).is_err());
}

#[test]
fn sshd_can_still_be_hardened_when_lockout_directives_are_opted_out() {
    let body = "[services.hardening]\ntargets = [\"@ssh-server\", \"@time-sync\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\nNoNewPrivileges = true\nPrivateTmp = true\n[services.overrides.\"sshd.service\"]\nNoNewPrivileges = false\nProtectHome = \"no\"\n[services.overrides.\"ssh.service\"]\nNoNewPrivileges = false\nProtectHome = \"no\"\n";
    load_inline("optout", body).unwrap();

    // Template socket-activated SSH units are also guarded.
    let tmpl = "[services.hardening]\ntargets = [\"sshd@.service\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\n";
    assert!(load_inline("tmpl-ssh", tmpl).is_err());

    // Other services are unaffected by the guard.
    let other = "[services.hardening]\ntargets = [\"chronyd.service\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\nNoNewPrivileges = true\n";
    load_inline("other", other).unwrap();
}

#[test]
fn every_bundled_profile_loads() {
    let (_tmp, cfg) = env();
    let loader = build_loader(&cfg);
    let names = loader.list_profiles().unwrap();
    for expected in [
        "base",
        "cis-server-l1",
        "cis-server-l2",
        "cis-workstation-l1",
        "container-host",
        "desktop-gaming",
        "developer-workstation",
        "laptop-mobile",
        "server-hardened",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing curated profile '{expected}' in {names:?}"
        );
    }
    for name in names {
        loader
            .load_resolved(&name)
            .unwrap_or_else(|e| panic!("{name}: {e:#}"));
    }

    let (laptop, _, _) = loader.load_resolved("laptop-mobile").unwrap();
    assert_eq!(
        laptop.network.firewall.default_zone.as_deref(),
        Some("public")
    );
    assert!(laptop.network.firewall.open_services.is_empty());
    assert_eq!(laptop.network.resolved.multicast_dns.as_deref(), Some("no"));
    assert_eq!(
        laptop.kernel.sysctl["net.ipv4.conf.all.rp_filter"].target_string(),
        "2"
    );

    let (dev_ws, _, _) = loader.load_resolved("developer-workstation").unwrap();
    assert_eq!(
        dev_ws.kernel.sysctl["kernel.yama.ptrace_scope"].target_string(),
        "1"
    );
    assert_eq!(
        dev_ws.kernel.sysctl["user.max_user_namespaces"].target_string(),
        "15000"
    );

    let (cnt_host, _, _) = loader.load_resolved("container-host").unwrap();
    assert_eq!(
        cnt_host.network.firewall.default_zone.as_deref(),
        Some("drop")
    );
    assert_eq!(
        cnt_host.kernel.sysctl["user.max_user_namespaces"].target_string(),
        "28672"
    );
    assert!(cnt_host.meta.check_secure_boot);
}

#[test]
fn resolved_extended_options_and_dns_validation() {
    let (_tmp, cfg) = env();
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    let valid = r#"
[meta]
name = "resolved-ext-ok"
description = "Valid extended systemd-resolved settings"

[network.resolved]
dnssec = "yes"
dns_over_tls = "yes"
llmnr = "no"
multicast_dns = "no"
resolve_unicast_single_label = "no"
cache = "no-negative"
cache_from_localhost = "no"
read_etc_hosts = "yes"
dns_stub_listener = "no"
dns = ["9.9.9.9#dns.quad9.net", "149.112.112.112:853#dns.quad9.net", "2620:fe::fe#dns.quad9.net", "[2620:fe::9]:853#dns.quad9.net"]
fallback_dns = []
"#;
    let parsed: secure_profiled::profile::Profile = toml::from_str(valid).unwrap();
    assert!(validate_profile(&parsed).is_ok());

    for bad_snippet in [
        r#"resolve_unicast_single_label = "maybe""#,
        r#"cache = "invalid""#,
        r#"cache_from_localhost = "resolve""#,
        r#"read_etc_hosts = "1""#,
        r#"dns_stub_listener = "quic""#,
        r#"dns = ["9.9.9.9:0"]"#,
        r#"dns = ["9.9.9.9#"]"#,
        r#"dns = ["9.9.9.9#a#b"]"#,
        r#"dns = ["9.9.9.9#-bad.example"]"#,
        r#"dns = ["9.9.9.9#bad..example"]"#,
        r#"dns = ["9.9.9.9 1.1.1.1"]"#,
        r#"dns = ["dns.quad9.net"]"#,
        r#"fallback_dns = ["[::1]:0"]"#,
    ] {
        let bad_toml = format!(
            "[meta]\nname = \"bad\"\ndescription = \"bad\"\n[network.resolved]\n{}\n",
            bad_snippet
        );
        let p: secure_profiled::profile::Profile = toml::from_str(&bad_toml).unwrap();
        assert!(
            validate_profile(&p).is_err(),
            "expected validation failure for {}",
            bad_snippet
        );
    }

    let mut too_many = parsed.clone();
    too_many.network.resolved.dns = Some((1..=17).map(|i| format!("192.0.2.{}", i)).collect());
    assert!(validate_profile(&too_many).is_err());
}

#[test]
fn resolved_parser_respects_resolve_section_boundaries() {
    use secure_profiled::backends::resolved::ResolvedBackend;

    let tmp = TempDir::new().unwrap();
    let etc_root = tmp.path().join("etc");
    let run_root = tmp.path().join("run");
    let dropin_dir = etc_root.join("systemd/resolved.conf.d");
    fs::create_dir_all(&dropin_dir).unwrap();
    fs::write(
        dropin_dir.join("50-sections.conf"),
        concat!(
            "DNSSEC=no\n",
            "[Resolve]\n",
            "DNSSEC=yes\n",
            "DNS=9.9.9.9#dns.quad9.net\n",
            "[Other]\n",
            "DNSSEC=no\n",
            "ResolveUnicastSingleLabel=yes\n",
            "DNS=1.1.1.1\n",
            "FallbackDNS=8.8.8.8\n",
            "[Resolve]\n",
            "ReadEtcHosts=yes\n",
        ),
    )
    .unwrap();

    let paths = SystemPaths::live(
        tmp.path().join("state"),
        run_root,
        etc_root,
        tmp.path().to_path_buf(),
        true,
    );
    let parsed = ResolvedBackend::read_config_hierarchy(&paths);
    assert_eq!(parsed.get("DNSSEC").map(String::as_str), Some("yes"));
    assert_eq!(
        parsed.get("DNS").map(String::as_str),
        Some("9.9.9.9#dns.quad9.net")
    );
    assert_eq!(parsed.get("ReadEtcHosts").map(String::as_str), Some("yes"));
    assert!(!parsed.contains_key("ResolveUnicastSingleLabel"));
    assert!(!parsed.contains_key("FallbackDNS"));
}

#[test]
fn partition_unverified_excludes_only_kernel_missing_sysctls() {
    use secure_profiled::backends::sysctl::SYSCTL_KERNEL_MISSING;
    use secure_profiled::backends::{AuditItem, AuditStatus};
    use secure_profiled::repair::partition_unverified_audit_items;

    let items = vec![
        AuditItem {
            subsystem: "sysctl".to_string(),
            key: "net.mptcp.enabled".to_string(),
            expected: "0".to_string(),
            actual: SYSCTL_KERNEL_MISSING.to_string(),
            status: AuditStatus::Unsupported,
            compliant: false,
            note: None,
        },
        AuditItem {
            subsystem: "sysctl".to_string(),
            key: "net.core.bpf_jit_harden".to_string(),
            expected: "2".to_string(),
            actual: "<unreadable>".to_string(),
            status: AuditStatus::Unsupported,
            compliant: false,
            note: None,
        },
        AuditItem {
            subsystem: "resolved".to_string(),
            key: "DNSSEC".to_string(),
            expected: "yes".to_string(),
            actual: "<unavailable via D-Bus>".to_string(),
            status: AuditStatus::Unsupported,
            compliant: false,
            note: None,
        },
        AuditItem {
            subsystem: "systemd-units".to_string(),
            key: "nginx.service".to_string(),
            expected: "unit installed and hardened".to_string(),
            actual: "<not installed>".to_string(),
            status: AuditStatus::Unsupported,
            compliant: false,
            note: None,
        },
        AuditItem {
            subsystem: "sysctl".to_string(),
            key: "kernel.kptr_restrict".to_string(),
            expected: "2".to_string(),
            actual: "1".to_string(),
            status: AuditStatus::Drift,
            compliant: false,
            note: None,
        },
    ];

    let (drifted, unsupported) = partition_unverified_audit_items(&items);
    assert_eq!(drifted, vec!["sysctl:kernel.kptr_restrict"]);
    assert_eq!(
        unsupported,
        vec![
            "sysctl:net.core.bpf_jit_harden",
            "resolved:DNSSEC",
            "systemd-units:nginx.service",
        ]
    );
}

#[test]
fn load_trusted_keys_rejects_symlinks_and_writable_keys() {
    use secure_profiled::signing::{generate_keypair, load_trusted_keys};
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = TempDir::new().unwrap();
    let keys_dir = tmp.path().join("trusted-keys.d");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let priv_ok = tmp.path().join("ok.key");
    let pub_ok = keys_dir.join("ok.pub");
    let fp_ok = generate_keypair(&priv_ok, &pub_ok).unwrap();

    // Group/world-writable public key must be skipped
    let priv_bad = tmp.path().join("bad.key");
    let pub_bad = keys_dir.join("bad.pub");
    generate_keypair(&priv_bad, &pub_bad).unwrap();
    fs::set_permissions(&pub_bad, fs::Permissions::from_mode(0o666)).unwrap();

    // Symlinked public key must be skipped
    let priv_sym = tmp.path().join("sym.key");
    let pub_sym_target = tmp.path().join("sym-target.pub");
    generate_keypair(&priv_sym, &pub_sym_target).unwrap();
    let pub_sym = keys_dir.join("sym.pub");
    symlink(&pub_sym_target, &pub_sym).unwrap();

    let loaded = load_trusted_keys(std::slice::from_ref(&keys_dir)).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].key_id, fp_ok);

    // Group/world-writable directory itself must be skipped
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let loaded_unsafe_dir = load_trusted_keys(&[keys_dir]).unwrap();
    assert!(loaded_unsafe_dir.is_empty());
}

#[test]
fn audit_logger_reads_multi_rotated_backups_oldest_first() {
    use secure_profiled::audit_log::{AuditActor, AuditLogger};

    let tmp = TempDir::new().unwrap();
    let logger = AuditLogger::new(tmp.path().to_path_buf());
    let actor = AuditActor::system("test");

    // Seed rotated backups .3, .2, .1 directly and append a live entry
    for (idx, action) in [(3, "old-3"), (2, "old-2"), (1, "old-1")] {
        let line = format!(
            "{{\"timestamp_epoch_secs\":{},\"timestamp_iso\":\"2026-12-19T00:00:0{}Z\",\"uid\":0,\"user\":\"root\",\"source\":\"test\",\"action\":\"{}\",\"profile\":\"base\",\"outcome\":\"success\"}}\n",
            1000 + (4 - idx),
            4 - idx,
            action
        );
        fs::write(logger.backup_log_path_n(idx), line).unwrap();
    }
    logger
        .try_append(&actor, "live-entry", "base", None, "success", None)
        .unwrap();

    let entries = logger.read_entries(None).unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, vec!["old-3", "old-2", "old-1", "live-entry"]);
}

#[test]
fn canonical_sysctl_strings_and_memfd_noexec_one_way_hardening() {
    use secure_profiled::sysctl_catalog::sysctl_catalog;

    // Non-canonical numeric ExactStr values must be rejected by validator
    for (key, raw_val) in [
        ("kernel.kexec_load_disabled", "\"01\""),
        ("kernel.unprivileged_bpf_disabled", "\"+1\""),
        ("kernel.yama.ptrace_scope", "\" 3 \""),
        ("kernel.modules_disabled", "\"00\""),
        ("vm.memfd_noexec", "\"01\""),
        ("vm.memfd_noexec", "\"+2\""),
        ("fs.suid_dumpable", "\"-0\""),
        ("net.ipv4.ip_forward", "\"00\""),
    ] {
        let toml_src = format!(
            "[meta]\nname = \"bad-canon\"\ndescription = \"test\"\n[kernel.sysctl]\n\"{}\" = {}\n",
            key, raw_val
        );
        let prof: secure_profiled::profile::Profile = toml::from_str(&toml_src).unwrap();
        assert!(
            validate_profile(&prof).is_err(),
            "expected non-canonical string {} = {} to be rejected",
            key,
            raw_val
        );
    }

    // Canonical string forms and integer forms for vm.memfd_noexec (0, 1, 2) must pass; 3/-1 fail
    for ok_val in ["0", "1", "2", "\"0\"", "\"1\"", "\"2\""] {
        let toml_src = format!(
            "[meta]\nname = \"ok-memfd\"\ndescription = \"test\"\n[kernel.sysctl]\n\"vm.memfd_noexec\" = {}\n",
            ok_val
        );
        let prof: secure_profiled::profile::Profile = toml::from_str(&toml_src).unwrap();
        assert!(
            validate_profile(&prof).is_ok(),
            "expected vm.memfd_noexec = {} to be accepted",
            ok_val
        );
    }
    for bad_val in ["3", "-1", "\"3\"", "{ one_of = [0, 3] }"] {
        let toml_src = format!(
            "[meta]\nname = \"bad-memfd\"\ndescription = \"test\"\n[kernel.sysctl]\n\"vm.memfd_noexec\" = {}\n",
            bad_val
        );
        let prof: secure_profiled::profile::Profile = toml::from_str(&toml_src).unwrap();
        assert!(
            validate_profile(&prof).is_err(),
            "expected vm.memfd_noexec = {} to be rejected",
            bad_val
        );
    }

    // Defense-in-depth: is_irreversible_sysctl parses numeric forms canonically
    assert!(is_irreversible_sysctl(
        "kernel.kexec_load_disabled",
        "0",
        "01"
    ));
    assert!(is_irreversible_sysctl(
        "kernel.unprivileged_bpf_disabled",
        "0",
        "+1"
    ));
    assert!(is_irreversible_sysctl(
        "kernel.yama.ptrace_scope",
        "1",
        " 3 "
    ));
    assert!(is_irreversible_sysctl("vm.memfd_noexec", "0", "01"));
    assert!(is_irreversible_sysctl("vm.memfd_noexec", "1", "+2"));

    // Catalog exposes vm.memfd_noexec with one_way_lock = true and irreversible choices 1 and 2
    let catalog = sysctl_catalog();
    let memfd = catalog
        .iter()
        .find(|e| e.key == "vm.memfd_noexec")
        .expect("vm.memfd_noexec missing from sysctl_catalog");
    assert!(memfd.one_way_lock);
    assert!(memfd
        .choices
        .iter()
        .any(|c| c.value == "0" && !c.irreversible));
    assert!(memfd
        .choices
        .iter()
        .any(|c| c.value == "1" && c.irreversible));
    assert!(memfd
        .choices
        .iter()
        .any(|c| c.value == "2" && c.irreversible));
}

#[test]
fn strict_requires_zero_suid_dumpable_and_finite_network_choices() {
    use secure_profiled::sysctl_catalog::sysctl_catalog;

    // SEC-03: requires_zero keys (including *.forwarding) reject ANY non-zero value or range
    for (key, bad_val) in [
        ("net.ipv4.ip_forward", "1"),
        ("net.ipv4.ip_forward", "2"),
        ("net.ipv4.ip_forward", "-1"),
        ("net.ipv4.ip_forward", "\"2\""),
        ("net.ipv4.ip_forward", "{ min = 0 }"),
        ("net.ipv4.ip_forward", "{ max = 0 }"),
        ("net.ipv4.ip_forward", "{ one_of = [0, 2] }"),
        ("net.ipv4.conf.all.forwarding", "1"),
        ("net.ipv4.conf.default.forwarding", "1"),
        ("net.ipv4.conf.eth0.forwarding", "2"),
        ("net.ipv6.conf.all.forwarding", "2"),
        ("net.ipv6.conf.eth0.forwarding", "1"),
        ("net.ipv4.conf.all.accept_redirects", "2"),
        ("net.ipv4.conf.all.secure_redirects", "-1"),
        ("net.ipv4.conf.all.accept_source_route", "2"),
        ("net.ipv4.conf.all.send_redirects", "2"),
        // fs.suid_dumpable strictly 0 (1=debug and 2=suidsafe both rejected)
        ("fs.suid_dumpable", "1"),
        ("fs.suid_dumpable", "2"),
        ("fs.suid_dumpable", "-1"),
        ("fs.suid_dumpable", "\"1\""),
        ("fs.suid_dumpable", "\"2\""),
        ("fs.suid_dumpable", "{ one_of = [0, 1] }"),
        ("fs.suid_dumpable", "{ min = 0 }"),
        ("fs.suid_dumpable", "{ max = 0 }"),
        // Finite network choices reject out-of-range values
        ("net.ipv4.conf.all.rp_filter", "0"),
        ("net.ipv4.conf.all.rp_filter", "3"),
        ("net.ipv4.conf.all.rp_filter", "-1"),
        ("net.ipv4.conf.all.log_martians", "2"),
        ("net.ipv4.conf.all.log_martians", "-1"),
        ("net.ipv6.conf.all.accept_ra", "3"),
        ("net.ipv6.conf.all.accept_ra", "-1"),
        ("net.ipv4.icmp_ignore_bogus_error_responses", "2"),
    ] {
        let toml_src = format!(
            "[meta]\nname = \"bad-net\"\ndescription = \"test\"\n[kernel.sysctl]\n\"{}\" = {}\n",
            key, bad_val
        );
        let prof: secure_profiled::profile::Profile = toml::from_str(&toml_src).unwrap();
        assert!(
            validate_profile(&prof).is_err(),
            "expected {} = {} to be rejected",
            key,
            bad_val
        );
    }

    // Valid canonical zero and finite values still pass
    for (key, ok_val) in [
        ("net.ipv4.ip_forward", "0"),
        ("net.ipv4.conf.all.forwarding", "0"),
        ("net.ipv4.conf.eth0.forwarding", "\"0\""),
        ("net.ipv6.conf.all.forwarding", "false"),
        ("fs.suid_dumpable", "0"),
        ("fs.suid_dumpable", "\"0\""),
        ("fs.suid_dumpable", "false"),
        ("net.ipv4.conf.all.rp_filter", "1"),
        ("net.ipv4.conf.all.rp_filter", "2"),
        ("net.ipv4.conf.all.log_martians", "1"),
        ("net.ipv6.conf.all.accept_ra", "0"),
        ("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
    ] {
        let toml_src = format!(
            "[meta]\nname = \"ok-net\"\ndescription = \"test\"\n[kernel.sysctl]\n\"{}\" = {}\n",
            key, ok_val
        );
        let prof: secure_profiled::profile::Profile = toml::from_str(&toml_src).unwrap();
        assert!(
            validate_profile(&prof).is_ok(),
            "expected {} = {} to be accepted",
            key,
            ok_val
        );
    }

    // Catalog for fs.suid_dumpable only offers "0"
    let catalog = sysctl_catalog();
    let suid = catalog
        .iter()
        .find(|e| e.key == "fs.suid_dumpable")
        .expect("fs.suid_dumpable missing from sysctl_catalog");
    assert_eq!(suid.choices.len(), 1);
    assert_eq!(suid.choices[0].value, "0");
}

#[test]
fn safe_direct_file_target_refuses_symlinks_and_preserves_mode_on_rollback() {
    use rustix::fs as rx;
    use rustix::process::{getegid, geteuid, Gid};
    use secure_profiled::backends::SafeDirectFileTarget;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let tmp = TempDir::new().unwrap();

    // Find a supplementary GID distinct from primary EGID that fchown accepts in this namespace.
    let primary_gid = getegid().as_raw();
    let alt_gid: Option<u32> = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("Groups:"))
                .map(|line| {
                    line.trim_start_matches("Groups:")
                        .split_whitespace()
                        .filter_map(|tok| tok.parse::<u32>().ok())
                        .collect::<Vec<_>>()
                })
        })
        .unwrap_or_default()
        .into_iter()
        .find(|&gid| {
            if gid == primary_gid {
                return false;
            }
            let probe = tmp.path().join(format!("gid-probe-{}", gid));
            let Ok(file) = fs::File::create(&probe) else {
                return false;
            };
            let ok = rx::fchown(&file, None, Some(Gid::from_raw(gid))).is_ok();
            fs::remove_file(&probe).ok();
            ok
        });

    // 1. Target symlink must be refused on read_existing, atomic_write, and rollback
    let secret = tmp.path().join("secret.txt");
    fs::write(&secret, b"untouched-secret").unwrap();
    let link_target = tmp.path().join("profile.toml");
    symlink(&secret, &link_target).unwrap();

    let safe_link = SafeDirectFileTarget::open(&link_target, None).unwrap();
    assert!(safe_link.read_existing().is_err());
    assert!(safe_link.atomic_write(b"overwritten", 0o600, None).is_err());
    assert!(safe_link.rollback_if_unchanged(None, None).is_err());
    assert_eq!(fs::read(&secret).unwrap(), b"untouched-secret");
    assert!(fs::symlink_metadata(&link_target)
        .unwrap()
        .file_type()
        .is_symlink());

    // 2. Symlinked parent directory component must be refused on open
    let real_dir = tmp.path().join("real-dir");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = tmp.path().join("link-dir");
    symlink(&real_dir, &link_dir).unwrap();
    let escaped_target = link_dir.join("out.toml");
    assert!(SafeDirectFileTarget::open(&escaped_target, None).is_err());

    // 3. Parent traversal ('..') must be refused on open
    let traversal = tmp.path().join("subdir/../out.toml");
    assert!(SafeDirectFileTarget::open(&traversal, None).is_err());

    // 4. Live existing file preserves content, full mode (incl. special bits), UID and GID across rollback
    let existing = tmp.path().join("existing.toml");
    fs::write(&existing, b"original-content").unwrap();
    if let Some(gid) = alt_gid {
        let f = fs::File::open(&existing).unwrap();
        rx::fchown(&f, None, Some(Gid::from_raw(gid))).unwrap();
    }
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o1600)).unwrap();
    let expected_uid = geteuid().as_raw();
    let expected_gid = alt_gid.unwrap_or(primary_gid);

    let safe_existing = SafeDirectFileTarget::open(&existing, None).unwrap();
    let snapshot = safe_existing
        .read_existing()
        .unwrap()
        .expect("existing snapshot");
    assert_eq!(snapshot.content, b"original-content");
    assert_eq!(snapshot.mode & 0o7777, 0o1600);
    assert_eq!(snapshot.uid, expected_uid);
    assert_eq!(snapshot.gid, expected_gid);

    safe_existing
        .atomic_write(b"replacement-content", 0o644, None)
        .unwrap();
    assert_eq!(fs::read(&existing).unwrap(), b"replacement-content");
    assert_eq!(
        fs::metadata(&existing).unwrap().permissions().mode() & 0o7777,
        0o644
    );

    safe_existing
        .rollback_if_unchanged(Some(&snapshot), None)
        .unwrap();
    let restored_meta = fs::metadata(&existing).unwrap();
    assert_eq!(fs::read(&existing).unwrap(), b"original-content");
    assert_eq!(restored_meta.permissions().mode() & 0o7777, 0o1600);
    assert_eq!(restored_meta.uid(), expected_uid);
    assert_eq!(restored_meta.gid(), expected_gid);

    // 5. Newly created file is cleanly removed on rollback(None)
    let created = tmp.path().join("nested/new.toml");
    let safe_new = SafeDirectFileTarget::open(&created, None).unwrap();
    assert!(safe_new.read_existing().unwrap().is_none());
    safe_new.atomic_write(b"new-body", 0o640, None).unwrap();
    assert_eq!(fs::read(&created).unwrap(), b"new-body");
    assert_eq!(
        fs::metadata(&created).unwrap().permissions().mode() & 0o7777,
        0o640
    );
    safe_new.rollback_if_unchanged(None, None).unwrap();
    assert!(!created.exists());

    // 6. Dry-run mode refuses escapes/symlinks AND preserves content, full mode, UID and GID on rollback
    let dry_root = TempDir::new().unwrap();
    fs::set_permissions(dry_root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let escaped_dry = SafeDirectFileTarget::open(
        std::path::Path::new("/etc/secure-profiled/profiles/escape.toml"),
        Some(dry_root.path()),
    );
    assert!(
        escaped_dry.is_err(),
        "Dry-run SafeDirectFileTarget::open must fail fast when target escapes dry-run root"
    );

    let dry_dir = dry_root.path().join("etc/secure-profiled/profiles");
    fs::create_dir_all(&dry_dir).unwrap();
    let dry_existing = dry_dir.join("dry-existing.toml");
    fs::write(&dry_existing, b"dry-original").unwrap();
    if let Some(gid) = alt_gid {
        let f = fs::File::open(&dry_existing).unwrap();
        rx::fchown(&f, None, Some(Gid::from_raw(gid))).unwrap();
    }
    fs::set_permissions(&dry_existing, fs::Permissions::from_mode(0o1600)).unwrap();

    let safe_dry_existing =
        SafeDirectFileTarget::open(&dry_existing, Some(dry_root.path())).unwrap();
    let dry_prev = safe_dry_existing
        .read_existing()
        .unwrap()
        .expect("dry existing snapshot");
    assert_eq!(dry_prev.content, b"dry-original");
    assert_eq!(dry_prev.mode & 0o7777, 0o1600);
    assert_eq!(dry_prev.uid, expected_uid);
    assert_eq!(dry_prev.gid, expected_gid);

    safe_dry_existing
        .atomic_write(b"dry-replacement", 0o644, None)
        .unwrap();
    assert_eq!(fs::read(&dry_existing).unwrap(), b"dry-replacement");
    assert_eq!(
        fs::metadata(&dry_existing).unwrap().permissions().mode() & 0o7777,
        0o644
    );

    safe_dry_existing
        .rollback_if_unchanged(Some(&dry_prev), None)
        .unwrap();
    let dry_restored_meta = fs::metadata(&dry_existing).unwrap();
    assert_eq!(fs::read(&dry_existing).unwrap(), b"dry-original");
    assert_eq!(dry_restored_meta.permissions().mode() & 0o7777, 0o1600);
    assert_eq!(dry_restored_meta.uid(), expected_uid);
    assert_eq!(dry_restored_meta.gid(), expected_gid);

    // Dry-run symlink target is also refused on read/write/rollback
    let dry_link = dry_dir.join("dry-link.toml");
    symlink(&dry_existing, &dry_link).unwrap();
    let safe_dry_link = SafeDirectFileTarget::open(&dry_link, Some(dry_root.path())).unwrap();
    assert!(safe_dry_link.read_existing().is_err());
    assert!(safe_dry_link.atomic_write(b"nope", 0o600, None).is_err());
    assert!(safe_dry_link.rollback_if_unchanged(None, None).is_err());
    assert_eq!(fs::read(&dry_existing).unwrap(), b"dry-original");

    // Dry-run newly created file is removed cleanly on rollback(None)
    let dry_new = dry_dir.join("dry-new.toml");
    let safe_dry_new = SafeDirectFileTarget::open(&dry_new, Some(dry_root.path())).unwrap();
    assert!(safe_dry_new.read_existing().unwrap().is_none());
    safe_dry_new.atomic_write(b"dry-body", 0o600, None).unwrap();
    safe_dry_new.rollback_if_unchanged(None, None).unwrap();
    assert!(safe_dry_new.read_existing().unwrap().is_none());
}
