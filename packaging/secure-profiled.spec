%if 0%{?rhel} || 0%{?fedora}
%global debug_package %{nil}
%endif

Name:           secure-profiled
Version:        1.6.0
Release:        0.4.alpha4%{?dist}
Summary:        Transactional security profile orchestrator for systemd-based Linux systems

License:        GPL-3.0-or-later
URL:            https://github.com/namar66/secure-profiled
Source0:        %{name}-v%{version}.tar.xz
# Generate offline crate bundle with (Cargo.lock is committed in the repo):
#   cargo vendor && tar -cJf secure-profiled-%{version}-vendor.tar.xz vendor Cargo.lock
Source1:        %{name}-%{version}-vendor.tar.xz

BuildRequires:  cargo
BuildRequires:  rust >= 1.89
BuildRequires:  meson >= 0.63.0
BuildRequires:  systemd-rpm-macros

Requires:       systemd
Requires:       polkit
Requires:       policycoreutils
Recommends:     firewalld

# OpenSCAP (quick-xml) support in the secure-profiled daemon build.
# The CLI always keeps import-oscap; --without oscap builds only the daemon
# with --no-default-features (meson -Doscap=false).
%bcond_without oscap

%description
Declarative security profile orchestrator for systemd-based Linux systems
supporting transactional two-phase apply (runtime -> confirm / dead-man-switch
rollback), offline CLI management, security posture inspection, and D-Bus
integration with Polkit. Descriptor-relative dry-run operations require
Linux 5.6 or newer for openat2(); live mode retains system-path behavior.

%package cockpit
Summary:        Cockpit web console module for %{name}
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       cockpit-bridge

%description cockpit
Web-based Cockpit user interface for inspecting live security posture scores,
previewing profile diffs, and applying or rolling back security profiles via
%{name}.

%package notifier
Summary:        Desktop session notification and system tray agent for %{name}
Requires:       %{name} = %{version}-%{release}
Requires:       systemd
Recommends:     libnotify
Recommends:     xdg-utils

%description notifier
Lightweight D-Bus user session daemon and StatusNotifierItem system tray applet
that alerts logged-in desktop users to unconfirmed profile transactions and
runtime configuration drift.

%package kde
Summary:        KDE Plasma desktop and System Settings integration for %{name}
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       %{name}-notifier = %{version}-%{release}
Recommends:     python3-pyqt6
Recommends:     kdialog

%description kde
Native KDE Plasma application and System Settings entry for inspecting live
security posture scores, previewing diffs, and applying or confirming
transactional security profiles.

%prep
%autosetup -n %{name} -a 1
mkdir -p .cargo
cat > .cargo/config.toml << 'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

%build
%set_build_flags
%if %{with oscap}
%meson -Doffline=true -Doscap=true
%else
%meson -Doffline=true -Doscap=false
%endif
%meson_build

%install
%meson_install
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/profiles/overrides.d
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/trusted-keys.d
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/signatures
install -d -m 0755 %{buildroot}%{_datadir}/secure-profiled/trusted-keys.d
install -d -m 0700 %{buildroot}%{_sharedstatedir}/secure-profiled
: > signed-artifacts.files
for f in %{buildroot}%{_datadir}/secure-profiled/trusted-keys.d/*.pub; do
    [ -f "$f" ] && printf '%s\n' "${f#%{buildroot}}" >> signed-artifacts.files
done
for f in %{buildroot}%{_prefix}/lib/secure-profiled/profiles/*.toml.sig; do
    [ -f "$f" ] && printf '%s\n' "${f#%{buildroot}}" >> signed-artifacts.files
done

%post
%systemd_post secure-profiled.service secure-profile-audit.timer
%tmpfiles_create secure-profiled.conf

%preun
%systemd_preun secure-profiled.service secure-profile-audit.timer

%postun
%systemd_postun_with_restart secure-profiled.service

%post notifier
%systemd_user_post secure-profile-notifier.service

%preun notifier
%systemd_user_preun secure-profile-notifier.service

%files -f signed-artifacts.files
%license LICENSE
%doc README.md CHANGES.md
%{_bindir}/secureprofilectl
%{_libexecdir}/secure-profiled
%dir %{_prefix}/lib/secure-profiled
%dir %{_prefix}/lib/secure-profiled/profiles
%{_prefix}/lib/secure-profiled/profiles/*.toml
%{_unitdir}/secure-profiled.service
%{_unitdir}/secure-profile-audit.service
%{_unitdir}/secure-profile-audit.timer
%{_tmpfilesdir}/secure-profiled.conf
%{_datadir}/dbus-1/system.d/io.github.namar66.SecureProfile1.conf
%{_datadir}/dbus-1/system-services/io.github.namar66.SecureProfile1.service
%{_datadir}/polkit-1/actions/io.github.namar66.SecureProfile1.policy
%{_datadir}/polkit-1/rules.d/50-secure-profiled.rules
%{_datadir}/bash-completion/completions/secureprofilectl.bash
%{_datadir}/zsh/site-functions/_secureprofilectl
%{_datadir}/fish/vendor_completions.d/secureprofilectl.fish
%{_mandir}/man1/secureprofilectl.1*
%{_mandir}/man8/secure-profiled.8*
%dir %{_sysconfdir}/secure-profiled
%dir %{_sysconfdir}/secure-profiled/profiles
%dir %{_sysconfdir}/secure-profiled/profiles/overrides.d
%dir %{_sysconfdir}/secure-profiled/trusted-keys.d
%dir %{_sysconfdir}/secure-profiled/signatures
%dir %{_datadir}/secure-profiled
%dir %{_datadir}/secure-profiled/trusted-keys.d
%dir %attr(0700,root,root) %{_sharedstatedir}/secure-profiled

%files cockpit
%license LICENSE
%dir %{_datadir}/cockpit
%dir %{_datadir}/cockpit/secure-profiled
%{_datadir}/cockpit/secure-profiled/*

%files notifier
%license LICENSE
%{_bindir}/secure-profile-notifier
%{_userunitdir}/secure-profile-notifier.service
%{_datadir}/applications/io.github.namar66.SecureProfile1.desktop

%files kde
%license LICENSE
%{_bindir}/secure-profiled-kde
%dir %{_datadir}/secure-profiled/kde
%{_datadir}/secure-profiled/kde/helpers.py
%{_datadir}/secure-profiled/kde/builder_tab.py
%{_datadir}/applications/io.github.namar66.SecureProfile1.kde.desktop

%changelog
* Tue Dec 22 2026 Martin (namar66) - 1.5.0-1
- Stable release 1.5.0 consolidating alpha.1-alpha.7 and rc.1-rc.4.
- Apply rustfmt adjustments in src/sys_ops.rs and tests/regressions.rs.
- Verified: cargo fmt --check, cargo clippy -D warnings, cargo test
  --locked (115/115), Podman systemd E2E (6/6), e2e-resolved-rollback,
  and live Fedora 45 VM matrix (11/11 profiles, 0 drift).

* Tue Dec 22 2026 Martin (namar66) - 1.5.0-0.4.rc4
- Apply rc.3 audit fixes (secure-profiled-v150-rc3-fixes.patch):
  - SSH anti-lockout (src/sys_ops.rs): distinguish Absent vs Unreadable
    /proc/net/tcp* tables (handling ipv6.disable=1 cleanly), restrict
    unknown-owner session matching to inbound connections on unknown
    non-loopback listeners, and add tcp_table_tests.
  - Polkit (src/dbus_service.rs): restore allow_user_interaction=false on
    polling methods (list_profiles, get_capabilities, get_status).
- Fix dangling symlink bypass in resolve_dry_run_path() (src/lib.rs) by
  checking symlink_metadata() on missing path components before walking
  to parent directories, with regression tests in tests/regressions.rs.

* Mon Dec 21 2026 Martin (namar66) - 1.5.0-0.3.rc3
- Apply rc.2 audit patch (patch-mistral-1.5.0-rc2.2.txt):
  - Confine all dry-run output paths (keygen, sign, import-oscap,
    suggest-profile, wizard, export-facts, support-bundle, D-Bus) to
    /tmp, /var/tmp, and /dev/shm via validate_dry_run_output_path() and
    expand dry-run denylist roots.
  - Refuse online --auto-confirm when pending_reboot or
    pending_reboot_reasons are set (and fail closed on status check error).
  - Normalize all SysctlRule variants in validate_sysctl_rule(), block
    range rules on curated enum keys, and align sysctl_catalog.rs choices.
  - Enable allow_user_interaction=true on D-Bus read/audit Polkit checks.
  - Make SSH anti-lockout fail-safe when /proc/net/tcp* cannot be read or
    socket owners are unknown, and expand protected system units.
  - Mask boot_id and pending_reboot_boot_id in support-bundle --redact.
  - Distinguish NotFound from read errors in offline wizard save.
  - Pin GitHub Actions to commit SHAs, pin cargo-audit 0.23.0, and add
    --locked to CI clippy/test steps.

* Mon Dec 21 2026 Martin (namar66) - 1.5.0-0.2.rc2
- Apply rc.1 audit fixes:
  - SSH anti-lockout (src/sys_ops.rs): distinguish SSH server executables
    (sshd, sshd-session, sshd-auth, dropbear, dropbear_multi) from the ssh
    client via trusted /proc/<pid>/exe and ssh_server_listen_ports().
  - Transaction recovery (src/transaction.rs): preserve snapshots when
    save_state() fails on watchdog arm failure and propagate save_state()
    errors on RECOVERY_REQUIRED.
  - D-Bus SaveCustomProfile (src/dbus_service.rs): distinguish NotFound
    from I/O read errors before overwriting existing custom profiles.
  - Sysctl catalog & validation: add per-choice `irreversible` metadata
    and enforce allowed choice sets in validate_sysctl_rule().
  - CLI --auto-confirm: refuse automatic confirmation when one-way or
    reboot-pending changes are applied (offline path).
  - KDE & Cockpit builders: invalidate stale TOML previews on input edits
    and remove silent fallback on invalid numeric sysctl values in Cockpit.
  - Update SECURITY.md to 1.5.x and clarify default `warn` signature policy.

* Mon Dec 21 2026 Martin (namar66) - 1.5.0-0.1.rc1
- Promote 1.5.0-alpha.1 through alpha.7 to 1.5.0-rc.1.
- Add curated 42-key sysctl catalog (src/sysctl_catalog.rs), D-Bus
  GetSysctlCatalog(), CLI `sysctl-catalog`, and interactive catalog
  selection in `secureprofilectl wizard`.
- Add Profile Builder tab in KDE GUI with dynamic firewalld zone lookup
  and human-readable Repair Scan summary with raw JSON toggle.
- Integrate sysctl catalog and dynamic firewalld zones into Cockpit,
  and fix initial Limited Access D-Bus proxy race condition.
- Update README.md to use `cargo test --locked` and note scripted CLI
  wizard usage in man/secureprofilectl.1.

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-1
- Release 1.4.1 consolidating rc.1-rc.9 (zbus 6.7.0, transaction/firewalld
  hardening, trust-anchor checks, semantic sysctl.d audit, dry-run path
  guards, D-Bus Properties/signal privacy, network sysctl validation,
  non-standard SSH anti-lockout, bundled Ed25519 key keys/namar66-2026.pub,
  all 9 detached profiles/*.toml.sig signatures, and default
  signature_policy=warn).

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.9.rc9
- Bundle upstream Ed25519 public key keys/namar66-2026.pub
  (key_id: 469c20fa8c8de592) and document its SHA-256 fingerprint in SECURITY.md.
- Switch default signature_policy from 'off' to 'warn' in src/lib.rs,
  meson_options.txt, kde/secure-profiled-kde, README.md, and manpages.

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.8.rc8
- Prepare Meson, RPM spec, and CI for repository-bundled vendor public
  keys (keys/*.pub) and detached profile signatures (profiles/*.toml.sig).
- Ignore *.key files in .gitignore to prevent accidental private key commits.
- Keep default signature_policy as 'off' until keys are added (planned 'warn').

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.7.rc7
- Close dry-run path bypasses across CLI, D-Bus, startup, facts export,
  repair, and transactions via validate_dry_run_paths() / validate_dry_run_roots().
- Restrict org.freedesktop.DBus.Properties to root and strip profile names,
  transaction IDs, and drift JSON from broadcast D-Bus signals.
- Reject insecure network sysctl values (ip_forward=1, forwarding=1,
  accept_redirects=1, secure_redirects=1, accept_source_route=1,
  send_redirects=1, rp_filter=0) in validation.rs.
- Extend SSH anti-lockout detection to non-standard ports via process/exe
  matching in sys_ops.rs and firewalld.rs.
- Keep default signature_policy as 'off' (enforce transition deferred).

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.6.rc6
- Fix rustfmt wrapping in redact_json_value() (src/bin/secureprofilectl.rs).
- Validate all profile sysctl keys in SysctlBackend::managed_file_problems()
  even if not exposed by the running kernel (src/backends/sysctl.rs).
- Extend --session-bus dry-run guard to run_root/state_dir
  (src/dbus_service.rs) and skip startup rollback under --session-bus
  (src/main.rs).
- Continue daemon-reload and unit restart if remove_file() fails in
  cleanup_probe_dropin() (src/advisor.rs).

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.5.rc5
- Enforce root/self ownership and 4 KiB cap in load_trusted_keys(), and
  add 4 KiB bounded read in load_signing_key() (src/signing.rs).
- Switch SysctlBackend::audit() managed drop-in check from byte-equality
  to semantic key/value compliance check (src/backends/sysctl.rs).
- Remove unused CAP_AUDIT_WRITE from systemd/secure-profiled.service.
- Propagate save_state() errors and preserve snapshots in
  revert_after_concurrent_rollback_unlocked(), and fail closed in
  resolve_ctl_binary() (src/transaction.rs).
- Mask sensitive JSON keys in redact_json_value() (src/bin/secureprofilectl.rs).
- Attempt restart even if daemon-reload fails in cleanup_probe_dropin()
  (src/advisor.rs).
- Guard apply/confirm/rollback against default /etc writes in
  --session-bus mode (src/dbus_service.rs).

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.4.rc4
- Remove redundant '?' on infallible zbus 6 Builder::serve_at() in src/main.rs.
- Fix concurrent confirm race in src/transaction.rs, reorder firewalld
  stale-service cleanup after default_zone switch, add permanent-service
  and sysctl.d drop-in checks to diff()/audit(), and fix rollback zone.
- Harden atomic_write_synced_with_mode chgrp error handling, oscap XML 1.0
  char/nested-TestResult checks, signing key/sig bounds & restorecon,
  repair sysctl pending drop-in cleanup, units dirty tracking, audit_log
  rotation warnings, and facts/wizard error reporting.
- Fix raw 0x0C escapes in man/secureprofilectl.1, Polkit hint in KDE GUI,
  README RPM version examples, scripts, meson --locked, and rustfmt.

* Sun Dec 20 2026 Martin (namar66) - 1.4.1-0.3.rc3
- Remove redundant '?' on infallible zbus 6 connection::Builder::session()
  and system() calls in src/main.rs (E0277).
- Remove redundant '.unwrap()' on infallible zbus 6 Message::method_call()
  calls in audit_oscap_repair_edge_cases and fake_host_scenarios tests (E0599).

* Sat Dec 19 2026 Martin (namar66) - 1.4.1-0.2.rc2
- Remove redundant '?' on infallible zbus 6 ProxyBuilder::path() calls
  in src/sys_ops.rs (E0277).
- Apply rustfmt wrapping on DbusMenuItem in src/bin/secure_profile_notifier.rs.
- Commit updated Cargo.lock (zbus 6.7.0, 141 packages; resolves
  RUSTSEC-2026-0370/0371/0372 unmaintained warnings and drops 13 crates).

* Sat Dec 19 2026 Martin (namar66) - 1.4.1-0.1.rc1
- Migrate zbus dependency from 5.0 to 6.0 with explicit features
  ["tokio", "proxy", "service"].
- Replace deprecated zbus::zvariant::{Value, OwnedObjectPath} aliases
  with zbus::{Variant, OwnedObjectPath} in polkit, sys_ops, transaction,
  and secure_profile_notifier.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-1
- Release 1.4.0 consolidating alpha.1-alpha.7 and rc.1-rc.7 (no code
  changes since 1.4.0-rc.7; Cargo.lock updated with quick-xml 0.41.0).
- Restored full systemd unit hardening (UMask=0022 + explicit 0644/0755
  resolved.conf.d drop-ins), 10s D-Bus read caches, fine-grained Polkit
  .audit/.wizard actions, 5-backup audit.jsonl retention with escaped
  journald mirroring, recursive JSON support-bundle --redact, expanded
  sysctl denylist, deterministic SELinux tests, and quick-xml 0.41.0
  (resolving RUSTSEC-2026-0194 and RUSTSEC-2026-0195).

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.14.rc7
- Fix quick-xml 0.41 E0061 on attr.normalized_value() by decoding
  attribute bytes with single-pass unescape_xml_attr_value() reusing
  resolve_xml_entity_ref() (with XML 1.0 whitespace normalization).
- Apply rustfmt fix in resolve_xml_entity_ref() in src/oscap.rs.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.13.rc6
- Upgrade quick-xml dependency from 0.37 to 0.41 to resolve
  RUSTSEC-2026-0194 and RUSTSEC-2026-0195 in cargo-deny/cargo-audit.
- Update src/oscap.rs for quick-xml 0.41 API (normalized_value() and
  explicit Event::GeneralRef entity decoding).

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.12.rc5
- Fix UMask regression preventing unprivileged systemd-resolve from
  reading managed resolved.conf.d drop-ins (switch secure-profiled.service
  to UMask=0022 and write resolved drop-ins with explicit 0644 / 0755
  directory permissions in src/backends/resolved.rs).
- Apply 3 rustfmt adjustments in src/bin/secureprofilectl.rs.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.11.rc4
- Restore full systemd sandboxing in secure-profiled.service (After=,
  StateDirectory/RuntimeDirectory, PrivateDevices, ProtectKernelLogs,
  ProtectHostname, RestrictNamespaces, MemoryDenyWriteExecute,
  SystemCallFilter=@system-service, AF_UNIX/AF_INET/AF_INET6, drop
  /proc from ReadWritePaths) and add /run/secure-profiled to tmpfiles.
- Replace string-based JSON redaction in support-bundle --redact with
  recursive serde_json::Value redaction; resolve system binaries from
  /usr/bin and /bin without PATH; check symlinked ancestor directories;
  document best-effort review note.
- Use Debug (?) formatting in audit_log.rs journald mirror to prevent
  log injection.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.10.rc3
- Fix escaped string quotes in redact_json_user_field() and its unit
  test in src/bin/secureprofilectl.rs.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.9.rc2
- RC.1 code audit fixes (security, concurrency, parser, and redaction):
  - Extend validate_critical_units_guard() to cover optional_targets.
  - Serialize live SuggestWizardProfile(probe_units=true) and
    ApplyProfile() profile loading under mutation_lock; release
    last_drift_fingerprint lock before I/O and invalidate read caches
    on drift, keygen, sign, and failed confirm/rollback.
  - Harden quick-xml parser in src/oscap.rs against nested <result>
    elements, eliminate double-parsing, and bound file reads against
    FIFOs/special files.
  - Improve support-bundle --redact for IPv6 %zone suffixes, FQDN +
    short hostnames, JSON key preservation, and LDAP/SSSD JSON users.
  - Route probe_selinux() in src/capabilities.rs through
    SystemOps::selinux_enforce() and fix quoting/newlines in
    scripts/e2e-resolved-rollback.sh.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.8.rc1
- Promote to 1.4.0-rc.1 consolidating all alpha.1-alpha.7 changes.
- Fix clippy::collapsible_match in src/oscap.rs (quick-xml parser).
- Include updated Cargo.lock with quick-xml 0.37.5 synced to 1.4.0-rc.1.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.7.alpha7
- Replace manual XML parser in src/oscap.rs with `quick-xml = "0.37"`.
- Remove unused `std::fs` and `std::path::Path` imports in src/posture.rs.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.6.alpha6
- Abstract SELinux enforce reads behind SystemOps::selinux_enforce() and
  stub it to "1" on FakeHost so tests are deterministic regardless of
  the host's setenforce state.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.5.alpha5
- Expand sysctl denylist in src/validation.rs (core_pattern, core_pipe_limit,
  modprobe, hotplug, poweroff_cmd, random.{boot_id,uuid,entropy_avail}, and
  *.secret).
- Finalize systemd/secure-profiled.service with CAP_SYS_PTRACE,
  CAP_SYS_RESOURCE, and /proc in ReadWritePaths (verified on Fedora 45 VM).

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.4.alpha4
- Add systemd/secure-profiled.service with conservative
  CapabilityBoundingSet (CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_DAC_OVERRIDE,
  CAP_CHOWN, CAP_FOWNER, CAP_SETGID, CAP_AUDIT_WRITE) and sandboxing.
- Fix string values ("yes"/"no") for [network.resolved] options in
  scripts/e2e-resolved-rollback.sh.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.3.alpha3
- Add `scripts/e2e-resolved-rollback.sh` live VM E2E test for extended
  [network.resolved] options (dns_stub_listener="no" + verify_dns_host
  automatic rollback verification).
- Apply alpha.2 rustfmt and clippy fixes in src/bin/secureprofilectl.rs.

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.2.alpha2
- Add `support-bundle --redact` to mask usernames, /home paths,
  hostname, non-loopback IPv4/IPv6 addresses, via_sudo_uid, and
  sensitive journal/warning lines (zero new dependencies).
- Fix escaped quotes in `tests/regressions.rs`
  (`audit_logger_reads_multi_rotated_backups_oldest_first`).

* Sat Dec 19 2026 Martin (namar66) - 1.4.0-0.1.alpha1
- P1 hardening & maintainability updates:
  - Add 10s TTL cache for D-Bus GetCapabilities() and GetPosture() with
    invalidation on apply/confirm/rollback/save_custom_profile/drift_cleared.
  - Split fine-grained Polkit actions (.audit and .wizard) from .read/.sign.
  - Retain 5 rotated audit.jsonl backups (audit.jsonl.1..5) and emit
    structured tracing::info! events (target: secure_profiled::audit).
  - Sync Cargo.lock to 1.4.0-alpha.1 and document multi-user Polkit rules.

* Sat Dec 19 2026 Martin (namar66) - 1.3.2-1
- Release 1.3.2 (P0 supply-chain & hygiene hardening: committed Cargo.lock,
  GitHub Actions CI, deny.toml, .cargo/audit.toml, SECURITY.md, HTTPS
  Cockpit links, trusted-keys.d symlink/mode validation, and absolute
  chgrp lookup).

* Sat Dec 19 2026 Martin (namar66) - 1.3.2-0.3.rc3
- Document and ignore RUSTSEC-2026-0620 (nightly + AVX-512 only) in
  deny.toml and .cargo/audit.toml while ed25519-dalek 2.2.0 pins
  curve25519-dalek ^4.
- Remove 4 unused license allowances from deny.toml.
- Enforce supply-chain checks in .github/workflows/ci.yml (drop
  continue-on-error) and note the stable Rust build requirement in
  SECURITY.md.
- Sync Cargo.lock package version to 1.3.2-rc.3.

* Sat Dec 19 2026 Martin (namar66) - 1.3.2-0.2.rc2
- Fix clippy::cloned_ref_to_slice_refs in tests/regressions.rs.
- Commit generated Cargo.lock (format v4, synced to 1.3.2-rc.2).
- Update RPM tarball version examples in README.md to 1.3.2.

* Sat Dec 19 2026 Martin (namar66) - 1.3.2-0.1.rc1
- P0 supply-chain & hygiene hardening:
  - Stop excluding Cargo.lock in scripts/bundle.py and scripts/build-rpm.sh.
  - Add .github/workflows/ci.yml, deny.toml, and SECURITY.md.
  - Switch Cockpit launcher links from http:// to https://.
  - Reject symlinks and group/world-writable dirs/files in load_trusted_keys().
  - Remove bare PATH fallback for chgrp in atomic_write_synced_with_mode().

* Sat Dec 19 2026 Martin (namar66) - 1.3.1-1
- Release 1.3.1 (expanded sysctl hardening baseline & allowlist, secret
  sysctl denylist, vm.memfd_noexec monotonic guard, opt-in extended
  systemd-resolved options with DNS list resets & shadowing audit, and
  RC.1-RC.3 audit/correctness fixes).

* Sat Dec 19 2026 Martin (namar66) - 1.3.1-0.3.rc3
- Share SYSCTL_KERNEL_MISSING across sysctl audit, repair, and apply
  --auto-confirm so absent kernel knobs do not block healthy hosts while
  real Unsupported checks remain non-compliant.
- Restrict ResolvedBackend::parse_resolved_file() to [Resolve] sections.
- Propagate parent directory open/fsync errors in atomic_write_synced_with_mode().
- Reject unspecified, multicast, broadcast, and mapped-invalid DNS literals.
- Apply cargo-fmt fixes from 1.3.1-rc.2 and add regression tests.
- Document net.mptcp.enabled=0 compatibility default in base.toml.

* Fri Dec 18 2026 Martin (namar66) - 1.3.1-0.2.rc2
- Apply cargo fmt fix in src/oscap.rs and fix tcp_rfc1337 posture wording.
- Add opt-in [network.resolved] options: resolve_unicast_single_label,
  cache, cache_from_localhost, read_etc_hosts, dns_stub_listener, dns, and
  fallback_dns with strict validation, DNS list resets, and drop-in
  shadowing audit.

* Fri Dec 18 2026 Martin (namar66) - 1.3.1-0.1.rc1
- Add IPv4 secure_redirects=0, tcp_rfc1337=1, and net.mptcp.enabled=0 to
  base profile and posture baseline.
- Expand sysctl allowlist with 24 additional Linux 7.3 hardening knobs.
- Block secret sysctl keys (tcp_fastopen_key, *.stable_secret).
- Add conservative monotonic guard for vm.memfd_noexec and extend oscap
  slug mappings, live-system-diff regex, and regression tests.

* Fri Dec 18 2026 Martin (namar66) - 1.3.0-1
- Release 1.3.0 (state diagnostics & safe recovery, KDE Plasma integration &
  StatusNotifierItem tray, OpenSCAP ARF/XCCDF import, hardened default 0640
  facts.json, optional_targets vs strict targets, and RC.1-RC.7 audit fixes).

* Fri Dec 18 2026 Martin (namar66) - 1.3.0-0.13.rc7
- Apply cargo fmt fixes from 1.3.0-rc.6.
- Populate laptop-mobile sysctls in FakeHost repair test so dirty-marker
  cleanup verifies against zero Unsupported controls.
- Run systemctl reset-failed only when ActiveState=failed to avoid journal
  'Unit ... not loaded' warnings.
- Prefer D-Bus Audit() in support-bundle before local fallback.

* Fri Dec 18 2026 Martin (namar66) - 1.3.0-0.12.rc6
- Switch default facts_mode to 0640 (with spawn_blocking & /usr/bin/chgrp).
- Add optional_targets vs strict targets for systemd unit hardening.
- Apply all confirmed RC.5 audit fixes (watchdog fail-closed & reload,
  dirty marker Unsupported guard, strict FirewallManifest validation,
  required=true backends, firewalld re-add ownership, drift audit race,
  trusted UDP exe & ctl binary checks, support-bundle GetHistory fallback,
  quiet reset-failed for unloaded units).

* Fri Dec 18 2026 Martin (namar66) - 1.3.0-0.11.rc5
- Apply `cargo fmt` formatting fixes reported on 1.3.0-rc.4 (no functional changes).

* Fri Dec 18 2026 Martin (namar66) - 1.3.0-0.10.rc4
- Fix clippy::collapsible_match in src/validation.rs, hdr move in
  tests/audit_oscap_repair_edge_cases.rs, and targets line assertion in
  tests/transaction_flow.rs.

* Thu Dec 17 2026 Martin (namar66) - 1.3.0-0.9.rc3
- Apply comprehensive RC.2 multi-pass audit fixes across repair, facts,
  signing, dbus_service, transaction, backends, sys_ops, oscap, advisor,
  validation, CLI, notifier, and regression test suite.

* Thu Dec 17 2026 Martin (namar66) - 1.3.0-0.8.rc2
- Apply RC.1 audit stabilization fixes across repair, audit_log, oscap,
  secure-profile-audit.service, and KDE GUI TOML escaping.

* Thu Dec 17 2026 Martin (namar66) - 1.3.0-0.7.rc1
- Promote to 1.3.0-rc.1.
- KDE GUI audit fixes: unique derived profile names, include actual value on
  Mark as Expected, escape inherits in description, signature_policy checkbox,
  busctl -- separator and timeouts, separate Diff Preview / Repair Scan tabs,
  and live watchdog countdown.

* Thu Dec 17 2026 Martin (namar66) - 1.3.0-0.6.beta3
- Fix dark-theme readability of pending transaction banner in KDE GUI.
- Add Rationale/Risk column, tooltips, Admin Mode toggle, and right-click
  context menu to edit/mark posture controls via derived custom profiles.

* Wed Dec 16 2026 Martin (namar66) - 1.3.0-0.5.beta2
- Fix UTF-8 duration parsing panic, fail-closed watchdog checks in repair,
  conservative firewalld manifest reconstruction, OpenSCAP XML/sysctl edge
  cases, audit timer facts export on drift, notifier child reaping, and
  Cockpit watchdog countdown.

* Wed Dec 16 2026 Martin (namar66) - 1.3.0-0.4.beta1
- Promote to 1.3.0-beta.1.
- Consolidate `secureprofilectl repair` and D-Bus `RepairScan`, KDE Plasma
  frontend (`secure-profiled-kde`) with StatusNotifierItem system tray applet,
  and OpenSCAP ARF/XCCDF XML import (`secureprofilectl import-oscap`).

* Wed Dec 16 2026 Martin (namar66) - 1.3.0-0.3.alpha3
- Add `secureprofilectl import-oscap` (`src/oscap.rs`) to convert OpenSCAP
  ARF / XCCDF XML scan reports into validated security profile TOML files.

* Tue Dec 15 2026 Martin (namar66) - 1.3.0-0.2.alpha2
- Add native StatusNotifierItem (SNI) system tray icon and menu to
  `secure-profile-notifier` plus `secure-profiled-kde` KDE Plasma subpackage.
- Add read-only `RepairScan` D-Bus method, distinguish PermissionDenied in
  `repair`, and print copy-pasteable `sudo secureprofilectl --offline repair`
  commands in Suggested actions.

* Tue Dec 15 2026 Martin (namar66) - 1.3.0-0.1.alpha1
- Start 1.3.0 development cycle.
- Add `secureprofilectl repair` diagnostic scanner and explicit safe
  recovery actions (`--fix-safe`, `--rebuild-state`,
  `--rebuild-firewalld-manifest`, `--exit-recovery`, `--json`).

* Tue Dec 15 2026 Martin (namar66) - 1.2.1-1
- Release 1.2.1 (D-Bus/Polkit hardening, FleetDM/osquery facts configuration,
  compile-time signature_policy, systemd unit hardening).

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-1
- Release 1.2.0 (FleetDM facts export, idempotent --auto-confirm, boot &
  firmware posture checks, custom profile wizard, new curated profiles).

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-1
- Release 1.1.0 (service sandbox advisor, structured audit journal, support
  bundles, location-bound vendor signatures, modular subpackages).

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-1
- Initial 1.0.0 release.
