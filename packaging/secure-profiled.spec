%if 0%{?rhel}
%global debug_package %{nil}
%endif

Name:           secure-profiled
Version:        1.2.1
Release:        1%{?dist}
Summary:        Transactional security profile orchestrator for systemd-based Linux systems

License:        GPL-3.0-or-later
URL:            https://github.com/namar66/secure-profiled
Source0:        %{name}-v%{version}.tar.xz
# Generate offline crate bundle with:
#   cargo generate-lockfile && cargo vendor && tar -cJf secure-profiled-%{version}-vendor.tar.xz vendor Cargo.lock
Source1:        %{name}-%{version}-vendor.tar.xz

BuildRequires:  cargo
BuildRequires:  rust >= 1.82
BuildRequires:  meson >= 0.63.0
BuildRequires:  systemd-rpm-macros

Requires:       systemd
Requires:       polkit
Requires:       policycoreutils
Recommends:     firewalld

%description
Declarative security profile orchestrator for systemd-based Linux systems
supporting transactional two-phase apply (runtime -> confirm / dead-man-switch
rollback), offline CLI management, security posture inspection, and D-Bus
integration with Polkit.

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
Summary:        Desktop session notification agent for %{name}
Requires:       %{name} = %{version}-%{release}
Requires:       systemd
Recommends:     libnotify
Recommends:     xdg-utils

%description notifier
Lightweight D-Bus user session daemon and desktop launcher that alerts logged-in
desktop users to unconfirmed profile transactions and runtime configuration
drift.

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
%meson -Doffline=true
%meson_build

%install
%meson_install
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/profiles/overrides.d
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/trusted-keys.d
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/signatures
install -d -m 0755 %{buildroot}%{_datadir}/secure-profiled/trusted-keys.d
install -d -m 0700 %{buildroot}%{_sharedstatedir}/secure-profiled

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

%files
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

%changelog
* Tue Dec 15 2026 Martin (namar66) - 1.2.1-1
- Release 1.2.1.
- Consolidate D-Bus/Polkit security hardening, FleetDM/osquery host facts
  export configuration (facts_export, facts_mode, facts_group), compile-time
  signature_policy support, and systemd service sandboxing improvements.

* Tue Dec 15 2026 Martin (namar66) - 1.2.1-0.9.rc9
- Promote to 1.2.1-rc.9.
- Add Meson build options and CLI flags for default signature_policy,
  facts_export toggle, facts_mode permissions, and facts_group ownership.
- Package /usr/share/secure-profiled/trusted-keys.d directory in RPM.

* Tue Dec 15 2026 Martin (namar66) - 1.2.1-0.8.rc8
- Promote to 1.2.1-rc.8.
- Block vendor profile shadowing, parent inheritance overwrites, and
  persistent /etc writes in --session-bus dry-run mode.
- Harden systemd service units, rate-limit TriggerDriftCheck, and surface
  audit_error / nullable state flags in HostSecurityFacts.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.7.rc7
- Promote to 1.2.1-rc.7.
- Fall back to AuditActor::current_process("session-bus") in
  SecureProfileService::caller_actor() when session_bus=true has no attached
  D-Bus connection.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.6.rc6
- Promote to 1.2.1-rc.6.
- Fix state_dir creation and offline --auto-confirm assertion in
  tests/fake_host_scenarios.rs and format source.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.5.rc5
- Enforce POLKIT_ACTION_READ on GetCapabilities, hold write lock and fail
  closed on state errors in SaveCustomProfile, and prefer local .toml.sig
  signatures over stale signatures_dir entries.
- Add state_status to HostSecurityFacts, handle inactive systemd-resolved
  and oneshot probes, and add D-Bus RPC and CLI --auto-confirm regression tests.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.4.rc4
- Promote to 1.2.1-rc.4.
- Format tests/fake_host_scenarios.rs and add permission hint to
  secureprofilectl export-facts.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.3.rc3
- Populate all laptop-mobile sysctl keys on FakeHost in
  exports_fleetdm_facts_json_and_supports_idempotent_auto_confirm and verify
  idempotent drift remediation.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.2.rc2
- Use injected SystemOps via collect_host_facts_with_paths() in HostSecurityFacts
  so FakeHost tests do not read real host EFI variables.

* Mon Dec 14 2026 Martin (namar66) - 1.2.1-0.1.rc1
- Reject test_cmd over D-Bus and require .apply Polkit authorization for
  live probe_units in SuggestWizardProfile.
- Validate candidate profiles prior to disk write in SaveCustomProfile,
  refresh facts.json on drift_cleared, and surface state_error/unsupported
  controls accurately in HostSecurityFacts.
- Detect compound CPU mitigation strings, TPM 1.2 vs 2.0, and iommu=pt.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-1
- Release 1.2.0.
- Add FleetDM/osquery JSON host facts export (`/run/secure-profiled/facts.json`,
  `secureprofilectl export-facts`) and idempotent `apply --auto-confirm`.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.11.beta1
- Promote to 1.2.0-beta.1 and format `tests/regressions.rs`.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.10.alpha10
- Add curated `laptop-mobile`, `developer-workstation`, and
  `container-host` security profiles.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.9.alpha9
- Improve `secureprofilectl wizard` UX for inactive candidate services,
  short unit names, and unprivileged `--offline` permission errors.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.8.alpha8
- Place `run_wizard` helpers before `#[cfg(test)]` module in
  `secureprofilectl.rs` (`clippy::items_after_test_module`).

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.7.alpha7
- Derive `Default` on `AdvisorRole` and add `Commands::Wizard` match arms in
  `secureprofilectl`.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.6.alpha6
- Derive `Default` on `AdvisorStrictness` and format Rust sources.

* Mon Dec 14 2026 Martin (namar66) - 1.2.0-0.5.alpha5
- Add interactive and non-interactive `secureprofilectl wizard` command,
  D-Bus `SuggestWizardProfile`/`SaveCustomProfile` methods, and Cockpit
  Custom Profile Wizard UI.

* Sun Dec 13 2026 Martin (namar66) - 1.2.0-0.4.alpha4
- Set `secure_boot: Some(true)` in `FakeHost::fedora_workstation()` default
  fixture and align cmdline warning assertion in `tests/fake_host_scenarios.rs`.

* Sun Dec 13 2026 Martin (namar66) - 1.2.0-0.3.alpha3
- Call `setup_host_env()` in `tests/fake_host_scenarios.rs` boot/firmware test.

* Sun Dec 13 2026 Martin (namar66) - 1.2.0-0.2.alpha2
- Populate `check_secure_boot` in `suggest_profile()`, fix `sys_ops` unit test
  imports, and format Rust sources (`cargo fmt --check`).

* Sun Dec 13 2026 Martin (namar66) - 1.2.0-0.1.alpha1
- Add read-only UEFI Secure Boot, TPM 2.0, kernel lockdown, IOMMU, CPU
  mitigation, and /proc/cmdline security inspection in `doctor`, `posture`,
  and `audit` (`check_secure_boot`).

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-1
- Release 1.1.0.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.39.rc24
- Handle Cockpit Limited Access mode gracefully by waiting on D-Bus proxy
  introspection (`manager.wait()`) and reacting to `cockpit.permission` changes.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.38.rc23
- Hash only dependency sections of `Cargo.toml` (with a `.sha256` sidecar) in
  `scripts/build-rpm.sh` so `--reuse-vendor` reuses the vendor tarball across RC
  version bumps.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.37.rc22
- Reset `firewalld-owned.json` before the disconnected-session rollback assertion
  in `firewalld_rollback_preserves_active_ssh_and_cockpit_in_same_default_zone`.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.36.rc21
- Format Rust sources (`cargo fmt --check`).

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.35.rc20
- Import `std::os::unix::fs::PermissionsExt` in `support_bundle_tests`.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.34.rc19
- Request D-Bus well-known name via `Connection::request_name()` only after
  `conn_cell.set()` completes (N-9 / DBUS-01).
- Preserve active SSH/Cockpit management channels during same-zone
  `FirewalldBackend::rollback()` (FW-06).
- Stream `tar -cz` stdout directly into the `0600` temporary file descriptor
  in `pack_support_bundle_archive()` (SB-03).
- Embed and verify `vendor.sha256` when `--reuse-vendor` is passed to
  `scripts/build-rpm.sh` (N-11).

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.33.rc18
- Add `scripts/build-rpm.sh` helper supporting `-bb`, `-bs`, and `-ba`.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.32.rc17
- Propagate `OnceLock::set()` error in `src/main.rs` (`clippy::let_underscore_must_use`).

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.31.rc16
- Register D-Bus object via `serve_at()` before requesting bus name and move
  startup preflight probe to background task to fix first-call D-Bus activation
  hang on Fedora Kinoite.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.30.rc15
- Fix Clippy `cloned-ref-to-slice-refs` lint in `tests/signing_paths.rs` and
  target initial zone name in `firewalld_rollback_preserves_ssh_if_restoring_default_zone_fails`.

* Sun Dec 13 2026 Martin (namar66) - 1.1.0-0.29.rc14
- Disable empty debuginfo subpackage on RHEL/EL (`%global debug_package %{nil}`).
- Key detached vendor signatures in `/etc/secure-profiled/signatures/` by
  canonical parent directory hash (`located_sig_name`) and canonicalize
  `profiles_dir` for merged-usr compatibility (N-8).
- Preserve SSH/Cockpit runtime services during `FirewalldBackend::rollback()`
  if restoring the previous default zone fails (FW-05).
- Remove stale `/etc` resolved drop-ins immediately during `apply_runtime()`
  when switching to a profile without `[network.resolved]` (R-01).
- Write `support-bundle` archives via a symlink-safe temporary file and
  atomic rename (SB-02).

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.28.rc13
- Replace nested ternary operator in `meson.build` with an `if` block.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.27.rc12
- Pass `--locked` to Cargo in `meson.build` only when `Cargo.lock` is present
  so offline RPM builds succeed with `vendor/` alone or with `Cargo.lock`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.26.rc11
- Add `--signatures-dir` global option to `secureprofilectl` `Cli`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.25.rc10
- Add `--signatures-dir` CLI flag and populate `AppConfig::signatures_dir`
  across daemon, CLI, and integration tests.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.24.rc9
- Promote to 1.1.0-rc.9.
- Store detached signatures for vendor `/usr/lib` profiles in
  `/etc/secure-profiled/signatures/` so signing works under systemd
  `ProtectSystem=strict` and immutable OSTree/Kinoite `/usr`.
- Fix temporary string lifetime in `SystemdUnitsBackend::audit()` and
  align `FakeHost` unit test fixtures in `tests/fake_host_scenarios.rs`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.23.rc8
- Promote to 1.1.0-rc.8.
- Canonicalize profile paths in D-Bus `SignProfile` (`canonical_toml_within`).
- Use distinct `-confirm` transient timer name in `rearm_external_watchdog`.
- Reject whitespace in non-path unit array elements and normalize booleans
  in live systemd unit property audits.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.22.rc7
- Promote to 1.1.0-rc.7.
- Split RPM packaging into `secure-profiled`, `secure-profiled-cockpit`
  (noarch), and `secure-profiled-notifier` subpackages so headless servers
  do not pull desktop or Cockpit dependencies.
- Update retry assertion in `units_and_resolved_rollback_retry_is_idempotent_after_failed_reload`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.21.rc6
- Fix startup `RwLock` write lock in `src/main.rs` and add `fail_systemctl_subcommand`
  to `FakeHostState` in `tests/fake_host_scenarios.rs`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.20.rc5
- Promote to 1.1.0-rc.5.
- Add D-Bus system-service activation file and `Requires: policycoreutils`.
- Move `acquire_lock` to `spawn_blocking`, use `RwLock` for read queries, and
  restrict D-Bus signing/keygen paths to managed directories.
- Verify live systemd unit properties in `audit()`, quote whitespace in unit
  array values, and pass explicit `transaction_id` in Cockpit UI.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.19.rc4
- Fix Clippy lints (`suspicious_open_options`, `unnecessary_map_or`,
  `manual_is_multiple_of`), align `BuildRequires: rust >= 1.82`, and fix
  `listening_ports` test fixture in `tests/fake_host_scenarios.rs`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.18.rc3
- Promote to 1.1.0-rc.3.
- Use `tempfile` 0700 staging directories, `--force-local`, and 0600 permissions
  in `secureprofilectl support-bundle`.
- Synchronize `audit.jsonl` rotation with `audit.lock` and ensure Rust 1.75 MSRV.
- Enforce per-layer `meta.name` matching and `verify_strict()` for Ed25519 profiles.
- Add Polkit `.read` and `.manage-keys` actions plus `imply` on `.apply`.
- Remove `/usr/lib/secure-profiled/profiles` from `ReadWritePaths=` for OSTree/Kinoite.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.17.rc2
- Track dirty units/resolved state via persistent markers so untouched backends
  skip restarts on early apply failure while failed rollback reloads stay idempotent.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.16.rc1
- Promote to 1.1.0-rc.1.
- Enforce `RuntimeApplied` phase check in `confirm`, abort `apply` on concurrent
  `RECOVERY_REQUIRED`, and persist `RollbackFailed` on late revert errors.
- Restore default firewalld zone first during rollback, verify runtime services
  post-rollback, and fail closed on corrupted `firewalld-owned.json`.
- Use `systemctl try-restart` for systemd unit hardening, make units/resolved
  rollback idempotent, and remove stale resolved drop-ins on empty profiles.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.15.beta2
- Fix async block and `anyhow::Context` import in `run_support_bundle`.
- Use `u64::try_from` in `format_epoch_iso8601` (`clippy::cast_sign_loss`).

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.14.beta1
- Promote to 1.1.0-beta.1.
- Add structured append-only audit journal (`audit.jsonl` with 2 MiB rotation),
  D-Bus `GetHistory()`, and `secureprofilectl history [--since ...] [--json]`.
- Add `secureprofilectl support-bundle` generating a diagnostic `.tar.gz` archive.
- Split documentation into English `README.md` and `CHANGES.md`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.13.alpha13
- Fix `failed_firewalld_permanent_rollback_enters_recovery_required` test setup
  to simulate a mid-confirm failure after permanent firewalld mutations.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.12.alpha12
- Update remaining `Option<u8>` `profile_score` assertions in
  `tests/fake_host_scenarios.rs`.

* Sat Dec 12 2026 Martin (namar66) - 1.1.0-0.11.alpha11
- Make `FirewalldBackend` snapshot and rollback strictly fail-closed (propagate
  D-Bus errors into `RECOVERY_REQUIRED` and verify post-rollback firewalld state).
- Require live firewalld zone enforcement before marking external ports `EXPECTED`
  in `posture`, and return `Option<u8>` (`null` / `N/A`) when no controls apply.
- Parse real overall exposure score from `systemd-analyze security <unit>` with
  explicit `exposure_is_estimated` fallback.
- Record `last_transaction` outcome/reason in `state.json`, add `secureprofilectl
  recovery-status`, and use unique atomic temp files across all state/manifest/sig writes.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.10.alpha10
- Calibrate exposure score estimation in `analyze-unit` (`GOOD_EXPOSURE_THRESHOLD = 4.0`)
  so already-hardened vendor units like `chronyd.service` trigger `leave_untouched: true`.
- Skip `PrivateDevices` when `DevicePolicy=closed/strict` is already configured and skip
  `RestrictRealtime` on NTP time-sync daemons.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.9.alpha9
- Align mock `systemd-analyze security` fixture in
  `critical_recovery_units_and_vendor_strict_chronyd_are_guarded` with a
  low-exposure hardened vendor unit (`overall_exposure <= 3.0`).

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.8.alpha8
- Fix doc-comment placement above `is_protected_system_unit` in `src/validation.rs`
  to satisfy `clippy::empty_line_after_doc_comments` and `clippy::doc_lazy_continuation`.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.7.alpha7
- Remove `chronyd.service` / `@time-sync` from `cis-server-l1.toml` and
  `server-hardened.toml` so Fedora's already-hardened vendor `chronyd.service`
  is left completely unmodified.
- Estimate overall `systemd-analyze security` exposure score in `analyze-unit`
  and recommend leaving vendor units unmodified when exposure <= 3.0/10.0.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.6.alpha6
- Guard critical recovery and core system units (`emergency.service`, `rescue.service`,
  `dbus.service`, `polkit.service`, `systemd-journald.service`, `systemd-logind.service`)
  in `validate_profile` and `analyze_unit`.
- Skip `ProtectClock` on NTP time-sync daemons and skip `NoNewPrivileges` when a vendor
  unit already sets `ProtectSystem=strict` with an explicit `NoNewPrivileges=no` opt-out;
  add `NoNewPrivileges = false` override for `chronyd.service` in `cis-server-l1.toml`.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.5.alpha5
- Sample `NRestarts` immediately before each individual `--probe` isolation
  attempt rather than once at probe start, so a failed bulk probe does not taint
  subsequent single-directive health checks.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.4.alpha4
- Set `StartLimitIntervalSec=0` in transient probe drop-ins and reload daemon
  before `reset-failed` so sequential `--probe` isolation never trips systemd's
  `StartLimitBurst` after 5 rapid restarts.
- Deduplicate inherited sysctl, firewall, and resolved settings in `suggest-profile`
  when `--inherits` is specified.

* Thu Dec 10 2026 Martin (namar66) - 1.1.0-0.3.alpha3
- Track `owned_runtime_services` separately from `owned_permanent_services` in
  `FirewalldBackend` so preexisting permanent zone services are never removed on
  profile switches and permanent firewalld edits are reverted on rollback.
- Expose daemon `signature_policy` via `GetStatus()` and fail closed in
  `secureprofilectl apply` if CLI requests a stricter policy than the daemon.
- Propagate errors from `cleanup_probe_dropin` in `src/advisor.rs` and avoid
  auto-opening database/desktop services or forcing `DNSSEC=yes` in `suggest-profile`.

* Thu Dec 10 2026 Martin (namar66) - 1.1.0-0.2.alpha2
- Fix JSON deserialization of `systemd-analyze security --json=short` where
  `exposure` is serialized as a string (`"0.1"`) or `null`, and `set` may be `null`.
- Add `UMask = "0027"` and `RestrictNamespaces=~...` mapping in `src/advisor.rs`.

* Thu Dec 10 2026 Martin (namar66) - 1.1.0-0.1.alpha1
- Add `src/advisor.rs` and CLI commands `secureprofilectl analyze-unit` (parsing
  `systemd-analyze security --json=short` with live `--probe` sandboxing and
  automatic `ProtectSystem=strict` -> `full` fallback) and `suggest-profile`.

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-1
- Release 1.0.0.
- Avoid removing and re-adding already-active runtime firewalld services during
  `FirewalldBackend::persist_confirmed`, eliminating any brief SSH window and ensuring
  a failed confirm never leaves preexisting services disabled.
- Remove redundant `ReadWritePaths` override on `chronyd.service` in `cis-server-l1.toml`
  (where `ProtectSystem` is not enabled).

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-0.13.rc13
- Add `chronyd.service` override (`ReadWritePaths = ["/var/lib/chrony", "-/var/log/chrony",
  "-/run/chrony"]`) in `cis-server-l1.toml` (inherited by `cis-server-l2`) and
  `server-hardened.toml` so live runtime reloads can write `/run/chrony/chronyd.pid`.
- Raise `user.max_user_namespaces` cap from `0` to `{ max = 64 }` in `cis-server-l2.toml`
  and `server-hardened.toml` so systemd `PrivateUsers=yes` daemons (`irqbalance`, `upower`)
  do not fail on boot with `ENOSPC`.

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-0.12.rc12
- Grant `chronyd.service` required runtime capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`,
  `CAP_FOWNER`, `CAP_IPC_LOCK`, `CAP_SYS_RESOURCE`) and `-/var/log/chrony` write access
  under `ProtectSystem=strict` in `server-hardened.toml`.
- Add `-/var/log/nginx` and `-/var/lib/nginx` write paths plus `CAP_CHOWN`/`CAP_FOWNER`
  for `nginx.service` under `ProtectSystem=strict` in `server-hardened.toml`.
- Pass `--quiet` to `systemctl reset-failed` so unloaded units (e.g. `bluetooth.service`
  on headless VMs) do not emit harmless journal errors.

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.11.rc11
- Avoid restarting already-applied target units a second time during `persist_confirmed`
  (restoring expected behavior verified by `tests/units_restarts.rs`).

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.10.rc10
- Align `@ssh-server` expansion in `validate_sshd_lockout_guard` with
  `resolve_installed_units` (`sshd.service`, `ssh.service`) while still guarding
  explicit `sshd@.service` / `ssh@.service` targets.

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.9.rc9
- Add three-phase live VM verification and diff script (`scripts/live-system-diff.sh`)
  capturing `baseline` -> `after-apply` -> `after-reboot` deltas across sysctl,
  firewalld, systemd-resolved, DNS queries, failed units, and journal errors.

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.8.rc8
- Prevent SSH session lockout (`NoNewPrivileges` / `ProtectHome`) in `cis-server-l1`
  and `cis-server-l2`, and add `validate_sshd_lockout_guard` in `src/validation.rs`.
- Eliminate TOCTOU window in profile signature verification (`enforce_policy_on_loaded`)
  by verifying the exact byte buffer passed to the TOML parser.
- Harden `generate_keypair` with atomic `O_CREAT | O_EXCL` (`mode 0600`), refuse overwriting
  existing keys, and reject signing keys readable by group/others (`mode & 0o077 != 0`).
- Reload/restart systemd units in `persist_confirmed` when managed `/etc` drop-ins change.
- Track preexisting vs. owned firewalld services separately so distro-default zone services
  are never removed from permanent zone configs on subsequent profile switches.
- Canonicalize local file paths in `secureprofilectl sign` before sending over D-Bus.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.7.rc7
- Update `FakeHost::run_systemctl` in `tests/fake_host_scenarios.rs` to handle
  `systemctl reload systemd-resolved.service` introduced in rc.6.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.6.rc6
- Prefer `systemctl reload systemd-resolved.service` (SIGHUP) over service restart in
  `ResolvedBackend` so per-link DNS servers from NetworkManager/DHCP are never dropped.
- Skip redundant unit restarts in `SystemdUnitsBackend::apply_runtime` when drop-in content
  is unchanged, avoiding systemd `StartLimitBurst` during rapid profile switching.
- Allow `{ one_of = [0, 1] }` for `kernel.kexec_load_disabled` in `desktop-gaming` so
  post-server-switch audits do not report drift on a one-way kernel lock before reboot.
- Remove unsupported `~@mount`/`~@module`/`~@reboot` seccomp group negations from
  `server-hardened.toml`.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.5.rc5
- Fix firewalld `INVALID_ZONE` / `RuntimeError: dictionary changed size during iteration`
  on Fedora 45 (Python 3.15) by passing `timeout=0` to `firewalld.zone.addService` during
  runtime apply (rollback remains enforced by `FirewallManifest` + systemd watchdog timer).
- Automatically restart `firewalld.service` if `INVALID_ZONE` is encountered.
- Include kernel `dmesg` / `journalctl -k` diagnostics in `live-boot-verify.sh` and
  `live-profile-matrix-test.sh`.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.4.rc4
- Add `ReadWritePaths = ["/var/lib/chrony"]` to `chronyd.service` override in `server-hardened`.
- Reset systemd failed/start-limit counters (`systemctl reset-failed`) before unit reloads.
- Add retry + `firewall-cmd --set-default-zone` fallback in `firewalld_set_default_zone`
  to handle transient D-Bus/Polkit races after `systemctl daemon-reexec`.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.3.rc3
- Add non-destructive post-boot verification script (`scripts/live-boot-verify.sh`)
  to inspect active profile convergence, `pending_reboot` reset, audit, and posture
  scores after rebooting without switching profiles.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.2.rc2
- Standardize all curated profile descriptions and rationale strings in English.
- Add live-host profile matrix verification script (`scripts/live-profile-matrix-test.sh`)
  recording per-profile audit, posture scores, and `pending_reboot` transitions.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.1.rc1
- Promote to 1.0.0-rc.1.
- Add shell tab-completions (`secureprofilectl completions bash|zsh|fish`) with
  dynamic profile name completion and install completion files via Meson/RPM.
- Add `secureprofilectl(1)` and `secure-profiled(8)` manual pages.

* Mon Dec 07 2026 Martin (namar66) - 0.9.0-0.3.beta1
- Add Polkit rule `50-secure-profiled.rules` allowing the root daemon to invoke
  `org.fedoraproject.FirewallD1.*` without an interactive session agent.
- Improve Cockpit Limited Access / Polkit error guidance with administrative unlock trigger.
- Add `secure-profile-notifier` systemd user service and XDG desktop entry for KDE Plasma & GNOME.

* Mon Dec 07 2026 Martin (namar66) - 0.9.0-0.2.alpha2
- Run `SysctlBackend` last during apply (and first during rollback) and defer one-way
  kernel sysctls so earlier backend failures never trigger irreversible locks; treat
  already-locked sysctls as `pending_reboot` rather than hard EPERM errors.
- Add Polkit-protected D-Bus `GenerateKeypair` and `SignProfile` methods (`io.github.namar66.SecureProfile1.sign`).
- Add Cockpit web console module (`/usr/share/cockpit/secure-profiled`).

* Mon Dec 07 2026 Martin (namar66) - 0.9.0-0.1.alpha1
- Split Polkit policy into distinct `.apply`, `.confirm`, and `.rollback` actions.
- Add background runtime drift monitor in `secure-profiled` with deduplicated `DriftDetected`
  and `TransactionEvent` D-Bus signals plus `GetPosture()` D-Bus method.
- Filter ephemeral outbound UDP client sockets (`ip_local_port_range`) in `listening_ports()`.

* Mon Dec 07 2026 Martin (namar66) - 0.8.0-1
- Add CIS Benchmark curated profiles (`cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`)
  and expand CIS network sysctl coverage in `posture`.
- Add built-in Ed25519 profile signing and verification (`src/signing.rs`, `keygen`, `sign`,
  `verify`, and `--signature-policy off|warn|enforce`).

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-1
- Release 0.7.0: align `desktop-gaming` profile with desktop expectations (`kexec_load_disabled = 0`,
  `mdns`, `kdeconnect`) and map `kdeconnect` (1716/tcp,udp) + profile-selected zone services in `posture`.

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-0.3.alpha3
- Add `[ports]` listening socket inspection (`/proc/net/tcp*`, `/proc/net/udp*`) and
  weighted `baseline_score` / `profile_score` (0-100) reporting to `secureprofilectl posture`.

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-0.2.alpha2
- Make `sysctl.d` shadow detection hermetic via `SystemOps::vendor_sysctl_dirs()` and
  value-aware (`systemd-sysctl` precedence, `/dev/null` masks, `fs/key` & `-key` syntax).
- Resolve DNS health checks via `org.freedesktop.resolve1.Manager.ResolveHostname` over
  `AF_UNIX` D-Bus when `systemd-resolved` is active, and probe live capabilities on demand.

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-0.1.alpha1
- Add automatic anti-lockout management protection (`preserve_ssh` and `preserve_cockpit`,
  enabled by default) in `FirewalldBackend` so switching to restrictive zones never severs
  active SSH sessions or Cockpit web console access.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.5.beta2
- Group `secureprofilectl posture` output by subsystem (`sysctl`, `resolved`, `firewalld`,
  `selinux`) with ANSI colorized status badges (`--color auto|always|never`).

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.4.beta1
- Promote to 0.6.0-beta.1 after passing full FakeHost unit/integration suite and
  rootless Podman + systemd end-to-end verification; polish CLI help and documentation.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.3.alpha3
- Add rootless Podman + systemd end-to-end smoke test (`scripts/e2e-podman-smoke.sh`)
  verifying live D-Bus service activation, Polkit authorization, two-phase apply/confirm,
  and transient systemd dead-man-switch rollback timer expiry.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.2.alpha2
- Wire `HealthChecksConfig` (`verify_default_route`, `verify_dns_host`) into `begin_apply`
  with automatic rollback on post-apply connectivity or DNS resolution failure.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.1.alpha1
- Introduce `SystemOps` hardware/OS abstraction trait and `FakeHost` in-memory test harness
  covering IPv6-disabled kernels, one-way locked sysctls, firewalld zone switches,
  and systemd-resolved live D-Bus overrides without root privileges.
