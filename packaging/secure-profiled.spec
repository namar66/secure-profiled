Name:           secure-profiled
Version:        1.0.0
Release:        1%{?dist}
Summary:        Transactional security profile orchestrator for systemd-based Linux systems

License:        GPL-3.0-or-later
URL:            https://github.com/namar66/secure-profiled
Source0:        %{name}-v%{version}.tar.gz
# Generate offline crate bundle with:
#   cargo vendor && tar -cJf secure-profiled-0.6.0-vendor.tar.xz vendor
Source1:        %{name}-%{version}-vendor.tar.xz

BuildRequires:  cargo
BuildRequires:  rust >= 1.75
BuildRequires:  meson >= 0.63.0
BuildRequires:  systemd-rpm-macros

Requires:       systemd
Requires:       polkit
Recommends:     firewalld

%description
Declarative security profile orchestrator for systemd-based Linux systems
supporting transactional two-phase apply (runtime -> confirm / dead-man-switch
rollback), offline CLI management, security posture inspection, and D-Bus
integration with Polkit.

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
install -d -m 0700 %{buildroot}%{_sharedstatedir}/secure-profiled

%post
%systemd_post secure-profiled.service secure-profile-audit.timer
%tmpfiles_create secure-profiled.conf

%preun
%systemd_preun secure-profiled.service secure-profile-audit.timer

%postun
%systemd_postun_with_restart secure-profiled.service

%files
%license LICENSE
%doc README.md
%{_bindir}/secureprofilectl
%{_bindir}/secure-profile-notifier
%{_libexecdir}/secure-profiled
%dir %{_prefix}/lib/secure-profiled
%dir %{_prefix}/lib/secure-profiled/profiles
%{_prefix}/lib/secure-profiled/profiles/*.toml
%{_unitdir}/secure-profiled.service
%{_unitdir}/secure-profile-audit.service
%{_unitdir}/secure-profile-audit.timer
%{_userunitdir}/secure-profile-notifier.service
%{_tmpfilesdir}/secure-profiled.conf
%{_datadir}/dbus-1/system.d/io.github.namar66.SecureProfile1.conf
%{_datadir}/polkit-1/actions/io.github.namar66.SecureProfile1.policy
%{_datadir}/polkit-1/rules.d/50-secure-profiled.rules
%{_datadir}/applications/io.github.namar66.SecureProfile1.desktop
%dir %{_datadir}/cockpit
%dir %{_datadir}/cockpit/secure-profiled
%{_datadir}/cockpit/secure-profiled/*
%{_datadir}/bash-completion/completions/secureprofilectl.bash
%{_datadir}/zsh/site-functions/_secureprofilectl
%{_datadir}/fish/vendor_completions.d/secureprofilectl.fish
%{_mandir}/man1/secureprofilectl.1*
%{_mandir}/man8/secure-profiled.8*
%dir %{_sysconfdir}/secure-profiled
%dir %{_sysconfdir}/secure-profiled/profiles
%dir %{_sysconfdir}/secure-profiled/profiles/overrides.d
%dir %{_sysconfdir}/secure-profiled/trusted-keys.d
%dir %attr(0700,root,root) %{_sharedstatedir}/secure-profiled

%changelog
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
