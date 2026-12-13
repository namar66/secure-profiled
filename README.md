# secure-profiled (v1.2.0-alpha.1)

Transactional security profile orchestrator for `systemd`-based Linux systems. It combines a thin privileged D-Bus daemon (`io.github.namar66.SecureProfile1`), the `secureprofilectl` CLI (supporting both live D-Bus and `--offline` operation), preflight diagnostics (`doctor`), exposure scoring (`posture`), service sandbox advisor (`analyze-unit` / `suggest-profile`), detached Ed25519 profile signing, and curated profiles (`base`, `desktop-gaming`, `server-hardened`, `cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`).

See [`CHANGES.md`](CHANGES.md) for the full release history.

## Key Features

- **Two-Phase Transactional Apply (`apply` → `confirm` / Dead-Man-Switch Rollback):**
  - Changes are first applied strictly to runtime state (`/proc/sys`, transient drop-ins in `/run`, runtime `firewalld` zones with anti-lockout `ssh` / `cockpit` preservation enabled *before* switching the default zone).
  - Simultaneously, `secure-profiled` arms an external transient `systemd` timer (`secure-profile-rollback-<tx>.timer`, `AccuracySec=100ms`). If the administrator does not run `secureprofilectl confirm` before the timeout expires (for example, after losing SSH connectivity), `systemd` triggers an offline rollback from the pre-apply snapshot.
- **Active Post-Apply Connectivity & DNS Health Checks (`[checks]`):**
  - `verify_default_route = true` and `verify_dns_host = "..."` verify IPv4/IPv6 default routing and DNS resolution over `systemd-resolved` immediately after runtime apply, rolling back automatically on failure before confirmation.
- **Preflight Diagnostics (`doctor`), Posture Scoring (`posture`), & Recovery Inspection (`recovery-status`):**
  - `secureprofilectl doctor` inspects SELinux (`restorecon`), Polkit, `firewalld`, `systemd-resolved`, `/proc/sys` writability, unsupported kernel parameters (such as `ipv6.disable=1`), and one-way kernel locks (`kernel.unprivileged_bpf_disabled`, `kernel.kexec_load_disabled`, `kernel.modules_disabled`).
  - `secureprofilectl posture` evaluates live sysctls, DNS settings, firewall zones, SELinux enforcement, and listening network sockets (`/proc/net/{tcp,tcp6,udp,udp6}`) against a strict baseline while distinguishing approved profile trade-offs (`EXPECTED`) from real exposure (`VULNERABLE`).
- **Service Sandbox Advisor (`analyze-unit` & `suggest-profile`):**
  - `secureprofilectl analyze-unit <unit>` parses `systemd-analyze security`, protects critical recovery/infrastructure units and SSH sessions, optionally probes directives in `/run` with automatic `ProtectSystem="strict"` → `"full"` fallback, and renders ready-to-use `[services.overrides]` TOML snippets.
- **Audit Trail (`history`) & Diagnostics (`support-bundle`):**
  - Every `apply`, `confirm`, `rollback`, `keygen`, `sign`, and runtime drift event is recorded in `/var/lib/secure-profiled/audit.jsonl` with Unix UID, username, source (`dbus`, `offline-cli`, `watchdog`, `drift-monitor`), and outcome.
  - `secureprofilectl support-bundle` packages `doctor`, `status`, `audit`, `posture`, `history`, the active profile, and `journalctl` output into a single `.tar.gz` archive.

---

## CLI Command Overview (`secureprofilectl`)

```bash
secureprofilectl list                          # List available profiles (/etc + /usr/lib)
secureprofilectl doctor [--json]               # Inspect host capabilities and subsystems
secureprofilectl posture [--only-vulnerable]   # Evaluate live exposure vs. hardened baseline
secureprofilectl lint <profile>                # Offline schema, inheritance, and allowlist linter
secureprofilectl keygen                        # Generate an Ed25519 signing keypair
secureprofilectl sign <profile>                # Sign a profile TOML file (.toml.sig)
secureprofilectl verify <profile>              # Verify signatures across the full inheritance chain
secureprofilectl analyze-unit <unit> [--probe] # Suggest & test systemd sandbox directives
secureprofilectl suggest-profile <name>        # Generate a host-tailored profile template
secureprofilectl diff <profile>                # Preview changes required for <profile>
secureprofilectl apply <profile> [--timeout 30]# Apply to runtime + arm rollback watchdog timer
secureprofilectl confirm                       # Persist confirmed profile permanently to /etc
secureprofilectl rollback                      # Immediately revert pending transaction
secureprofilectl audit [--quiet]               # Audit live system against confirmed active profile
secureprofilectl status                        # Show active profile, pending tx, and reboot flags
secureprofilectl recovery-status               # Show recovery status and last transaction outcome
secureprofilectl history [--since 7d] [--json] # View structured audit log (who, when, what)
secureprofilectl support-bundle                # Export diagnostic .tar.gz support archive
secureprofilectl completions bash|zsh|fish     # Generate shell tab-completions
```

---

## Building, Testing & Installation (Fedora / RHEL / AlmaLinux)

```bash
# 1. Static analysis and full unit + FakeHost integration test suite
cargo clippy --all-targets -- -D warnings
cargo test

# 2. Optional rootless Podman + systemd End-to-End smoke test
./scripts/e2e-podman-smoke.sh

# 3. Configure and build via Meson
meson setup build --prefix=/usr
meson compile -C build
meson test -C build

# 4. Install to the system
sudo meson install -C build
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/secure-profiled.conf
sudo restorecon -Rv /usr/share/polkit-1/actions /etc/dbus-1/system.d /usr/bin/secureprofilectl /usr/libexec/secure-profiled
sudo systemctl reload dbus
sudo systemctl restart polkit
sudo systemctl enable --now secure-profiled.service
```

---

## Production Profile Signing (`--signature-policy enforce`)

For production deployments, generate an Ed25519 signing keypair, sign your active profile and its parent chain (`base.toml`, etc.), and run `secure-profiled` with `--signature-policy enforce`:

```bash
sudo secureprofilectl keygen
sudo secureprofilectl sign base
sudo secureprofilectl sign desktop-gaming
secureprofilectl verify desktop-gaming
```

---

## Packaging & Removal Notes

- **Offline RPM / SRPM builds (`scripts/build-rpm.sh`):** Use the helper script with standard `rpmbuild` flags (`-bb` binary RPMs, `-bs` source RPM, `-ba` both) to automatically pack `secure-profiled-v1.1.0.tar.xz`, vendor crates (`secure-profiled-1.1.0-vendor.tar.xz`), and invoke `rpmbuild`:
  ```bash
  ./scripts/build-rpm.sh -bb   # build binary RPMs
  ./scripts/build-rpm.sh -bs   # build source RPM (.src.rpm)
  ./scripts/build-rpm.sh -ba   # build both binary and source RPMs
  ```
- **Package removal (`dnf remove secure-profiled`):** Managed drop-in files already persisted in `/etc/sysctl.d/80-secure-profiled-managed.conf`, `/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf`, and `/etc/systemd/system/*.d/80-secure-profiled-managed.conf` are intentionally left in place on package removal so active hardening policies are not silently dropped during package replacement or removal.
