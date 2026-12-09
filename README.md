# secure-profiled (v1.0.0)

A transactional security-policy orchestrator for `systemd`-based systems. It combines a lightweight D-Bus daemon (`io.github.namar66.SecureProfile1`), the `secureprofilectl` CLI (including offline profile management), live posture inspection, and a Cockpit web module.

## Key Features

- **Two-phase transactional application (`apply` → `confirm` / dead-man-switch rollback):**
  - Changes are first applied only at runtime (`/proc/sys`, temporary drop-ins in `/run`, and `firewalld` runtime zones with services such as `ssh` enabled *before* switching the default zone).
  - A transient `systemd` timer is simultaneously registered (`secure-profile-rollback-<tx>.timer`, `AccuracySec=100ms`). If the administrator does not confirm the changes with `secureprofilectl confirm` before the timeout expires, the daemon automatically restores the complete snapshot of the previous state.
- **Active post-apply connectivity checks (`[checks]`):**
  - The `verify_default_route = true` and `verify_dns_host = "..."` options verify the default IPv4/IPv6 route and system DNS resolution immediately after applying the runtime profile. If connectivity is lost, the transaction is rolled back immediately.
- **Preflight diagnostics (`doctor`) and exposure analysis (`posture`):**
  - `secureprofilectl doctor` verifies the SELinux state (`restorecon`), Polkit, `firewalld`, `systemd-resolved`, `/proc/sys` writability, unsupported kernel parameters (for example `ipv6.disable` with `nftables`), and other capabilities of the host.
  - `secureprofilectl posture` compares the live system state with a strict security baseline and distinguishes real risks (`VULNERABLE`) from intentional compromises of the active profile (`EXPECTED`).
- **Security safeguards and authorization:**
  - A strict allowlist of permitted sysctl keys and systemd directives, atomic writes with `sync_all()`, SELinux context restoration (`restorecon -F`), fail-closed Polkit authorization, and isolation of runtime and persistent changes.

---

## `secureprofilectl` Command Overview

```bash
secureprofilectl list                         # List available profiles (/etc + /usr/lib)
secureprofilectl doctor                       # Check host capabilities and subsystems
secureprofilectl posture [--only-vulnerable]  # Evaluate exposure against a hardened baseline
secureprofilectl lint <profile>               # Offline schema and profile allowlist validation
secureprofilectl keygen                       # Generate an Ed25519 signing key pair
secureprofilectl sign <profile>               # Sign a profile (.toml.sig)
secureprofilectl verify <profile>             # Verify the profile signature and full inheritance chain
secureprofilectl diff <profile>               # Preview changes against the current system state
secureprofilectl apply <profile> [--timeout 30] # Apply to the runtime and start the watchdog timer
secureprofilectl confirm                      # Permanently save the confirmed profile to /etc
secureprofilectl rollback                     # Immediately restore the previous snapshot
secureprofilectl audit [--quiet]              # Check live-system compliance with the active profile
secureprofilectl status                       # Display active profile, transaction, and pending_reboot status
secureprofilectl completions bash|zsh|fish    # Generate tab completion, including profile names
```

---

## Building, Testing, and Installation (Fedora / RHEL / AlmaLinux)

```bash
# 1. Static analysis and the complete unit + FakeHost integration test suite
cargo clippy --all-targets -- -D warnings
cargo test

# 2. Optional end-to-end smoke test in a rootless Podman container with systemd
./scripts/e2e-podman-smoke.sh

# 3. Configure and build with Meson
meson setup build --prefix=/usr
meson compile -C build
meson test -C build

# 4. Installation
sudo meson install -C build
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/secure-profiled.conf
sudo restorecon -Rv /usr/share/polkit-1/actions /etc/dbus-1/system.d /usr/bin/secureprofilectl /usr/libexec/secure-profiled
sudo systemctl reload dbus
sudo systemctl restart polkit
sudo systemctl enable --now secure-profiled.service
```
