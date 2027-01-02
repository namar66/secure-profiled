# secure-profiled (v1.6.0-beta1)

Transactional security profile orchestrator for `systemd`-based Linux systems. It combines a thin privileged D-Bus daemon (`io.github.namar66.SecureProfile1`), the `secureprofilectl` CLI (supporting both live D-Bus and `--offline` operation), preflight diagnostics (`doctor`), exposure scoring (`posture`), service sandbox advisor (`analyze-unit` / `suggest-profile`), an interactive & Cockpit custom profile builder (`wizard`), FleetDM / `osquery` JSON host facts export (`export-facts`), detached Ed25519 profile signing, and curated profiles (`base`, `desktop-gaming`, `developer-workstation`, `laptop-mobile`, `container-host`, `server-hardened`, `cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`).

See [`CHANGES.md`](CHANGES.md) for the full release history.

## Key Features

- **Two-Phase Transactional Apply (`apply` → `confirm` / Dead-Man-Switch Rollback):**
  - Changes are first applied strictly to runtime state (`/proc/sys`, transient drop-ins in `/run`, and target runtime `firewalld` services with anti-lockout `ssh` / `cockpit` preservation). The `firewalld` default zone remains unchanged during apply because `setDefaultZone` changes runtime and permanent state together.
  - During confirm, `secure-profiled` first persists anti-lockout services, then switches both runtime and permanent default-zone configurations, rechecks runtime services, removes stale previous-zone rules, and repeats connectivity/DNS health checks before confirm completes.
  - Simultaneously, `secure-profiled` arms an external transient `systemd` timer (`secure-profile-rollback-<tx>.timer`, `AccuracySec=100ms`). If the administrator does not run `secureprofilectl confirm` before the timeout expires (for example, after losing SSH connectivity), `systemd` triggers an offline rollback from the pre-apply snapshot.
  - Supports `--auto-confirm` for idempotent configuration management (exits `0` without changes when the target profile is already active with zero drift).
  - In online system-bus mode, `--auto-confirm` refuses to confirm when `pending_reboot` or `pending_reboot_reasons` is set. This guard leaves the transaction pending and the rollback watchdog armed; it does **not** issue an immediate rollback. Use `secureprofilectl confirm --transaction <tx>` to persist explicitly or `secureprofilectl rollback --transaction <tx>` for an explicit immediate rollback. Otherwise, the watchdog attempts rollback when the timer expires. Status-check, status-parse, and confirm failures follow a different path: the CLI attempts an immediate rollback. One-way kernel locks can remain until reboot even after rollback. Session-bus dry-run has no rollback watchdog, so explicit confirm or rollback is required.
- **Per-Interface IPv4 Sysctl Apply & Rollback:**
  - When a profile manages `net.ipv4.conf.all.log_martians` or `net.ipv4.conf.all.secure_redirects`, runtime apply also sets the corresponding target on every existing non-`lo` interface that exposes the key. In particular, this prevents an interface-level `secure_redirects=1` from keeping redirect acceptance enabled while `all=0`.
  - Original interface values are stored in `sysctl-interfaces-live.json` in the transaction snapshot and restored by rollback. The loopback interface `lo` is intentionally excluded, so its raw values may remain at distribution defaults. Interface-specific runtime values are not added to the persistent managed drop-in; the profile's `all/default` entries remain unchanged and boot convergence is verified separately.
- **Active Post-Apply Connectivity & DNS Health Checks (`[checks]`):**
  - `verify_default_route = true` and `verify_dns_host = "..."` verify IPv4/IPv6 default routing and DNS resolution over `systemd-resolved` immediately after runtime apply, rolling back automatically on failure before confirmation. Firewalld health checks are repeated during confirm after the default-zone switch.
  - When setting `[network.resolved].dns_stub_listener = "no"`, also enable `verify_dns_host` so broken name resolution triggers automatic rollback before confirmation. Note that interface-scoped IPv6 DNS literals (such as `fe80::1%eth0` / `ADDRESS%IFNAME`) are currently rejected by `std::net::IpAddr` validation.
  - Starting with `1.3.1`, `profiles/base.toml` sets `net.mptcp.enabled = 0` (inherited by all curated profiles); override it back to `1` in a derived profile or `overrides.d` drop-in if Multipath TCP is needed.
- **Preflight Diagnostics (`doctor`), Posture Scoring (`posture`), & Recovery Inspection (`recovery-status`):**
  - `secureprofilectl doctor` inspects UEFI Secure Boot, TPM 2.0, Linux Kernel Lockdown, IOMMU DMA groups, CPU vulnerability mitigations, `/proc/cmdline` security overrides, SELinux (`restorecon`), Polkit, `firewalld`, `systemd-resolved`, `/proc/sys` writability, unsupported kernel parameters (such as `ipv6.disable=1`), and one-way kernel locks (`kernel.unprivileged_bpf_disabled`, `kernel.kexec_load_disabled`, `kernel.modules_disabled`).
  - `secureprofilectl posture` evaluates live sysctls, DNS settings, firewall zones, SELinux enforcement, boot/firmware posture, and listening network sockets (`/proc/net/{tcp,tcp6,udp,udp6}`) against a strict baseline while distinguishing approved profile trade-offs (`EXPECTED`) from real exposure (`VULNERABLE`).
- **Interactive & Cockpit Custom Profile Wizard (`wizard`) + Service Sandbox Advisor (`analyze-unit`):**
  - `secureprofilectl wizard` (interactive terminal prompts or `--non-interactive`) and the **Custom Profile Wizard** card in the Cockpit web console scan host sockets, capabilities, and installed services, optionally run live `/run` service sandbox probing (`--probe-units` with automatic `ProtectSystem="strict"` → `"full"` fallback), deduplicate inherited rules, save custom profiles to `/etc/secure-profiled/profiles/`, and optionally sign them.
  - `secureprofilectl analyze-unit <unit>` parses `systemd-analyze security`, protects critical recovery/infrastructure units and SSH sessions, and renders ready-to-use `[services.overrides]` TOML snippets.
- **FleetDM / `osquery` Security Facts Export (`export-facts`):**
  - Exports a flat JSON snapshot (`/run/secure-profiled/facts.json`) covering active profile, signature policy, transaction/recovery/reboot state, audit compliance & drift keys, posture scores, and boot/firmware security flags.
  - Automatically refreshed on daemon startup, `confirm`, `rollback`, runtime drift detection, and via `secure-profile-audit.timer`, with hardened default permissions (`--facts-mode`, **default `0640`** so local unprivileged users cannot read posture/vulnerability details), optional group ownership (`--facts-group`, e.g. `osquery`), or complete opt-out (`--facts-export false`).
- **Audit Trail (`history`) & Diagnostics (`support-bundle`):**
  - Every `apply`, `confirm`, `rollback`, `keygen`, `sign`, `wizard_save`, and runtime drift event is recorded in `/var/lib/secure-profiled/audit.jsonl` with Unix UID, username, source (`dbus`, `offline-cli`, `watchdog`, `drift-monitor`), and outcome.
  - `secureprofilectl support-bundle [--redact]` packages `doctor`, `status`, `audit`, `posture`, `history`, the active profile, and `journalctl` output into a single `0600` `.tar.gz` archive (`--redact` applies best-effort masking of usernames, hostnames, non-loopback IPs, and sensitive log lines; review before sharing externally).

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
secureprofilectl wizard [--non-interactive] [--acknowledge-one-way] [--out PATH] # Build and save a custom profile
secureprofilectl analyze-unit <unit> [--probe] # Suggest & test systemd sandbox directives
secureprofilectl import-oscap <arf.xml>        # Heuristic partial import of OpenSCAP ARF/XCCDF XML into TOML
secureprofilectl suggest-profile <name>        # Generate a host-tailored profile template
secureprofilectl diff <profile>                # Preview changes required for <profile>
secureprofilectl apply <profile> [--timeout 30] [--auto-confirm] [--acknowledge-one-way] # Apply (+ optional idempotent confirm)
secureprofilectl confirm                       # Persist confirmed profile permanently to /etc
secureprofilectl rollback                      # Immediately revert pending transaction
secureprofilectl audit [--quiet]               # Audit live system against confirmed active profile
secureprofilectl status                        # Show active profile, pending tx, and reboot flags
secureprofilectl recovery-status               # Show recovery status and last transaction outcome
secureprofilectl repair [--fix-safe] [--force] # Diagnose state & safely repair orphaned artifacts (--force for valid state.json)
secureprofilectl history [--since 7d] [--json] # View structured audit log (who, when, what)
secureprofilectl export-facts [--stdout]       # Export JSON facts (/run/secure-profiled/facts.json)
secureprofilectl support-bundle [--redact]     # Export diagnostic .tar.gz support archive
secureprofilectl completions bash|zsh|fish     # Generate shell tab-completions
```

### Wizard Preview, Export, and Save

`secureprofilectl wizard` does not provide an unvalidated draft export. `--out PATH` only changes the destination of the validated profile write; it does not suppress saving. KDE and Cockpit previews are editable but are not draft stores. Saving through the CLI or `SaveCustomProfile` validates the complete merged candidate before writing to `/etc`; preview alone must not be treated as proof that the merged candidate is valid.

Before Save or Apply, KDE and Cockpit ask the daemon to review the actual TOML with `ReviewCustomProfile` or the resolved target values with `ReviewProfile`. Manual TOML edits are marked dirty and are not silently overwritten by regeneration. One-way values require explicit confirmation; non-interactive CLI `wizard` and `apply` usage requires `--acknowledge-one-way` after review. The original `SaveCustomProfile` and `ApplyProfile` reject unacknowledged one-way content, while `SaveCustomProfileWithOneWayAcknowledgment` and `ApplyProfileWithOneWayAcknowledgment` record the client's explicit acknowledgment and preserve the original Polkit actions. The daemon evaluates Apply targets under `mutation_lock`; older automation must opt in explicitly. Acknowledgment is an authorized client's assertion, not independent proof of user identity.

---

## Session-Bus Dry-Run Confinement

`--session-bus` is a non-destructive mode, but every writable path must still be explicitly confined. Set `--dry-run-root` and place `--etc-root`, `--run-root`, `--state-dir`, `--etc-profiles-dir`, `--signatures-dir`, `--trusted-keys-dir`, and all command output paths beneath that same root. Read-only vendor profile and trust-anchor directories may remain in their system locations.

The default root is `$XDG_RUNTIME_DIR/secure-profiled` only when `XDG_RUNTIME_DIR` is absolute, has no symlinked ancestors, is owned by the effective UID, and has exact mode `0700`. If any of these checks fails, including when the path is missing, the default falls back to `/tmp/secure-profiled-<uid>`. An explicitly supplied `--dry-run-root` is never replaced by the fallback and is rejected when invalid.

The root must be a direct child of an approved parent:

- `/tmp`, `/var/tmp`, or `/dev/shm` with the sticky bit set; or
- the validated `$XDG_RUNTIME_DIR` described above.

The dry-run root itself must be owned by the effective UID and have exact mode `0700`; an existing root with different ownership or permissions is rejected rather than silently changed. `$HOME` is not used to select or approve a root. Dry-run mutations use descriptor-relative Linux `openat2()` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, and support-bundle staging also stays beneath the configured root. These descriptor-relative operations require Linux 5.6 or newer. If the kernel returns `ENOSYS`, the operation fails closed with an explicit version error; there is no fallback to weaker path resolution. Live mode retains its existing system-path behavior.

```bash
root="/tmp/secure-profiled-${UID}"
secureprofilectl --session-bus \
  --dry-run-root "$root" \
  --etc-root "$root/etc" \
  --run-root "$root/run" \
  --state-dir "$root/state" \
  --etc-profiles-dir "$root/profiles" \
  --signatures-dir "$root/signatures" \
  --trusted-keys-dir "$root/trusted-keys.d" \
  status
```

---

## Building, Meson Options & Installation (Fedora / RHEL / AlmaLinux)

### Rust Toolchain

Rust 1.89 or newer is required by `zbus 6.11`. Debian 14 (forky) and current AlmaLinux/RHEL 10 AppStream repositories provide newer suitable toolchains. Older RHEL/AlmaLinux 10 minor repositories must be updated to a current AppStream toolchain, or Rust 1.89+ must be installed through `rustup`.

The full test suite also requires `dbus-daemon` (Debian package `dbus`, AlmaLinux/RHEL package `dbus-daemon`). `tests/dbus_policy_semantics.rs` starts private system-type buses on temporary Unix sockets, includes the real project policy, and compares them with a negative control; it does not connect to or reload the host's system or session bus.

### Compile-Time Meson Options (`meson_options.txt`)

| Option | Default | Description |
| :--- | :--- | :--- |
| `offline` | `false` | Build offline using vendored Cargo crates (`vendor/`) |
| `oscap` | `true` | Build the `secure-profiled` daemon with OpenSCAP import support (`quick-xml`); `false` builds only the daemon with `--no-default-features` (the CLI keeps `import-oscap`) |
| `signature_policy` | `warn` | Default detached Ed25519 signature verification policy (`off`, `warn`, `enforce`) |
| `facts_export` | `true` | Enable automatic export of `/run/secure-profiled/facts.json` (`true` / `false`) |
| `facts_mode` | `0640` | Octal file permissions for `facts.json` (default: `0640`; e.g. `0640`, `0600`, `0644`) |
| `facts_group` | `""` | Optional group owner for `facts.json` (e.g. `osquery` or `wheel`) |

All four policy/facts defaults can also be overridden at runtime via CLI flags (`--signature-policy`, `--facts-export`, `--facts-mode`, `--facts-group`) on both `secure-profiled` and `secureprofilectl`.

RPM builds additionally accept `--without oscap` (see `packaging/secure-profiled.spec`) to build the `secure-profiled` daemon without OpenSCAP support while the CLI keeps `import-oscap`.

When the optional Podman smoke test fails in phase 6, it prints daemon, D-Bus, and Polkit diagnostics and retains the privileged test container for inspection. After collecting the logs, remove it explicitly with `podman rm -f <container>`; successful runs and failures before phase 6 keep the normal automatic cleanup. The daemon unit keeps the default ERROR log filter and enables WARN only for `secure_profiled::polkit`, so authorization failures are visible without enabling verbose logging for every module.

```bash
# 1. Static analysis and full unit + FakeHost integration test suite
cargo clippy --all-targets -- -D warnings
cargo test --locked

# 2. Optional rootless Podman + systemd End-to-End smoke test
./scripts/e2e-podman-smoke.sh

# 3. Configure and build via Meson (standard defaults)
meson setup build --prefix=/usr
meson compile -C build
meson test -C build

# Example A: Desktop workstation without FleetDM (default facts_mode is already 0640; tighten to 0600 or disable export)
meson setup build --prefix=/usr -Dfacts_mode=0600
# or completely disabled:
meson setup build --prefix=/usr -Dfacts_export=false

# Example B: Distribution / fleet build with vendor signing enforced & osquery group-readable facts
meson setup build --prefix=/usr -Dsignature_policy=enforce -Dfacts_mode=0640 -Dfacts_group=osquery

# 4. Install to the system
sudo meson install -C build
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/secure-profiled.conf
sudo restorecon -Rv /usr/share/polkit-1/actions /etc/dbus-1/system.d /usr/bin/secureprofilectl /usr/libexec/secure-profiled
sudo systemctl reload dbus
sudo systemctl restart polkit
sudo systemctl enable --now secure-profiled.service
```

### Disposable VM Builds & Debian Packages

`scripts/vm-build-test.sh` auto-detects Debian 14 using either `VERSION_ID=14` or `VERSION_CODENAME=forky`, AlmaLinux/RHEL 10 using `VERSION_ID`, and Fedora 45 using `VERSION_ID=45`. Debian 14 and AlmaLinux/RHEL 10 are the oldest supported disposable-VM platforms; Fedora 45 is also accepted for additional verification. Ubuntu is not part of this script's support matrix. The script requires Rust 1.89 or newer and `dbus-daemon`, and performs clean Cargo and Meson builds with both test configurations. It writes a timestamped log under `build/` and does not apply, confirm, or roll back security profiles.

```bash
./scripts/vm-build-test.sh
./scripts/vm-build-test.sh --package
./scripts/vm-build-test.sh --install-deps --yes-disposable-vm
./scripts/vm-build-test.sh --install-package --yes-disposable-vm
./scripts/vm-build-test.sh --work-dir /var/tmp --min-free-gb 20 --package
```

Build targets and package staging use `/tmp` by default. Before building, the script checks for at least 10 GiB of free space and prints available inodes; `--min-free-gb 0` disables that space check. `--work-dir` selects an existing writable parent on a larger filesystem, and the same absolute `TMPDIR` is passed to child package builds only; Cargo tests keep their original temporary-directory semantics. Clean VM builds default to `CARGO_INCREMENTAL=0` to reduce disk usage. The script sets `umask 0022` so test fixtures and package outputs have deterministic permissions even when the invoking shell uses a permissive umask.

`--package` builds distribution packages without installing them. `--install-deps` and `--install-package` change the host and therefore require explicit `--yes-disposable-vm` confirmation. Package installation uses `apt-get` on Debian and `dnf` on AlmaLinux/RHEL, followed only by read-only CLI and systemd smoke checks. Package artifacts are written to a new timestamped directory under `build/vm-packages-<os>-<timestamp>/`.

### Live First-Apply and Explicit Sysctl Rollback Test

**Warning:** these two scripts apply the curated `base` profile to live runtime state and then explicitly roll it back. Run them only on a disposable VM with a fresh snapshot, no active profile, and no pending transaction, recovery, or reboot. They intentionally do not run `confirm`; the second script must run within 30 minutes on the same boot. Revert the snapshot after collecting evidence because exact restoration of the captured sysctls does not prove that the whole VM returned to its original state.

```bash
OUT="/var/tmp/sp-interface-rollback-$(date +%Y%m%d-%H%M%S)"
sudo ./scripts/e2e-sysctl-rollback-apply.sh --dir "${OUT}" --yes-disposable-vm
sudo ./scripts/e2e-sysctl-rollback-verify.sh --dir "${OUT}" --yes-disposable-vm
```

The first script captures `all`, `default`, and every interface, including `lo`, for `log_martians` and `secure_redirects`. After apply it requires `1`/`0` on `all`, `default`, and every non-`lo` interface, requires `lo` to remain unchanged, and validates the original non-`lo` values in `sysctl-interfaces-live.json`. The second script requires the same boot ID and pending transaction, performs an explicit D-Bus rollback, requires an empty before/after diff for every captured value, and verifies `last_transaction.outcome=rolled_back`, no pending transaction or recovery, and an active daemon. Evidence and explicit exit codes are stored beneath `--dir`.

### Live Reboot with a Pending Transaction

**Warning:** these two scripts apply a temporary child of `base` to live runtime state and reboot the VM. Run them only on a disposable SELinux-capable VM with a fresh snapshot, a confirmed `base` profile with zero drift, active `secure-profiled` and `systemd-resolved`, no pending transaction/recovery/reboot/dirty marker, signature policy `off` or `warn`, and `kernel.kptr_restrict=1`. The temporary profile changes only the reversible `kernel.kptr_restrict` value from `1` to `2`; it does not use a one-way kernel lock. Never run this test on a production host or in the development sandbox.

```bash
OUT="/var/tmp/reboot-pending-$(date +%Y%m%d-%H%M%S)"
sudo ./scripts/vm-reboot-pending-apply.sh \
  --dir "${OUT}" \
  --yes-disposable-vm \
  --acknowledge-reboot \
  --require-selinux-enforcing
```

The first script preserves the `RuntimeApplied` status, transaction snapshot, audit history, persistent-file hashes, interface sysctls, and active watchdog evidence, then requests an immediate reboot with a 120-second watchdog. It never runs `confirm`. The completion marker is written and synced before the reboot, so verification does not depend on an exit trap running during shutdown; any reboot-command or apply-phase exit code that was recorded must be zero, and a changed boot ID is always required. After logging back in, run the second script with the **same concrete evidence path printed as `Evidence:`**; the shell variable `OUT` may not survive the reboot:

```bash
sudo ./scripts/vm-reboot-pending-verify.sh \
  --dir /var/tmp/reboot-pending-RUN_ID \
  --yes-disposable-vm \
  --require-selinux-enforcing
```

The expected contract derived from `src/main.rs` and `src/transaction.rs` is an automatic **daemon-startup rollback**, not a silent confirm. The second script performs no apply, confirm, rollback, repair, or reboot. It requires a changed boot ID, active `base` with its original profile hash, no pending/recovery/reboot state, `last_transaction.outcome=rolled_back` with a `daemon-startup` reason, exactly one apply success and one startup rollback in history, no confirm entry, unchanged managed persistent files and firewall ownership, and an unchanged retained transaction snapshot. It also requires restored `kernel.kptr_restrict=1`, zero final audit drift, `log_martians=1` and `secure_redirects=0` on `all`, `default`, and every non-`lo` interface, unchanged `lo`, and SELinux Enforcing without AVC when the flag is used.

During rollback, the initial firewalld default-zone read retries only the typed zbus D-Bus error variants `org.freedesktop.DBus.Error.ServiceUnknown`, `NameHasNoOwner`, `NoReply`, and `Disconnected` for up to 30 seconds, so daemon startup can wait for firewalld to register its D-Bus name. The classification matches those typed `zbus::fdo::Error` variants (via an anyhow downcast to `zbus::Error`), never a substring of the rendered error message. `Spawn.*` activation failures, permanent errors such as `AccessDenied`, `AuthFailed`, or `InvalidArgs`, and every other non-allowlisted error are not retried, and exhausting the retry limit remains fail-closed with `RecoveryRequired`.

Transient watchdog units are expected to disappear with `/run`. The verifier checks that none is active or file-backed before and after an observation window ending at least 135 seconds after boot, longer than the 120-second test watchdog, and requires status and history to remain unchanged throughout that window. Success removes only the temporary child profile; transaction evidence is retained. Preserve the evidence directory and revert the VM snapshot after success or failure.

### Live RecoveryRequired and Exit-Recovery Test

**Warning:** `scripts/vm-recovery-required-test.sh` deliberately breaks `systemd-resolved` reloads with a temporary `ExecReload=` drop-in, applies a temporary child of `base`, and forces an explicit rollback to fail. Run it only on a disposable VM with a fresh snapshot and both explicit flags; never run it on a production host or in the development sandbox. Establish a confirmed `base` profile with zero drift first, then create the fresh snapshot from that clean baseline.

```bash
sudo secureprofilectl apply base --timeout 1800
sudo secureprofilectl confirm
sudo secureprofilectl audit --quiet
OUT="/var/tmp/recovery-required-$(date +%Y%m%d-%H%M%S)"
sudo ./scripts/vm-recovery-required-test.sh \
  --dir "${OUT}" \
  --yes-disposable-vm \
  --acknowledge-resolved-reload-fault
```

The script changes only LLMNR in the temporary profile. After the deliberate reload fault it requires `RecoveryRequired` and `rollback_failed`, then proves that the first `secureprofilectl --offline repair --exit-recovery` refuses the resolved drift without changing `state.json`, status, watchdogs, or the transaction snapshot. It subsequently removes the fault, restores and audits the exact resolved baseline, and requires the second exit-recovery to clear pending state and watchdogs. The final `last_transaction.outcome=rollback_failed` is intentional evidence that recovery came from repair, not from a successful rollback.

Cleanup never invokes rollback or repair automatically. The transaction snapshot is retained as evidence, and `RECOVERY_E2E_PASS` still requires an immediate VM snapshot revert because the test does not prove whole-VM restoration. On failure, preserve the evidence directory and revert the snapshot rather than retrying blindly.

### Live Firewalld Transaction Test on a Disposable VM (F-04)

**Warning:** `scripts/vm-firewalld-transaction-test.sh` changes live firewall state, reloads or restarts `firewalld`, and applies/confirms/rolls back transactions. Run it only from a second control host against a disposable AlmaLinux/RHEL 10 VM with a fresh snapshot; never run it against a production host or from the development sandbox.

The VM must have active `firewalld.service`, `secure-profiled.service`, `polkit.service`, `sshd.service`, and `cockpit.socket`. No `org.fedoraproject.FirewallD1.*` JavaScript rule may be present under `/etc/polkit-1/rules.d` or `/usr/share/polkit-1/rules.d`; the script checks this precondition and restarts Polkit before running the scenarios. Root SSH key authentication must work with strict host-key checking, and the signature policy must be `off` or `warn` because the generated standalone profiles are unsigned. The initial runtime and permanent default zones and service lists must match; the initial zone must contain both `ssh` and `cockpit`. The target zone must already exist and differ from the initial zone. SSH and Cockpit are checked from the control host before any change and after each scenario.

```bash
./scripts/vm-firewalld-transaction-test.sh \
  --vm-target root@192.0.2.50 \
  --cockpit-url https://192.0.2.50:9090 \
  --cockpit-ca /path/to/control-host-ca.pem \
  --yes-disposable-vm \
  --log /tmp/secure-profiled-f04.log
```

Cockpit TLS is verified by default. For a self-signed disposable-VM certificate, `--cockpit-insecure` disables verification for the reachability check only; the accepted HTTP statuses are `200`, `301`, `302`, `401`, and `403`. `--target-zone` defaults to `drop`.

The script covers explicit rollback after `firewall-cmd --reload`, confirm after reload, confirm after `systemctl restart firewalld.service`, and watchdog rollback after a simulated controller outage with no confirm. It checks runtime and permanent zones/services, exact restoration of the captured firewall baseline, `secureprofilectl audit --quiet`, and fresh SSH/Cockpit connections. It does not use curated profiles or change sysctl, resolved, or systemd-unit hardening.

Generated profiles are deliberately retained and the generated restore profile remains active so the VM is not left with a deleted active profile. Revert the VM snapshot to restore the original active profile and all non-firewall state. If automatic failure cleanup cannot restore a consistent baseline, the script prints manual recovery steps and preserves its original exit code.

Build Debian packages directly without installing them:

```bash
./scripts/build-deb.sh
./scripts/build-deb.sh --output-dir /tmp/secure-profiled-debs
./scripts/build-deb.sh --no-oscap
```

The default output directory is `build/deb/`. The script uses the canonical Meson installation and produces `secure-profiled`, `secure-profiled-notifier`, `secure-profiled-cockpit`, and `secure-profiled-kde` packages with root-owned files, signed profiles, vendor public keys, and Debian maintainer scripts. It requires Meson, Ninja, Cargo, Rust, and `dpkg-deb`; it does not require root and does not run `systemctl`. Package removal preserves administrator profiles and state under `/etc/secure-profiled` and `/var/lib/secure-profiled`.

---

## Profile Signing & Distribution Trust Model (`--signature-policy enforce`)

`secure-profiled` verifies detached Ed25519 signatures (`.toml.sig`) across the entire inheritance tree (`target` profile, every `inherits` ancestor, and any `overrides.d/<profile>.d/*.toml` drop-ins) against trusted public keys in two directories:

1. `/usr/share/secure-profiled/trusted-keys.d/*.pub` — Read-only distribution / vendor public keys shipped by RPM/OS images.
2. `/etc/secure-profiled/trusted-keys.d/*.pub` — Local administrator public keys.

### Local Administrator Workflow

```bash
sudo secureprofilectl keygen
sudo secureprofilectl sign base
sudo secureprofilectl sign desktop-gaming
secureprofilectl verify desktop-gaming
```

### Signature Format v2 & Migration from v1 (`SEC-10`)

Newly created detached signatures use domain-separated **version 2** (`role`, `origin` for overrides, `target_profile`, `relative_layer`, and exact payload bytes) with the same Ed25519 keys (no key rotation required):

- **Enforcement scope:** Cross-profile/cross-root override transplantation and unsigned/tampered layers are blocked **only under `--signature-policy enforce`** (the default policy is `warn`, which logs warnings and continues merging; `off` skips verification).
- **Breaking change for local v1 `overrides.d` drop-ins under `enforce`:** Legacy `version = 1` signatures on `overrides.d/<profile>.d/*.toml` are rejected immediately in `enforce` mode. Re-sign local override drop-ins to v2:
  ```bash
  # If a drop-in filename contains spaces, control chars, or a leading '.', rename it first
  # to match [a-zA-Z0-9._-]+.toml (without a leading '.' or '..'):
  sudo secureprofilectl sign /etc/secure-profiled/profiles/overrides.d/<profile>.d/<layer>.toml
  ```
- **Legacy v1 whole profiles:** Whole-profile `.toml.sig` files signed with `version = 1` (including the 9 bundled vendor profiles until Phase 2 re-signing) remain temporarily accepted with deprecation warnings in logs, `secureprofilectl verify`, and `secureprofilectl repair`.
- **Payload size ceiling (`4 MiB`):** Profile and override `.toml` files loaded or signed by `secure-profiled` are bounded to `4 MiB` (`MAX_SIGNED_PAYLOAD_BYTES`). Split any larger custom file into smaller profiles or drop-ins before signing.
- **Out-of-root offline signing:** When signing a staged file outside managed profile directories with `--offline sign`, pass explicit context flags (`--profile-name <NAME>` or `--override-for <NAME> --layer <FILE.toml> --origin <etc|vendor>`) and optionally `--sig-out <PATH>` (parent directory must already exist).

### Distribution / Image-Builder Workflow (Phase 2 Vendor v2 Re-Signing)

Distributions shipping their own signed profiles inside an RPM or OSTree image can:
1. Build with `-Dsignature_policy=enforce` so `enforce` is the compiled-in default.
2. Ship their public signing key in `/usr/share/secure-profiled/trusted-keys.d/<vendor>.pub`.
3. Install signed detached v2 signatures alongside `/usr/lib/secure-profiled/profiles/*.toml` as `/usr/lib/secure-profiled/profiles/*.toml.sig` (while local administrators can still sign custom profiles in `/etc/secure-profiled/profiles/` using their own key in `/etc/secure-profiled/trusted-keys.d/`).

Reproducible Phase 2 re-signing and machine verification for the 9 bundled vendor profiles (fail-fast subshell with isolated temporary state so host `/var/lib/secure-profiled` audit logs are untouched):

```bash
(
  set -euo pipefail
  REPO="/abs/path/to/secure-profiled"
  PRIV_KEY="/abs/path/to/namar66-2026.key"
  EMPTY_ETC="$(mktemp -d)"
  EMPTY_SIGS="$(mktemp -d)"
  EMPTY_STATE="$(mktemp -d)"
  trap 'rm -rf "$EMPTY_ETC" "$EMPTY_SIGS" "$EMPTY_STATE"' EXIT

  signed_count=0
  for f in "$REPO"/profiles/*.toml; do
    name="$(basename "$f" .toml)"
    secureprofilectl --offline \
      --state-dir "$EMPTY_STATE" \
      sign "$f" \
      --private-key "$PRIV_KEY" \
      --profile-name "$name" \
      --sig-out "${f}.sig"
    test -f "${f}.sig"
    signed_count=$((signed_count + 1))
  done
  test "$signed_count" -eq 9

  sig_count="$(find "$REPO/profiles" -maxdepth 1 -type f -name '*.toml.sig' | wc -l)"
  test "$sig_count" -eq 9

  verified_count=0
  for f in "$REPO"/profiles/*.toml; do
    name="$(basename "$f" .toml)"
    test -f "${f}.sig"
    python3 -E -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    sig = json.load(fh)
if (
    sig.get("version") != 2
    or sig.get("role") != "profile"
    or "origin" in sig
    or sig.get("target_profile") != sys.argv[2]
    or sig.get("relative_layer") != sys.argv[2] + ".toml"
):
    raise SystemExit(f"Invalid v2 signature metadata in {sys.argv[1]}: {sig}")
' "${f}.sig" "$name"
    verify_json="$(secureprofilectl --offline \
      --state-dir "$EMPTY_STATE" \
      --profiles-dir "$REPO/profiles" \
      --etc-profiles-dir "$EMPTY_ETC" \
      --signatures-dir "$EMPTY_SIGS" \
      --trusted-keys-dir "$REPO/keys" \
      --vendor-trusted-keys-dir "$REPO/keys" \
      --signature-policy enforce \
      verify "$name" --json)"
    python3 -E -c '
import json, sys
rep = json.loads(sys.argv[1])
if rep.get("verified") is not True or "legacy_v1_files" not in rep or rep["legacy_v1_files"] != []:
    raise SystemExit(f"Verification failed or legacy v1 remained: {rep}")
' "$verify_json"
    verified_count=$((verified_count + 1))
  done
  test "$verified_count" -eq 9
)
```

---

## Packaging & Removal Notes

- **Offline RPM / SRPM builds (`scripts/build-rpm.sh`):** Use the helper script with standard `rpmbuild` flags (`-bb` binary RPMs, `-bs` source RPM, `-ba` both) to automatically pack `secure-profiled-v1.6.0.tar.xz`, vendor crates (`secure-profiled-1.6.0-vendor.tar.xz`), and invoke `rpmbuild`:
  ```bash
  ./scripts/build-rpm.sh -bb   # build binary RPMs
  ./scripts/build-rpm.sh -bs   # build source RPM (.src.rpm)
  ./scripts/build-rpm.sh -ba   # build both binary and source RPMs
  ```
- **Package removal (`dnf remove secure-profiled`):** Managed drop-in files already persisted in `/etc/sysctl.d/80-secure-profiled-managed.conf`, `/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf`, and `/etc/systemd/system/*.d/80-secure-profiled-managed.conf` are intentionally left in place on package removal so active hardening policies are not silently dropped during package replacement or removal.
