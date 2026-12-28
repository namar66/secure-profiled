# Changelog

All notable changes to `secure-profiled` are documented in this file.

## Unreleased

- **Firewalld default-zone transaction safety:** Deferred `setDefaultZone` from apply to confirm because both D-Bus and `firewall-cmd` change runtime and permanent state. Apply now prepares only target runtime services; confirm persists anti-lockout services first, switches both default-zone configurations, rechecks runtime services, removes stale previous-zone rules, and repeats connectivity/DNS health checks before confirm completes. Stateful tests cover separate runtime/permanent state, reload between apply and confirm, rollback, and post-switch health-check failure.
- **RecoveryRequired transaction repair:** `--exit-recovery` is now the sole permitted mutating repair for a pending `RecoveryRequired` transaction. After the confirmed active profile passes validation, signature policy, and live audit, recovery stops and removes both watchdog generations before clearing the pending transaction and recovery flags. Cleanup failures or drift preserve the recovery state; a first apply without a previously active profile requires explicit rollback rather than an unverified state reset.
- **Systemd rollback state restoration:** Snapshots now record which managed units were active before a transaction. Rollback uses `restart` to revive those units after `reset-failed`, while previously inactive units retain `try-restart` semantics and are not started unintentionally. `reset-failed` failures now propagate into `RECOVERY_REQUIRED` instead of being ignored, with stateful regression coverage for both cases.
- **D-Bus policy isolation:** Scoped every send rule to `io.github.namar66.SecureProfile1` and limited default clients to the Manager, Introspectable, and Peer interfaces. Properties remain root-only, and policy decision tests cover both the service and an unrelated destination.
- **D-Bus dependency security (`zbus`):** Upgraded `zbus` and `zbus_macros` to 6.9.0 to address RUSTSEC-2026-0724, where an unknown message header field could stop connection processing. The minimum Rust toolchain is now 1.89; CI builds with that MSRV.
- **D-Bus interaction separation (`src/dbus_service.rs`, CLI, KDE, Cockpit):** Added quiet/interactive read variants while preserving the existing Polkit actions and fail-closed authorization. Background KDE/Cockpit posture polling uses `GetPostureQuiet`; explicit CLI reads use interactive variants; transaction status checks and notifier polling remain quiet. Older daemons are rejected explicitly rather than silently falling back to interactive polling.
- **One-way Apply acknowledgment:** `ApplyProfile` now rejects resolved one-way sysctl targets without explicit acknowledgment under the daemon's mutation lock. `ApplyProfileWithOneWayAcknowledgment` preserves the `.apply` Polkit action, online and offline CLI apply support `apply --acknowledge-one-way`, and KDE/Cockpit use the acknowledged method after review. Older automation must opt in explicitly.
- **Legacy sysctl validation (`src/validation.rs`, `src/profile.rs`):** Separated strict candidate/save/import validation from loading older profiles. Safe legacy range rules can load with a warning when their target value is allowed. For finite-domain keys, compliance now also requires membership in the key's catalog choices, so negative and off-catalog live values are drift; range-capable keys without finite choices retain numeric `Min`/`Max` semantics. Exact/`OneOf` catalog violations and all unsafe values remain fatal.
- **`desktop-gaming` BPF decision:** Kept the vendor-signed profile unchanged. Regression coverage now documents that diff/apply/audit do not force `net.core.bpf_jit_harden`, while posture keeps live `0`/`1` visible as `VULNERABLE` and `2` as `SECURED`.
- **Ports domain separation (`src/ports.rs`, `src/posture/ports.rs`):** Moved `ListeningPort`, posture service mapping, and listening-socket evaluation into dedicated modules. Preserved the `sys_ops::ListeningPort` re-export, posture behavior, advisor mapping, and all signed profile files.
- **Wizard parent-rule semantics (`src/advisor/wizard.rs`):** Compliant `sysctl_overrides` of parent `OneOf`/`Min`/`Max` rules now emit an explicit warning before narrowing them to `ExactInt`; values outside the effective inherited rule are rejected. Exact parent replacement is unchanged, with regression coverage across multiple inheritance levels.

## `1.5.0` (2026-12-22)

Stable release consolidating all features and audit hardening from `1.5.0-alpha.1` through `1.5.0-rc.4` (only two `rustfmt` line-wrapping adjustments since `1.5.0-rc.4`):

- **Curated `sysctl` Catalog & Profile Builder (`src/sysctl_catalog.rs`, `src/dbus_service.rs`, `src/advisor.rs`, `kde/`, `cockpit/`):**
  - Added a 42-key curated `sysctl` catalog across 5 categories (`kernel`, `network`, `fs`, `vm`, `advanced`) with per-choice `irreversible` metadata, validator notes, D-Bus `GetSysctlCatalog()`, CLI `sysctl-catalog`, and integration in `secureprofilectl wizard`, KDE GUI **Profile Builder**, and Cockpit **Custom Profile Wizard**.
  - Added dynamic `firewall-cmd --get-zones` lookup (with static fallback) in KDE and Cockpit, human-readable **Repair Scan** summary with raw JSON toggle in KDE, stale-preview invalidation on edits in both GUIs, and strict integer validation in Cockpit.
- **Security & Audit Hardening:**
  - Confined all dry-run output paths to `/tmp`, `/var/tmp`, and `/dev/shm` via `validate_dry_run_output_path()`, expanded denylist roots, and rejected dangling symlinks in `resolve_dry_run_path()`.
  - Distinguished SSH server executables (`sshd`, `sshd-session`, `sshd-auth`, `dropbear`, `dropbear_multi`) from the `ssh` client via trusted `/proc/<pid>/exe`, handled missing `/proc/net/tcp6` (`ipv6.disable=1`), and limited unknown-owner matching to inbound connections on unknown non-loopback listeners.
  - Enforced allowed choice sets and normalized all `SysctlRule` variants in `validate_sysctl_rule()`, refused both offline and online `--auto-confirm` when one-way/reboot-pending changes are applied, preserved snapshots / propagated `save_state()` failures on `RECOVERY_REQUIRED`, distinguished `NotFound` from read errors in `SaveCustomProfile()` and offline wizard save, restored `allow_user_interaction = false` on background Polkit polling (`list_profiles`, `get_capabilities`, `get_status`), masked `boot_id` / `pending_reboot_boot_id` in `support-bundle --redact`, updated `SECURITY.md` to `1.5.x` with explicit `warn` policy note, and pinned CI GitHub Actions & `cargo-audit 0.23.0` with `--locked`.
- **Verification:**
  - `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked` (115/115), `tests/test_kde_frontend.py`, `scripts/e2e-podman-smoke.sh` (6/6), `scripts/e2e-resolved-rollback.sh`, and live Fedora 45 VM matrix (11/11 profiles, 0 drift; `developer-workstation` verified individually after `cups.service` rate-limit).

## `1.5.0-rc.4` (2026-12-22)

Audit hardening release addressing the final `1.5.0-rc.3` findings:

- **SSH Anti-Lockout Precision (`src/sys_ops.rs`):**
  - Applied `secure-profiled-v150-rc3-fixes.patch`: introduced `ProcTcpTable::{Present,Absent,Unreadable}` so a missing `/proc/net/tcp6` (e.g. `ipv6.disable=1`) is treated as an empty table instead of triggering persistent SSH exposure.
  - Replaced `tcp_listener_has_unknown_owner()` with `tcp_tables_unreadable()` for `has_ssh_listener()` and `unknown_owner_listen_ports()` so unattributable sockets only count as potential SSH sessions on inbound connections to unknown non-loopback listeners.
  - Added `tcp_table_tests` unit tests verifying `tcp_listen_entries()`.
- **Polkit Polling Behavior (`src/dbus_service.rs`):**
  - Restored `allow_user_interaction = false` on background polling methods (`list_profiles`, `get_capabilities`, `get_status`) so non-`wheel` users do not receive repeated authentication prompts during periodic refreshes.
- **Dangling Symlink Dry-Run Fix (`src/lib.rs`, `tests/regressions.rs`):**
  - Updated `resolve_dry_run_path()` to inspect `symlink_metadata()` before stepping to a parent directory when `canonicalize()` fails, rejecting dangling symlinks and non-`NotFound` errors instead of resolving to a safe ancestor like `/tmp`.
  - Added regression tests covering dangling symlinks targeting `/etc`, `/var/lib`, and `/run`.

## `1.5.0-rc.3` (2026-12-21)

Audit hardening release applying `patch-mistral-1.5.0-rc2.2.txt`:

- **Dry-Run Output Confinement (`src/lib.rs`, `src/facts.rs`, `src/dbus_service.rs`, `src/bin/secureprofilectl.rs`):**
  - Added `validate_dry_run_output_path()` confining dry-run outputs (`keygen`, `sign`, `import-oscap --out`, `suggest-profile --out`, `wizard --out`, `export-facts`, `support-bundle`, and D-Bus write methods) strictly to `/tmp`, `/var/tmp`, and `/dev/shm` after symlink resolution.
  - Expanded `is_forbidden_dry_run_path()` to reject `/bin`, `/boot`, `/dev`, `/etc`, `/home`, `/lib`, `/lib64`, `/opt`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, and `/var` outside temp roots.
- **Online `--auto-confirm` Guard (`src/bin/secureprofilectl.rs`):**
  - Checked `GetStatus()` after `apply_profile()` and refused automatic confirmation when `pending_reboot` or `pending_reboot_reasons` are set (rolling back on status check/parse failures).
- **Sysctl Validation & Catalog Alignment (`src/validation.rs`, `src/sysctl_catalog.rs`):**
  - Normalized all `SysctlRule` variants (`ExactInt`, `ExactBool`, `ExactStr`, `Min`, `Max`, `OneOf`) in `rule_allows_numeric_value()` and rejected `Min`/`Max` range rules on curated enum keys (`kernel.sysrq`, `fs.protected_*`, `net.ipv4.tcp_rfc1337`, `net.ipv4.icmp_echo_ignore_broadcasts`, etc.).
  - Removed disallowed `0` choices for `net.ipv4.tcp_rfc1337`, `net.core.bpf_jit_harden`, and `net.ipv4.icmp_echo_ignore_broadcasts` from `src/sysctl_catalog.rs`.
- **Polkit, SSH Fail-Safe & Protected Units (`src/dbus_service.rs`, `src/sys_ops.rs`, `src/validation.rs`):**
  - Switched `allow_user_interaction` to `true` on D-Bus read/audit Polkit checks so non-`wheel` active users can complete authentication directly.
  - Made SSH anti-lockout fail-safe on unreadable `/proc/net/tcp*` and unknown socket owners (`tcp_listener_has_unknown_owner()`).
  - Added `sshd-session`/`sshd-auth`, `systemd-sysctl.service`, `systemd-sysusers.service`, `systemd-tmpfiles-setup.service`, `systemd-modules-load.service`, `systemd-networkd-wait-online.service`, and `systemd-udev-trigger.service` to protected units.
- **Support Bundle, Offline Wizard & CI (`src/bin/secureprofilectl.rs`, `.github/workflows/ci.yml`):**
  - Masked `boot_id` and `pending_reboot_boot_id` in `support-bundle --redact`.
  - Distinguished `ErrorKind::NotFound` from read errors in offline `wizard` save.
  - Pinned GitHub Actions to commit SHAs, pinned `cargo-audit --version 0.23.0`, and added `--locked` to CI `clippy`/`test`.

## `1.5.0-rc.2` (2026-12-21)

Audit hardening release addressing findings from the `1.5.0-rc.1` security reviews:

- **SSH Server Anti-Lockout (`src/sys_ops.rs`):**
  - Applied `secure-profiled-v150-rc1-fixes.patch`: replaced `is_ssh_process_name()` with `is_ssh_server_exe_name()` (`sshd`, `sshd-session`, `sshd-auth`, `dropbear`, `dropbear_multi`), dropping the `ssh` client so outgoing SSH sessions and `ssh -L` forwards are no longer treated as remote admin sessions.
  - Added `ssh_server_listen_ports()` relying on trusted `/proc/<pid>/exe` rather than spoofable `comm`.
- **Transaction & Save Recovery (`src/transaction.rs`, `src/dbus_service.rs`):**
  - Preserved transaction snapshots if `save_state()` fails after a watchdog arm failure.
  - Propagated `save_state()` failures when persisting `RECOVERY_REQUIRED` in `revert_after_concurrent_rollback_unlocked()`.
  - Distinguished `ErrorKind::NotFound` from read errors when loading `previous_content` in `SaveCustomProfile()` so failed reads never delete an existing profile on signing rollback.
- **Sysctl Catalog, Validation & `--auto-confirm` (`src/sysctl_catalog.rs`, `src/validation.rs`, `src/bin/secureprofilectl.rs`):**
  - Added per-choice `irreversible: bool` on `SysctlChoice` (`ptrace_scope=3`, `unprivileged_bpf_disabled=1`, `kexec_load_disabled=1`, `modules_disabled=1`).
  - Enforced allowed choice sets in `validate_sysctl_rule()` for curated enum/boolean keys.
  - Refused offline `--auto-confirm` when `pending_reboot_reasons` is non-empty so one-way locks require explicit confirmation.
- **KDE GUI & Cockpit Profile Builders (`kde/secure-profiled-kde`, `cockpit/secure-profiled.js`):**
  - Tracked dirty state on input changes so clicking *Save* after editing regenerates TOML instead of saving a stale preview.
  - Replaced silent fallback to `entry.recommended` in Cockpit's `parseVal()` with strict integer validation and an error banner.
- **Security Documentation (`SECURITY.md`):**
  - Updated supported version table to `1.5.x` and explicitly noted that default `signature_policy = warn` logs warnings without blocking tampered profiles.

## `1.5.0-rc.1` (2026-12-21)

First release candidate of the `1.5.0` cycle consolidating all changes from `1.5.0-alpha.1` through `1.5.0-alpha.7`:

- **Curated `sysctl` Catalog (`src/sysctl_catalog.rs`, `src/dbus_service.rs`, `src/bin/secureprofilectl.rs`):**
  - Added a 42-key curated `sysctl` catalog grouped across 5 categories (`kernel`, `network`, `fs`, `vm`, `advanced`) with descriptions, recommended values, allowed choices, validator notes, and `[ONE-WAY LOCK]` flags.
  - Exposed the catalog over D-Bus via `GetSysctlCatalog()` and CLI via `secureprofilectl sysctl-catalog [--category <cat>] [--json]`.
  - Extended `WizardSpec` with `sysctl_overrides` and added an interactive catalog step in `secureprofilectl wizard`.
- **KDE Plasma GUI (`kde/secure-profiled-kde`, `tests/test_kde_frontend.py`):**
  - Added the **Profile Builder** tab backed by `GetSysctlCatalog()`, `SuggestWizardProfile()`, and `SaveCustomProfile()`, including an editable **Firewall zone** dropdown populated dynamically via `firewall-cmd --get-zones` (with static defaults as fallback).
  - Formatted **Repair Scan** output as a human-readable summary (`format_repair_report()`) with a **Show raw JSON** toggle and **Refresh Scan** button, plus a unit test in `tests/test_kde_frontend.py`.
- **Cockpit Web Console (`cockpit/index.html`, `cockpit/secure-profiled.js`):**
  - Integrated the **Sysctl Overrides Catalog** table and dynamic `firewall-cmd --get-zones` `<datalist>` into the Custom Profile Wizard.
  - Fixed the initial *Limited Access* D-Bus proxy race condition on page load by retrying introspection once and waiting for `adminPerm.allowed` to resolve.
- **Documentation & Build Consistency (`README.md`, `man/secureprofilectl.1`, `man/secure-profiled.8`):**
  - Updated `README.md` test instructions from `cargo test` to `cargo test --locked`.
  - Documented in `man/secureprofilectl.1` that CLI `wizard` is primarily intended for scripted `--non-interactive` usage.
  - Note: `net.core.bpf_jit_harden` handling in `desktop-gaming` and splitting `ports` from `sysctl` remain deferred to `1.6.0`.

## `1.4.1` (2026-12-20)

Stable release consolidating all changes from `1.4.1-rc.1` through `1.4.1-rc.9`:

- **Bundled Vendor Key & Signed Profiles (`keys/namar66-2026.pub`, `profiles/*.toml.sig`, `SECURITY.md`):**
  - Added detached Ed25519 signatures (`*.toml.sig`, `key_id: 469c20fa8c8de592`) for all 9 bundled profiles in `profiles/` alongside `keys/namar66-2026.pub`.
  - Default `signature_policy` is now `warn` (use `--signature-policy enforce` to block unsigned or tampered profiles).
- **Security, Hardening & `zbus 6.7.0` Migration:**
  - Migrated to `zbus 6.7.0` (`Cargo.lock` 141 crates, removing the 3 upstream `unmaintained` warnings).
  - Enforced centralized `--session-bus` dry-run path guards, restricted `org.freedesktop.DBus.Properties` to `root`, stripped sensitive payloads from broadcast D-Bus signals, validated network `sysctl` values, extended SSH anti-lockout detection to non-standard ports, added trust-anchor ownership/size bounds, switched `sysctl.d` audit to semantic compliance checks (preserving drift detection for tampered unsupported keys), propagated `save_state()` errors in concurrent-rollback recovery, and made watchdog `secureprofilectl` resolution fail-closed.

## `1.4.1-rc.9` (2026-12-20)

- **Bundled Upstream Public Key (`keys/namar66-2026.pub`, `SECURITY.md`):**
  - Added `keys/namar66-2026.pub` (`key_id: 469c20fa8c8de592`, SHA-256: `469c20fa8c8de5920e5c2d02fd8e1748bb891f968580b79450e4bc7f258b9d62`).
  - Documented the key fingerprint in `SECURITY.md`.
- **Default Signature Policy (`src/lib.rs`, `meson_options.txt`, `kde/secure-profiled-kde`, `README.md`, `man/secure-profiled.8`):**
  - Switched default `signature_policy` from `off` to `warn` (logs warnings for unsigned or invalid profiles without blocking local custom profiles).

## `1.4.1-rc.8` (2026-12-20)

- **Repository-Bundled Vendor Key & Signature Support (`meson.build`, `packaging/secure-profiled.spec`, `.github/workflows/ci.yml`, `.gitignore`):**
  - Updated `meson.build` to automatically install `keys/*.pub` into `/usr/share/secure-profiled/trusted-keys.d` and `profiles/*.toml.sig` into `/usr/lib/secure-profiled/profiles` (mode `0644`) whenever present, without failing when the repository has no keys yet.
  - Updated `packaging/secure-profiled.spec` to generate `signed-artifacts.files` during `%install` and package any installed `*.pub` and `*.toml.sig` files via `%files -f signed-artifacts.files`.
  - Added a CI step in `.github/workflows/ci.yml` that verifies every profile in `profiles/*.toml` with `--signature-policy enforce` once `keys/*.pub` are committed.
  - Added `*.key` to `.gitignore` to help avoid accidentally committing private signing keys.
- **Note:** Default `signature_policy` remains `off` for now (planned switch to `warn` once keys and signatures are committed).

## `1.4.1-rc.7` (2026-12-20)

- **Centralized Dry-Run Path Guards (`src/lib.rs`, `src/backends/mod.rs`, `src/dbus_service.rs`, `src/facts.rs`, `src/repair.rs`, `src/transaction.rs`, `src/main.rs`, `src/bin/secureprofilectl.rs`):**
  - Added `ensure_dry_run_paths_allowed()` / `is_forbidden_dry_run_path()` checking `etc_root`, `run_root`, `state_dir`, `etc_profiles_dir`, `signatures_dir`, and `trusted_keys_dir`, rejecting relative paths, `..` traversal, and system prefixes (`/etc`, `/run`, `/var/lib`, `/usr/lib/secure-profiled`, `/usr/share/secure-profiled`, `/usr/local/etc`, `/usr/local/var`).
  - Enforced checks at startup (`main.rs`, `secureprofilectl.rs`), in `sync_facts_file()`, `export_host_facts_file_with_paths()`, mutating `run_repair()`, and `TransactionManager::{apply,confirm,rollback}`.
- **D-Bus Properties & Broadcast Signal Privacy (`dbus/io.github.namar66.SecureProfile1.conf`, `src/dbus_service.rs`, `src/bin/secure_profile_notifier.rs`):**
  - Restricted `org.freedesktop.DBus.Properties` to `user="root"`.
  - Removed `profile_name`, `transaction_id`, and `drift_items_json` from `drift_detected` and `transaction_event` signals; `secure-profile-notifier` now re-syncs state via `GetStatus()`.
- **Network `sysctl` Value Validation (`src/validation.rs`, `tests/regressions.rs`):**
  - Rejected enabling `net.ipv4.ip_forward`, `net.ipv6.conf.{all,default}.forwarding`, `*.accept_redirects`, `*.secure_redirects`, `*.accept_source_route`, `*.send_redirects` (`1`) and disabling `*.rp_filter` (`0`).
- **Non-Standard SSH Port Anti-Lockout (`src/sys_ops.rs`, `src/backends/firewalld.rs`):**
  - Added `has_ssh_listener()` and process/`exe` matching (`sshd`, `ssh`, `dropbear`, `dropbear_multi`) in `has_active_remote_ssh_session()` with unit tests.
- **Note:** Default `signature_policy` intentionally remains `off` in `1.4.1-rc.7` until profile signing workflows are finalized.

## `1.4.1-rc.6` (2026-12-20)

- **Strict Managed `sysctl.d` Drop-In Audit (`src/backends/sysctl.rs`):**
  - Removed the `read_proc_sys(key).is_none()` skip from `managed_file_problems()` so tampered or non-compliant values in `/etc/sysctl.d/80-secure-profiled-managed.conf` are detected even when the running kernel does not expose a key.
- **Session-Bus Dry-Run & Startup Rollback Guards (`src/dbus_service.rs`, `src/main.rs`):**
  - Extended `ensure_persistent_mutation_allowed()` to reject default `/run` and `/var/lib/secure-profiled` paths in addition to `/etc` under `--session-bus`.
  - Skipped startup transaction rollback when running with `--session-bus`.
- **Resilient Probe Cleanup & Formatting (`src/advisor.rs`, `src/bin/secureprofilectl.rs`):**
  - Recorded `fs::remove_file()` errors in `cleanup_probe_dropin()` instead of returning early, so `daemon-reload` and unit `restart` are still attempted.
  - Applied the single `rustfmt` adjustment in `redact_json_value()` (`src/bin/secureprofilectl.rs`).

## `1.4.1-rc.5` (2026-12-20)

- **Trust Anchor & Private Key Hardening (`src/signing.rs`):**
  - Enforced `uid == 0` (or the current process UID for tests) and a 4 KiB file-size cap in `load_trusted_keys()` for both directories and `*.pub` files.
  - Added a 4 KiB bounded read (`File::take`) in `load_signing_key()`.
- **Semantic `sysctl.d` Drop-In Audit (`src/backends/sysctl.rs`):**
  - Replaced byte-for-byte comparison of `/etc/sysctl.d/80-secure-profiled-managed.conf` with `parse_managed_conf()` + `managed_file_problems()`, preventing false drift when formatting changes or when `min`/`max` rules persist a compliant host value.
- **Transaction Recovery & Watchdog Fail-Closed (`src/transaction.rs`):**
  - Propagated `save_state()` failures and preserved snapshots in `revert_after_concurrent_rollback_unlocked()` instead of ignoring errors before pruning.
  - Changed `resolve_ctl_binary()` to return `Result<String>`, refusing `apply` if no root-owned, non-writable `secureprofilectl` helper is found.
- **Support Bundle, Probe Cleanup, Systemd & Session-Bus Guards:**
  - Extended `redact_json_value()` in `src/bin/secureprofilectl.rs` to mask sensitive JSON keys (`password`, `passwd`, `secret`, `client_secret`, `token`, `access_token`, `refresh_token`, `api_key`, `authorization`, `private_key`, `credential`, `credentials`) case-insensitively.
  - Updated `cleanup_probe_dropin()` in `src/advisor.rs` to still attempt unit restart even when `daemon-reload` fails, returning combined errors.
  - Added `ensure_persistent_mutation_allowed()` guards to `apply_profile()`, `confirm()`, and `rollback()` in `src/dbus_service.rs` to block default `/etc` writes under `--session-bus`.
  - Removed unused `CAP_AUDIT_WRITE` from `systemd/secure-profiled.service`.

## `1.4.1-rc.4` (2026-12-20)

- **`zbus 6.7.0` Final Compile Fix (`src/main.rs`):**
  - Removed redundant `?` after `builder.serve_at(OBJECT_PATH, service)` (`E0277`).
- **Transaction, Firewalld & Audit Hardening (`src/transaction.rs`, `src/backends/`, `src/repair.rs`, `src/oscap.rs`, `src/signing.rs`, `src/dbus_service.rs`):**
  - Prevented concurrent `confirm` calls from rolling back an already-confirmed transaction in `revert_after_concurrent_rollback_unlocked()`.
  - Reordered `FirewalldBackend::apply_runtime()` to add required/anti-lockout services and switch `default_zone` before removing stale runtime services from the previous zone; added `permanent-service:<svc>` checks to `diff()`/`audit()` and restored/verified previous owned runtime services in `previous_manifest.managed_zone` during `rollback()`.
  - Checked `/etc/sysctl.d/80-secure-profiled-managed.conf` in `SysctlBackend::audit()`, included `sysctl.d/85-secure-profiled-pending.conf` in `cleanup_stale_pending_dropins()`, recorded dirty units before `etc_dropin` writes in `SystemdUnitsBackend::persist_confirmed()`, and expanded `tracked_keys` in `SystemdUnitsBackend::audit()`.
  - Propagated `chgrp` errors in `atomic_write_synced_with_mode()`, rejected invalid XML 1.0 control characters and nested `<TestResult>` blocks in `src/oscap.rs`, hardened `load_signing_key()` / `verify_payload_signature_with_dirs()` (regular file checks, 64 KiB cap) and `detached_sig_target()` canonicalization, and ran `restorecon` on newly written `.sig` files in `src/dbus_service.rs`.
- **Error Reporting, Docs, Packaging & Formatting:**
  - Logged rotation rename errors in `src/audit_log.rs`, non-`NotFound` removal errors in `src/facts.rs`, and `export_host_facts_file()` / stale-sig / offline wizard revert errors in `src/bin/secureprofilectl.rs`.
  - Fixed raw `0x0C` bytes in `man/secureprofilectl.1`, Polkit `.wizard`/`.sign` hint in `kde/secure-profiled-kde`, RPM tarball examples in `README.md`, `printf` newline in `scripts/live-system-diff.sh`, unused `PREV_STATUS` in `scripts/e2e-resolved-rollback.sh`, `Source1` comment in `packaging/secure-profiled.spec`, `--locked` for online builds in `meson.build`, and applied all `rustfmt` adjustments.

## `1.4.1-rc.3` (2026-12-20)

- **`zbus 6.7.0` Bin & Test Builder Fixes (`src/main.rs`, `tests/audit_oscap_repair_edge_cases.rs`, `tests/fake_host_scenarios.rs`):**
  - Removed redundant `?` after `connection::Builder::session()` and `connection::Builder::system()` in `src/main.rs` (both return `zbus::connection::Builder` directly in `zbus 6.7.0`, fixing `E0277` and cascading errors).
  - Removed redundant `.unwrap()` after `zbus::message::Message::method_call(...)` in `tests/audit_oscap_repair_edge_cases.rs` and `tests/fake_host_scenarios.rs` (`method_call()` returns `zbus::message::Builder` directly in `zbus 6.7.0`, fixing `E0599`).

## `1.4.1-rc.2` (2026-12-19)

- **`zbus 6.7.0` Compile, Format & Lockfile Fixes (`src/sys_ops.rs`, `src/bin/secure_profile_notifier.rs`, `Cargo.lock`):**
  - Removed redundant `?` after `FirewallDConfigZoneProxy::builder(&conn).path(zone_obj_path)` in `firewalld_permanent_services()`, `firewalld_add_permanent_service()`, and `firewalld_remove_permanent_service()` (`zbus::proxy::Builder::path()` returns `Builder` directly in `zbus 6.7.0`, fixing `E0277`).
  - Applied the `rustfmt` wrapping adjustment on `type DbusMenuItem` in `src/bin/secure_profile_notifier.rs`.
  - Committed the updated `Cargo.lock` (141 packages, down from 154; `zbus 6.7.0`, `quick-xml 0.41.0`), eliminating the three `unmaintained` warnings (`RUSTSEC-2026-0370`, `RUSTSEC-2026-0371`, `RUSTSEC-2026-0372`) and the duplicate `toml_datetime`/`toml_edit` entries in `cargo-deny`. `.cargo/audit.toml` remains in place solely for `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`, nightly + AVX-512 IFMA/VL only).

## `1.4.1-rc.1` (2026-12-19)

- **`zbus 6.x` Migration (`Cargo.toml`, `src/polkit.rs`, `src/sys_ops.rs`, `src/transaction.rs`, `src/bin/secure_profile_notifier.rs`):**
  - Upgraded `zbus` from `5.0` (`features = ["tokio"]`) to `6.0` with explicit `features = ["tokio", "proxy", "service"]` (required because `zbus 6` gates `proxy` and `object_server`/`interface` behind separate feature flags).
  - Replaced deprecated `zbus::zvariant::Value` and `zbus::zvariant::OwnedObjectPath` aliases with `zbus::Variant` and `zbus::OwnedObjectPath` in `src/polkit.rs`, `src/sys_ops.rs`, `src/transaction.rs`, and `src/bin/secure_profile_notifier.rs` (keeping `serde_json::Value` untouched).
  - Note: run `cargo update -p zbus` locally to regenerate `Cargo.lock` with the real `zbus 6.x` dependency graph and checksums before running `--locked` builds, CI, or offline RPM vendoring.

## `1.4.0` (2026-12-19)

Stable release consolidating all features, hardening, and fixes from `1.4.0-alpha.1` through `1.4.0-rc.7` (no source code changes since `1.4.0-rc.7`; `Cargo.lock` committed with `quick-xml 0.41.0`):

- **Systemd Unit Hardening & `systemd-resolved` Permissions (`systemd/secure-profiled.service`, `systemd/secure-profiled-tmpfiles.conf`, `src/backends/resolved.rs`):**
  - Restored full sandboxing (`After=`, `StateDirectory=secure-profiled` `0700`, `RuntimeDirectory=secure-profiled`, `RuntimeDirectoryPreserve=yes`, `PrivateDevices=yes`, `ProtectKernelLogs=yes`, `ProtectHostname=yes`, `RestrictNamespaces=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, `SystemCallErrorNumber=EPERM`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `NoNewPrivileges=true` verified under SELinux enforcing, `/proc` removed from `ReadWritePaths`; `ProtectProc=invisible` intentionally omitted for `GetPosture` socket-to-process mapping) and added `d /run/secure-profiled 0755 root root -` to `systemd/secure-profiled-tmpfiles.conf`.
  - Switched `UMask=0027` to `UMask=0022` and added `ResolvedBackend::write_dropin()` enforcing `0644` file / `0755` directory permissions so the unprivileged `systemd-resolve` user can always read managed drop-ins (verified 10/10 profiles with `0 drift` on live Fedora 45 VM).
- **D-Bus Authorization, Concurrency & Caching (`polkit/`, `src/dbus_service.rs`, `src/validation.rs`):**
  - Added dedicated `.audit` and `.wizard` Polkit actions (`.apply` implies `.confirm`, `.rollback`, and `.audit`), 10s TTL caches for `GetCapabilities()` and `GetPosture()` invalidated on mutations/drift, serialized live `SuggestWizardProfile(probe_units=true)` and `ApplyProfile()` loading under `mutation_lock`, and released `last_drift_fingerprint` lock before I/O.
  - Extended `validate_critical_units_guard()` to cover `[services.hardening].optional_targets` and expanded the `sysctl` denylist (`core_pattern`, `core_pipe_limit`, `modprobe`, `hotplug`, `poweroff_cmd`, `kernel.random.{boot_id,uuid,entropy_avail}`, `*.secret`).
- **Audit Trail & Support Bundle Hardening (`src/audit_log.rs`, `src/bin/secureprofilectl.rs`, `man/secureprofilectl.1`, `README.md`):**
  - Increased rotation retention to `MAX_AUDIT_LOG_BACKUPS = 5` and mirrored audit events to `journald` via `tracing::info!(target: "secure_profiled::audit", ...)` using Debug (`?`) escaping against log injection.
  - Added `support-bundle --redact` (best-effort) with recursive `serde_json::Value` redaction, IPv6 `%zone` and FQDN/short hostname masking, absolute `/usr/bin`/`/bin` binary resolution, and ancestor symlink checks (`ensure_no_unsafe_bundle_symlinks()`).
- **OpenSCAP Parser & Supply-Chain Security (`src/oscap.rs`, `Cargo.toml`, `Cargo.lock`):**
  - Replaced the manual XML parser with `quick-xml = "0.41"` (`0.41.0` locked, resolving `RUSTSEC-2026-0194` and `RUSTSEC-2026-0195`), tracking `<rule-result>` nesting depth, rejecting non-regular files with bounded reads, handling `Event::GeneralRef` and attribute decoding in a single pass with XML 1.0 whitespace normalization (`unescape_xml_attr_value()` / `resolve_xml_entity_ref()`).
  - `zbus` stays on `5.x` (`5.19.0`) for `1.4.0` (`cargo audit` reports 0 vulnerabilities and 3 upstream `unmaintained` warnings for `zbus_names 4.3.5` [`RUSTSEC-2026-0371`], `zvariant 5.15.1` [`RUSTSEC-2026-0370`], and `zvariant_derive 5.15.1` [`RUSTSEC-2026-0372`]); migration to `zbus 6.x` is deferred to a follow-up release.
- **Test Determinism & Live E2E (`src/sys_ops.rs`, `src/capabilities.rs`, `scripts/e2e-resolved-rollback.sh`):**
  - Routed SELinux enforce probes through `SystemOps::selinux_enforce()` so tests behave identically under `setenforce 0` and `1`, and added `scripts/e2e-resolved-rollback.sh`.

## `1.4.0-rc.7` (2026-12-19)

- **`quick-xml 0.41` Compile & Format Fixes (`src/oscap.rs`):**
  - Fixed `E0061` on `attr.normalized_value()` (which requires `quick_xml::XmlVersion` in `0.41.0`) by reading `attr.value` as UTF-8 and decoding attributes in a single pass via `unescape_xml_attr_value()` reusing `resolve_xml_entity_ref()` (with XML 1.0 whitespace normalization for literal `\r\n`/`\r`/`\n`/`\t`, preserving character references such as `&#10;`/`&#38;`).
  - Applied the `rustfmt` adjustment reported for `dec.parse::<u32>().with_context(...)` in `resolve_xml_entity_ref()`.

## `1.4.0-rc.6` (2026-12-19)

- **Security Dependency Update (`Cargo.toml`, `src/oscap.rs`):**
  - Upgraded `quick-xml` from `"0.37"` to `"0.41"` to resolve `RUSTSEC-2026-0194` (O(N²) duplicate attribute check) and `RUSTSEC-2026-0195` (unbounded namespace declaration allocation in `NsReader`).
  - Migrated `src/oscap.rs` to the `quick-xml 0.41` API: switched `attr.unescape_value()` to `attr.normalized_value()`, read `Event::Text` as UTF-8 bytes (`std::str::from_utf8(e.as_ref())`), and handled `Event::GeneralRef` with single-pass `resolve_xml_entity_ref()` supporting XML predefined and numeric/hex character references (rejecting null and out-of-range code points and unknown entities).
  - Note: run `cargo update -p quick-xml` once locally to refresh `Cargo.lock` with the real `quick-xml 0.41.x` checksum before running `--locked` builds, CI, or offline RPM vendoring.
  - Note: `zbus` stays on `5.0` for `1.4.0`; migration to `zbus 6.x` is deferred to a follow-up release.

## `1.4.0-rc.5` (2026-12-19)

- **`systemd-resolved` Drop-in Permissions Fix (`systemd/secure-profiled.service`, `src/backends/resolved.rs`, `tests/fake_host_scenarios.rs`):**
  - Switched `systemd/secure-profiled.service` from `UMask=0027` to `UMask=0022` so managed drop-ins in `/etc/systemd/resolved.conf.d` (and `/run/systemd/resolved.conf.d`) are readable by the unprivileged `systemd-resolve` daemon user (`UMask=0027` caused `0640 root:root` drop-ins to fail with `Permission denied` on `systemd-resolved` reload/restart; sensitive files still enforce `0700`/`0600`/`facts_mode` explicitly).
  - Hardened `ResolvedBackend::write_dropin()` to explicitly write drop-ins with mode `0644` (`atomic_write_synced_with_mode`) and ensure `resolved.conf.d` has mode `0755`, self-healing existing `0640`/`0750` artifacts on the next `apply`/`confirm`.
  - Extended `resolved_extended_options_render_reset_dns_and_detect_shadowing` to assert `0755` directory and `0644` file permissions.
- **Formatting (`src/bin/secureprofilectl.rs`):**
  - Applied the 3 `rustfmt` adjustments reported on `1.4.0-rc.4`.

## `1.4.0-rc.4` (2026-12-19)

- **Systemd Unit Hardening & Startup Ordering (`systemd/secure-profiled.service`, `systemd/secure-profiled-tmpfiles.conf`):**
  - Restored full sandboxing directives dropped in `alpha.4`: `Documentation=`, `After=dbus.service polkit.service systemd-sysctl.service firewalld.service systemd-resolved.service`, `StateDirectory=secure-profiled`, `StateDirectoryMode=0700`, `RuntimeDirectory=secure-profiled`, `RuntimeDirectoryPreserve=yes`, `PrivateDevices=yes`, `ProtectKernelLogs=yes`, `ProtectHostname=yes`, `RestrictNamespaces=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, and `SystemCallErrorNumber=EPERM`.
  - Intentionally kept `ProtectProc=invisible` omitted (required for `GetPosture` `/proc/<pid>/{fd,exe}` socket mapping), dropped `/proc` from `ReadWritePaths` (redundant under `ProtectKernelTunables=false`), tightened `RestrictAddressFamilies` to `AF_UNIX AF_INET AF_INET6` (dropping `AF_NETLINK` while preserving fallback DNS checks when `systemd-resolved` is inactive), kept `NoNewPrivileges=true` (verified on Fedora 45 SELinux enforcing), and added `d /run/secure-profiled 0755 root root -` to `systemd/secure-profiled-tmpfiles.conf`.
- **Support Bundle Redaction & Archive Hardening (`src/bin/secureprofilectl.rs`, `man/secureprofilectl.1`, `README.md`):**
  - Replaced line-based `"user"` matching with recursive `serde_json::Value` redaction (`redact_support_json` / `redact_json_value`) for all `.json` bundle files, handling compact JSON, arbitrary whitespace, multiple nested `"user"` fields per line, and escaped quotes while preserving JSON keys and `"root"`/`"unknown"`.
  - Resolved `uname`, `rpm`, `journalctl`, and `tar` strictly from `/usr/bin` or `/bin` (`resolve_system_bin()`) instead of `$PATH`.
  - Added ancestor symlink verification (`ensure_no_unsafe_bundle_symlinks()`) rejecting symlinked immediate parent directories and any non-root symlinked ancestors while allowing root-owned OS symlinks (e.g. `/home -> /var/home`).
  - Documented the best-effort nature of `--redact` in CLI output, `man/secureprofilectl.1`, and `README.md`.
- **Audit Log `journald` Mirror Hardening (`src/audit_log.rs`):**
  - Switched string fields in `tracing::info!(target: "secure_profiled::audit", ...)` from Display (`%`) to Debug (`?`) to escape newlines and control characters and prevent log injection.

## `1.4.0-rc.3` (2026-12-19)

- **Syntax Fix (`src/bin/secureprofilectl.rs`):**
  - Fixed unescaped double quotes inside string literals in `redact_json_user_field()` and the JSON redaction assertions in `support_bundle_redact_masks_pii_ips_host_and_secret_lines` (`E0762`).

## `1.4.0-rc.2` (2026-12-19)

- **RC.1 Security & Logic Audit Fixes (`src/`, `scripts/`, `tests/`):**
  - **Critical Units Guard (`src/validation.rs`):** Extended `validate_critical_units_guard()` to check `[services.hardening].optional_targets` in addition to `targets` and `services.overrides`, closing a bypass that allowed sandboxing critical units such as `polkit.service`, `dbus-broker.service`, `secure-profiled.service`, or `emergency.service`.
  - **D-Bus Concurrency & Cache Consistency (`src/dbus_service.rs`):**
    - Serialized `SuggestWizardProfile` with `probe_units = true` under `mutation_lock` and invalidated read caches afterwards.
    - Moved `loader.load_resolved()` inside `mutation_lock` in `apply_profile()` to prevent races against `save_custom_profile(..., sign_after_save=true)`.
    - Dropped `last_drift_fingerprint` mutex before audit logging, D-Bus signaling, cache invalidation, and facts export in `check_runtime_drift_once()`, and invalidated read caches on drift detection, `generate_keypair()`, `sign_profile()`, and failed `confirm()`/`rollback()` transitions.
  - **OpenSCAP `quick-xml` Parser Hardening (`src/oscap.rs`):**
    - Tracked element nesting depth inside `<rule-result>` so nested `<result>` tags inside `<check>` or `<message>` cannot override the direct `<xccdf:result>` child.
    - Eliminated double XML parsing for reports without `<TestResult>` blocks.
    - Hardened `import_oscap_arf_file()` to open the file once, reject non-regular files (such as FIFOs/devices), and cap reads via `Read::take(MAX_OSCAP_XML_BYTES + 1)`.
  - **Support Bundle Redaction (`src/bin/secureprofilectl.rs`):**
    - Handled full IPv6 interface zone suffixes (`fe80::1%eth0`, `fe80::2%wlp3s0`), collected both `/etc/hostname` and `/proc/sys/kernel/hostname` (including short names from FQDNs), preserved JSON keys (`"user":`, `"status":`) when local usernames collide with field names, and masked non-root/non-unknown `"user": "..."` values in JSON files (e.g. LDAP/SSSD accounts).
  - **Deterministic SELinux Capability Probe & E2E Script Polish (`src/capabilities.rs`, `scripts/e2e-resolved-rollback.sh`, `tests/audit_oscap_repair_edge_cases.rs`):**
    - Routed `probe_selinux()` through `ops.selinux_enforce()` and added `selinux_enforce()` to `MockSystemOps`.
    - Fixed escaped quotes and `printf '%s\n'` newlines in `scripts/e2e-resolved-rollback.sh`.
    - Added regression tests covering `optional_targets` critical-unit rejection, nested `<result>` / orphan `<rule-result>` XML parsing, deterministic SELinux capability probing, and extended `--redact` edge cases.

## `1.4.0-rc.1` (2026-12-19)

First release candidate of the `1.4.0` cycle consolidating all changes from `1.4.0-alpha.1` through `1.4.0-alpha.7`:

- **Clippy & Lockfile (`src/oscap.rs`, `Cargo.lock`):**
  - Fixed `clippy::collapsible_match` in `parse_oscap_xml_internal()` by collapsing `current_rule_result.is_none()` into the `Event::Empty` `match` guard.
  - Committed the updated `Cargo.lock` including `quick-xml 0.37.5` and synced `secure-profiled` to `1.4.0-rc.1`.
- **Summary of `1.4.0` Cycle Additions (from `alpha.1`–`alpha.7`):**
  - 10s TTL read cache on `GetCapabilities()` and `GetPosture()` (`src/dbus_service.rs`).
  - Fine-grained Polkit `.audit` and `.wizard` actions (`polkit/io.github.namar66.SecureProfile1.policy`).
  - Increased audit log retention (`MAX_AUDIT_LOG_BACKUPS = 5`) and `journald` mirror via `tracing`.
  - `secureprofilectl support-bundle --redact` for masking usernames, `/home` paths, hostnames, non-loopback IPs, `via_sudo_uid`, and sensitive log lines.
  - Live VM E2E rollback test `scripts/e2e-resolved-rollback.sh` for extended `[network.resolved]` options.
  - Verified `systemd/secure-profiled.service` hardening with `CapabilityBoundingSet` (`CAP_SYS_PTRACE`, `CAP_SYS_RESOURCE`, etc.) and `/proc` in `ReadWritePaths`.
  - Expanded `sysctl` denylist in `src/validation.rs` (`core_pattern`, `modprobe`, `hotplug`, `poweroff_cmd`, `kernel.random.*`, `*.secret`).
  - Deterministic `SystemOps::selinux_enforce()` abstraction so tests pass identically under `setenforce 0` and `setenforce 1`.
  - Replaced manual XML parser in `src/oscap.rs` with `quick-xml = "0.37"`.

## `1.4.0-alpha.7` (2026-12-19)

- **OpenSCAP XML Parser (`src/oscap.rs`, `Cargo.toml`):**
  - Replaced the hand-rolled XML parser (`decode_xml_entities`, `find_tag_end`, `extract_xml_attr`, `find_closing_tag`, `extract_child_element_text`) with `quick-xml = "0.37"` using `Reader::from_str`, `local_name()`, attribute/text unescaping, CDATA handling, and explicit unclosed-tag checks.
  - Note: run `cargo update -p secure-profiled` or `cargo test` (without `--locked`) once locally to add `quick-xml` to `Cargo.lock` and regenerate `vendor/` for offline RPM builds.
- **Clippy Cleanup (`src/posture.rs`):**
  - Removed unused `std::fs` and `std::path::Path` imports flagged after `SystemOps::selinux_enforce()` migration.

## `1.4.0-alpha.6` (2026-12-19)

- **Deterministic SELinux Handling in Tests (`src/sys_ops.rs`, `src/transaction.rs`, `src/posture.rs`, `tests/fake_host_scenarios.rs`):**
  - Added `SystemOps::selinux_enforce(&self) -> Result<Option<String>>` (defaulting to reading `/sys/fs/selinux/enforce` on live hosts) and routed both `TransactionManager::audit()` and `evaluate_posture_report()` through it.
  - Overrode `selinux_enforce()` on `FakeHost` to return `Ok(Some("1".to_string()))` so `tests/fake_host_scenarios.rs` passes identically under both `setenforce 0` and `setenforce 1`.

## `1.4.0-alpha.5` (2026-12-19)

- **Expanded `sysctl` Denylist (`src/validation.rs`, `tests/regressions.rs`):**
  - Blocked additional secret and command-execution sysctl keys: `kernel.core_pattern`, `kernel.core_pipe_limit`, `kernel.modprobe`, `kernel.hotplug`, `kernel.poweroff_cmd`, `kernel.random.{boot_id,uuid,entropy_avail}`, and `*.secret` (in addition to `net.ipv4.tcp_fastopen_key` and `*.stable_secret`).
- **Finalized `systemd/secure-profiled.service` Hardening:**
  - Added `CAP_SYS_PTRACE`, `CAP_SYS_RESOURCE`, and `/proc` in `ReadWritePaths` (verified on live Fedora 45 VM across all 10 curated/custom profiles).

## `1.4.0-alpha.4` (2026-12-19)

- **Systemd Unit Hardening (`systemd/secure-profiled.service`):**
  - Added `systemd/secure-profiled.service` with conservative `CapabilityBoundingSet` (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_CHOWN`, `CAP_FOWNER`, `CAP_SETGID`, `CAP_AUDIT_WRITE`), `ReadWritePaths` for `/var/lib/secure-profiled`, `/run`, `/etc/secure-profiled`, `/etc/sysctl.d`, `/etc/systemd/resolved.conf.d`, and `/etc/systemd/system`, and `ProtectKernelTunables=false` for runtime `sysctl` writes.
- **E2E Script Fix (`scripts/e2e-resolved-rollback.sh`):**
  - Fixed `read_etc_hosts`, `cache_from_localhost`, and `resolve_unicast_single_label` in the temporary test profile to use string values (`"yes"` / `"no"`) matching the `[network.resolved]` schema.

## `1.4.0-alpha.3` (2026-12-19)

- **Live VM E2E Test for `[network.resolved]` (`scripts/e2e-resolved-rollback.sh`):**
  - Added a standalone root VM test script verifying that `dns_stub_listener = "no"` paired with the extended `[network.resolved]` options and `[checks].verify_dns_host` triggers an automatic pre-confirm rollback, removes `/run/systemd/resolved.conf.d/85-secure-profiled-pending.conf`, preserves `/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf`, clears `pending_transaction`, and leaves `systemd-resolved.service` active.
- **Alpha.2 Formatting & Clippy Fixes (`src/bin/secureprofilectl.rs`):**
  - Removed extra blank line before `struct RedactConfig`, collapsed nested `if` in `RedactConfig::from_host()`, and replaced `sort_by` with `sort_by_key(|a| std::cmp::Reverse(a.len()))`.

## `1.4.0-alpha.2` (2026-12-19)

- **Support Bundle Redaction (`src/bin/secureprofilectl.rs`, `man/secureprofilectl.1`, `README.md`):**
  - Added `--redact` flag to `secureprofilectl support-bundle` using zero-dependency Rust helpers to mask non-system usernames (`uid >= 1000` plus `SUDO_USER`/`USER`/`LOGNAME`), `/home/<user>` paths, `via_sudo_uid=<n>`, hostnames (`/etc/hostname`), non-loopback/non-unspecified IPv4 and IPv6 addresses (preserving `127.0.0.1`, `0.0.0.0`, `::1`, and timestamps), and `journalctl`/warning lines containing sensitive keywords (`password`, `passwd`, `secret`, `bearer `, `authorization:`, `private key`, `api_key`, `access_token`).
  - Recorded `Redacted  : true|false` in `meta.txt` and added unit test `support_bundle_redact_masks_pii_ips_host_and_secret_lines`.
- **Test Fix (`tests/regressions.rs`):**
  - Included the escaped-quote fix in `audit_logger_reads_multi_rotated_backups_oldest_first`.

## `1.4.0-alpha.1` (2026-12-19)

- **P1 Multi-User Authorization, Read Caching & Audit Retention (`polkit/`, `src/`, `tests/`, `SECURITY.md`):**
  - **TTL Cache for Read Methods (`src/dbus_service.rs`):** Added a 10s TTL cache (`READ_CACHE_TTL`) for `GetCapabilities()` and `GetPosture()` (matching `RepairScan()`), invalidated automatically on `apply_profile()`, `confirm()`, `rollback()`, `save_custom_profile()`, and `drift_cleared`.
  - **Fine-Grained Polkit Actions (`polkit/io.github.namar66.SecureProfile1.policy`, `src/dbus_service.rs`, `SECURITY.md`):** Added dedicated `.audit` (for `Audit()`, `TriggerDriftCheck()`, `RepairScan()`, and `GetHistory()`) and `.wizard` (for `SuggestWizardProfile()` without `probe_units` and unsigned `SaveCustomProfile()`) actions; `.apply` now implies `.confirm`, `.rollback`, and `.audit`.
  - **Audit Log Retention & `journald` Mirror (`src/audit_log.rs`, `tests/regressions.rs`):** Increased rotation retention from 1 backup to `MAX_AUDIT_LOG_BACKUPS = 5` (`audit.jsonl.1`..`audit.jsonl.5`, oldest-first reads) and mirrored audit entries via structured `tracing::info!(target: "secure_profiled::audit", ...)` for native `journald` capture without extra dependencies. Added regression test `audit_logger_reads_multi_rotated_backups_oldest_first`.

## `1.3.2` (2026-12-19)

Stable maintenance release consolidating P0 supply-chain and hygiene hardening from `1.3.2-rc.1` through `1.3.2-rc.3` (no functional changes since `1.3.2-rc.3`):

- **Reproducible Builds (`Cargo.lock`, `scripts/bundle.py`, `scripts/build-rpm.sh`):**
  - Committed `Cargo.lock` (format v4, 153 packages) to the repository and bundle, and stopped excluding it in `scripts/bundle.py` and `scripts/build-rpm.sh` so `meson.build` builds offline with `--locked`.
- **CI, Supply-Chain Policy & Governance (`.github/workflows/ci.yml`, `deny.toml`, `.cargo/audit.toml`, `SECURITY.md`):**
  - Added GitHub Actions workflow (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `bash -n`, JSON/XML policy checks, `tests/test_kde_frontend.py`, and enforced `cargo-deny` + `rustsec/audit-check`).
  - Added `deny.toml` (unused licenses trimmed) and `.cargo/audit.toml` documenting the scoped exception for `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` via `ed25519-dalek 2.2.0`, affecting only `nightly` builds with AVX-512 IFMA/VL).
  - Added `SECURITY.md` covering private vulnerability disclosure, the trust model, and the `stable` Rust release toolchain requirement.
- **Security Hygiene (`src/signing.rs`, `src/backends/mod.rs`, `desktop/`, `kde/`, `tests/`):**
  - Hardened `load_trusted_keys()` to skip symlinked or group/world-writable (`mode & 0o022 != 0`) `trusted-keys.d` directories and `*.pub` files, with regression test `load_trusted_keys_rejects_symlinks_and_writable_keys` (using `std::slice::from_ref`).
  - Removed the bare `PATH` `"chgrp"` fallback in `atomic_write_synced_with_mode()`, allowing only `/usr/bin/chgrp` or `/bin/chgrp`.
  - Switched remaining Cockpit launcher URLs in `desktop/io.github.namar66.SecureProfile1.desktop` and `kde/secure-profiled-kde` (plus `tests/test_kde_frontend.py`) from `http://` to `https://`.
  - Updated RPM tarball version examples in `README.md` from `1.3.1` to `1.3.2`.

## `1.3.2-rc.3` (2026-12-19)

- **Supply-Chain Audit Policy & CI Enforcement (`deny.toml`, `.cargo/audit.toml`, `.github/workflows/ci.yml`, `SECURITY.md`):**
  - Ignored `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` via `ed25519-dalek 2.2.0` `^4`) with rationale in `deny.toml` and new `.cargo/audit.toml`: the bug affects only `nightly` builds targeting AVX-512 IFMA/VL, not `stable` builds.
  - Removed 4 unused license entries (`BSD-2-Clause`, `ISC`, `Zlib`, `CC0-1.0`) reported by `cargo deny check` from `deny.toml`.
  - Removed `continue-on-error: true` from both `EmbarkStudios/cargo-deny-action@v2` and `rustsec/audit-check@v2` in `.github/workflows/ci.yml` so future advisories or policy regressions fail CI.
  - Documented the `stable` Rust toolchain requirement in `SECURITY.md`.
  - Synced `secure-profiled` version in `Cargo.lock` to `1.3.2-rc.3`.

## `1.3.2-rc.2` (2026-12-19)

- **RC.1 Clippy Fix & Lockfile (`tests/regressions.rs`, `Cargo.lock`, `README.md`):**
  - Fixed `clippy::cloned_ref_to_slice_refs` in `load_trusted_keys_rejects_symlinks_and_writable_keys` by passing `std::slice::from_ref(&keys_dir)` instead of `&[keys_dir.clone()]`.
  - Added the generated `Cargo.lock` (format v4, 153 packages, synced to `1.3.2-rc.2`) to the repository and bundle for reproducible `--locked` builds.
  - Updated the RPM archive filename example in `README.md` from `1.3.1` to `1.3.2`.

## `1.3.2-rc.1` (2026-12-19)

- **P0 Supply-Chain & Hygiene Hardening (`scripts/`, `.github/`, `src/`, `desktop/`, `kde/`, `tests/`):**
  - **Reproducible Builds (`scripts/bundle.py`, `scripts/build-rpm.sh`):** Stopped excluding `Cargo.lock` from bundles and RPM staging (`meson.build` already passes `--locked` automatically when `Cargo.lock` is present).
  - **CI & Governance (`.github/workflows/ci.yml`, `deny.toml`, `SECURITY.md`):** Added GitHub Actions workflow (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `bash -n`, XML/JSON validation, `tests/test_kde_frontend.py`, plus `cargo-deny` and `rustsec/audit-check`), license/advisory policy (`deny.toml`), and private vulnerability disclosure policy (`SECURITY.md`).
  - **HTTPS Cockpit Links (`desktop/io.github.namar66.SecureProfile1.desktop`, `kde/secure-profiled-kde`, `tests/test_kde_frontend.py`):** Switched remaining `http://localhost:9090/secure-profiled` launcher URLs to `https://` to match `secure-profile-notifier`.
  - **Trusted Key Loading (`src/signing.rs`, `tests/regressions.rs`):** Hardened `load_trusted_keys()` to skip symlinked or group/world-writable (`mode & 0o022 != 0`) `trusted-keys.d` directories and `*.pub` files, with regression test `load_trusted_keys_rejects_symlinks_and_writable_keys`.
  - **Absolute `chgrp` Lookup (`src/backends/mod.rs`):** Removed the bare `PATH` `"chgrp"` fallback in `atomic_write_synced_with_mode()`, invoking only `/usr/bin/chgrp` or `/bin/chgrp` and warning cleanly if neither exists.

## `1.3.1` (2026-12-19)

Stable release consolidating all features, baseline hardening updates, and multi-pass audit fixes from `1.3.1-rc.1` through `1.3.1-rc.3` (no functional changes since `1.3.1-rc.3`):

- **Expanded `sysctl` Hardening Baseline & Allowlist (`profiles/base.toml`, `src/validation.rs`, `src/posture.rs`, `src/oscap.rs`, `scripts/live-system-diff.sh`):**
  - Added baseline IPv4/MPTCP defaults inherited by all curated profiles: `net.ipv4.conf.all.secure_redirects = 0`, `net.ipv4.conf.default.secure_redirects = 0`, `net.ipv4.tcp_rfc1337 = 1`, and `net.mptcp.enabled = 0` *(compatibility note: applications or VPNs requiring Multipath TCP should override `"net.mptcp.enabled" = 1` in a derived child profile or `overrides.d` drop-in)*.
  - Expanded `ALLOWED_SYSCTL_EXACT` with 24 additional Linux 7.3 hardening knobs (`net.mptcp.enabled`, `dev.tty.*`, `kernel.io_uring_*`, `vm.memfd_noexec`, `vm.mmap_rnd*`, `crypto.af_alg_restrict`, `abi.vsyscall32`, `user.max_*_namespaces`, etc.), explicitly blocked secret sysctl keys (`net.ipv4.tcp_fastopen_key`, `*.stable_secret`), and added a conservative monotonic guard for `vm.memfd_noexec` (`target > prev`).
  - Fixed `net.ipv4.tcp_rfc1337` `risk_description` in `src/posture.rs` to describe the disabled state (`0`).
- **Extended Opt-In `systemd-resolved` Schema & Validation (`src/profile.rs`, `src/backends/resolved.rs`, `src/validation.rs`):**
  - Added 7 opt-in `[network.resolved]` settings (unset in curated profiles so existing scores and DNS providers stay unchanged): `resolve_unicast_single_label`, `cache`, `cache_from_localhost`, `read_etc_hosts`, `dns_stub_listener`, `dns`, and `fallback_dns`.
  - Emits explicit empty resets (`DNS=`, `FallbackDNS=`) before list values, shares `read_config_hierarchy()` with `src/posture.rs`, audits drop-in shadowing for all 7 new settings, and restricts `parse_resolved_file()` strictly to `[Resolve]` sections.
  - Strictly validates DNS lists (max 16 entries, IPv4/IPv6/`[IPv6]:port` parsing rejecting port `0`, unspecified/multicast/broadcast addresses including IPv4-mapped IPv6 forms such as `::ffff:0.0.0.0`, and RFC-style `#sni` hostnames). Note that interface-scoped IPv6 literals (`fe80::1%eth0`) are rejected by `std::net::IpAddr`, and `[checks].verify_dns_host` is recommended whenever setting `dns_stub_listener = "no"`.
- **Audit, Repair, `--auto-confirm` & Durability Fixes (`src/backends/sysctl.rs`, `src/backends/mod.rs`, `src/repair.rs`, `src/bin/secureprofilectl.rs`):**
  - Shared `SYSCTL_KERNEL_MISSING` (`"<not supported by kernel>"`) across `SysctlBackend::audit()` and exported `partition_unverified_audit_items()`, excluding only kernel-absent sysctls (e.g. `net.mptcp.enabled` without `CONFIG_MPTCP`) while keeping missing required units, unreadable sysctls, and unavailable `systemd-resolved` D-Bus properties blocking.
  - Reused `partition_unverified_audit_items()` in both D-Bus and `--offline` `apply --auto-confirm` branches so unverified `Unsupported` controls are not treated as compliant.
  - Propagated `File::open(parent)` and `dir_file.sync_all()` errors in `atomic_write_synced_with_mode()` instead of ignoring them with `.ok()`, preventing `confirm` from disarming the external rollback watchdog without confirmed directory durability.
- **Formatting, Tests & Documentation:**
  - Applied `cargo fmt` adjustments across `src/oscap.rs`, `tests/fake_host_scenarios.rs`, and `tests/regressions.rs`, and added unit/regression tests covering DNS literal rejection, `[Resolve]` section boundaries, `SYSCTL_KERNEL_MISSING` partitioning, and extended `resolved` drop-in shadowing.

## `1.3.1-rc.3` (2026-12-19)

- **RC.2 Multi-Audit Fixes & Formatting (`src/`, `tests/`, `README.md`):**
  - **Missing Kernel Sysctl Handling (`src/backends/sysctl.rs`, `src/repair.rs`, `src/bin/secureprofilectl.rs`):**
    - Shared `SYSCTL_KERNEL_MISSING` (`"<not supported by kernel>"`) between `SysctlBackend::audit()` and exported `partition_unverified_audit_items()`.
    - Excluded only kernel-absent sysctls (e.g. `net.mptcp.enabled` on kernels built without `CONFIG_MPTCP`) from `unsupported` in `partition_unverified_audit_items()`, so `--fix-safe` dirty-marker cleanup, `--rebuild-state`, and idempotent `--auto-confirm` do not stay stuck forever while missing required units, unreadable sysctls, and unavailable `systemd-resolved` D-Bus properties still remain blocking.
  - **Idempotent `--auto-confirm` Verification (`src/bin/secureprofilectl.rs`):**
    - Updated both online (D-Bus) and `--offline` `apply --auto-confirm` paths to reuse `partition_unverified_audit_items()` instead of checking only `status != AuditStatus::Drift`, preventing unverified `Unsupported` checks from being treated as fully compliant (with a stderr note explaining why re-apply is proceeding).
  - **`systemd-resolved` Section-Aware Parser (`src/backends/resolved.rs`):**
    - Updated `ResolvedBackend::parse_resolved_file()` to track section headers and parse directives strictly inside `[Resolve]`, ignoring keys placed before `[Resolve]` or under other sections such as `[Other]`.
  - **Durable Directory `fsync()` (`src/backends/mod.rs`):**
    - Propagated `File::open(parent)` and `dir_file.sync_all()` errors with context in `atomic_write_synced_with_mode()` instead of ignoring them with `.ok()`, preventing `confirm` from disarming the external rollback watchdog if directory durability is not confirmed.
  - **Stricter DNS Server Address Validation (`src/validation.rs`):**
    - Rejected unspecified (`0.0.0.0`, `::`), multicast, and IPv4 broadcast addresses (including `:port` and IPv4-mapped IPv6 forms such as `::ffff:0.0.0.0`) in `validate_resolved_dns_list()`, and added `dns_address_tests`. Documented that interface-scoped IPv6 literals (`fe80::1%eth0`) are rejected by `std::net::IpAddr` and recommended setting `[checks].verify_dns_host` when using `dns_stub_listener = "no"`.
  - **Formatting & Tests (`tests/fake_host_scenarios.rs`, `tests/regressions.rs`):**
    - Applied both `rustfmt` adjustments from `cargo-fmt-1.3.1-rc2.txt`.
    - Added regression tests `resolved_parser_respects_resolve_section_boundaries` and `partition_unverified_excludes_only_kernel_missing_sysctls`.
  - **Compatibility Note (`profiles/base.toml`):**
    - `net.mptcp.enabled = 0` remains enabled by default in `profiles/base.toml` (inherited by all curated profiles, including `desktop-gaming` and `cis-workstation-l1`). Applications or VPNs requiring Multipath TCP should set `"net.mptcp.enabled" = 1` in a derived child profile or `overrides.d` drop-in.

## `1.3.1-rc.2` (2026-12-18)

- **Extended `systemd-resolved` Schema, Drop-in Shadowing Audit & RC.1 Polish (`src/`, `tests/`):**
  - Applied the single `rustfmt` adjustment reported by `cargo fmt --check` on `1.3.1-rc.1` (`src/oscap.rs:465`).
  - Fixed `net.ipv4.tcp_rfc1337` `risk_description` in `src/posture.rs` to describe the risk when disabled (`0`) rather than the behavior when enabled (`1`).
  - Extended `[network.resolved]` (`ResolvedConfig` in `src/profile.rs`) with 7 opt-in settings (left unset in curated profiles so existing scores and DNS providers remain untouched): `resolve_unicast_single_label`, `cache` (`yes` / `no` / `no-negative`), `cache_from_localhost`, `read_etc_hosts`, `dns_stub_listener` (`yes` / `no` / `udp` / `tcp`), `dns`, and `fallback_dns`.
  - Added strict validation in `src/validation.rs` (canonical option values, max 16 DNS entries, IPv4/IPv6/`[IPv6]:port` parsing via `std::net` rejecting port `0`, and RFC-style `#sni` hostname checks).
  - Updated `ResolvedBackend` (`src/backends/resolved.rs`) to emit empty reset assignments (`DNS=`, `FallbackDNS=`) before list values, share `read_config_hierarchy()` (with `;` comment and additive `DNS`/`FallbackDNS` handling) with `src/posture.rs`, and audit drop-in shadowing for all 7 new settings.
  - Added `..ResolvedConfig::default()` in `src/advisor.rs` and added validation + drop-in shadowing tests in `tests/regressions.rs` and `tests/fake_host_scenarios.rs`.

## `1.3.1-rc.1` (2026-12-18)

- **Expanded `sysctl` Hardening Baseline & Allowlist (`profiles/base.toml`, `src/validation.rs`, `src/posture.rs`, `src/oscap.rs`, `scripts/live-system-diff.sh`, `tests/`):**
  - Added baseline IPv4 and MPTCP hardening defaults to `profiles/base.toml` (inherited by all curated profiles) and `BASELINE_CONTROLS` in `src/posture.rs`: `net.ipv4.conf.all.secure_redirects = 0`, `net.ipv4.conf.default.secure_redirects = 0`, `net.ipv4.tcp_rfc1337 = 1`, and `net.mptcp.enabled = 0`.
  - Expanded `ALLOWED_SYSCTL_EXACT` in `src/validation.rs` with 24 kernel/TTY/VM/crypto/ABI/MPTCP/namespace hardening knobs observed on Linux 7.3.9 (`net.mptcp.enabled`, `dev.tty.ldisc_autoload`, `dev.tty.legacy_tiocsti`, `kernel.io_uring_disabled`, `kernel.io_uring_group`, `kernel.split_lock_mitigate`, `kernel.ftrace_enabled`, `kernel.core_uses_pid`, `kernel.ctrl-alt-del`, `kernel.panic_on_oops`, `kernel.shm_rmid_forced`, `vm.unprivileged_userfaultfd`, `vm.memfd_noexec`, `vm.mmap_rnd_bits`, `vm.mmap_rnd_compat_bits`, `crypto.af_alg_restrict`, `abi.vsyscall32`, and `user.max_{cgroup,ipc,mnt,net,pid,time,uts}_namespaces`).
  - Explicitly denied secret sysctl keys (`net.ipv4.tcp_fastopen_key`, `*.stable_secret`) in `validate_sysctl_key()`.
  - Added a conservative monotonic guard for `vm.memfd_noexec` (`target > prev`) in `is_irreversible_sysctl()` so rollbacks skip lowering it at runtime instead of failing into `RECOVERY_REQUIRED`.
  - Extended `src/oscap.rs` slug normalization/default rules and `scripts/live-system-diff.sh` `sysctl -a` capture regex for the new keys.
  - Added the new `base.toml` defaults to `FakeHost::fedora_workstation()` (`tests/fake_host_scenarios.rs`) and extended allowlist/secret/irreversible regression checks (`tests/regressions.rs`).

## `1.3.0` (2026-12-18)

Stable release consolidating all features and multi-pass audit hardening from `1.3.0-alpha.1` through `1.3.0-rc.7` (no functional changes since `1.3.0-rc.7`):

- **State Diagnostics & Safe Recovery (`src/repair.rs`, `src/dbus_service.rs`, `secureprofilectl repair`):**
  - Read-only `secureprofilectl repair` / D-Bus `RepairScan()` (`.read` Polkit action, 15s cooldown coalescing concurrent callers), explicit recovery modes (`--fix-safe`, `--rebuild-state` with `--force`, `--rebuild-firewalld-manifest` with conservative empty ownership and `ownership_verified = false`, `--exit-recovery`).
  - Fail-closed orphaned watchdog cleanup (stops and preserves unit files if `ActiveState` cannot be verified, reloads systemd even during another active transaction), dirty-marker cleanup requiring zero `Drift` and zero `Unsupported`, and strict typed `FirewallManifest` validation shared between backend and repair.
- **KDE Plasma Integration (`kde/secure-profiled-kde`, `src/bin/secure_profile_notifier.rs`):**
  - Native `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` system tray applet with dynamic icons, drift notifications, and `NameOwnerChanged` recovery, plus `secure-profiled-kde` PyQt6 app / System Settings entry with Admin Mode derived custom profiles, tooltips, live watchdog countdown, and separate Diff Preview / Repair Scan tabs.
- **OpenSCAP ARF / XCCDF Report Import (`src/oscap.rs`, `secureprofilectl import-oscap`):**
  - Heuristic partial XML mapping (64 MiB cap, CDATA/single-pass entity decoding, multi-`<TestResult>` selection, underscore-safe `sysctl_*_<value>` rules, SSH lockout guard, and non-misleading `service_*_disabled` handling).
- **Security, Packaging & Audit Hardening (`src/`, `profiles/`, `systemd/`, `meson_options.txt`, `man/`, `README.md`):**
  - Hardened default `facts.json` permissions to **`0640`** (with `spawn_blocking` and explicit `/usr/bin/chgrp`); configure `facts_group` (e.g. `osquery`) for non-root collectors.
  - Separated strict `[services.hardening].targets` (missing explicit unit reported as `AuditStatus::Unsupported`) from `optional_targets` / `optional_targets_remove` (used by curated profiles), and silenced spurious `reset-failed` journal warnings for unloaded units.
  - Enforced `POLKIT_ACTION_READ` on `ListProfiles()` and `GetStatus()`, decoupled `mutation_lock` from `tx_manager.read()` with state-generation checks (`profile_sha256` + `last_transaction.transaction_id`) against drift audit races, enforced `required = true` backends even without explicit zone/DNS keys, recorded firewalld re-add ownership write-ahead, restricted UDP client `exe` filtering and watchdog `secureprofilectl` resolution to root-owned non-writable binaries, prevented `SUDO_UID` actor spoofing, switched `secure-profile-audit.service` to `SuccessExitStatus=1`, and fetched `history-30d.json` / `audit.json` via D-Bus first in `support-bundle`.

## `1.3.0-rc.7` (2026-12-18)

- **RC.6 Formatting, Test Fixture & Journal/Bundle Polish (`src/`, `tests/`):**
  - Applied all 4 `rustfmt` adjustments reported by `cargo fmt --check` on `1.3.0-rc.6` (`src/repair.rs`, `src/sys_ops.rs`, `tests/audit_oscap_repair_edge_cases.rs`).
  - Updated `repair_diagnoses_and_safely_recovers_orphans_state_manifest_and_recovery_mode` in `tests/fake_host_scenarios.rs` to populate all sysctl keys referenced by `laptop-mobile` on `FakeHost` so live audit has zero `Unsupported` items when verifying dirty-marker cleanup under the stricter RC.6 guard.
  - Updated `SystemdUnitsBackend::restart_units()` (`src/backends/units.rs`) to query both `LoadState` and `ActiveState` and invoke `systemctl reset-failed --quiet` only when `ActiveState == "failed"`, preventing spurious `"Unit ... not loaded."` journal warnings.
  - Updated `secureprofilectl support-bundle` (`src/bin/secureprofilectl.rs`) to fetch `audit.json` via D-Bus `Audit()` first before falling back to local `mgr.audit()` so unprivileged callers see root-readable sysctl checks accurately.

## `1.3.0-rc.6` (2026-12-18)

- **RC.5 Multi-Audit Security & Consistency Fixes (`src/`, `profiles/`, `tests/`, `meson_options.txt`, `man/`, `README.md`):**
  - **Hardened Default `facts.json` Permissions (`src/lib.rs`, `src/facts.rs`, `src/backends/mod.rs`, `meson_options.txt`, `README.md`, `man/`):**
    - Changed default `facts_mode` from `0644` to `0640` so unprivileged local users cannot read posture scores, drift lists, or firmware/kernel vulnerability details unless granted access via `facts_group` (e.g. `osquery`).
    - Executed `atomic_write_synced_with_mode()` inside `tokio::task::spawn_blocking` during facts export and resolved `/usr/bin/chgrp` (`/bin/chgrp`) before falling back to `PATH`.
  - **Strict `targets` vs. `optional_targets` (`src/profile.rs`, `src/validation.rs`, `src/backends/units.rs`, `profiles/`):**
    - Added `[services.hardening].optional_targets` and `optional_targets_remove` (with array-union merging in `merge_toml_ast()`; `targets_remove` removes from both `targets` and `optional_targets` for child-profile compatibility).
    - Moved optional units in curated profiles (`cis-workstation-l1`, `desktop-gaming`, `server-hardened`) to `optional_targets`.
    - Explicit missing units in `targets` are now surfaced in `diff()` (`<not installed>`) and reported as `AuditStatus::Unsupported` in `audit()`, while missing units in `optional_targets` or `@alias` groups are skipped cleanly.
    - Extended `validate_profile()` and `validate_sshd_lockout_guard()` to cover `optional_targets`, and skipped `systemctl reset-failed` / `try-restart` for units reporting `LoadState=not-found` to eliminate spurious journal warnings.
  - **Repair, Watchdog & Firewalld Manifest Hardening (`src/repair.rs`, `src/backends/firewalld.rs`):**
    - Made orphaned watchdog cleanup in `--fix-safe` fail-closed when `query_unit_properties()` fails or omits `ActiveState` (attempts `systemctl stop` and propagates failures), and ran `daemon-reload` after watchdog removal even when another transaction is active.
    - Updated `--fix-safe` dirty-marker cleanup to require zero `AuditStatus::Drift` **and** zero `AuditStatus::Unsupported` controls via shared `partition_unverified_audit_items()`.
    - Added strict `FirewalldBackend::validate_manifest_json()` deserializing directly into `FirewallManifest` with zone/service token checks, duplicate detection, and write-ahead warnings; reused it in `check_firewalld_manifest()`.
  - **D-Bus Drift Race, Required Backends & Trust Checks (`src/dbus_service.rs`, `src/backends/{firewalld,resolved}.rs`, `src/sys_ops.rs`, `src/transaction.rs`, `src/bin/secureprofilectl.rs`):**
    - Snapshotted `profile_sha256` and `last_transaction.transaction_id` before/after slow audits in `check_runtime_drift_once()` to suppress stale drift alerts during concurrent re-apply of the same profile.
    - Enforced `firewall.required = true` when `default_zone = None` and `resolved.required = true` when no DNS keys are set across `diff()`, `audit()`, `capture_snapshot()`, `apply_runtime()`, and `persist_confirmed()`.
    - Recorded write-ahead intent and updated `owned_runtime_services`/`managed_services` when `FirewalldBackend::apply_runtime()` re-creates a service missing after a zone switch.
    - Restricted UDP ephemeral client `exe` filtering (`trusted_system_exe_basename()`) to trusted prefixes (`/usr/`, `/opt/`, `/app/`, `/snap/`, `/var/lib/flatpak/`), rejecting `..` traversal, non-root owners, group/world-writable inodes, and escaping host symlinks.
    - Added `TransactionManager::is_root_trusted_ctl_binary()` checks before using `current_exe()` siblings or `/usr/local/bin/secureprofilectl` in root systemd rollback timers.
    - Updated `secureprofilectl support-bundle` to fetch 30-day history via D-Bus `GetHistory` first before falling back to local `audit.jsonl`, avoiding `audit.lock` permission warnings for unprivileged callers.
    - Added RC.6 regression tests in `tests/audit_oscap_repair_edge_cases.rs` and updated `facts_mode`/`optional_targets` assertions in existing tests.

## `1.3.0-rc.5` (2026-12-18)

- **Formatting Only (`cargo fmt`):**
  - Applied all 55 `rustfmt` formatting adjustments reported by `cargo fmt --check` on `1.3.0-rc.4` across `src/` and `tests/` (import sorting, line wrapping, match arm indentation, and blank lines) with no functional changes.

## `1.3.0-rc.4` (2026-12-18)

- **Clippy & Test Fixes (`src/validation.rs`, `tests/`):**
  - Collapsed nested `if !ssh_units.contains(&t)` into the `match` guard in `validate_sshd_lockout_guard()` to satisfy `clippy::collapsible_match` under `-D warnings`.
  - Cloned `hdr` on the second `trigger_drift_check()` call in `tests/audit_oscap_repair_edge_cases.rs` (fixing `E0382` move before reuse).
  - Scoped the `postgresql.service` exclusion check in `tests/transaction_flow.rs` (`test_targets_remove_persists_after_confirm`) to `targets =` lines so inherited `[services.overrides."postgresql.service"]` sections do not trigger a false failure.

## `1.3.0-rc.3` (2026-12-17)

- **Comprehensive RC.2 Multi-Pass Audit Fixes (`src/`, `tests/`, `man/`, `README.md`):**
  - **Repair & Recovery (`src/repair.rs`, `src/bin/secureprofilectl.rs`):**
    - Added `--force` (`RepairOptions::force`) so `--rebuild-state` refuses to overwrite an already valid `state.json` without explicit confirmation; took the stricter `signature_policy` of `(existing, cfg)`; separated `Drift` vs. `Unsupported` in `recovery_reason` (both set `recovery_required = true`) and warned when rebuilding without `signature_policy=enforce`.
    - `--rebuild-firewalld-manifest` now leaves both `owned_runtime_services` and `owned_permanent_services` empty and records `ownership_verified = false` so preexisting admin rules are not deleted on profile switch.
    - `--fix-safe` now honors `dry_run_mode`, checks `ActiveState` before stopping orphaned watchdogs, propagates removal errors, triggers `daemon-reload` after watchdog removal too, and removes dirty markers (`units-dirty.json`, `resolved-dirty.flag`) only after a clean audit (0 `Drift`).
    - Fixed `RepairReport.signatures` to report `CheckHealth::Warn` under `signature_policy=warn` on invalid/missing signatures, and made `--exit-recovery` explicitly log any `AuditStatus::Unsupported` controls while continuing to block on `Drift`.
    - Restricted `--session-bus` mutating `repair` away from default `/etc` and `/var/lib/secure-profiled`.
  - **Atomic File Permissions & Signing (`src/backends/mod.rs`, `src/facts.rs`, `src/signing.rs`):**
    - Added `atomic_write_synced_with_mode()` using `create_new(true)` (`O_CREAT|O_EXCL`) and applying `chgrp` + exact octal `mode` *before* `rename` to eliminate the `facts.json` permission race window.
    - Rejected symlinks in `load_signing_key()`, enforced `detached.version == 1`, and validated `detached.public_key_hex` when present.
  - **D-Bus, Concurrency & Transaction Integrity (`src/dbus_service.rs`, `src/transaction.rs`):**
    - Replaced `tx_manager.write()` serialization with a dedicated `mutation_lock` + `tx_manager.read()` so slow drift audits never starve readers or UI polling; re-checked state after `audit()` inside `check_runtime_drift_once()`; enforced `POLKIT_ACTION_READ` on `ListProfiles()` and `GetStatus()`.
    - Held `last_repair_scan` mutex across the scan so concurrent `RepairScan()` calls coalesce, and recorded manual drift cooldown only after `Ok(())`.
    - Canonicalized key directory checks in `GenerateKeypair`/`SignProfile`; verified `signing.key` before write and reverted the TOML file on post-save signing failure in `SaveCustomProfile`.
    - In `confirm_with_actor()`, routed post-rollback `persist_confirmed()` failures to `revert_after_concurrent_rollback_unlocked()`; disarmed `-confirm` watchdog if `confirm`/`rollback` raced with re-arming; preferred `current_exe()` sibling and `/usr/bin/secureprofilectl` over `/usr/local/bin`; surfaced unreadable `/sys/fs/selinux/enforce` as `AuditStatus::Unsupported`.
  - **Validation, Profiles, Backends, Advisor & OpenSCAP (`src/validation.rs`, `src/profile.rs`, `src/oscap.rs`, `src/advisor.rs`, `src/sys_ops.rs`, `src/backends/`):**
    - Rejected `open_services` without `default_zone` and leading `-` tokens; extended SSH lockout guard via `is_ssh_unit_name()` (including `sshd@<instance>.service` and `services.overrides` keys); added `dbus-daemon.service`, `firewalld.service`, `systemd-resolved.service`, `NetworkManager.service`, and `secure-profile-audit.service` to `is_protected_system_unit()`.
    - Included `overrides.d` drop-ins in `validate_candidate_profile()` and blocked `meta.inherits` overrides inside drop-ins.
    - Switched `oscap.rs` entity decoding to a single pass (preventing `&#38;lt;` double-decoding) and preserved `default_zone` when deduplicated `open_services` remains non-empty.
    - Propagated `firewalld_runtime_services()` errors in `diff()`/`audit()`; cleaned up previously owned firewalld services (with safe rollback guard when `snap.target_zone` is empty) on transition to `default_zone = None`.
    - Reported missing live `systemd-resolved` D-Bus properties and `query_unit_properties()` failures as `AuditStatus::Unsupported`; wrapped `ResolvedBackend::persist_confirmed()` with dirty markers; stopped stale `/run` pending drop-ins from suppressing unit restart; removed duplicate `reset-failed`.
    - Added `.kill_on_drop(true)` (and `restorecon` timeout + `--`), `RTF_REJECT` filtering in `has_default_route()`, `/proc/<pid>/exe`-based UDP client filtering, normalized `write_proc_sys()` verification, and canonical EFI GUID `SecureBoot`/`SetupMode` checks in `src/sys_ops.rs`.
  - **CLI & Notifier (`src/bin/secureprofilectl.rs`, `src/bin/secure_profile_notifier.rs`):**
    - Restricted D-Bus fallback in `run_wizard()`, `repair` scan, and `run_doctor()` strictly to unreachable-daemon errors (never `AccessDenied`/`InvalidArgs`); added pre-write key/size/vendor checks and sign-failure rollback in wizard fallback; fixed empty interactive `open_services` prompt to inherit (`None`), rejected role typos, and sorted `harden_units` before `dedup()`.
    - Required explicit path or `.toml` suffix for `sign` file resolution; checked symlinks on `import-oscap --out` and `suggest-profile --out` (atomic write); checked `--if-enabled` before `--stdout` in `export-facts`; triggered rollback on `--auto-confirm` confirm failure; recorded `warnings.txt` on partial `support-bundle` collection; updated zsh completion list.
    - Fixed notifier tray to stop masking `trigger_drift_check()` failures as `0 drift`, track `pending_profile` and `pending_reboot` separately, increment `com.canonical.dbusmenu` revision on each refresh, release state lock before emitting D-Bus signals, stop opening GUI in `context_menu()`, use `https://` fallback and `security-low` icon for critical notifications, suppress duplicate reboot alert on rollback sync, and watch `NameOwnerChanged` for `StatusNotifierWatcher` and daemon restarts.
  - **Tests (`tests/*.rs`):**
    - Fixed dead failure simulation in `failed_confirm_does_not_leave_ssh_disabled_in_the_zone`, updated `test_targets_remove_persists_after_confirm` to remove `postgresql.service`, replaced timed sleep with `tokio::sync::Notify` in `concurrent_rollback.rs`, added RAII `PermGuard` around `chmod 0o555` tests, and added regression tests covering RC.3 repair, firewalld ownership, validation, signing, `facts_mode`, `SaveCustomProfile`, and `ListProfiles`/`GetStatus` Polkit gates.

## `1.3.0-rc.2` (2026-12-17)

- **RC.1 Multi-Audit Stabilization Fixes (`src/repair.rs`, `src/audit_log.rs`, `src/oscap.rs`, `systemd/`, `kde/`):**
  - Fixed `secure-profile-audit.service` to use `ExecStart=` with `SuccessExitStatus=1` instead of `ExecStart=-` so real daemon crashes/errors remain visible while drift exit code `1` still refreshes `facts.json`.
  - Hardened `AuditActor::current_process()` so untrusted `SUDO_UID` environment variables cannot spoof `actor.uid`/`user` (recorded only as `via_sudo_uid=` in `source`).
  - In `src/repair.rs`, propagated `systemctl daemon-reload` failures in `--fix-safe` instead of ignoring them, and included `AuditStatus::Unsupported` alongside `Drift` when verifying `--rebuild-state`.
  - In `src/oscap.rs`, defaulted `verify_default_route` to `false` so imported profiles do not inject network requirements absent from the source OpenSCAP report.
  - In `kde/secure-profiled-kde`, updated `_toml_escape()` to use `json.dumps(..., ensure_ascii=True)[1:-1]` so control characters in rationale strings always produce valid TOML.
  - Updated archive version references in `README.md` from `1.2.1` to `1.3.0`.

## `1.3.0-rc.1` (2026-12-17)

- **KDE Plasma GUI Audit Fixes & Polish (`kde/secure-profiled-kde`, `tests/test_kde_frontend.py`):**
  - Fixed repeated Admin Mode edits to generate unique non-colliding names (`<base>-custom-2`, `-3`, …) instead of attempting to overwrite the active profile or drop `inherits`.
  - Fixed **Mark as Expected (+ rationale)…** to include the control's current `actual` value for `sysctl`, `resolved`, and `firewalld.default_zone` so posture transitions to `EXPECTED` instead of staying `VULNERABLE`, and added clear notes for documentation-only subsystems (`ports`, `selinux`, `boot`).
  - Escaped `inherits` inside `description`, respected the selected `rollback_timeout` from the GUI spinner, and added a **Sign profile after saving** checkbox reflecting `signature_policy` from `GetStatus()`.
  - Added `--` end-of-options separator and explicit `timeout` values to `busctl` calls in `bus_call()`.
  - Split **Diff Preview** and **Repair Scan** into separate tabs, stopped 10s polling from rebuilding `profile_combo` when unchanged or overwriting diff output, moved `RepairScan` refreshes to manual refresh / tab switch, and added live 1s watchdog countdown updates in the pending transaction banner.

## `1.3.0-beta.3` (2026-12-17)

- **KDE Plasma GUI Usability & Safe Admin Editing (`kde/secure-profiled-kde`, `tests/test_kde_frontend.py`):**
  - Fixed unreadable white-on-yellow pending transaction banner text under dark themes (Breeze Dark) by scoping `QFrame` and `QLabel` styles explicitly.
  - Added a `Rationale / Risk` column and per-cell tooltips showing the `detail` explanation from `GetPosture`.
  - Added an **Admin Mode** toggle and right-click context menu on posture rows to safely edit `sysctl`, `resolved`, and `firewalld` rules or mark controls as `Expected` with a `[rationale]` by saving a derived custom profile via D-Bus `SaveCustomProfile` (Polkit `.sign`) and offering transactional `ApplyProfile`.

## `1.3.0-beta.2` (2026-12-16)

- **Audit Hardening & Bug Fixes across `repair`, `oscap`, `notifier`, and Cockpit (`src/repair.rs`, `src/oscap.rs`, `src/audit_log.rs`, `src/bin/secure_profile_notifier.rs`, `systemd/`):**
  - Prevented UTF-8 byte-boundary panics in `parse_since_duration` and recorded `SUDO_UID` when running offline commands under `sudo`.
  - Made `repair` fail-closed if `state.json` is unreadable while rollback watchdog units exist in `/run/systemd`, cleaned up orphaned `/run` pending drop-ins before removing dirty markers in `--fix-safe`, kept `--exit-recovery` blocking on `AuditStatus::Drift` while noting `AuditStatus::Unsupported` controls, and avoided marking unverified permanent firewalld services as owned during `--rebuild-firewalld-manifest`.
  - Hardened `src/oscap.rs` with a 64 MiB XML size cap, CDATA/attribute-quote/numeric-entity handling, multi-`<TestResult>` selection (`--test-result-id`), underscore-safe `sysctl_*_<value>` mapping, and non-misleading handling of `service_*_disabled` rules.
  - Prefixed `ExecStart=-` in `secure-profile-audit.service` so `facts.json` still refreshes on drift exit code `1`, reaped child processes in `secure-profile-notifier`, handled D-Bus stream closure without panic, refreshed tray state on `rolled_back`, added `started_epoch_secs` to `PendingTransaction` for Cockpit watchdog countdowns, and added 15s cooldown to `RepairScan`.

## `1.3.0-beta.1` (2026-12-16)

First beta release of the `1.3.0` cycle consolidating all features from `1.3.0-alpha.1` through `1.3.0-alpha.3`:

- **State Diagnostics & Safe Recovery (`src/repair.rs`, `src/dbus_service.rs`, `secureprofilectl repair`):**
  - Added `secureprofilectl repair [--json]` default read-only health scanner checking `state.json`, `audit.jsonl`, profile signature chains, `firewalld-owned.json`, snapshots, stale `.tmp` files, orphaned dirty markers, and orphaned rollback watchdogs.
  - Added read-only D-Bus method `RepairScan()` (`.read` Polkit action) so `secureprofilectl repair` works without `sudo`, distinguished `PermissionDenied` from corrupted `state.json`, and printed copy-pasteable `sudo secureprofilectl --offline repair ...` commands in `Suggested actions`.
  - Added explicit mutating recovery modes (`--fix-safe`, `--rebuild-state`, `--rebuild-firewalld-manifest`, `--exit-recovery`) that refuse running during active transactions, verify signatures and live audit compliance, and log all actions to `audit.jsonl`.
- **KDE Plasma Integration (`secure-profiled-kde` & System Tray in `secure-profile-notifier`):**
  - Added native `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` system tray applet to `secure-profile-notifier` with dynamic shield icons (`security-high`/`security-medium`/`security-low`), tooltip status, drift check trigger, and launcher action.
  - Added `secure-profiled-kde` KDE Plasma desktop/System Settings module (`kde/secure-profiled-kde`, `kde/io.github.namar66.SecureProfile1.kde.desktop`) and `secure-profiled-kde` RPM subpackage.
- **OpenSCAP ARF / XCCDF Report Import (`src/oscap.rs`, `secureprofilectl import-oscap`):**
  - Added `secureprofilectl import-oscap <arf.xml> [--name <name>] [--inherits <profile>] [--include-passed] [--no-dedup] [--out <path>] [--json]` parsing standard OpenSCAP ARF and XCCDF `<rule-result>` XML reports into allowlist-validated `secure-profiled` TOML profiles with SSH lockout protection and parent inheritance deduplication.

## `1.2.1` (2026-12-15)

- **D-Bus, Polkit & Profile Integrity Hardening (`src/dbus_service.rs`, `src/profile.rs`, `src/signing.rs`, `src/polkit.rs`):**
  - Enforced `POLKIT_ACTION_READ` on `GetCapabilities`, rejected `test_cmd` over D-Bus in `SuggestWizardProfile`, and required `POLKIT_ACTION_APPLY` (with interactive admin authentication) whenever live `probe_units` is requested.
  - Hardened `SaveCustomProfile` to validate merged candidate profiles before disk write, cap payload size at 256 KiB, hold the transaction write lock across validation/write/signing, fail closed when `state.json` is unreadable, refuse shadowing vendor profiles in `/usr/lib` or overwriting ancestors in the active/pending inheritance chain, and clean up stale `.sig` files when saving unsigned.
  - Blocked persistent `/etc` writes (`SaveCustomProfile`, `SignProfile`, `GenerateKeypair`) in `--session-bus` dry-run mode, preferred local `.toml.sig` signatures over stale `signatures_dir` entries, and rate-limited `TriggerDriftCheck` with a 15-second cooldown.
- **FleetDM / `osquery` Facts Precision & Build-Time Configuration (`meson_options.txt`, `meson.build`, `src/lib.rs`, `src/facts.rs`, `src/main.rs`, `src/bin/secureprofilectl.rs`):**
  - Added Meson build options and CLI flags for `signature_policy` (`off`/`warn`/`enforce`), `facts_export` (`true`/`false`), `facts_mode` (octal permissions, default `0644`), and `facts_group` (optional group owner), plus `--if-enabled` on `secureprofilectl export-facts`.
  - Surfaced `state_status` (`ok`/`error`), `state_error`, `audit_error`, and `audit_unsupported` / `audit_unsupported_keys` explicitly in `HostSecurityFacts`, reported `recovery_required` / `pending_reboot` as `None` when `state.json` cannot be read, and refreshed `facts.json` on `drift_cleared`.
- **Systemd Unit Hardening, Boot/Firmware Accuracy & Cockpit UI (`systemd/`, `src/capabilities.rs`, `src/posture.rs`, `src/advisor.rs`, `cockpit/`, `packaging/`):**
  - Hardened `secure-profiled.service` and `secure-profile-audit.service` while preserving SELinux domain transitions (`restorecon`) and `firewalld` D-Bus calls, and packaged `/usr/share/secure-profiled/trusted-keys.d` in RPM.
  - Improved CPU compound mitigation parsing, TPM 1.2 vs. 2.0 detection, `iommu=pt` passthrough warnings, inactive `systemd-resolved` handling, `oneshot` service probe evaluation, and Cockpit action button double-click guards with live watchdog countdown.

## `1.2.0` (2026-12-14)

- **FleetDM / `osquery` Facts Export & Idempotent `--auto-confirm` (`src/facts.rs`, `src/bin/secureprofilectl.rs`, `src/main.rs`, `systemd/`):**
  - Added `HostSecurityFacts` and `secureprofilectl export-facts [--output <path>] [--stdout]` writing JSON facts to `/run/secure-profiled/facts.json` (automatically refreshed on startup, `confirm`, `rollback`, drift checks, and `secure-profile-audit.service`).
  - Added `--auto-confirm` to `secureprofilectl apply` for idempotent configuration management (no-op exit 0 when already active with 0 drift; otherwise applies runtime state, verifies `[checks]`, and confirms immediately).
- **Boot, Firmware & Kernel Cmdline Posture (`src/sys_ops.rs`, `src/capabilities.rs`, `src/posture.rs`, `src/transaction.rs`):**
  - Added read-only inspection of UEFI Secure Boot, TPM 2.0, Linux Kernel Lockdown, IOMMU DMA groups, CPU vulnerability mitigations, and insecure `/proc/cmdline` flags in `doctor`, `posture`, and passive profile `audit` (`check_secure_boot = true`).
- **Interactive & Cockpit Profile Creation Wizard (`src/advisor.rs`, `src/bin/secureprofilectl.rs`, `src/main.rs`, `cockpit/`):**
  - Added `secureprofilectl wizard` (interactive and `--non-interactive`) with live `/run` service sandbox probing and a **Custom Profile Wizard** card in the Cockpit web console.
- **Expanded Curated Profile Library (`profiles/`):**
  - Added `laptop-mobile`, `developer-workstation`, and `container-host` profiles.

## `1.1.0` (2026-12-13)

- **Service Sandbox Advisor (`analyze-unit` & `suggest-profile`):**
  - Parses `systemd-analyze security` (including real overall exposure scores), protects critical recovery/infrastructure units and SSH sessions, supports live `/run` sandbox probing (`--probe`) with automatic `ProtectSystem="strict"` → `"full"` fallback, and generates host-tailored profiles.
- **Structured Audit Journal (`history`) & Diagnostic Support Bundles (`support-bundle`):**
  - Append-only `flock`-synchronized JSONL audit journal (`/var/lib/secure-profiled/audit.jsonl` with 2 MiB rotation) recording Unix UID, username, source, action, profile, transaction ID, and outcome.
  - Symlink-safe, `0600` file-descriptor-streamed `.tar.gz` support bundle export (`secureprofilectl support-bundle`) with private-key denylist verification.
- **Transaction & Firewalld Hardening:**
  - Strict `RuntimeApplied` phase enforcement in `confirm`, concurrent rollback detection, persistent `last_transaction` outcome/reason tracking (`secureprofilectl recovery-status`), and distinct `-confirm` transient watchdog timer names.
  - Fail-closed `FirewalldBackend` snapshot/rollback ordering (restoring `previous_zone` first, preserving active SSH/Cockpit sessions across both zone switches and same-zone rollbacks, and verifying live runtime + permanent state post-rollback).
  - Immediate runtime removal of stale `systemd-resolved` drop-ins when transitioning to profiles without `[network.resolved]` settings.
- **Location-Bound Vendor Signatures & Modular Packaging:**
  - Stores detached `.toml.sig` signatures for immutable `/usr/lib` vendor profiles in `/etc/secure-profiled/signatures/` keyed by canonical parent directory hash (`located_sig_name`).
  - Eliminates D-Bus cold-start activation races via `serve_at()` before `request_name()`, handles Cockpit *Limited Access* mode cleanly via `manager.wait()`, splits RPM packaging into `secure-profiled`, `secure-profiled-cockpit`, and `secure-profiled-notifier`, and adds `scripts/build-rpm.sh`.

## `1.0.0` (2026-12-09)

- Initial stable release: two-phase transactional apply (`apply` → `confirm` / transient `systemd` dead-man-switch rollback), `doctor` preflight checks, live `posture` scoring, `sysctl` / `systemd-resolved` / `firewalld` / `systemd` unit backends, SSH session lockout protection, shell completions, and manpages.

## `0.9.0` (2026-12-07)

- Added Polkit rule `50-secure-profiled.rules` for `firewalld`, `secure-profile-notifier` desktop agent, Cockpit web console module (`/usr/share/cockpit/secure-profiled`), D-Bus `GenerateKeypair`/`SignProfile` methods, background runtime drift monitoring (`DriftDetected` / `TransactionEvent`), and fine-grained `.apply`/`.confirm`/`.rollback` Polkit actions.

## `0.8.0` (2026-12-07)

- Added CIS Benchmark curated profiles (`cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`) and built-in Ed25519 profile signing and verification (`src/signing.rs`, `keygen`, `sign`, `verify`, `--signature-policy`).

## `0.7.0` (2026-12-07)

- Added listening network socket posture inspection (`[ports]`), weighted `baseline_score` / `profile_score`, hermetic `sysctl.d` shadow detection, D-Bus `ResolveHostname` DNS health checks, and automatic `preserve_ssh` / `preserve_cockpit` anti-lockout protection.

## `0.6.0` (2026-12-06)

- Introduced `SystemOps` abstraction and `FakeHost` test suite, post-apply `[checks]` (`verify_default_route`, `verify_dns_host`), rootless Podman + `systemd` E2E smoke test (`scripts/e2e-podman-smoke.sh`), and grouped colorized `posture` output.
