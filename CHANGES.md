# Changelog

All notable changes to `secure-profiled` are documented in this file.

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
  - Made `repair` fail-closed if `state.json` is unreadable while rollback watchdog units exist in `/run/systemd`, cleaned up orphaned `/run` pending drop-ins before removing dirty markers in `--fix-safe`, required `AuditStatus::Unsupported` checks before `--exit-recovery`, and avoided marking unverified permanent firewalld services as owned during `--rebuild-firewalld-manifest`.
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
