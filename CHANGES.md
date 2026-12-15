# Changelog

All notable changes to `secure-profiled` are documented in this file.

## `1.2.1` (2026-12-15)

Final `1.2.1` security and hardening release consolidating all improvements from `1.2.1-rc.1` through `1.2.1-rc.9`:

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

## `1.2.1-rc.9` (2026-12-15)

- **Build-Time & Runtime Policy / Facts Configuration (`meson_options.txt`, `meson.build`, `src/lib.rs`, `src/facts.rs`, `src/main.rs`, `src/bin/secureprofilectl.rs`):**
  - Added Meson build options `signature_policy` (`off`/`warn`/`enforce`), `facts_export` (`true`/`false`), `facts_mode` (octal permissions, default `0644`), and `facts_group` (optional group owner) alongside matching CLI flags on `secure-profiled` and `secureprofilectl`.
  - Added `--if-enabled` to `secureprofilectl export-facts` (used by `secure-profile-audit.service`) so disabling `facts_export` skips export and removes any stale `facts.json`.
  - Packaged `/usr/share/secure-profiled/trusted-keys.d` in `packaging/secure-profiled.spec` for distribution vendor public keys.

## `1.2.1-rc.8` (2026-12-15)

- **Vendor Shadowing, Inheritance Overwrite & Session-Bus Dry-Run Guard (`src/dbus_service.rs`, `src/profile.rs`):**
  - Added `ProfileLoader::inheritance_chain()` and updated `SaveCustomProfile` to refuse shadowing vendor profiles in `profiles_dir` as well as overwriting any ancestor in the active or pending profile's inheritance chain.
  - Added `ensure_persistent_mutation_allowed()` so `--session-bus` dry-run mode refuses persistent writes to `/etc` across `SaveCustomProfile`, `SignProfile`, and `GenerateKeypair`.
  - Added a 15-second cooldown to `TriggerDriftCheck` so unprivileged `.read` callers cannot spam repeated full audits.
- **Systemd Unit Hardening & FleetDM Facts Precision (`systemd/`, `src/facts.rs`):**
  - Hardened `secure-profiled.service` (`PrivateDevices`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `RestrictNamespaces`, `RuntimeDirectory=secure-profiled`, keeping SELinux domain transitions functional) and `secure-profile-audit.service`.
  - Added `audit_error` to `HostSecurityFacts` and reported `recovery_required` / `pending_reboot` as `None` when `state.json` cannot be read.

## `1.2.1-rc.7` (2026-12-14)

- Added `SecureProfileService::caller_actor()` in `src/dbus_service.rs` so dry-run / `session_bus` unit tests without an attached D-Bus broker resolve `AuditActor::current_process("session-bus")` instead of failing on uninitialized `conn_cell`, while system-bus calls remain strictly fail-closed.

## `1.2.1-rc.6` (2026-12-14)

- Fixed `tests/fake_host_scenarios.rs` test setup (`fs::create_dir_all(&cfg2.state_dir)` before writing corrupted `state.json` and matching offline CLI `--auto-confirm` output) and formatted `SecureProfileService::new` (`cargo fmt --check`).

## `1.2.1-rc.5` (2026-12-14)

- **D-Bus Authorization, Fail-Closed `SaveCustomProfile`, & Signature Precedence (`src/dbus_service.rs`, `src/signing.rs`):**
  - Extracted `SecureProfileService` into `src/dbus_service.rs`, enforced `POLKIT_ACTION_READ` on `GetCapabilities`, and added `zbus` P2P RPC regression tests.
  - Hardened `SaveCustomProfile` to fail closed if `state.json` cannot be loaded, hold the transaction write lock across validation/write/signing, validate merged inheritance prior to disk write, and remove stale `.sig` files when saving unsigned.
  - Updated `resolve_detached_sig_file()` to check local `.toml.sig` files before `signatures_dir` so re-signed local profiles are never shadowed by stale entries.
  - Ordered `confirm` and `rollback` to clear drift state and emit D-Bus signals only after the transaction succeeds.
- **FleetDM Facts, Posture, Advisor, & Cockpit UI Polish (`src/facts.rs`, `src/posture.rs`, `src/advisor.rs`, `src/audit_log.rs`, `cockpit/`):**
  - Added `state_status` (`ok`/`error`) to `HostSecurityFacts`, surfaced missing/invalid active profile load errors as `state_error` with `audit_compliant = false`, and returned `audit_compliant = None` when an audit has 0 controls.
  - Handled inactive `systemd-resolved.service` (`Unsupported` instead of false `Vulnerable`), `oneshot` unit probe completion (`inactive`/`dead` + `success`), `getent passwd` username resolution, and Cockpit action button double-click guards with live watchdog countdown.

## `1.2.1-rc.4` (2026-12-14)

Release candidate `1.2.1-rc.4` consolidating all security hardening and FleetDM/osquery improvements from `1.2.1-rc.1` through `1.2.1-rc.3`:

- Hardened D-Bus `SuggestWizardProfile` (blocking `test_cmd` over D-Bus and requiring `.apply` Polkit authorization for live `probe_units`) and `SaveCustomProfile` (pre-write candidate validation, 256 KiB limit, active/pending overwrite protection, `cfg.etc_root` support).
- Added actionable permission error guidance to `secureprofilectl export-facts` when invoked without root privileges, refreshed `/run/secure-profiled/facts.json` on `drift_cleared`, and surfaced `state_error` and `audit_unsupported` explicitly in `HostSecurityFacts`.
- Improved boot/firmware posture accuracy (compound CPU mitigation strings, TPM 1.2 vs. 2.0 detection via `tpm_version_major`, and `iommu=pt` passthrough detection) and formatted Rust sources (`cargo fmt --check`).

## `1.2.1-rc.3` (2026-12-14)

- Seeded all `laptop-mobile` sysctl keys in `FakeHost` during `exports_fleetdm_facts_json_and_supports_idempotent_auto_confirm` and expanded the test to verify idempotent no-op detection and drift remediation.

## `1.2.1-rc.2` (2026-12-14)

- Added `collect_host_facts_with_paths()` and `export_host_facts_file_with_paths()` in `src/facts.rs` so `HostSecurityFacts` probes `SystemOps` hermetic host fixtures rather than reading real `/sys/firmware/efi` during `FakeHost` unit tests.

## `1.2.1-rc.1` (2026-12-14)

- **D-Bus Wizard Authorization & Custom Profile Hardening (`src/main.rs`, `src/profile.rs`, `src/polkit.rs`):**
  - Rejected `test_cmd` over D-Bus in `SuggestWizardProfile` (`InvalidArgs`) and required `POLKIT_ACTION_APPLY` (with interactive admin prompt) whenever `probe_units` is enabled so `POLKIT_ACTION_READ` remains strictly read-only.
  - Validated candidate profile TOML and inheritance chains via `ProfileLoader::validate_candidate_profile()` before writing to disk in `SaveCustomProfile`, enforced a 256 KiB size cap, blocked overwriting active/pending profiles, and respected `cfg.etc_root`.
  - Recorded `unknown` instead of `root` in `resolve_bus_caller_actor()` if caller Unix UID resolution fails.
- **FleetDM Facts & Drift Refresh (`src/facts.rs`, `src/main.rs`):**
  - Refreshed `/run/secure-profiled/facts.json` immediately when `drift_cleared` is emitted.
  - Added `state_error` and separated `audit_unsupported` / `audit_unsupported_keys` from `audit_passed` so corrupted `state.json` or unsupported kernel controls never falsely report `audit_compliant = true`.
- **Boot, Firmware & Cockpit UI Polish (`src/sys_ops.rs`, `src/capabilities.rs`, `src/posture.rs`, `cockpit/secure-profiled.js`):**
  - Detected compound CPU vulnerability statuses (e.g. `Mitigation: ...; SMT vulnerable`), distinguished TPM 2.0 vs. TPM 1.2 via `tpm_version_major`, flagged `iommu=pt` passthrough mode, and moved wizard handlers to top-level scope in `cockpit/secure-profiled.js`.

## `1.2.0` (2026-12-14)

Final `1.2.0` release completing all v1.2 milestones:

- **FleetDM / `osquery` Facts Export & Idempotent `--auto-confirm` (`src/facts.rs`, `src/bin/secureprofilectl.rs`, `src/main.rs`, `systemd/`):**
  - Added `HostSecurityFacts` and `secureprofilectl export-facts [--output <path>] [--stdout]` writing world-readable (`0644`) JSON facts to `/run/secure-profiled/facts.json` (also refreshed automatically by `secure-profiled` on startup, `confirm`, `rollback`, drift checks, and `secure-profile-audit.service`).
  - Added `--auto-confirm` to `secureprofilectl apply` for idempotent configuration management (no-op exit 0 when already active with 0 drift; otherwise applies runtime state, verifies `[checks]`, and confirms immediately).
- **Boot, Firmware & Kernel Cmdline Posture (`src/sys_ops.rs`, `src/capabilities.rs`, `src/posture.rs`, `src/transaction.rs`):**
  - Added read-only inspection of UEFI Secure Boot, TPM 2.0, Linux Kernel Lockdown, IOMMU DMA groups, CPU vulnerability mitigations, and insecure `/proc/cmdline` flags in `doctor`, `posture`, and passive profile `audit` (`check_secure_boot = true`).
- **Interactive & Cockpit Profile Creation Wizard (`src/advisor.rs`, `src/bin/secureprofilectl.rs`, `src/main.rs`, `cockpit/`):**
  - Added `secureprofilectl wizard` (interactive and `--non-interactive`) with live `/run` service sandbox probing and a **Custom Profile Wizard** card in the Cockpit web console.
- **Expanded Curated Profile Library (`profiles/`):**
  - Added `laptop-mobile`, `developer-workstation`, and `container-host` profiles.

## `1.2.0-beta.1` (2026-12-14)

- Consolidated v1.2 features (UEFI Secure Boot / TPM 2.0 / lockdown / IOMMU / CPU mitigation inspection, interactive & Cockpit profile creation `wizard`, and `laptop-mobile` / `developer-workstation` / `container-host` profiles) and formatted `tests/regressions.rs` (`cargo fmt --check`).

## `1.2.0-alpha.10` (2026-12-14)

- **Expanded Curated Profile Library (`profiles/`):**
  - Added `laptop-mobile` (inherits `cis-workstation-l1`, disables mDNS responder on untrusted Wi-Fi, enables loose `rp_filter = 2` for VPNs/tethering and user namespaces for Flatpak/Podman).
  - Added `developer-workstation` (inherits `cis-workstation-l1`, enables child-process `ptrace`, `perf` (`kptr_restrict = 1`), rootless containers/Flatpak, `vm.max_map_count >= 1048576`, and SysRq `176`).
  - Added `container-host` (inherits `cis-server-l1`, retains `drop` firewall zone, SELinux enforcing, and Secure Boot audit while configuring `user.max_user_namespaces >= 28672` and `rp_filter = 2` for rootless Podman/OCI workloads).

## `1.2.0-alpha.9` (2026-12-14)

- **Wizard UX & Inactive Unit Fallback (`src/advisor.rs`, `src/bin/secureprofilectl.rs`):**
  - Separated active vs. inactive candidate units in `secureprofilectl wizard`, defaulted step 9 to active services only, normalized bare service names (`cups` -> `cups.service`), fell back to static analysis with a warning when `--probe-units` encounters an inactive unit, and added actionable `--offline` permission error hints.

## `1.2.0-alpha.8` (2026-12-14)

- Moved wizard helper definitions before `#[cfg(test)] mod support_bundle_tests` in `src/bin/secureprofilectl.rs` (`clippy::items_after_test_module`).

## `1.2.0-alpha.7` (2026-12-14)

- Derived `Default` directly on `AdvisorRole` (`src/advisor.rs`, `clippy::derivable-impls`) and added `Commands::Wizard { .. }` arms in `src/bin/secureprofilectl.rs`.

## `1.2.0-alpha.6` (2026-12-14)

- Derived `Default` on `AdvisorStrictness` (`src/advisor.rs`) and formatted Rust sources (`cargo fmt --check`).

## `1.2.0-alpha.5` (2026-12-14)

- **Interactive Profile Creation Wizard (`src/advisor.rs`, `src/bin/secureprofilectl.rs`, `src/main.rs`, `cockpit/`):**
  - Added `WizardSpec` and `build_wizard_profile()` combining live host capability/socket detection, inheritance deduplication, container/Flatpak sysctl presets, `check_secure_boot` selection, and live `/run` service sandbox probing (`ProtectSystem="strict"` -> `"full"` fallback).
  - Added `secureprofilectl wizard` supporting both interactive terminal prompts and `--non-interactive` flags with atomic `/etc/secure-profiled/profiles/<name>.toml` output and optional Ed25519 signing.
  - Added D-Bus methods `SuggestWizardProfile` and `SaveCustomProfile` plus a **Custom Profile Wizard** builder card in the Cockpit web console.

## `1.2.0-alpha.4` (2026-12-13)

- Defaulted `FakeHost::fedora_workstation()` to `secure_boot: Some(true)` and aligned the `enforcing=0` warning assertion in `tests/fake_host_scenarios.rs`.

## `1.2.0-alpha.3` (2026-12-13)

- Called `setup_host_env()` in `boot_firmware_cmdline_secure_boot_and_cpu_mitigations_evaluated_in_doctor_posture_and_audit` (`tests/fake_host_scenarios.rs`).

## `1.2.0-alpha.2` (2026-12-13)

- Populated `MetaConfig::check_secure_boot` in `suggest_profile()` (`src/advisor.rs`), imported `parse_secure_boot_efivar_bytes` and `parse_lockdown_mode` in `src/sys_ops.rs` unit tests, and formatted sources (`cargo fmt --check`).

## `1.2.0-alpha.1` (2026-12-13)

- **Boot, Firmware & Kernel Cmdline Posture (`src/sys_ops.rs`, `src/capabilities.rs`, `src/posture.rs`, `src/transaction.rs`):**
  - Added read-only inspection of UEFI Secure Boot (`/sys/firmware/efi/efivars/SecureBoot-*`), TPM 2.0 presence, Linux Kernel Lockdown (`/sys/kernel/security/lockdown`), IOMMU DMA groups (`/sys/kernel/iommu_groups`), CPU hardware vulnerability mitigations (`/sys/devices/system/cpu/vulnerabilities/*`), and insecure `/proc/cmdline` overrides (`mitigations=off`, `selinux=0`, `enforcing=0`, `lockdown=none`, `nopti`, `nospectre_v1/v2`, `iommu=off`) in `doctor` and `posture`.
  - Added `[meta] check_secure_boot = true` passive audit verification across `cis-server-l1`, `cis-server-l2`, `cis-workstation-l1`, and `server-hardened`, plus documented Secure Boot trade-off rationale in `desktop-gaming`.

## `1.1.0` (2026-12-13)

Final `1.1.0` release consolidating all features and hardening from `1.1.0-alpha.1` through `1.1.0-rc.24`:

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

## `1.1.0-rc.24` (2026-12-13)

- Awaited `manager.wait()` and checked `cockpit.permission({ admin: true })` in `cockpit/secure-profiled.js` so opening Cockpit in Limited Access mode displays a clear administrative unlock prompt instead of `manager.ListProfiles is not a function`, and automatically refreshes once admin privileges are granted.

## `1.1.0-rc.23` (2026-12-13)

- Hash only dependency sections of `Cargo.toml` (plus a `.sha256` sidecar) in `scripts/build-rpm.sh` so `--reuse-vendor` reuses `secure-profiled-1.1.0-vendor.tar.xz` across RC version bumps and `Cargo.lock` creation.

## `1.1.0-rc.22` (2026-12-13)

- Reset `firewalld-owned.json` alongside `fw_runtime_zones` before the disconnected-session rollback assertion in `firewalld_rollback_preserves_active_ssh_and_cockpit_in_same_default_zone` (`tests/fake_host_scenarios.rs`).

## `1.1.0-rc.21` (2026-12-13)

- Formatted the entire Rust codebase to pass `cargo fmt --check`.

## `1.1.0-rc.20` (2026-12-13)

- Imported `std::os::unix::fs::PermissionsExt` in `support_bundle_tests` (`src/bin/secureprofilectl.rs` — `E0599`).

## `1.1.0-rc.19` (2026-12-13)

- **D-Bus Cold-Start Activation Ordering (`src/main.rs`, `tests/startup_order.rs` — N-9 / DBUS-01):**
  - Built the D-Bus connection with `serve_at()` first, populated `conn_cell`, and only then called `conn.request_name("io.github.namar66.SecureProfile1")` so queued activation messages can never arrive before `bus_conn()` is initialized.
- **Same-Zone Active SSH/Cockpit Rollback Protection (`src/backends/firewalld.rs`, `tests/fake_host_scenarios.rs` — FW-06):**
  - Preserved runtime `ssh` and `cockpit` services during `FirewalldBackend::rollback()` when rolling back within the same default zone while a remote SSH session or Cockpit console is actively connected, and cleaned them up once the session disconnects.
- **File-Descriptor Support Bundle Packing (`src/bin/secureprofilectl.rs` — SB-03):**
  - Streamed `tar -cz` directly into the open `0600` temporary file descriptor (`Stdio::from(...)`) instead of passing the temporary path to `tar -czf`.
- **Vendor Archive Hash Verification (`scripts/build-rpm.sh` — N-11):**
  - Embedded `vendor.sha256` inside `secure-profiled-<ver>-vendor.tar.xz` and validated it whenever `--reuse-vendor` is used.

## `1.1.0-rc.18` (2026-12-13)

- Added `scripts/build-rpm.sh` supporting `-bb`, `-bs`, and `-ba` (plus `--topdir` and `--reuse-vendor`) to automate source archive creation, Cargo crate vendoring, and `rpmbuild` execution.

## `1.1.0-rc.17` (2026-12-13)

- Handled `OnceLock::set()` `Result` in `src/main.rs` (`clippy::let_underscore_must_use`).

## `1.1.0-rc.16` (2026-12-13)

- **D-Bus Activation Race & Cold-Start Fix (`src/main.rs`):**
  - Registered `/io/github/namar66/SecureProfile1` via `Connection::builder().serve_at(...)` *before* requesting `io.github.namar66.SecureProfile1` on D-Bus and moved startup `SystemCapabilities::probe` into a background task so the very first D-Bus-activated CLI invocation on Fedora Kinoite never stalls or drops its queued initial call.

## `1.1.0-rc.15` (2026-12-13)

- Fixed Clippy `cloned-ref-to-slice-refs` lint in `tests/signing_paths.rs` (`std::slice::from_ref(&sigs)`).
- Fixed initial zone name (`FedoraWorkstation`) in `firewalld_rollback_preserves_ssh_if_restoring_default_zone_fails` test.

## `1.1.0-rc.14` (2026-12-13)

- **Location-Bound Vendor Signatures (`src/signing.rs`, `src/main.rs`, `src/bin/secureprofilectl.rs`, `tests/signing_paths.rs` — N-8):**
  - Keyed detached signatures inside `/etc/secure-profiled/signatures/` as `<sha256(canonical parent dir)[..16]>-<filename>.sig` and canonicalized `profiles_dir` in `detached_sig_target()` so local profile copies, same-named drop-ins across different `overrides.d/<profile>.d/` directories, and symlinked `/lib` -> `/usr/lib` roots never collide.
- **Fail-Safe Firewalld Rollback (`src/backends/firewalld.rs`, `tests/fake_host_scenarios.rs` — FW-05):**
  - Preserved `ssh` and `cockpit` runtime services in the active restrictive zone if restoring the previous default zone fails during rollback, while still entering `RECOVERY_REQUIRED`.
- **Immediate Runtime Removal of Stale Resolved Drop-Ins (`src/backends/resolved.rs`, `tests/fake_host_scenarios.rs` — R-01):**
  - Removed `/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf` immediately during `apply_runtime()` (with dirty marker + snapshot rollback restoration) when transitioning to a profile with no `[network.resolved]` settings.
- **Symlink-Safe Support Bundle Output (`src/bin/secureprofilectl.rs` — SB-02):**
  - Built `support-bundle` archives in a `0600` temporary file inside the target directory, rejected symlinks via `symlink_metadata`, and atomically renamed into place.
- **RHEL Empty Debuginfo Fix (`packaging/secure-profiled.spec`):**
  - Added `%if 0%{?rhel} / %global debug_package %{nil} / %endif` to prevent empty `debugsourcefiles.list` build failures on RHEL/AlmaLinux.

## `1.1.0-rc.13` (2026-12-12)

- Replaced nested ternary operator in `meson.build` with an `if` block (`Nested ternary operators are not allowed`).

## `1.1.0-rc.12` (2026-12-12)

- **Offline RPM Build Fix (`meson.build`, `packaging/secure-profiled.spec`):**
  - Only pass `--locked` alongside `--offline` to Cargo when `Cargo.lock` is present in the unpacked source tree so `rpmbuild -bb` succeeds whether `Cargo.lock` was bundled in `Source1` or not.

## `1.1.0-rc.11` (2026-12-12)

- Added `--signatures-dir` global option on `secureprofilectl` `Cli` (`E0609`).

## `1.1.0-rc.10` (2026-12-12)

- Added `--signatures-dir` CLI option (default `/etc/secure-profiled/signatures`) and populated `AppConfig::signatures_dir` across `secure-profiled`, `secureprofilectl`, and integration tests (`E0063`).

## `1.1.0-rc.9` (2026-12-12)

- **Detached Signatures Directory for Vendor Profiles (`src/signing.rs`, `src/profile.rs`, `src/main.rs`, `src/bin/secureprofilectl.rs`, `packaging/secure-profiled.spec`):**
  - Stored `.toml.sig` signatures for vendor profiles (`/usr/lib/secure-profiled/profiles/*.toml`) under `/etc/secure-profiled/signatures/` and checked `/etc/secure-profiled/signatures/` during verification so signing works under `ProtectSystem=strict` and immutable `/usr` (Fedora Kinoite / Silverblue).
- **Build & Test Fixes (`src/backends/units.rs`, `tests/fake_host_scenarios.rs`):**
  - Bound `live_lower` to a local `String` in `SystemdUnitsBackend::audit()` (`E0716`) and added dummy `nginx.service` unit files in `tests/fake_host_scenarios.rs`.

## `1.1.0-rc.8` (2026-12-12)

- **Canonical Path Verification for D-Bus `SignProfile` (`src/signing.rs`, `src/main.rs`, `tests/signing_paths.rs`):**
  - Added `canonical_toml_within()` using `fs::canonicalize()` and regular `.toml` file checks so `..` traversal or symlinks escaping managed profile directories are rejected.
- **Distinct Transient Unit Name on Watchdog Re-Arm (`src/transaction.rs`):**
  - Used `-confirm.timer` / `-confirm.service` in `rearm_external_watchdog()` so `systemd` starts the full post-apply confirmation timer before stopping the initial timer.
- **Validation & Boolean Property Normalization (`src/validation.rs`, `src/backends/units.rs`):**
  - Rejected whitespace inside individual array items for non-path unit directives (`SystemCallFilter`, `CapabilityBoundingSet`, etc.) and normalized boolean strings (`true`/`1`/`on`/`yes`) during live `SystemdUnitsBackend::audit()` property comparison.

## `1.1.0-rc.7` (2026-12-12)

- **Modular RPM Subpackages (`packaging/secure-profiled.spec`):**
  - Split RPM packaging into `secure-profiled` (core daemon, CLI, systemd units, Polkit/D-Bus policies, profiles, completions, manpages), `secure-profiled-cockpit` (`noarch` Cockpit web console module), and `secure-profiled-notifier` (desktop notification agent, user systemd service, and `.desktop` launcher) with `%systemd_user_post` / `%systemd_user_preun` scriptlets.
- **Test Suite Alignment (`tests/fake_host_scenarios.rs`):**
  - Updated `units_and_resolved_rollback_retry_is_idempotent_after_failed_reload` assertion to verify `try-restart nginx.service` after a simulated `daemon-reload` failure.

## `1.1.0-rc.6` (2026-12-12)

- Fixed startup `tx_manager.write().await` borrow on `RwLock<TransactionManager>` in `src/main.rs`.
- Added `fail_systemctl_subcommand` fault injection support to `FakeHost` in `tests/fake_host_scenarios.rs`.

## `1.1.0-rc.5` (2026-12-12)

- **D-Bus System Service Activation & Packaging (`dbus/`, `meson.build`, `packaging/secure-profiled.spec`, `README.md`):**
  - Added `dbus/io.github.namar66.SecureProfile1.service` so D-Bus activates `secure-profiled.service` on demand without requiring manual preset enablement, added `Requires: policycoreutils` for `restorecon`, and documented offline `Cargo.lock` generation and `/etc` drop-in retention on package removal.
- **Non-Blocking State Locks & Concurrent Read Operations (`src/transaction.rs`, `src/main.rs`):**
  - Moved `FileExt::lock_exclusive()` in `TransactionManager::acquire_lock()` onto `tokio::task::spawn_blocking` and switched `SecureProfileService::tx_manager` to `tokio::sync::RwLock` so concurrent read queries (`GetStatus`, `GetHistory`, `Diff`, `Audit`) do not serialize against each other.
  - Restricted D-Bus `GenerateKeypair` and `SignProfile` paths to managed directories (`/etc/secure-profiled`, `trusted-keys.d`, and configured profile directories).
- **Backend & UI Polish (`src/backends/firewalld.rs`, `src/backends/units.rs`, `src/signing.rs`, `cockpit/secure-profiled.js`):**
  - Re-verified and restored `effective_svcs` after `firewalld_set_default_zone` in case `firewalld` restarted upon `INVALID_ZONE`.
  - Added whitespace quoting for array items in `SystemdUnitsBackend::render_unit_dropin()` and live systemd property drift checks (`ProtectSystem`, `NoNewPrivileges`, `ProtectHome`, `PrivateTmp`) in `SystemdUnitsBackend::audit()`.
  - Skipped malformed/backup `*.pub` files with a warning in `load_trusted_keys()` instead of aborting profile resolution, and updated Cockpit UI to pass explicit `transaction_id` values to `Confirm()` and `Rollback()`.

## `1.1.0-rc.4` (2026-12-12)

- Fixed Clippy warnings (`unused_imports` in `src/signing.rs`, `clippy::suspicious_open_options` and `clippy::unnecessary_map_or` in `src/audit_log.rs`, `clippy::manual_is_multiple_of` in `src/signing.rs`) and aligned `BuildRequires: rust >= 1.82` in `packaging/secure-profiled.spec`.
- Fixed `FakeHostState::listening_ports` fixture insertion in `tests/fake_host_scenarios.rs`.

## `1.1.0-rc.3` (2026-12-12)

- **Secure Diagnostic Bundle Staging (`src/bin/secureprofilectl.rs`):**
  - Replaced predictable `/tmp` staging paths in `run_support_bundle()` with atomic `0700` `tempfile::Builder` directories (RAII-cleaned on drop), `0600` file permissions, explicit private-key denylist verification, and `--force-local` for `tar`.
- **Synchronized Audit Journal Rotation & MSRV Compatibility (`src/audit_log.rs`):**
  - Added exclusive `flock` (`audit.lock`) synchronization around size checks, 2 MiB rotation, and `0600` log appends, and replaced `.is_none_or()` / `.is_multiple_of()` with Rust 1.75-compatible constructs.
- **Strict Signature Context Binding & Polkit Read Protection (`src/profile.rs`, `src/signing.rs`, `src/main.rs`, `polkit/`):**
  - Enforced `meta.name == filename` on every individual layer in `load_ast_recursive()` and switched Ed25519 verification to `VerifyingKey::verify_strict()`.
  - Protected `GetHistory`, `GetPosture`, `Audit`, `Diff`, and `TriggerDriftCheck` with `io.github.namar66.SecureProfile1.read`, separated key generation into `.manage-keys`, and added `org.freedesktop.policykit.imply` from `apply` to `confirm` and `rollback`.
- **Probe RAII Cleanup, Posture Precision, & OSTree Compatibility (`src/advisor.rs`, `src/posture.rs`, `src/sys_ops.rs`, `systemd/`):**
  - Used full `systemctl restart` with an RAII drop guard and stale drop-in cleanup during `analyze-unit --probe`.
  - Removed the redundant live-firewall fallback in `evaluate_listening_ports()`, limited ephemeral UDP client filtering to browser/client processes, implemented global drop-in sorting in `read_resolved_config_hierarchy()`, and removed `/usr/lib/secure-profiled/profiles` from `ReadWritePaths=` in `secure-profiled.service`.

## `1.1.0-rc.2` (2026-12-12)

- Refined idempotent rollback tracking in `SystemdUnitsBackend` and `ResolvedBackend` using persistent dirty markers (`units-dirty.json` / `resolved-dirty.flag`) so untouched backends do not restart services when an earlier backend fails during `apply`, while retries after a failed `daemon-reload` still reload affected services.

## `1.1.0-rc.1` (2026-12-12)

- **Transaction State Machine Hardening (`src/transaction.rs`):**
  - Enforced `pending.phase == TransactionPhase::RuntimeApplied` in `confirm_with_actor()` so a concurrent offline `confirm` cannot commit an in-flight `Snapshotted` transaction.
  - Updated `tx_is_pending()` to abort remaining backend steps immediately if a concurrent rollback enters `RECOVERY_REQUIRED`.
  - Persisted `recovery_required = true` and `TransactionOutcome::RollbackFailed` when `revert_after_concurrent_rollback_unlocked()` encounters backend rollback errors.
  - Removed unlocked disk writes from `load_state()` (reconciling `boot_id` only under `state.lock`), re-armed the dead-man watchdog after runtime apply completes, and cleaned up snapshot directories if `arm_external_watchdog()` fails.
- **Fail-Closed `FirewalldBackend` Ordering & Write-Ahead Manifest (`src/backends/firewalld.rs`):**
  - Reordered `FirewalldBackend::rollback()` to restore `previous_zone` first before removing temporary services from restrictive zones, accumulating errors without early `?`, and verifying live runtime + permanent services post-rollback.
  - Added write-ahead `pending_runtime_add` / `pending_permanent_add` manifest tracking, fail-closed JSON parsing in `load_manifest()`, and error propagation when removing stale runtime services.
- **Idempotent Rollback & Effective Restarts (`src/backends/units.rs`, `src/backends/resolved.rs`):**
  - Switched `SystemdUnitsBackend` to `systemctl try-restart` so sandboxing directives take effect across a fresh `exec()` even on services defining `ExecReload=`.
  - Made `rollback()` idempotent in both `SystemdUnitsBackend` and `ResolvedBackend` so retrying rollback after a failed `daemon-reload` still reloads/restarts affected services.
  - Cleaned up stale `/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf` drop-ins when transitioning to a profile with no `[network.resolved]` settings.

## `1.1.0-beta.2` (2026-12-12)

- Fixed `async` block and `anyhow::Context` import in `run_support_bundle` (`src/bin/secureprofilectl.rs`).
- Replaced `as u64` with `u64::try_from(...)` in `format_epoch_iso8601` (`src/audit_log.rs`) to satisfy `clippy::cast_sign_loss`.

## `1.1.0-beta.1` (2026-12-12)

- **Structured Audit Journal (`src/audit_log.rs`, `secureprofilectl history`):**
  - Added append-only JSONL audit logging (`/var/lib/secure-profiled/audit.jsonl` with automatic 2 MiB rotation to `audit.jsonl.1`) recording `timestamp_epoch_secs`, `timestamp_iso`, caller `uid` and `user` (resolved via `org.freedesktop.DBus.GetConnectionUnixUser` over D-Bus or `/proc/self/status` in offline mode), `source` (`dbus`, `offline-cli`, `watchdog`, `daemon-startup`, `drift-monitor`), `action`, `profile`, `transaction_id`, `outcome`, and `detail`.
  - Added D-Bus method `GetHistory(since_secs)` and CLI subcommand `secureprofilectl history [--since <30m|24h|7d|2w>] [--json]`.
- **Diagnostic Support Bundle (`secureprofilectl support-bundle`):**
  - Added `secureprofilectl support-bundle [--output <path>]` generating a `.tar.gz` archive containing host metadata, `status.json`, 30-day audit history, `doctor.json`, `posture.json`, `audit.json`, the resolved `active-profile.toml`, and the last 200 lines of `journalctl -u secure-profiled.service`.
- **Documentation Split (`README.md` & `CHANGES.md`):**
  - Translated `README.md` into clean English for upstream distribution and moved the complete release history into `CHANGES.md`.

## `1.1.0-alpha.13` (2026-12-12)

- Fixed `failed_firewalld_permanent_rollback_enters_recovery_required` test setup to simulate a mid-confirm failure after permanent firewalld mutations.

## `1.1.0-alpha.12` (2026-12-12)

- Updated remaining `Option<u8>` `profile_score` assertions in `tests/fake_host_scenarios.rs`.

## `1.1.0-alpha.11` (2026-12-12)

- **Fail-Closed `FirewalldBackend` Snapshot & Rollback (`src/backends/firewalld.rs`):**
  - Removed error suppression (`.ok()`, `.unwrap_or_default()`) during snapshot capture and runtime/permanent service rollback; rollback errors now propagate cleanly into `RECOVERY_REQUIRED`, and post-rollback verification confirms the restored default zone and permanent services.
- **Live Firewall Enforcement Check in `posture` (`src/posture.rs`):**
  - External listening ports are classified as `EXPECTED` only when permitted by the active profile *and* actively enforced in the live `firewalld` runtime zone; `PostureSummary` returns `Option<u8>` (`null` / `N/A`) when no controls apply (`total_weight == 0`).
- **Real `systemd-analyze security` Score Parsing (`src/advisor.rs`, `src/sys_ops.rs`):**
  - `analyze-unit` reads the actual overall exposure score from `systemd-analyze security <unit>` text output and falls back to estimation (`exposure_is_estimated: true`) only when unavailable.
- **Last Transaction History, `recovery-status`, & Unique Atomic Writes (`src/transaction.rs`, `src/backends/mod.rs`):**
  - Recorded `last_transaction` outcome and rollback reason in `state.json`, added `secureprofilectl recovery-status`, and switched `atomic_write_synced` to unique per-process temporary filenames across `state.json`, `firewalld-owned.json`, snapshots, and `.toml.sig` signatures.

## `1.1.0-alpha.10` (2026-12-11)

- Calibrated exposure score estimation in `analyze-unit` (`GOOD_EXPOSURE_THRESHOLD = 4.0`) so already-hardened vendor units like `chronyd.service` trigger `leave_untouched: true`.
- Skipped `PrivateDevices` when `DevicePolicy=closed/strict` is already configured and skipped `RestrictRealtime` on NTP time-sync daemons.

## `1.1.0-alpha.9` (2026-12-11)

- Aligned mock `systemd-analyze security` fixture in `critical_recovery_units_and_vendor_strict_chronyd_are_guarded` with a low-exposure hardened vendor unit.

## `1.1.0-alpha.8` (2026-12-11)

- Fixed doc-comment placement above `is_protected_system_unit` in `src/validation.rs` to satisfy `clippy::empty_line_after_doc_comments` and `clippy::doc_lazy_continuation`.

## `1.1.0-alpha.7` (2026-12-11)

- Removed `chronyd.service` / `@time-sync` from `cis-server-l1.toml` and `server-hardened.toml` so Fedora's already-hardened vendor `chronyd.service` is left completely unmodified.
- Estimated overall `systemd-analyze security` exposure score in `analyze-unit` and recommended leaving vendor units unmodified when exposure is low.

## `1.1.0-alpha.6` (2026-12-11)

- Guarded critical recovery and core system units (`emergency.service`, `rescue.service`, `dbus.service`, `polkit.service`, `systemd-journald.service`, `systemd-logind.service`, `secure-profiled.service`) in `validate_profile` and `analyze_unit`.
- Skipped `ProtectClock` on NTP time-sync daemons and skipped `NoNewPrivileges` when a vendor unit already sets `ProtectSystem=strict` with an explicit `NoNewPrivileges=no` opt-out.

## `1.1.0-alpha.5` (2026-12-11)

- Sampled `NRestarts` immediately before each individual `--probe` isolation attempt rather than once at probe start, so a failed bulk probe does not taint subsequent single-directive health checks.

## `1.1.0-alpha.4` (2026-12-11)

- Set `StartLimitIntervalSec=0` in transient probe drop-ins and reloaded daemon before `reset-failed` so sequential `--probe` isolation never trips systemd's `StartLimitBurst` after 5 rapid restarts.
- Deduplicated inherited sysctl, firewall, and resolved settings in `suggest-profile` when `--inherits` is specified.

## `1.1.0-alpha.3` (2026-12-10)

- Tracked `owned_runtime_services` separately from `owned_permanent_services` in `FirewalldBackend` so preexisting permanent zone services are never removed on profile switches and permanent firewalld edits are reverted on rollback.
- Exposed daemon `signature_policy` via `GetStatus()` and failed closed in `secureprofilectl apply` if CLI requested a stricter policy than the daemon.
- Propagated errors from `cleanup_probe_dropin` in `src/advisor.rs` and avoided auto-opening database/desktop services or forcing `DNSSEC=yes` in `suggest-profile`.

## `1.1.0-alpha.2` (2026-12-10)

- Fixed JSON deserialization of `systemd-analyze security --json=short` where `exposure` is serialized as a string (`"0.1"`) or `null`, and `set` may be `null`.
- Added `UMask = "0027"` and `RestrictNamespaces=~...` mapping in `src/advisor.rs`.

## `1.1.0-alpha.1` (2026-12-10)

- Added `src/advisor.rs` and CLI commands `secureprofilectl analyze-unit` (parsing `systemd-analyze security --json=short` with live `--probe` sandboxing and automatic `ProtectSystem=strict` -> `full` fallback) and `suggest-profile`.

## `1.0.0` (2026-12-09)

- Final `1.0.0` release: avoided removing and re-adding already-active runtime firewalld services during `FirewalldBackend::persist_confirmed` and removed redundant `ReadWritePaths` on `chronyd.service` in `cis-server-l1.toml`.

## `1.0.0-rc.1` – `1.0.0-rc.13` (2026-12-07 – 2026-12-09)

- Added `chronyd.service` runtime write paths and `user.max_user_namespaces = { max = 64 }` for `PrivateUsers=yes` services (`rc.12`–`rc.13`).
- Eliminated duplicate service restarts during `confirm` (`rc.11`) and aligned `@ssh-server` expansion in `validate_sshd_lockout_guard` (`rc.10`).
- Added three-phase VM verification script `scripts/live-system-diff.sh` (`rc.9`), SSH session lockout protection (`rc.8`), SIGHUP reload for `systemd-resolved` (`rc.6`), `firewalld` Python 3.15 `timeout=0` fix (`rc.5`), `scripts/live-boot-verify.sh` (`rc.3`), `scripts/live-profile-matrix-test.sh` (`rc.2`), shell completions, and manpages (`rc.1`).

## `0.9.0-beta.1` / `0.9.0-alpha.1` – `0.9.0-alpha.2` (2026-12-07)

- Added Polkit rule `50-secure-profiled.rules` for `firewalld`, `secure-profile-notifier` desktop agent, Cockpit web console module (`/usr/share/cockpit/secure-profiled`), D-Bus `GenerateKeypair`/`SignProfile` methods, background runtime drift monitoring (`DriftDetected` / `TransactionEvent`), and fine-grained `.apply`/`.confirm`/`.rollback` Polkit actions.

## `0.8.0` (2026-12-07)

- Added CIS Benchmark curated profiles (`cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`) and built-in Ed25519 profile signing and verification (`src/signing.rs`, `keygen`, `sign`, `verify`, `--signature-policy`).

## `0.7.0` (2026-12-07)

- Added listening network socket posture inspection (`[ports]`), weighted `baseline_score` / `profile_score`, hermetic `sysctl.d` shadow detection, D-Bus `ResolveHostname` DNS health checks, and automatic `preserve_ssh` / `preserve_cockpit` anti-lockout protection.

## `0.6.0-beta.1` – `0.6.0-beta.2` (2026-12-06)

- Introduced `SystemOps` abstraction and `FakeHost` test suite, post-apply `[checks]` (`verify_default_route`, `verify_dns_host`), rootless Podman + `systemd` E2E smoke test (`scripts/e2e-podman-smoke.sh`), and grouped colorized `posture` output.
