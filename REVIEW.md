# Code Review Guidelines for `secure-profiled`

This document defines architecture invariants, security requirements, and intentional design exceptions for human reviewers and AI assistants reviewing `secure-profiled`.

## 1. Core Security & Architecture Invariants

### Compiler & Supply Chain
- Keep `unsafe_code = "forbid"`, `unused_must_use = "deny"`, and `let_underscore_must_use = "deny"` in `Cargo.toml`.
- Build and test with Rust 1.89 or newer on the `stable` toolchain (not `nightly`).
- Keep `Cargo.lock` committed and use `--locked` in CI, Meson, and RPM packaging.
- Do not add new runtime dependencies without a clear security and maintenance justification.

### Dry-Run / `--session-bus` Safety
- Every code path that writes files or triggers mutations under `--session-bus` / `dry_run_mode` must validate target paths through `ensure_dry_run_paths_allowed()` (`src/lib.rs`) and reject system prefixes (`/etc`, `/run`, `/var/lib`, `/usr/lib/secure-profiled`, `/usr/share/secure-profiled`, `/usr/local/etc`, `/usr/local/var`).
- Do not run startup transaction rollback when running with `--session-bus`.

### D-Bus & Polkit Authorization
- Every D-Bus method must enforce its matching Polkit action (`POLKIT_ACTION_READ`, `.audit`, `.wizard`, `.apply`, `.confirm`, `.rollback`, `.sign`, `.manage-keys`).
- Read methods are split by interaction, not by a client-controlled global flag: `ListProfiles`, `GetCapabilities`, `GetStatus`, and `GetPostureQuiet` use `allow_user_interaction=false`; `ListProfilesInteractive`, `GetCapabilitiesInteractive`, `GetStatusInteractive`, and the compatibility method `GetPosture` use `true`. Every variant uses the same `.read` action and remains fail-closed.
- Background clients must use quiet variants and must never fall back to an interactive method when a quiet variant is unavailable. New clients require a matching daemon and must surface version-skew errors explicitly. Apply/confirm/rollback status reads and the notifier remain on quiet `GetStatus`.
- Keep `org.freedesktop.DBus.Properties` restricted to `user="root"` in `dbus/io.github.namar66.SecureProfile1.conf`.
- Keep every D-Bus send rule scoped with `send_destination="io.github.namar66.SecureProfile1"`; default clients may use only Manager, Introspectable, and Peer, with policy decision tests covering an unrelated destination.
- Broadcast signals (`DriftDetected`, `TransactionEvent`) must not carry sensitive payloads such as profile names, transaction IDs, or drift JSON. Clients (such as `secure-profile-notifier`) must re-sync state via `GetStatus()`.
- Note: if a D-Bus signal signature changes, remember that already running `secure-profile-notifier.service` user instances must be restarted to match.

### Transaction, Rollback & Watchdog Integrity
- Keep the two-phase model (`apply` runtime → `confirm` persist to `/etc` or dead-man-switch rollback).
- Online system-bus `--auto-confirm` with `pending_reboot` must leave the transaction pending and the watchdog armed rather than issuing an immediate rollback; status-check, status-parse, and confirm failures must attempt an immediate rollback. Session-bus dry-run has no watchdog and must not claim otherwise. Documentation and errors must distinguish these paths and note that one-way kernel locks can survive rollback until reboot.
- In `src/transaction.rs`, `revert_after_concurrent_rollback_unlocked()` must propagate `save_state()` failures and preserve snapshots instead of ignoring errors before pruning.
- `resolve_ctl_binary()` must fail closed and refuse `apply` if no root-owned, non-writable `secureprofilectl` helper is found.
- Directory `fsync()` errors in `atomic_write_synced_with_mode()` must be propagated so `confirm` cannot disarm the rollback watchdog without confirmed durability.
- For a pending `RecoveryRequired` transaction, `--exit-recovery` must be the only mutating repair option. Clear pending/recovery state only after the previously active profile passes validation, signature policy, and live audit, and only after both watchdog generations are stopped and removed. Drift or watchdog cleanup failure must preserve the recovery state. Without a previously active profile, require explicit rollback instead of clearing unverified state.

### Subsystems & Backends
- **`firewalld` (`src/backends/firewalld.rs`):** `setDefaultZone` and `firewall-cmd --set-default-zone` change runtime and permanent state, so apply must not switch `default_zone`. Apply prepares target runtime services; confirm must persist required/anti-lockout services (`ssh`, `cockpit`, and detected non-standard SSH listeners) before switching both default-zone configurations, then recheck runtime services, remove stale previous-zone rules, and repeat connectivity/DNS health checks before confirm completes. Never remove preexisting admin rules that are not tracked in the ownership manifest.
- **`systemd-units` (`src/backends/units.rs`):** Snapshots must record units active before the transaction. Apply and confirm retain `try-restart`; rollback must use `restart` only for previously active units so `reset-failed` cannot leave a production service stopped, while previously inactive units must not be started. Propagate `reset-failed` failures instead of reporting a successful rollback.
- **`systemd-resolved` (`src/backends/resolved.rs`, `systemd/secure-profiled.service`):** Keep `UMask=0022` and explicit `0644` file / `0755` directory permissions so the unprivileged `systemd-resolve` user can read managed drop-ins. Keep `parse_resolved_file()` scoped strictly to `[Resolve]` sections.
- **`sysctl` (`src/backends/sysctl.rs`, `src/validation.rs`):** Keep semantic compliance checks (`parse_managed_conf()` + `managed_file_problems()`) instead of byte-for-byte comparison, and do not re-introduce skipping keys absent from `/proc/sys` when auditing `/etc/sysctl.d/80-secure-profiled-managed.conf`. Keep dangerous/secret keys denied and reject insecure network values (`ip_forward=1`, `accept_redirects=1`, `rp_filter=0`, etc.). Strict `validate_profile()` remains mandatory for candidate/save/wizard/import paths. `ProfileLoader::load_resolved()` may accept a legacy `Min`/`Max` rule only with a warning, an allowed target value, and all safety guards passing. For finite-domain keys, compliance is the intersection of the rule and `finite_numeric_choices(key)`, so negative or off-catalog live values are drift even when the raw numeric comparison passes; range-capable keys without finite choices keep their numeric `Min`/`Max` semantics. Apply, diff, audit, posture, and wizard checks must use `is_compliant_for_key()`. Exact/`OneOf` catalog violations, `kernel.sysrq` ranges, and unsafe values remain fatal.
- **`ports` (`src/ports.rs`, `src/posture/ports.rs`):** Keep `ListeningPort`, service mapping, and listening-socket posture evaluation separate from `kernel.sysctl` and the signed profile schema. Preserve the `sys_ops::ListeningPort` compatibility re-export used by `SystemOps` and test doubles. Do not unify the advisor's different service map with posture without an explicit behavior review.
- **Wizard sysctl inheritance (`src/advisor/wizard.rs`):** `sysctl_overrides` intentionally remains `ExactInt`. A compliant override of a parent `OneOf`/`Min`/`Max` rule must emit an explicit narrowing warning in `WizardBuildReport.warnings` (visible in CLI, KDE, and Cockpit); a value outside the effective parent rule must be rejected. Exact parent replacement remains allowed, and deduplication must not hide an intentional narrowed override. An override removed because it exactly matches the parent must emit an explicit filtering note. KDE and Cockpit one-way warnings/confirmations must use the selected `SysctlChoice.irreversible` metadata rather than treating every value of a `one_way_lock` key as irreversible.
- **Actual TOML one-way review (`src/profile_review.rs`, `src/dbus_service.rs`):** Parse edited TOML with the Rust TOML parser, never a frontend regex parser. `ReviewCustomProfile` validates the merged candidate and reports one-way choices in the edited child; `ReviewProfile` evaluates resolved target values before Apply, so a `OneOf` target is its first value rather than every allowed value. Manual frontend edits must remain dirty until reviewed and must not be silently regenerated. `SaveCustomProfile` rejects unacknowledged one-way child values; `SaveCustomProfileWithOneWayAcknowledgment` requires the client's explicit acknowledgment and keeps the original Polkit action. The acknowledgment is a client assertion, not independent proof of user identity. `ApplyProfile` independently evaluates resolved targets under `mutation_lock` and rejects one-way values without acknowledgment; `ApplyProfileWithOneWayAcknowledgment` keeps the `.apply` Polkit action. Online and offline CLI apply require interactive confirmation or `apply --acknowledge-one-way`; older automation must opt in explicitly.
- **Signing & Trust Anchors (`src/signing.rs`):** Trusted public keys and directories in `trusted-keys.d` must reject symlinks, group/world-writable modes (`mode & 0o022 != 0`), non-root/non-self owners, and files exceeding 4 KiB. Private key reads must stay bounded.
- **Support Bundle (`src/bin/secureprofilectl.rs`):** Keep `redact_support_json()` masking sensitive JSON keys recursively, and keep its invalid-JSON fallback calling `redact_support_text_inner(input, cfg, true, true)` so sensitive lines are still redacted. Keep archive parent/ancestor symlink checks and absolute `/usr/bin`/`/bin` binary lookup.

## 2. Intentional Exceptions (Do Not Flag as Bugs)

- **`RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`):** Intentionally ignored in `deny.toml` and `.cargo/audit.toml` because it affects only `nightly` builds targeting AVX-512 IFMA/VL, while this project builds on `stable` Rust.
- **`ProtectProc=invisible` omitted in `systemd/secure-profiled.service`:** Intentional; required so `GetPosture` can map listening sockets via `/proc/<pid>/{fd,exe}`.
- **`secureprofilectl history` printing `e.user` / `e.uid`:** Intentional audit output requested by an authorized caller (not unintended clear-text secret logging).
- **Managed `/etc` drop-ins retained on package removal:** Intentional on `dnf remove secure-profiled` so active hardening policies are not silently reverted during replacement or removal.
- **`net.mptcp.enabled = 0` in `profiles/base.toml`:** Intentional default inherited by all curated profiles; users needing MPTCP override it in a derived profile or `overrides.d`.
- **`net.core.bpf_jit_harden` in `desktop-gaming`:** Intentionally unmanaged by the signed profile for now. Diff/apply/audit do not force a value, while posture keeps the strict baseline: live `0` and `1` remain `VULNERABLE` and `2` is `SECURED`. Do not hide this with a hard-coded posture exception; any future profile rule requires vendor re-signing and review of `OneOf` persistence so a compliant live value cannot be downgraded on reboot.
- **Default `signature_policy = "warn"`:** Intentional for `1.4.x` so local custom profiles continue working while vendor signatures (`keys/namar66-2026.pub`, `profiles/*.toml.sig`) are verified.
- **`src/advisor/` compiled without a feature flag:** Intentional; `advisor` has no `oscap` dependency and is shared by the daemon's D-Bus `SuggestWizardProfile` and the CLI wizard, so it stays in all feature configurations (only `src/oscap.rs` and the CLI `import-oscap` command are gated behind `feature = "oscap"`).

## 3. Required Verification Checklist

For code changes in `src/` or `tests/`:
1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo test --locked` (must pass identically under SELinux enforcing and permissive)

For packaging, scripts, or frontend changes:
- `bash -n scripts/*.sh`
- `python3 -m json.tool cockpit/manifest.json > /dev/null`
- `python3 -m py_compile kde/secure-profiled-kde && python3 tests/test_kde_frontend.py`

For changes affecting live systemd/network/rollback behavior:
- `./scripts/e2e-podman-smoke.sh`
- `sudo ./scripts/e2e-resolved-rollback.sh --yes-disposable-vm`
- `sudo ./scripts/live-profile-matrix-test.sh --yes-disposable-vm --acknowledge-one-way` (on a disposable VM with a fresh snapshot)
