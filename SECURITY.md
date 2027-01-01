# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.6.x` | Yes (active development) |
| `1.5.x` | Yes (security maintenance) |
| `< 1.5.0` | No — please upgrade |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately using GitHub Security Advisories on the repository (`https://github.com/namar66/secure-profiled/security/advisories/new`).

Do not open public issues for unpatched vulnerabilities. Include:

- Affected version and distribution / kernel version (`uname -r`)
- Output of `secureprofilectl doctor` (if relevant)
- Minimal reproduction steps and expected vs. actual behavior

## Trust Model Summary

- **Privileged daemon (`secure-profiled`)** runs as `root` on the system D-Bus (`io.github.namar66.SecureProfile1`), hardened with `systemd` sandboxing directives and `unsafe_code = "forbid"`.
- **Authorization** is enforced fail-closed via Polkit (`polkit/io.github.namar66.SecureProfile1.policy`) with separate actions for `.read`, `.audit`, `.wizard`, `.apply`, `.confirm`, `.rollback`, `.sign`, and `.manage-keys`. The bundled `polkit/50-secure-profiled.rules` lets active local sessions of the distribution admin group (`wheel` on Fedora/RHEL, `sudo` on Debian/Ubuntu) use `.read` and `.audit` without repeated prompts; on multi-user systems or servers, administrators can override `io.github.namar66.SecureProfile1.read` and `.audit` in `/etc/polkit-1/rules.d/`. D-Bus properties are restricted to root. Firewalld calls from the root daemon use Polkit's native UID-0 authorization; the project deliberately installs no `org.fedoraproject.FirewallD1.*` JavaScript rule. Background polling uses quiet `GetStatus`, `ListProfiles`, `GetCapabilities`, and `GetPostureQuiet` calls with no user interaction; explicit CLI reads use the corresponding `*Interactive` variants, while compatibility `GetPosture` remains interactive. All variants enforce the same Polkit action and fail closed. New clients do not fall back to interactive polling when used with an older daemon; they report the version mismatch instead. Broadcast signals contain no profile names, transaction IDs, or drift details.
- **One-way review and acknowledgment:** `ReviewCustomProfile` uses `.wizard`, `ReviewProfile` uses `.apply`, and `SaveCustomProfileWithOneWayAcknowledgment` keeps the original Save action (`.wizard` or `.sign`). The original `SaveCustomProfile` rejects one-way child values without acknowledgment. `ApplyProfile` independently rejects resolved one-way targets without acknowledgment under `mutation_lock`; `ApplyProfileWithOneWayAcknowledgment` keeps the `.apply` action. The acknowledgment records an authorized client's assertion and is not independent proof of user identity; interactive clients must show the actual reviewed values before setting it.
- **Session-bus dry-run** requires temporary writable paths for `etc_root`, `run_root`, `state_dir`, `etc_profiles_dir`, `signatures_dir`, and `trusted_keys_dir`; system paths are rejected before any mutation or facts export.
- **Profile signing** (default `--signature-policy warn`; use `enforce` to block unsigned or invalid profiles) verifies detached Ed25519 `.sig` files across the full inheritance and `overrides.d` chain (including candidate validation in `resolve_candidate_profile()` / `validate_candidate_profile()`). Detached signatures use domain-separated **version 2** (`role`, `origin` for overrides, `target_profile`, `relative_layer`, and exact single-read payload bytes, bounded to `4 MiB` per file across profile loading, signing, and D-Bus save backups). Whole-profile signatures are root-independent (`origin` omitted; `etc/<name>.toml` precedence over `vendor/<name>.toml` remains unchanged), while `overrides.d` drop-ins bind `origin` (`etc` or `vendor`) and reject legacy `version = 1` signatures immediately under `enforce` (legacy v1 whole profiles remain temporarily accepted with deprecation warnings during the v1→v2 transition; v1 verification rejects v2 domain transcripts and requires valid UTF-8 TOML matching `meta.name`). Sidecar `.toml.sig` writes next to existing `.toml` files and `--sig-out` targets use descriptor-pinned `SafeDirectFileTarget::open_existing_parent` (never calling `mkdirat` in either live or dry-run mode); central vendor overrides written into `signatures_dir` (`/etc/secure-profiled/signatures/`) use `SafeDirectFileTarget::open`, which creates missing directory components safely component-by-component with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, restrictive `0600` temp files, `fsync`, and atomic `renameat`. Note that the default `warn` policy only logs invalid, legacy, or missing signatures and does not block tampered profiles or overrides; use `--signature-policy enforce` (or `-Dsignature_policy=enforce`) when integrity enforcement is required. Trusted public keys in `trusted-keys.d` must be owned by root (or the running process UID in tests) and must not be symlinks or writable by group/others (`mode & 0o022 == 0`).
  - Bundled upstream vendor key: `keys/namar66-2026.pub` (`key_id: 469c20fa8c8de592`, SHA-256: `469c20fa8c8de5920e5c2d02fd8e1748bb891f968580b79450e4bc7f258b9d62`).
- **Host facts** (`/run/secure-profiled/facts.json`) default to mode `0640` with optional `--facts-group` for non-root collectors such as `osquery`/FleetDM.
- **Release toolchain:** Build with Rust 1.89 or newer on the `stable` toolchain (not `nightly`). `curve25519-dalek 4.1.3` (pinned via `ed25519-dalek 2.2.0`) is affected by `RUSTSEC-2026-0620` only when compiled on `nightly` with AVX-512 IFMA/VL; the exception in `deny.toml` and `.cargo/audit.toml` can be dropped once `ed25519-dalek` supports `curve25519-dalek >= 5.1.0`.
