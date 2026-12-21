# Copilot Instructions

When reviewing pull requests, suggesting refactors, or fixing alerts in this repository, read and follow `REVIEW.md` in the repository root.

In particular:
- Respect all security and architecture invariants listed in `REVIEW.md` (dry-run path guards, Polkit checks, `firewalld` ordering, `systemd-resolved` `0644`/`0755` permissions, semantic `sysctl.d` audit, fail-closed recovery, and `support-bundle --redact` fallback).
- Do not propose removing intentional exceptions documented in `REVIEW.md` (such as `RUSTSEC-2026-0620` ignore entries, omitting `ProtectProc=invisible`, or `e.uid` in `secureprofilectl history` output).
- Keep all changes formatted with `cargo fmt` and clean under `cargo clippy --all-targets -- -D warnings`.