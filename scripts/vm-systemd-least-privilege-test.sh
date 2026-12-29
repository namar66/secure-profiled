#!/usr/bin/env bash
set -euo pipefail

umask 0022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
LOG_FILE="${TMPDIR:-/tmp}/secure-profiled-systemd-$(date +%Y%m%d-%H%M%S).log"
YES_DISPOSABLE_VM=0
BASELINE_READY=0
SUCCESS=0
TX=""
RUN_ID="$(date +%s%N)-$$-${RANDOM}"
TEST_PROFILE="systemd-least-privilege-test-${RUN_ID}"
RESTORE_PROFILE="systemd-least-privilege-restore-${RUN_ID}"
FIXTURE_UNIT="secure-profiled-least-privilege-fixture-${RUN_ID}.service"
PROFILE_PATH="/etc/secure-profiled/profiles/${TEST_PROFILE}.toml"
RESTORE_PATH="/etc/secure-profiled/profiles/${RESTORE_PROFILE}.toml"
FIXTURE_PATH="/etc/systemd/system/${FIXTURE_UNIT}"

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/vm-systemd-least-privilege-test.sh --yes-disposable-vm [--log PATH]

Run directly on a disposable Debian 14, AlmaLinux/RHEL 10 or Fedora 45 VM after
installing packages from the current branch with:
  sudo ./scripts/vm-build-test.sh --install-package --yes-disposable-vm

The test applies and confirms a generated profile, exercises a second apply and
rollback, restores a generated baseline profile, restarts the daemon, and runs
the audit service with facts export. Generated profiles require signature policy
off or warn and facts export must be enabled. The generated restore profile is
left active and retained at /etc/secure-profiled/profiles. Revert the VM snapshot
to restore the original machine state.
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --yes-disposable-vm)
            YES_DISPOSABLE_VM=1
            shift
            ;;
        --log)
            [[ $# -ge 2 && -n "$2" ]] || fail "--log requires a non-empty path"
            LOG_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "Unknown option '$1'"
            usage >&2
            exit 1
            ;;
    esac
done

[[ "$YES_DISPOSABLE_VM" -eq 1 ]] || fail "Refusing live systemd changes without --yes-disposable-vm"
[[ -r "$OS_RELEASE_FILE" ]] || fail "Cannot read OS release file '$OS_RELEASE_FILE'"
OS_ID="$(sed -n 's/^ID=//p' "$OS_RELEASE_FILE" | head -n 1 | tr -d '"')"
OS_VERSION_ID="$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE_FILE" | head -n 1 | tr -d '"')"
OS_VERSION_CODENAME="$(sed -n 's/^VERSION_CODENAME=//p' "$OS_RELEASE_FILE" | head -n 1 | tr -d '"')"
case "$OS_ID" in
    debian)
        [[ -z "$OS_VERSION_ID" || "$OS_VERSION_ID" == "14" ]] || fail "This script requires Debian 14"
        [[ -z "$OS_VERSION_CODENAME" || "$OS_VERSION_CODENAME" == "forky" ]] || fail "This script requires Debian 14 (forky)"
        [[ -n "$OS_VERSION_ID" || -n "$OS_VERSION_CODENAME" ]] || fail "Cannot identify Debian 14"
        ;;
    almalinux|rhel)
        [[ "$OS_VERSION_ID" == 10* ]] || fail "This script requires AlmaLinux/RHEL 10"
        ;;
    fedora)
        [[ "$OS_VERSION_ID" == "45" ]] || fail "This script requires Fedora 45"
        ;;
    *)
        fail "Unsupported OS ID '$OS_ID'. Use a disposable Debian 14, AlmaLinux/RHEL 10 or Fedora 45 VM"
        ;;
esac
[[ "${EUID}" -eq 0 ]] || fail "Run this test as root on the disposable VM"
for cmd in systemctl secureprofilectl systemd-analyze python3 cmp; do
    command -v "$cmd" >/dev/null 2>&1 || fail "Required command '$cmd' is unavailable"
done

: > "$LOG_FILE"
exec > >(tee -a "$LOG_FILE") 2>&1

json_query() {
    local document="$1" path="$2"
    printf '%s' "$document" | python3 -c '
import json
import sys
value = json.load(sys.stdin)
for component in sys.argv[1].split("."):
    if not isinstance(value, dict):
        value = None
        break
    value = value.get(component)
if value is None:
    print("null")
elif value is True:
    print("true")
elif value is False:
    print("false")
elif isinstance(value, (dict, list)):
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))
else:
    print(value)
' "$path"
}

run() {
    printf '\n==> %s\n' "$*"
    "$@"
}

status_json() {
    secureprofilectl status
}

apply_profile() {
    local profile="$1" output status
    printf '\n==> Applying profile %s\n' "$profile"
    if ! output="$(secureprofilectl apply "$profile" --timeout 45 2>&1)"; then
        printf '%s\n' "$output"
        fail "Apply of profile '$profile' failed"
        return 1
    fi
    printf '%s\n' "$output"
    status="$(status_json)"
    TX="$(json_query "$status" pending_transaction.transaction_id)"
    [[ -n "$TX" && "$TX" != "null" ]] || fail "No pending transaction after applying '$profile'"
}

confirm_profile() {
    local expected_profile="$1" status
    run secureprofilectl confirm --transaction "$TX"
    status="$(status_json)"
    [[ "$(json_query "$status" pending_transaction)" == "null" ]] || fail "Transaction $TX is still pending"
    [[ "$(json_query "$status" active_profile)" == "$expected_profile" ]] || fail "Active profile is not '$expected_profile'"
    [[ "$(json_query "$status" last_transaction.outcome)" == "confirmed" ]] || fail "Transaction $TX was not confirmed"
}

rollback_profile() {
    local expected_profile="$1" status
    run secureprofilectl rollback --transaction "$TX"
    status="$(status_json)"
    [[ "$(json_query "$status" pending_transaction)" == "null" ]] || fail "Transaction $TX is still pending"
    [[ "$(json_query "$status" active_profile)" == "$expected_profile" ]] || fail "Rollback did not restore '$expected_profile'"
    [[ "$(json_query "$status" last_transaction.outcome)" == "rolled_back" ]] || fail "Transaction $TX was not rolled back"
}

restore_baseline() {
    apply_profile "$RESTORE_PROFILE"
    confirm_profile "$RESTORE_PROFILE"
}

cleanup() {
    local rc=$? status pending
    trap - EXIT
    set +e
    if [[ "$SUCCESS" -eq 0 && "$BASELINE_READY" -eq 1 ]]; then
        status="$(status_json 2>/dev/null)"
        pending="$(json_query "$status" pending_transaction.transaction_id 2>/dev/null)"
        if [[ -n "$pending" && "$pending" != "null" ]]; then
            secureprofilectl rollback --transaction "$pending"
        fi
        if apply_profile "$RESTORE_PROFILE"; then
            confirm_profile "$RESTORE_PROFILE" || printf 'ERROR: Failed to confirm the restore profile during cleanup\n' >&2
        else
            printf 'ERROR: Failed to reapply the restore profile during cleanup; revert the VM snapshot\n' >&2
        fi
    fi
    rm -f "$PROFILE_PATH" "$FIXTURE_PATH"
    if [[ "$BASELINE_READY" -eq 1 ]]; then
        printf 'Retaining generated restore profile at %s; revert the VM snapshot to restore the original state\n' "$RESTORE_PATH"
    else
        rm -f "$RESTORE_PATH"
    fi
    systemctl daemon-reload
    systemctl reset-failed "$FIXTURE_UNIT" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT

for unit in secure-profiled.service secure-profile-audit.service; do
    installed="/usr/lib/systemd/system/${unit}"
    [[ -r "$installed" ]] || fail "Installed unit '$installed' is missing; install packages from the current branch"
    cmp -s "$REPO_DIR/systemd/$unit" "$installed" || fail "Installed unit '$unit' differs from the current branch; reinstall packages first"
    run systemd-analyze verify "$installed"
done
installed_tmpfiles="/usr/lib/tmpfiles.d/secure-profiled.conf"
[[ -r "$installed_tmpfiles" ]] || fail "Installed tmpfiles configuration is missing; install packages from the current branch"
cmp -s "$REPO_DIR/systemd/secure-profiled-tmpfiles.conf" "$installed_tmpfiles" || fail "Installed tmpfiles configuration differs from the current branch; reinstall packages first"
for path in /run/secure-profiled /run/sysctl.d /run/systemd/system /run/systemd/transient /run/systemd/resolved.conf.d; do
    [[ -d "$path" ]] || fail "Runtime directory '$path' is missing; reinstall packages and run systemd-tmpfiles --create"
done

status="$(status_json)"
[[ "$(json_query "$status" pending_transaction)" == "null" ]] || fail "A transaction is already pending"
[[ "$(json_query "$status" recovery_required)" == "false" ]] || fail "The VM is in recovery-required state"
[[ "$(json_query "$status" signature_policy)" != "enforce" ]] || fail "Generated unsigned profiles require signature policy off or warn"
if ! facts_probe="$(secureprofilectl --offline export-facts --if-enabled --stdout 2>/dev/null)"; then
    fail "Facts collection failed; fix the VM prerequisites before running this test"
fi
[[ -n "$facts_probe" ]] || fail "Facts export must be enabled for the audit-service test"
printf '%s' "$facts_probe" | python3 -m json.tool >/dev/null || fail "Facts export returned invalid JSON"

for path in "$PROFILE_PATH" "$RESTORE_PATH" "$FIXTURE_PATH"; do
    [[ ! -e "$path" ]] || fail "Refusing to overwrite existing test path '$path'"
done
mkdir -p /etc/secure-profiled/profiles
cat > "$FIXTURE_PATH" << EOF
[Unit]
Description=secure-profiled least-privilege test fixture

[Service]
Type=oneshot
ExecStart=/usr/bin/true
EOF
cat > "$RESTORE_PATH" << EOF
[meta]
name = "${RESTORE_PROFILE}"
description = "Disposable VM systemd least-privilege baseline"
rollback_timeout = 45
check_selinux_enforcing = false

[network.resolved]
dnssec = "allow-downgrade"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "no"

[kernel.sysctl]
"kernel.kptr_restrict" = 1
"kernel.dmesg_restrict" = 1
EOF
cat > "$PROFILE_PATH" << EOF
[meta]
name = "${TEST_PROFILE}"
description = "Disposable VM systemd least-privilege verification"
rollback_timeout = 45
check_selinux_enforcing = false

[network.resolved]
dnssec = "allow-downgrade"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "no"

[kernel.sysctl]
"kernel.kptr_restrict" = 1
"kernel.dmesg_restrict" = 1

[services.hardening]
targets = ["${FIXTURE_UNIT}"]

[services.hardening.directives]
ProtectSystem = "strict"
ProtectHome = "yes"
PrivateTmp = true
EOF
systemctl daemon-reload
run secureprofilectl --offline lint "$RESTORE_PROFILE"
run secureprofilectl --offline lint "$TEST_PROFILE"

BASELINE_READY=1
apply_profile "$RESTORE_PROFILE"
confirm_profile "$RESTORE_PROFILE"

apply_profile "$TEST_PROFILE"
confirm_profile "$TEST_PROFILE"
run secureprofilectl audit --quiet

apply_profile "$RESTORE_PROFILE"
rollback_profile "$TEST_PROFILE"
restore_baseline

run systemctl restart secure-profiled.service
run systemctl is-active --quiet secure-profiled.service
run rm -f /run/secure-profiled/facts.json
run systemctl start secure-profile-audit.service
[[ "$(systemctl show secure-profile-audit.service -p Result --value)" == "success" ]] || fail "Audit service failed"
[[ -r /run/secure-profiled/facts.json ]] || fail "Facts export did not create /run/secure-profiled/facts.json"
run python3 -m json.tool /run/secure-profiled/facts.json >/dev/null
run systemctl show secure-profiled.service -p ReadWritePaths -p CapabilityBoundingSet -p RemoveIPC
run systemctl show secure-profile-audit.service -p CapabilityBoundingSet -p RemoveIPC

SUCCESS=1
printf '\nSYSTEMD LEAST-PRIVILEGE PASS: apply/confirm, rollback, daemon, audit, and facts export passed; generated restore profile is active and retained\n'
