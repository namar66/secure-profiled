#!/usr/bin/env bash
set -euo pipefail

umask 0022

OUT=""
YES_DISPOSABLE_VM=0
ACKNOWLEDGE_RELOAD_FAULT=0
SUCCESS=0
PROFILE_CREATED=0
FAULT_INSTALLED=0
FAULT_DIR_CREATED=0
RUN_ID="${SECURE_PROFILED_TEST_RUN_ID:-$(date +%s%N)-$$-${RANDOM}}"
ETC_ROOT="${SECURE_PROFILED_TEST_ETC_ROOT:-/etc}"
STATE_DIR="${SECURE_PROFILED_TEST_STATE_DIR:-/var/lib/secure-profiled}"
RUN_ROOT="${SECURE_PROFILED_TEST_RUN_ROOT:-/run}"
FALSE_BIN="${SECURE_PROFILED_TEST_FALSE_BIN:-/usr/bin/false}"
BOOT_ID_FILE="${SECURE_PROFILED_TEST_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
PROFILE_NAME="recovery-required-resolved-${RUN_ID}"
PROFILE_PATH="${ETC_ROOT}/secure-profiled/profiles/${PROFILE_NAME}.toml"
FAULT_DIR="${ETC_ROOT}/systemd/system/systemd-resolved.service.d"
FAULT_PATH="${FAULT_DIR}/99-secure-profiled-recovery-test.conf"
MANAGED_RESOLVED="${ETC_ROOT}/systemd/resolved.conf.d/80-secure-profiled-managed.conf"
PENDING_RESOLVED="${RUN_ROOT}/systemd/resolved.conf.d/85-secure-profiled-pending.conf"
DIRTY_MARKER="${STATE_DIR}/resolved-dirty.flag"
UNITS_DIRTY_MARKER="${STATE_DIR}/units-dirty.json"
TX=""

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/vm-recovery-required-test.sh --dir /var/tmp/recovery-required-RUN_ID --yes-disposable-vm --acknowledge-resolved-reload-fault

Prerequisites: disposable VM with a fresh snapshot, active and confirmed `base`
profile with zero drift, active secure-profiled and systemd-resolved services,
no pending transaction/recovery/reboot/dirty marker, and signature policy off
or warn. If needed, establish that baseline before running this script:
  sudo secureprofilectl apply base --timeout 1800
  sudo secureprofilectl confirm --transaction TRANSACTION_ID

The script applies a temporary child of base which changes only LLMNR, then
installs a temporary systemd-resolved ExecReload=/usr/bin/false drop-in and
requires an explicit rollback to fail. It verifies RecoveryRequired, proves
that `secureprofilectl --offline repair --exit-recovery` refuses the existing
resolved drift without changing state/snapshot/watchdogs, removes the fault,
restores and audits the exact baseline, and only then requires exit-recovery
to clear pending state and watchdogs.

Both flags are mandatory. The second flag acknowledges the deliberate resolved
reload fault. Cleanup never runs rollback or repair automatically. On failure,
preserve all evidence and revert the VM snapshot. Revert the snapshot after
success too; the transaction snapshot is retained as evidence and the test
does not prove whole-VM restoration.
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

record() {
    printf '%s\n' "$1" | tee -a "${OUT}/exit-kody.txt"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)
            [[ $# -ge 2 && -n "$2" ]] || fail "--dir requires a path"
            OUT="$2"
            shift 2
            ;;
        --yes-disposable-vm)
            YES_DISPOSABLE_VM=1
            shift
            ;;
        --acknowledge-resolved-reload-fault)
            ACKNOWLEDGE_RELOAD_FAULT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "Unknown option '$1'"
            ;;
    esac
done

[[ "${YES_DISPOSABLE_VM}" -eq 1 ]] || fail "Refusing live recovery changes without --yes-disposable-vm"
[[ "${ACKNOWLEDGE_RELOAD_FAULT}" -eq 1 ]] || fail "Refusing deliberate resolved reload fault without --acknowledge-resolved-reload-fault"
[[ "$(id -u)" -eq 0 ]] || fail "Run this test as root on the disposable VM"
[[ -n "${OUT}" && "${OUT}" == /* && "${OUT}" != "/" ]] || fail "--dir requires an absolute path other than /"
[[ "${RUN_ID}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || fail "Invalid test RUN_ID '${RUN_ID}'"
[[ "${ETC_ROOT}" == /* && "${STATE_DIR}" == /* && "${RUN_ROOT}" == /* ]] || fail "Test roots must be absolute paths"
[[ "${FALSE_BIN}" == /* && -x "${FALSE_BIN}" ]] || fail "Fault binary ${FALSE_BIN} is not an executable absolute path"
[[ -r "${BOOT_ID_FILE}" ]] || fail "Boot ID file ${BOOT_ID_FILE} is not readable"
[[ -d "${ETC_ROOT}/secure-profiled/profiles" ]] || fail "Profile directory is missing"
[[ -r "${MANAGED_RESOLVED}" ]] || fail "Active base managed resolved drop-in is missing: ${MANAGED_RESOLVED}"

for cmd in secureprofilectl systemctl python3 id tee cp cmp diff grep sha256sum; do
    command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
done
[[ ! -e "${OUT}" ]] || fail "Evidence directory ${OUT} already exists"
[[ ! -e "${PROFILE_PATH}" ]] || fail "Refusing to overwrite ${PROFILE_PATH}"
[[ ! -e "${FAULT_PATH}" ]] || fail "Refusing to overwrite existing fault drop-in ${FAULT_PATH}"
[[ ! -e "${DIRTY_MARKER}" && ! -e "${UNITS_DIRTY_MARKER}" ]] || fail "Dirty markers already exist; start from a clean snapshot"

mkdir -m 700 -- "${OUT}"
exec > >(tee -a "${OUT}/console.log") 2>&1

cleanup() {
    local rc=$? fault_cleanup_rc=0
    trap - EXIT
    set +e
    if [[ "${FAULT_INSTALLED}" -eq 1 && -f "${FAULT_PATH}" ]]; then
        rm -f -- "${FAULT_PATH}"
        systemctl daemon-reload >/dev/null 2>&1 || fault_cleanup_rc=$?
        printf 'FAULT_CLEANUP_EXIT=%d\n' "${fault_cleanup_rc}" | tee -a "${OUT}/exit-kody.txt"
    fi
    if [[ "${FAULT_DIR_CREATED}" -eq 1 ]]; then
        rmdir -- "${FAULT_DIR}" 2>/dev/null || true
    fi
    if [[ "${SUCCESS}" -eq 1 && "${PROFILE_CREATED}" -eq 1 ]]; then
        rm -f -- "${PROFILE_PATH}"
    fi
    printf 'RECOVERY_PHASE_EXIT=%d\n' "${rc}" | tee -a "${OUT}/exit-kody.txt"
    if [[ "${rc}" -ne 0 ]]; then
        echo "ERROR: Preserve the evidence and revert the disposable VM snapshot; do not retry blindly" >&2
    else
        echo "PASS: revert the disposable VM snapshot now; retained files are evidence, not a whole-VM restore"
    fi
    printf 'Evidence: %s\n' "${OUT}"
    exit "${rc}"
}
trap cleanup EXIT

capture_status() {
    secureprofilectl status > "$1"
}

capture_audit() {
    local file="$1" mode="$2"
    AUDIT_CLI_EXIT=0
    secureprofilectl audit --json > "${file}" || AUDIT_CLI_EXIT=$?
    if [[ "${AUDIT_CLI_EXIT}" -ne 0 && "${AUDIT_CLI_EXIT}" -ne 1 ]]; then
        return "${AUDIT_CLI_EXIT}"
    fi
    python3 - "${file}" "${mode}" "${AUDIT_CLI_EXIT}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    items = json.load(stream)
assert isinstance(items, list), items
drifted = sorted(
    f"{item.get('subsystem')}:{item.get('key')}"
    for item in items
    if item.get("status") == "Drift"
)
unsupported = [
    item for item in items
    if item.get("status") == "Unsupported"
]
unexpected_unsupported = [
    f"{item.get('subsystem')}:{item.get('key')}={item.get('actual')}"
    for item in unsupported
    if not (
        item.get("subsystem") == "sysctl"
        and item.get("key") == "net.mptcp.enabled"
        and item.get("actual") == "<not supported by kernel>"
    )
]
mode = sys.argv[2]
cli_exit = int(sys.argv[3])
if mode == "resolved-drift":
    assert cli_exit == 1, {"cli_exit": cli_exit, "drifted": drifted}
    assert drifted == ["resolved:LLMNR"], {
        "drifted": drifted,
        "unsupported": unexpected_unsupported,
    }
else:
    assert cli_exit == 0, {"cli_exit": cli_exit, "drifted": drifted}
    assert not drifted, {"drifted": drifted}
    assert not unexpected_unsupported, {"unsupported": unexpected_unsupported}
print(f"AUDIT_{mode}: cli_exit={cli_exit} drifted={drifted} allowed_unsupported={len(unsupported) - len(unexpected_unsupported)}")
PY
}

capture_watchdogs() {
    local file="$1" suffix kind unit path sub
    : > "${file}"
    for suffix in "" "-confirm"; do
        for kind in timer service; do
            unit="secure-profile-rollback-${TX}${suffix}.${kind}"
            printf '=== %s ===\n' "${unit}" >> "${file}"
            systemctl show "${unit}" --no-pager --property=LoadState --property=ActiveState --property=SubState >> "${file}"
            for sub in systemd/system systemd/transient; do
                path="${RUN_ROOT}/${sub}/${unit}"
                if [[ -e "${path}" ]]; then
                    printf 'file=%s\n' "${path}" >> "${file}"
                    sha256sum "${path}" >> "${file}"
                else
                    printf 'file=absent:%s\n' "${path}" >> "${file}"
                fi
            done
        done
    done
}

assert_watchdog_active() {
    local suffix unit found=0
    for suffix in "" "-confirm"; do
        unit="secure-profile-rollback-${TX}${suffix}.timer"
        if systemctl is-active --quiet "${unit}"; then
            found=1
        fi
    done
    [[ "${found}" -eq 1 ]] || fail "No active rollback watchdog timer found for ${TX}"
}

assert_watchdogs_cleaned() {
    local suffix kind unit path sub
    for suffix in "" "-confirm"; do
        for kind in timer service; do
            unit="secure-profile-rollback-${TX}${suffix}.${kind}"
            if systemctl is-active --quiet "${unit}"; then
                fail "Watchdog unit ${unit} is still active after exit-recovery"
            fi
            for sub in systemd/system systemd/transient; do
                path="${RUN_ROOT}/${sub}/${unit}"
                [[ ! -e "${path}" ]] || fail "Watchdog unit file remains: ${path}"
            done
        done
    done
}

cp -- "${BOOT_ID_FILE}" "${OUT}/boot-id.txt"
capture_status "${OUT}/preflight-status.json"
python3 - "${OUT}/preflight-status.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
assert status.get("active_profile") == "base", status
assert status.get("pending_transaction") is None, status
assert status.get("recovery_required") is False, status
assert status.get("pending_reboot") is False, status
assert status.get("signature_policy") != "enforce", status
PY
record PREFLIGHT_EXIT=0
systemctl is-active --quiet secure-profiled.service systemd-resolved.service
record SERVICES_PREFLIGHT_EXIT=0
capture_audit "${OUT}/baseline-audit.json" baseline
record BASELINE_AUDIT_EXIT=0
record BASELINE_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
cp -- "${MANAGED_RESOLVED}" "${OUT}/baseline-resolved.conf"
VERIFY_BASE_PREFLIGHT_EXIT=0
secureprofilectl --offline verify base 2>&1 | tee "${OUT}/verify-base-preflight.log" || VERIFY_BASE_PREFLIGHT_EXIT="${PIPESTATUS[0]}"
record VERIFY_BASE_PREFLIGHT_EXIT="${VERIFY_BASE_PREFLIGHT_EXIT}"
[[ "${VERIFY_BASE_PREFLIGHT_EXIT}" -eq 0 ]] || exit "${VERIFY_BASE_PREFLIGHT_EXIT}"

set -o noclobber
cat > "${PROFILE_PATH}" << EOF
[meta]
name = "${PROFILE_NAME}"
description = "Disposable VM RecoveryRequired resolved rollback test"
inherits = "base"
rollback_timeout = 1800
check_selinux_enforcing = false

[network.resolved]
llmnr = "yes"
EOF
set +o noclobber
PROFILE_CREATED=1
cp -- "${PROFILE_PATH}" "${OUT}/temporary-profile.toml"
LINT_TEMPORARY_PROFILE_EXIT=0
secureprofilectl --offline lint "${PROFILE_NAME}" 2>&1 | tee "${OUT}/lint-temporary-profile.log" || LINT_TEMPORARY_PROFILE_EXIT="${PIPESTATUS[0]}"
record LINT_TEMPORARY_PROFILE_EXIT="${LINT_TEMPORARY_PROFILE_EXIT}"
[[ "${LINT_TEMPORARY_PROFILE_EXIT}" -eq 0 ]] || exit "${LINT_TEMPORARY_PROFILE_EXIT}"

APPLY_EXIT=0
secureprofilectl apply "${PROFILE_NAME}" --timeout 1800 || APPLY_EXIT=$?
record APPLY_EXIT="${APPLY_EXIT}"
[[ "${APPLY_EXIT}" -eq 0 ]] || exit "${APPLY_EXIT}"
capture_status "${OUT}/applied-status.json"
TX="$(python3 - "${OUT}/applied-status.json" "${PROFILE_NAME}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
pending = status.get("pending_transaction")
assert status.get("active_profile") == "base", status
assert status.get("recovery_required") is False, status
assert isinstance(pending, dict), status
assert pending.get("target_profile") == sys.argv[2], status
assert pending.get("phase") == "RuntimeApplied", status
print(pending["transaction_id"])
PY
)"
[[ "${TX}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || fail "Invalid transaction ID '${TX}'"
printf '%s\n' "${TX}" > "${OUT}/transaction-id.txt"
record APPLIED_STATUS_EXIT=0
capture_audit "${OUT}/applied-audit.json" resolved-drift
record APPLIED_AUDIT_EXIT=0
record APPLIED_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
assert_watchdog_active
record WATCHDOG_APPLIED_EXIT=0

SNAP_DIR="${STATE_DIR}/snapshots/${TX}"
[[ -d "${SNAP_DIR}" ]] || fail "Transaction snapshot is missing: ${SNAP_DIR}"

if [[ ! -d "${FAULT_DIR}" ]]; then
    mkdir -p -- "${FAULT_DIR}"
    FAULT_DIR_CREATED=1
fi
set -o noclobber
cat > "${FAULT_PATH}" << EOF
[Service]
ExecReload=
ExecReload=${FALSE_BIN}
EOF
set +o noclobber
FAULT_INSTALLED=1
cp -- "${FAULT_PATH}" "${OUT}/fault-drop-in.conf"
systemctl daemon-reload
record FAULT_DAEMON_RELOAD_EXIT=0
systemctl show systemd-resolved.service --no-pager --property=ExecReload | tee "${OUT}/fault-exec-reload.txt"
grep -F -- "${FALSE_BIN}" "${OUT}/fault-exec-reload.txt" >/dev/null || fail "The deliberate ExecReload fault is not effective"
FAULT_RELOAD_EXIT=0
systemctl reload systemd-resolved.service || FAULT_RELOAD_EXIT=$?
record FAULT_RELOAD_EXIT="${FAULT_RELOAD_EXIT}"
[[ "${FAULT_RELOAD_EXIT}" -ne 0 ]] || fail "Resolved reload unexpectedly succeeded with the fault installed"
systemctl is-active --quiet systemd-resolved.service || fail "Resolved is not active after the deliberate reload failure"
record FAULT_EFFECTIVE_EXIT=0

ROLLBACK_EXIT=0
secureprofilectl rollback --transaction "${TX}" || ROLLBACK_EXIT=$?
record ROLLBACK_EXIT="${ROLLBACK_EXIT}"
[[ "${ROLLBACK_EXIT}" -ne 0 ]] || fail "Rollback unexpectedly succeeded; RecoveryRequired was not exercised"
capture_status "${OUT}/recovery-status.json"
python3 - "${OUT}/recovery-status.json" "${TX}" "${PROFILE_NAME}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
pending = status.get("pending_transaction")
last = status.get("last_transaction")
assert status.get("active_profile") == "base", status
assert status.get("recovery_required") is True, status
assert "resolved" in status.get("recovery_reason", ""), status
assert isinstance(pending, dict), status
assert pending.get("transaction_id") == sys.argv[2], status
assert pending.get("target_profile") == sys.argv[3], status
assert pending.get("phase") == "RecoveryRequired", status
assert isinstance(last, dict), status
assert last.get("transaction_id") == sys.argv[2], status
assert last.get("outcome") == "rollback_failed", status
PY
record RECOVERY_STATUS_EXIT=0
capture_audit "${OUT}/recovery-audit.json" resolved-drift
record RECOVERY_AUDIT_EXIT=0
record RECOVERY_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
[[ -f "${DIRTY_MARKER}" ]] || fail "Resolved dirty marker is missing after the failed rollback"
[[ ! -e "${PENDING_RESOLVED}" ]] || fail "Pending resolved drop-in remains after rollback"
cmp -s "${OUT}/baseline-resolved.conf" "${MANAGED_RESOLVED}" || fail "Persistent resolved baseline differs after failed rollback"
record PERSISTENT_BASELINE_EXIT=0
cp -a -- "${SNAP_DIR}" "${OUT}/snapshot-before-negative"
cp -- "${STATE_DIR}/state.json" "${OUT}/state-before-negative.json"
cp -- "${OUT}/recovery-status.json" "${OUT}/status-before-negative.json"
capture_watchdogs "${OUT}/watchdogs-before-negative.txt"
assert_watchdog_active
record WATCHDOG_BEFORE_NEGATIVE_EXIT=0

NEGATIVE_REPAIR_EXIT=0
NEGATIVE_REPAIR_OUTPUT="$(secureprofilectl --offline repair --exit-recovery 2>&1)" || NEGATIVE_REPAIR_EXIT=$?
printf '%s\n' "${NEGATIVE_REPAIR_OUTPUT}" | tee "${OUT}/negative-repair.log"
record NEGATIVE_REPAIR_EXIT="${NEGATIVE_REPAIR_EXIT}"
[[ "${NEGATIVE_REPAIR_EXIT}" -ne 0 ]] || fail "Negative exit-recovery unexpectedly succeeded despite resolved drift"
grep -F 'live system still has' "${OUT}/negative-repair.log" >/dev/null || fail "Negative repair failed for an unexpected reason"
grep -F 'resolved:LLMNR' "${OUT}/negative-repair.log" >/dev/null || fail "Negative repair did not identify the expected resolved drift"
cmp -s "${OUT}/state-before-negative.json" "${STATE_DIR}/state.json" || fail "Negative repair changed state.json"
capture_status "${OUT}/status-after-negative.json"
cmp -s "${OUT}/status-before-negative.json" "${OUT}/status-after-negative.json" || fail "Negative repair changed secureprofilectl status"
capture_watchdogs "${OUT}/watchdogs-after-negative.txt"
cmp -s "${OUT}/watchdogs-before-negative.txt" "${OUT}/watchdogs-after-negative.txt" || fail "Negative repair changed watchdog state or unit files"
diff -r "${OUT}/snapshot-before-negative" "${SNAP_DIR}" > "${OUT}/snapshot-negative.diff" || fail "Negative repair changed the transaction snapshot"
record NEGATIVE_STATE_PRESERVED_EXIT=0

rm -f -- "${FAULT_PATH}"
FAULT_INSTALLED=0
if [[ "${FAULT_DIR_CREATED}" -eq 1 ]]; then
    rmdir -- "${FAULT_DIR}" 2>/dev/null || true
    FAULT_DIR_CREATED=0
fi
systemctl daemon-reload
record REPAIR_DAEMON_RELOAD_EXIT=0
systemctl reload systemd-resolved.service
record REPAIR_RESOLVED_RELOAD_EXIT=0
cmp -s "${OUT}/baseline-resolved.conf" "${MANAGED_RESOLVED}" || fail "Persistent resolved baseline differs after manual repair"
[[ ! -e "${PENDING_RESOLVED}" ]] || fail "Pending resolved drop-in returned during manual repair"
capture_audit "${OUT}/repaired-audit.json" baseline
record REPAIRED_AUDIT_EXIT=0
record REPAIRED_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
cp -- "${DIRTY_MARKER}" "${OUT}/resolved-dirty.flag"
rm -f -- "${DIRTY_MARKER}"
record DIRTY_MARKER_CLEANUP_EXIT=0
VERIFY_BASE_REPAIRED_EXIT=0
secureprofilectl --offline verify base 2>&1 | tee "${OUT}/verify-base-repaired.log" || VERIFY_BASE_REPAIRED_EXIT="${PIPESTATUS[0]}"
record VERIFY_BASE_REPAIRED_EXIT="${VERIFY_BASE_REPAIRED_EXIT}"
[[ "${VERIFY_BASE_REPAIRED_EXIT}" -eq 0 ]] || exit "${VERIFY_BASE_REPAIRED_EXIT}"

EXIT_RECOVERY_EXIT=0
EXIT_RECOVERY_OUTPUT="$(secureprofilectl --offline repair --exit-recovery 2>&1)" || EXIT_RECOVERY_EXIT=$?
printf '%s\n' "${EXIT_RECOVERY_OUTPUT}" | tee "${OUT}/exit-recovery.log"
record EXIT_RECOVERY_EXIT="${EXIT_RECOVERY_EXIT}"
[[ "${EXIT_RECOVERY_EXIT}" -eq 0 ]] || exit "${EXIT_RECOVERY_EXIT}"
capture_status "${OUT}/final-status.json"
python3 - "${OUT}/final-status.json" "${TX}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
last = status.get("last_transaction")
assert status.get("active_profile") == "base", status
assert status.get("pending_transaction") is None, status
assert status.get("recovery_required") is False, status
assert status.get("recovery_reason") is None, status
assert status.get("pending_reboot") is False, status
assert isinstance(last, dict), status
assert last.get("transaction_id") == sys.argv[2], status
assert last.get("outcome") == "rollback_failed", status
PY
record FINAL_STATUS_EXIT=0
capture_audit "${OUT}/final-audit.json" baseline
record FINAL_AUDIT_EXIT=0
record FINAL_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
capture_watchdogs "${OUT}/watchdogs-final.txt"
assert_watchdogs_cleaned
record WATCHDOG_CLEANUP_EXIT=0
diff -r "${OUT}/snapshot-before-negative" "${SNAP_DIR}" > "${OUT}/snapshot-final.diff" || fail "Exit-recovery unexpectedly removed or changed the retained snapshot"
record SNAPSHOT_RETAINED_EXIT=0
[[ "$(< "${BOOT_ID_FILE}")" == "$(< "${OUT}/boot-id.txt")" ]] || fail "Boot ID changed during the test"
[[ ! -e "${FAULT_PATH}" && ! -e "${DIRTY_MARKER}" && ! -e "${UNITS_DIRTY_MARKER}" && ! -e "${PENDING_RESOLVED}" ]] || fail "Temporary fault or runtime artifacts remain"
record FINAL_ARTIFACT_CHECK_EXIT=0

echo "RECOVERY_E2E_PASS: negative repair preserved RecoveryRequired; verified exit-recovery cleared pending state and watchdogs"
SUCCESS=1
