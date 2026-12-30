#!/usr/bin/env bash
set -euo pipefail

umask 0022

OUT=""
YES_DISPOSABLE_VM=0
REQUIRE_SELINUX_ENFORCING=0
ETC_ROOT="${SECURE_PROFILED_TEST_ETC_ROOT:-/etc}"
STATE_DIR="${SECURE_PROFILED_TEST_STATE_DIR:-/var/lib/secure-profiled}"
RUN_ROOT="${SECURE_PROFILED_TEST_RUN_ROOT:-/run}"
BOOT_ID_FILE="${SECURE_PROFILED_TEST_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
UPTIME_FILE="${SECURE_PROFILED_TEST_UPTIME_FILE:-/proc/uptime}"
KPTR_FILE="${SECURE_PROFILED_TEST_KPTR_FILE:-/proc/sys/kernel/kptr_restrict}"
CLASS_NET="${SECURE_PROFILED_TEST_SYS_CLASS_NET:-/sys/class/net}"
CONF_ROOT="${SECURE_PROFILED_TEST_PROC_SYS_NET_IPV4_CONF:-/proc/sys/net/ipv4/conf}"
OBSERVE_SECONDS="${SECURE_PROFILED_TEST_OBSERVE_SECONDS:-135}"
TX=""
PROFILE_NAME=""
PROFILE_PATH=""

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/vm-reboot-pending-verify.sh --dir /var/tmp/reboot-pending-RUN_ID --yes-disposable-vm [--require-selinux-enforcing]

Run after logging back into the disposable VM rebooted by
vm-reboot-pending-apply.sh, using the same evidence directory and SELinux option.
The script performs no apply, confirm, rollback, repair, or reboot. It requires a
changed boot ID, exactly one daemon-startup rollback in persistent history,
active profile base with its original hash, no pending/recovery/reboot state,
unchanged managed persistent files and firewall ownership, exact retained
transaction snapshot evidence, restored kptr_restrict=1, required per-interface
sysctls, zero audit drift, and no active or file-backed watchdog before and after
the observation window. The default window is 135 seconds since boot, longer than
the 120-second test watchdog; set SECURE_PROFILED_TEST_OBSERVE_SECONDS only for
hermetic tests. Completion markers are required from before the reboot, while the
post-shutdown exit trap and reboot-command status are optional but must be zero
when present. A changed boot ID is always required.

On success the temporary child profile is removed, but the transaction snapshot
is retained as evidence. Preserve the evidence directory and revert the VM
snapshot. On failure preserve everything and revert rather than retrying blindly.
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
        --require-selinux-enforcing)
            REQUIRE_SELINUX_ENFORCING=1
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

[[ "${YES_DISPOSABLE_VM}" -eq 1 ]] || fail "Refusing post-reboot verification without --yes-disposable-vm"
[[ "$(id -u)" -eq 0 ]] || fail "Run this test as root on the disposable VM"
[[ -n "${OUT}" && "${OUT}" == /* && "${OUT}" != "/" ]] || fail "--dir requires an absolute path other than /"
[[ "${ETC_ROOT}" == /* && "${STATE_DIR}" == /* && "${RUN_ROOT}" == /* ]] || fail "Test roots must be absolute paths"
[[ "${OBSERVE_SECONDS}" =~ ^[0-9]+$ ]] || fail "Observation window must be a non-negative integer"
[[ -d "${OUT}" ]] || fail "Run vm-reboot-pending-apply.sh successfully first"
[[ -r "${BOOT_ID_FILE}" && -r "${UPTIME_FILE}" && -r "${KPTR_FILE}" ]] || fail "Boot ID, uptime, or kptr_restrict file is not readable"
[[ -d "${CLASS_NET}" && -d "${CONF_ROOT}" ]] || fail "Sysctl test directory is missing"

for cmd in secureprofilectl systemctl python3 id tee cp cmp diff grep sha256sum sort sleep journalctl rm; do
    command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
done
if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
    for cmd in getenforce ausearch; do
        command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
    done
fi

for file in transaction-id.txt target-profile.txt boot-id.txt preflight-status.json applied-status.json baseline-interfaces.txt applied-interfaces.txt baseline-persistent.json baseline-firewalld-owned.json state-before-reboot.json history-before-reboot.json watchdogs-before-reboot.txt temporary-profile.toml reboot-requested.txt exit-kody.txt; do
    [[ -r "${OUT}/${file}" ]] || fail "Missing readable evidence file ${OUT}/${file}"
done
[[ -d "${OUT}/snapshot-before-reboot" ]] || fail "Preserved transaction snapshot is missing"
for code in EVIDENCE_COMPLETE_EXIT=0 PRE_REBOOT_SYNC_EXIT=0; do
    grep -qx "${code}" "${OUT}/exit-kody.txt" || fail "Apply phase did not complete successfully: missing ${code}"
done
for optional_code in APPLY_PHASE_EXIT REBOOT_COMMAND_EXIT; do
    if grep -q "^${optional_code}=" "${OUT}/exit-kody.txt"; then
        grep -qx "${optional_code}=0" "${OUT}/exit-kody.txt" || fail "Apply phase recorded ${optional_code} failure"
    fi
done
if [[ -e "${OUT}/selinux-required" && "${REQUIRE_SELINUX_ENFORCING}" -ne 1 ]]; then
    fail "The apply phase required --require-selinux-enforcing"
fi
if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 && ! -e "${OUT}/selinux-required" ]]; then
    fail "The apply phase did not capture the required SELinux baseline"
fi
[[ ! -e "${OUT}/final-status.json" ]] || fail "Verification evidence already exists in ${OUT}; choose a new test directory"

TX="$(< "${OUT}/transaction-id.txt")"
PROFILE_NAME="$(< "${OUT}/target-profile.txt")"
[[ "${TX}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || fail "Invalid transaction ID '${TX}'"
[[ "${PROFILE_NAME}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || fail "Invalid temporary profile name '${PROFILE_NAME}'"
PROFILE_PATH="${ETC_ROOT}/secure-profiled/profiles/${PROFILE_NAME}.toml"
[[ -r "${PROFILE_PATH}" ]] || fail "Temporary profile is missing: ${PROFILE_PATH}"
SNAP_DIR="${STATE_DIR}/snapshots/${TX}"
[[ -d "${SNAP_DIR}" ]] || fail "Transaction snapshot did not survive reboot: ${SNAP_DIR}"
exec > >(tee -a "${OUT}/console.log") 2>&1

cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    printf 'VERIFY_PHASE_EXIT=%d\n' "${rc}" | tee -a "${OUT}/exit-kody.txt"
    if [[ "${rc}" -ne 0 ]]; then
        echo "ERROR: Preserve the logs and revert the VM snapshot; do not retry blindly" >&2
    else
        echo "PASS: revert the disposable VM snapshot now; retained files are evidence, not a whole-VM restore"
    fi
    printf 'Evidence: %s\n' "${OUT}"
    exit "${rc}"
}
trap cleanup EXIT

assert_status() {
    python3 - "${OUT}/preflight-status.json" "$1" "${TX}" "${PROFILE_NAME}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    baseline = json.load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    status = json.load(stream)
last = status.get("last_transaction")
assert status.get("active_profile") == "base", status
assert status.get("profile_sha256") == baseline.get("profile_sha256"), status
assert status.get("pending_transaction") is None, status
assert status.get("recovery_required") is False, status
assert status.get("recovery_reason") is None, status
assert status.get("pending_reboot") is False, status
assert not status.get("pending_reboot_reasons"), status
assert isinstance(last, dict), status
assert last.get("transaction_id") == sys.argv[3], status
assert last.get("target_profile") == sys.argv[4], status
assert last.get("outcome") == "rolled_back", status
assert "daemon-startup" in last.get("reason", ""), status
print("STATUS_PASS: startup rolled back without confirm and restored the confirmed base identity")
PY
}

assert_history() {
    python3 - "$1" "${TX}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    entries = json.load(stream)
assert isinstance(entries, list), entries
selected = [entry for entry in entries if entry.get("transaction_id") == sys.argv[2]]
apply_success = [entry for entry in selected if entry.get("action") == "apply" and entry.get("outcome") == "success"]
rollback_success = [entry for entry in selected if entry.get("action") == "rollback" and entry.get("outcome") == "success"]
startup_rollback = [entry for entry in rollback_success if entry.get("source") == "daemon-startup"]
assert len(apply_success) == 1, selected
assert len(rollback_success) == 1, selected
assert len(startup_rollback) == 1, selected
assert not [entry for entry in selected if entry.get("action") == "confirm"], selected
assert not [entry for entry in selected if entry.get("outcome") == "failed"], selected
print("HISTORY_PASS: one apply success and exactly one daemon-startup rollback; no confirm")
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

assert_watchdogs_cleaned() {
    local suffix kind unit path sub
    for suffix in "" "-confirm"; do
        for kind in timer service; do
            unit="secure-profile-rollback-${TX}${suffix}.${kind}"
            if systemctl is-active --quiet "${unit}"; then
                fail "Watchdog unit ${unit} is active after reboot"
            fi
            for sub in systemd/system systemd/transient; do
                path="${RUN_ROOT}/${sub}/${unit}"
                [[ ! -e "${path}" ]] || fail "Watchdog unit file survives reboot: ${path}"
            done
        done
    done
}

capture_scope() {
    local scope="$1" out="$2" parameter file
    for parameter in log_martians secure_redirects; do
        file="${CONF_ROOT}/${scope}/${parameter}"
        [[ -r "${file}" ]] || fail "Required sysctl ${file} is not readable"
        printf 'net.ipv4.conf.%s.%s=%s\n' "${scope}" "${parameter}" "$(< "${file}")" >> "${out}"
    done
}

capture_interfaces() {
    local out="$1" scope path
    : > "${out}"
    for scope in all default; do
        capture_scope "${scope}" "${out}"
    done
    for path in "${CLASS_NET}"/*; do
        [[ -e "${path}" ]] || continue
        capture_scope "${path##*/}" "${out}"
    done
    LC_ALL=C sort -o "${out}" "${out}"
}

assert_interfaces() {
    python3 - "$1" "$2" <<'PY'
import sys


def load(path):
    with open(path, encoding="utf-8") as stream:
        return dict(line.rstrip("\n").rsplit("=", 1) for line in stream)


baseline = load(sys.argv[1])
applied = load(sys.argv[2])
errors = []
non_lo_values = 0
for key in sorted(set(baseline) | set(applied)):
    scope, parameter = key.removeprefix("net.ipv4.conf.").rsplit(".", 1)
    before = baseline.get(key)
    after = applied.get(key)
    if scope == "lo":
        if after != before:
            errors.append(f"{key}: loopback changed from {before} to {after}")
        continue
    if scope not in {"all", "default"}:
        non_lo_values += 1
    expected = "1" if parameter == "log_martians" else "0"
    if after != expected:
        errors.append(f"{key}: got {after}, expected {expected}")
assert non_lo_values > 0, "No non-loopback interface values were captured"
assert not errors, "\n".join(errors)
print(f"INTERFACES_PASS: all/default and {non_lo_values} non-lo values are 1/0; lo is unchanged")
PY
}

capture_persistent() {
    python3 - "${ETC_ROOT}" "$1" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
manifest = {}
for subtree in ("sysctl.d", "systemd"):
    base = root / subtree
    if not base.is_dir():
        continue
    for path in base.rglob("80-secure-profiled-managed.conf"):
        if path.is_file():
            relative = str(path.relative_to(root))
            manifest[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    json.dump(manifest, stream, indent=2, sort_keys=True)
    stream.write("\n")
print(f"PERSISTENT_MANAGED_FILES={len(manifest)}")
PY
}

capture_firewall_manifest() {
    if [[ -r "${STATE_DIR}/firewalld-owned.json" ]]; then
        cp -- "${STATE_DIR}/firewalld-owned.json" "$1"
    else
        printf 'null\n' > "$1"
    fi
}

assert_firewall_restored() {
    python3 - "$1" "$2" <<'PY'
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as stream:
        value = json.load(stream)
    if value is None:
        value = {}
    assert isinstance(value, dict), value
    return value


baseline = load(sys.argv[1])
final = load(sys.argv[2])
keys = ("managed_zone", "owned_runtime_services", "owned_permanent_services", "managed_services")
defaults = {
    "managed_zone": "",
    "owned_runtime_services": [],
    "owned_permanent_services": [],
    "managed_services": [],
}
for key in keys:
    assert final.get(key, defaults[key]) == baseline.get(key, defaults[key]), {key: {"baseline": baseline.get(key), "final": final.get(key)}}
assert final.get("pending_runtime_add") is None, final
assert final.get("pending_permanent_add") is None, final
print("FIREWALL_MANIFEST_PASS: ownership restored and no write-ahead intent remains")
PY
}

capture_audit() {
    local file="$1"
    AUDIT_CLI_EXIT=0
    secureprofilectl audit --json > "${file}" || AUDIT_CLI_EXIT=$?
    if [[ "${AUDIT_CLI_EXIT}" -ne 0 && "${AUDIT_CLI_EXIT}" -ne 1 ]]; then
        return "${AUDIT_CLI_EXIT}"
    fi
    python3 - "${file}" "${AUDIT_CLI_EXIT}" <<'PY'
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
unexpected_unsupported = [
    f"{item.get('subsystem')}:{item.get('key')}={item.get('actual')}"
    for item in items
    if item.get("status") == "Unsupported"
    and not (
        item.get("subsystem") == "sysctl"
        and item.get("key") == "net.mptcp.enabled"
        and item.get("actual") == "<not supported by kernel>"
    )
]
cli_exit = int(sys.argv[2])
assert cli_exit == 0, {"cli_exit": cli_exit, "drifted": drifted}
assert not drifted, {"drifted": drifted}
assert not unexpected_unsupported, {"unsupported": unexpected_unsupported}
print("AUDIT_PASS: zero drift")
PY
}

capture_selinux() {
    local file="$1" rc mode avc
    rc=0
    mode="$(getenforce 2>&1)" || rc=$?
    printf 'getenforce=%s\ngetenforce_exit=%d\n' "${mode}" "${rc}" > "${file}"
    [[ "${rc}" -eq 0 && "${mode}" == "Enforcing" ]] || fail "SELinux is not Enforcing"
    rc=0
    avc="$(ausearch -m AVC,USER_AVC -ts boot 2>&1)" || rc=$?
    printf 'ausearch_exit=%d\n%s\n' "${rc}" "${avc}" >> "${file}"
    if printf '%s\n' "${avc}" | grep -Eq 'type=(AVC|USER_AVC)|avc:.*denied'; then
        fail "SELinux AVC denial found since boot"
    fi
    if [[ ("${rc}" -ne 0 && "${avc}" != *"<no matches>"*) || (-n "${avc}" && "${avc}" != *"<no matches>"*) ]]; then
        fail "ausearch did not return a usable empty result"
    fi
}

[[ "$(< "${BOOT_ID_FILE}")" != "$(< "${OUT}/boot-id.txt")" ]] || fail "Boot ID did not change; reboot evidence is invalid"
record BOOT_ID_CHANGED_EXIT=0
systemctl is-active --quiet secure-profiled.service systemd-resolved.service
record SERVICES_AFTER_REBOOT_EXIT=0
secureprofilectl status > "${OUT}/initial-status.json"
assert_status "${OUT}/initial-status.json"
record INITIAL_STATUS_EXIT=0
secureprofilectl history --json > "${OUT}/initial-history.json"
assert_history "${OUT}/initial-history.json"
record INITIAL_HISTORY_EXIT=0
capture_watchdogs "${OUT}/watchdogs-initial-after-reboot.txt"
assert_watchdogs_cleaned
record INITIAL_WATCHDOG_CLEANUP_EXIT=0

REMAINING_SECONDS="$(python3 - "${UPTIME_FILE}" "${OBSERVE_SECONDS}" <<'PY'
import math
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    uptime = float(stream.read().split()[0])
print(max(0, math.ceil(int(sys.argv[2]) - uptime)))
PY
)"
record WATCHDOG_OBSERVATION_SECONDS="${REMAINING_SECONDS}"
sleep "${REMAINING_SECONDS}"
record WATCHDOG_OBSERVATION_EXIT=0

secureprofilectl status > "${OUT}/final-status.json"
assert_status "${OUT}/final-status.json"
cmp -s "${OUT}/initial-status.json" "${OUT}/final-status.json" || fail "Transaction status changed during the watchdog observation window"
record FINAL_STATUS_EXIT=0
secureprofilectl history --json > "${OUT}/final-history.json"
assert_history "${OUT}/final-history.json"
cmp -s "${OUT}/initial-history.json" "${OUT}/final-history.json" || fail "Audit history changed during the watchdog observation window; possible late watchdog rollback"
record FINAL_HISTORY_EXIT=0
capture_watchdogs "${OUT}/watchdogs-final-after-reboot.txt"
assert_watchdogs_cleaned
record FINAL_WATCHDOG_CLEANUP_EXIT=0

[[ "$(< "${KPTR_FILE}")" == "1" ]] || fail "Startup rollback did not restore kernel.kptr_restrict=1"
record KPTR_RESTORED_EXIT=0
capture_interfaces "${OUT}/final-interfaces.txt"
assert_interfaces "${OUT}/baseline-interfaces.txt" "${OUT}/final-interfaces.txt"
record FINAL_INTERFACES_EXIT=0
capture_persistent "${OUT}/final-persistent.json"
cmp -s "${OUT}/baseline-persistent.json" "${OUT}/final-persistent.json" || fail "Persistent managed drop-ins differ from the confirmed base baseline"
record FINAL_PERSISTENT_BASELINE_EXIT=0
capture_firewall_manifest "${OUT}/final-firewalld-owned.json"
assert_firewall_restored "${OUT}/baseline-firewalld-owned.json" "${OUT}/final-firewalld-owned.json"
record FINAL_FIREWALL_MANIFEST_EXIT=0
SNAPSHOT_DIFF_EXIT=0
diff -r "${OUT}/snapshot-before-reboot" "${SNAP_DIR}" > "${OUT}/snapshot-after-reboot.diff" || SNAPSHOT_DIFF_EXIT=$?
record SNAPSHOT_DIFF_EXIT="${SNAPSHOT_DIFF_EXIT}"
[[ "${SNAPSHOT_DIFF_EXIT}" -eq 0 ]] || fail "Transaction snapshot evidence changed or disappeared during startup rollback"
capture_audit "${OUT}/final-audit.json"
record FINAL_AUDIT_EXIT=0
record FINAL_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
secureprofilectl --offline lint base > "${OUT}/final-lint-base.log" 2>&1
record FINAL_LINT_BASE_EXIT=0
if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
    capture_selinux "${OUT}/selinux-final.txt"
    record SELINUX_FINAL_EXIT=0
fi
JOURNAL_EXIT=0
journalctl -b -u secure-profiled.service --no-pager > "${OUT}/journal-after-reboot.log" 2>&1 || JOURNAL_EXIT=$?
record JOURNAL_CAPTURE_EXIT="${JOURNAL_EXIT}"
[[ "${JOURNAL_EXIT}" -eq 0 ]] || exit "${JOURNAL_EXIT}"
if grep -F 'Startup rollback failed' "${OUT}/journal-after-reboot.log" >/dev/null; then
    fail "Daemon journal contains a startup rollback failure"
fi
record JOURNAL_STARTUP_ROLLBACK_EXIT=0
rm -f -- "${PROFILE_PATH}"
record TEMP_PROFILE_CLEANUP_EXIT=0

echo "REBOOT_PENDING_E2E_PASS: reboot caused exactly one daemon-startup rollback, no silent confirm, no partial persistent state, and no surviving watchdog"
