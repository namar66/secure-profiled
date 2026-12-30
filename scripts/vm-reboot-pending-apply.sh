#!/usr/bin/env bash
set -euo pipefail

umask 0022

OUT=""
YES_DISPOSABLE_VM=0
ACKNOWLEDGE_REBOOT=0
REQUIRE_SELINUX_ENFORCING=0
REBOOT_REQUESTED=0
RUN_ID="${SECURE_PROFILED_TEST_RUN_ID:-$(date +%s%N)-$$-${RANDOM}}"
ETC_ROOT="${SECURE_PROFILED_TEST_ETC_ROOT:-/etc}"
STATE_DIR="${SECURE_PROFILED_TEST_STATE_DIR:-/var/lib/secure-profiled}"
RUN_ROOT="${SECURE_PROFILED_TEST_RUN_ROOT:-/run}"
BOOT_ID_FILE="${SECURE_PROFILED_TEST_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
KPTR_FILE="${SECURE_PROFILED_TEST_KPTR_FILE:-/proc/sys/kernel/kptr_restrict}"
CLASS_NET="${SECURE_PROFILED_TEST_SYS_CLASS_NET:-/sys/class/net}"
CONF_ROOT="${SECURE_PROFILED_TEST_PROC_SYS_NET_IPV4_CONF:-/proc/sys/net/ipv4/conf}"
PROFILE_NAME="reboot-pending-${RUN_ID}"
PROFILE_PATH="${ETC_ROOT}/secure-profiled/profiles/${PROFILE_NAME}.toml"
MANAGED_SYSCTL="${ETC_ROOT}/sysctl.d/80-secure-profiled-managed.conf"
MANAGED_RESOLVED="${ETC_ROOT}/systemd/resolved.conf.d/80-secure-profiled-managed.conf"
DIRTY_MARKER="${STATE_DIR}/resolved-dirty.flag"
UNITS_DIRTY_MARKER="${STATE_DIR}/units-dirty.json"
TX=""

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/vm-reboot-pending-apply.sh --dir /var/tmp/reboot-pending-RUN_ID --yes-disposable-vm --acknowledge-reboot [--require-selinux-enforcing]

Prerequisites: disposable VM with a fresh snapshot, active and confirmed `base`
profile with zero drift, active secure-profiled and systemd-resolved services,
no pending transaction/recovery/reboot/dirty marker, signature policy off or
warn, and kernel.kptr_restrict=1. Use --require-selinux-enforcing for the beta1
SELinux evidence.

The script creates a temporary child of base whose only change is the reversible
kernel.kptr_restrict 1 -> 2, applies it with a 120-second watchdog, preserves the
transaction evidence, and requests an immediate reboot. It never runs confirm.
After logging back in, run:
  sudo ./scripts/vm-reboot-pending-verify.sh --dir THE_SAME_DIR --yes-disposable-vm [--require-selinux-enforcing]

The expected post-reboot result is one daemon-startup rollback, active profile
base, no pending/recovery state, unchanged persistent baseline and transaction
snapshot, no surviving watchdog, and zero audit drift. On any failure preserve
all evidence and revert the VM snapshot. Revert the snapshot after success too.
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
        --acknowledge-reboot)
            ACKNOWLEDGE_REBOOT=1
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

[[ "${YES_DISPOSABLE_VM}" -eq 1 ]] || fail "Refusing live changes and reboot without --yes-disposable-vm"
[[ "${ACKNOWLEDGE_REBOOT}" -eq 1 ]] || fail "Refusing automatic reboot without --acknowledge-reboot"
[[ "$(id -u)" -eq 0 ]] || fail "Run this test as root on the disposable VM"
[[ -n "${OUT}" && "${OUT}" == /* && "${OUT}" != "/" ]] || fail "--dir requires an absolute path other than /"
[[ "${RUN_ID}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || fail "Invalid test RUN_ID '${RUN_ID}'"
[[ "${ETC_ROOT}" == /* && "${STATE_DIR}" == /* && "${RUN_ROOT}" == /* ]] || fail "Test roots must be absolute paths"
[[ -r "${BOOT_ID_FILE}" && -r "${KPTR_FILE}" ]] || fail "Boot ID or kptr_restrict file is not readable"
[[ -d "${ETC_ROOT}/secure-profiled/profiles" && -d "${CLASS_NET}" && -d "${CONF_ROOT}" ]] || fail "Profile or sysctl test directory is missing"
[[ -r "${MANAGED_SYSCTL}" && -r "${MANAGED_RESOLVED}" ]] || fail "Confirmed base managed drop-ins are missing"
[[ "$(< "${KPTR_FILE}")" == "1" ]] || fail "Preflight requires kernel.kptr_restrict=1"

for cmd in secureprofilectl systemctl python3 id tee cp cmp grep sha256sum sort sync; do
    command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
done
if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
    for cmd in getenforce ausearch; do
        command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
    done
fi
[[ ! -e "${OUT}" ]] || fail "Evidence directory ${OUT} already exists"
[[ ! -e "${PROFILE_PATH}" ]] || fail "Refusing to overwrite ${PROFILE_PATH}"
[[ ! -e "${DIRTY_MARKER}" && ! -e "${UNITS_DIRTY_MARKER}" ]] || fail "Dirty markers already exist; start from a clean snapshot"

mkdir -m 700 -- "${OUT}"
exec > >(tee -a "${OUT}/console.log") 2>&1

cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    printf 'APPLY_PHASE_EXIT=%d\n' "${rc}" | tee -a "${OUT}/exit-kody.txt"
    if [[ "${rc}" -ne 0 ]]; then
        echo "ERROR: Preserve the evidence and revert the disposable VM snapshot; do not retry blindly" >&2
    elif [[ "${REBOOT_REQUESTED}" -eq 1 ]]; then
        echo "Reboot requested; after login run vm-reboot-pending-verify.sh with the same evidence directory"
    fi
    printf 'Evidence: %s\n' "${OUT}"
    exit "${rc}"
}
trap cleanup EXIT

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
mode = sys.argv[2]
cli_exit = int(sys.argv[3])
expected_exit = 1 if mode == "applied-kptr" else 0
expected_drift = ["sysctl:kernel.kptr_restrict"] if mode == "applied-kptr" else []
assert cli_exit == expected_exit, {"cli_exit": cli_exit, "drifted": drifted}
assert drifted == expected_drift, {"drifted": drifted, "expected": expected_drift}
assert not unexpected_unsupported, {"unsupported": unexpected_unsupported}
print(f"AUDIT_{mode}: cli_exit={cli_exit} drifted={drifted}")
PY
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

cp -- "${BOOT_ID_FILE}" "${OUT}/boot-id.txt"
secureprofilectl status > "${OUT}/preflight-status.json"
python3 - "${OUT}/preflight-status.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
assert status.get("active_profile") == "base", status
assert status.get("profile_sha256"), status
assert status.get("pending_transaction") is None, status
assert status.get("recovery_required") is False, status
assert status.get("recovery_reason") is None, status
assert status.get("pending_reboot") is False, status
assert not status.get("pending_reboot_reasons"), status
assert status.get("signature_policy") != "enforce", status
PY
record PREFLIGHT_EXIT=0
systemctl is-active --quiet secure-profiled.service systemd-resolved.service
record SERVICES_PREFLIGHT_EXIT=0
capture_audit "${OUT}/baseline-audit.json" baseline
record BASELINE_AUDIT_EXIT=0
record BASELINE_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
capture_interfaces "${OUT}/baseline-interfaces.txt"
assert_interfaces "${OUT}/baseline-interfaces.txt" "${OUT}/baseline-interfaces.txt"
record BASELINE_INTERFACES_EXIT=0
capture_persistent "${OUT}/baseline-persistent.json"
capture_firewall_manifest "${OUT}/baseline-firewalld-owned.json"
if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
    capture_selinux "${OUT}/selinux-baseline.txt"
    : > "${OUT}/selinux-required"
    record SELINUX_BASELINE_EXIT=0
fi
secureprofilectl --offline lint base > "${OUT}/lint-base.log" 2>&1
record LINT_BASE_EXIT=0

set -o noclobber
cat > "${PROFILE_PATH}" << EOF
[meta]
name = "${PROFILE_NAME}"
description = "Disposable VM reboot with pending transaction test"
inherits = "base"
rollback_timeout = 120
check_selinux_enforcing = false

[kernel.sysctl]
"kernel.kptr_restrict" = 2
EOF
set +o noclobber
cp -- "${PROFILE_PATH}" "${OUT}/temporary-profile.toml"
printf '%s\n' "${PROFILE_NAME}" > "${OUT}/target-profile.txt"
secureprofilectl --offline lint "${PROFILE_NAME}" > "${OUT}/lint-temporary-profile.log" 2>&1
record LINT_TEMPORARY_PROFILE_EXIT=0

APPLY_EXIT=0
secureprofilectl apply "${PROFILE_NAME}" --timeout 120 || APPLY_EXIT=$?
record APPLY_EXIT="${APPLY_EXIT}"
[[ "${APPLY_EXIT}" -eq 0 ]] || exit "${APPLY_EXIT}"
secureprofilectl status > "${OUT}/applied-status.json"
TX="$(python3 - "${OUT}/preflight-status.json" "${OUT}/applied-status.json" "${PROFILE_NAME}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    baseline = json.load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    status = json.load(stream)
pending = status.get("pending_transaction")
assert status.get("active_profile") == "base", status
assert status.get("profile_sha256") == baseline.get("profile_sha256"), status
assert status.get("recovery_required") is False, status
assert status.get("pending_reboot") is False, status
assert not status.get("pending_reboot_reasons"), status
assert isinstance(pending, dict), status
assert pending.get("target_profile") == sys.argv[3], status
assert pending.get("phase") == "RuntimeApplied", status
assert pending.get("timeout_secs") == 120, status
print(pending["transaction_id"])
PY
)"
[[ "${TX}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || fail "Invalid transaction ID '${TX}'"
printf '%s\n' "${TX}" > "${OUT}/transaction-id.txt"
record APPLIED_STATUS_EXIT=0
[[ "$(< "${KPTR_FILE}")" == "2" ]] || fail "Temporary kptr_restrict change is not effective"
printf 'APPLIED_KPTR_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"
capture_audit "${OUT}/applied-audit.json" applied-kptr
record APPLIED_AUDIT_EXIT=0
record APPLIED_AUDIT_CLI_EXIT="${AUDIT_CLI_EXIT}"
capture_interfaces "${OUT}/applied-interfaces.txt"
assert_interfaces "${OUT}/baseline-interfaces.txt" "${OUT}/applied-interfaces.txt"
record APPLIED_INTERFACES_EXIT=0
capture_persistent "${OUT}/applied-persistent.json"
cmp -s "${OUT}/baseline-persistent.json" "${OUT}/applied-persistent.json" || fail "Runtime apply changed persistent managed drop-ins"
record PERSISTENT_BASELINE_EXIT=0
capture_watchdogs "${OUT}/watchdogs-before-reboot.txt"
assert_watchdog_active
record WATCHDOG_APPLIED_EXIT=0

SNAP_DIR="${STATE_DIR}/snapshots/${TX}"
[[ -d "${SNAP_DIR}" ]] || fail "Transaction snapshot is missing: ${SNAP_DIR}"
cp -a -- "${SNAP_DIR}" "${OUT}/snapshot-before-reboot"
cp -- "${STATE_DIR}/state.json" "${OUT}/state-before-reboot.json"
secureprofilectl history --json > "${OUT}/history-before-reboot.json"
python3 - "${OUT}/history-before-reboot.json" "${TX}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    entries = json.load(stream)
selected = [entry for entry in entries if entry.get("transaction_id") == sys.argv[2]]
apply_success = [entry for entry in selected if entry.get("action") == "apply" and entry.get("outcome") == "success"]
assert len(apply_success) == 1, selected
assert not [entry for entry in selected if entry.get("action") == "confirm"], selected
assert not [entry for entry in selected if entry.get("action") == "rollback"], selected
PY
record SNAPSHOT_EVIDENCE_EXIT=0
: > "${OUT}/reboot-requested.txt"
record EVIDENCE_COMPLETE_EXIT=0
sync
record PRE_REBOOT_SYNC_EXIT=0
sync
REBOOT_REQUESTED=1
echo "APPLY_PHASE_OK: evidence complete; requesting reboot; do not run confirm"
REBOOT_EXIT=0
systemctl reboot --no-block || REBOOT_EXIT=$?
record REBOOT_COMMAND_EXIT="${REBOOT_EXIT}"
[[ "${REBOOT_EXIT}" -eq 0 ]] || exit "${REBOOT_EXIT}"
