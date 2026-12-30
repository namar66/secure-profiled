#!/usr/bin/env bash
set -euo pipefail

OUT=""
YES_DISPOSABLE_VM=0
APPLY_ATTEMPTED=0

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/e2e-sysctl-rollback-apply.sh --dir /var/tmp/sp-interface-rollback-RUN_ID --yes-disposable-vm

Run on a disposable VM with a fresh snapshot, no active profile, and no pending
transaction, recovery, or reboot. Captures all/default and per-interface
log_martians/secure_redirects values, applies base with a 1800-second watchdog,
and intentionally leaves the transaction pending for the verify script.

The matching next command is:
  sudo ./scripts/e2e-sysctl-rollback-verify.sh --dir THE_SAME_DIR --yes-disposable-vm

Do not run confirm. Run the second script within 30 minutes and on the same boot.
Revert the fresh snapshot after collecting evidence.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)
            [[ $# -ge 2 ]] || { echo "ERROR: --dir requires a path" >&2; exit 2; }
            OUT="$2"
            shift 2
            ;;
        --yes-disposable-vm)
            YES_DISPOSABLE_VM=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ "${YES_DISPOSABLE_VM}" -eq 1 ]] || { echo "ERROR: Use --yes-disposable-vm on a disposable VM with a fresh snapshot" >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: Run this script as root" >&2; exit 2; }
[[ -n "${OUT}" && "${OUT}" == /* && "${OUT}" != "/" ]] || { echo "ERROR: --dir requires an absolute path other than /" >&2; exit 2; }

for cmd in secureprofilectl systemctl python3 id tee cp sort; do
    command -v "${cmd}" >/dev/null 2>&1 || { echo "ERROR: Required command '${cmd}' is unavailable" >&2; exit 2; }
done
[[ ! -e "${OUT}" ]] || { echo "ERROR: ${OUT} exists; choose a new evidence directory" >&2; exit 2; }
mkdir -m 700 -- "${OUT}"
exec > >(tee -a "${OUT}/console.log") 2>&1

cleanup() {
    local rc=$? status status_rc pending query_rc rollback_rc
    trap - EXIT
    set +e
    if [[ "${rc}" -ne 0 && "${APPLY_ATTEMPTED}" -eq 1 ]]; then
        status_rc=0
        status="$(secureprofilectl status 2>/dev/null)" || status_rc=$?
        if [[ "${status_rc}" -ne 0 ]]; then
            echo "ERROR: Cannot read status during cleanup; revert the VM snapshot" >&2
        else
            query_rc=0
            pending="$(printf '%s\n' "${status}" | python3 -c 'import json,sys; s=json.load(sys.stdin); p=s.get("pending_transaction"); print(p.get("transaction_id", "") if isinstance(p, dict) else "")' 2>/dev/null)" || query_rc=$?
            if [[ "${query_rc}" -ne 0 ]]; then
                echo "ERROR: Cannot parse status during cleanup; revert the VM snapshot" >&2
            elif [[ -n "${pending}" ]]; then
                rollback_rc=0
                secureprofilectl rollback --transaction "${pending}" >"${OUT}/cleanup-rollback.log" 2>&1 || rollback_rc=$?
                printf 'CLEANUP_ROLLBACK_EXIT=%d\n' "${rollback_rc}" | tee -a "${OUT}/exit-kody.txt"
                if [[ "${rollback_rc}" -ne 0 ]]; then
                    echo "ERROR: Cleanup rollback failed; revert the VM snapshot" >&2
                fi
            fi
        fi
    fi
    printf 'APPLY_PHASE_EXIT=%d\n' "${rc}" | tee -a "${OUT}/exit-kody.txt"
    printf 'Evidence: %s\n' "${OUT}"
    exit "${rc}"
}
trap cleanup EXIT

capture_scope() {
    local scope="$1" out="$2" conf_root="$3" parameter file
    for parameter in log_martians secure_redirects; do
        file="${conf_root}/${scope}/${parameter}"
        [[ -r "${file}" ]] || { echo "ERROR: Required sysctl ${file} is not readable" >&2; return 1; }
        printf 'net.ipv4.conf.%s.%s=%s\n' "${scope}" "${parameter}" "$(< "${file}")" >> "${out}"
    done
}

capture() {
    local out="$1" scope path
    local class_net="${SECURE_PROFILED_TEST_SYS_CLASS_NET:-/sys/class/net}"
    local conf_root="${SECURE_PROFILED_TEST_PROC_SYS_NET_IPV4_CONF:-/proc/sys/net/ipv4/conf}"
    : > "${out}"
    for scope in all default; do
        capture_scope "${scope}" "${out}" "${conf_root}"
    done
    for path in "${class_net}"/*; do
        [[ -e "${path}" ]] || continue
        capture_scope "${path##*/}" "${out}" "${conf_root}"
    done
    LC_ALL=C sort -o "${out}" "${out}"
}

systemctl is-active --quiet secure-profiled.service
printf 'DAEMON_PREFLIGHT_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"
secureprofilectl status > "${OUT}/preflight-status.json"
python3 - "${OUT}/preflight-status.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
assert status.get("active_profile") is None, status
assert status.get("pending_transaction") is None, status
assert status.get("recovery_required") is False, status
assert status.get("pending_reboot") is False, status
PY
printf 'PREFLIGHT_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"

BOOT_ID_FILE="${SECURE_PROFILED_TEST_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
[[ -r "${BOOT_ID_FILE}" ]] || { echo "ERROR: Boot ID file ${BOOT_ID_FILE} is not readable" >&2; exit 1; }
cp -- "${BOOT_ID_FILE}" "${OUT}/boot-id.txt"
capture "${OUT}/baseline-interfaces.txt"
printf 'BASELINE_CAPTURE_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"
printf 'base\n' > "${OUT}/target-profile.txt"

APPLY_EXIT=0
APPLY_ATTEMPTED=1
secureprofilectl apply base --timeout 1800 || APPLY_EXIT=$?
printf 'APPLY_EXIT=%d\n' "${APPLY_EXIT}" | tee -a "${OUT}/exit-kody.txt"
[[ "${APPLY_EXIT}" -eq 0 ]] || exit "${APPLY_EXIT}"

secureprofilectl status > "${OUT}/applied-status.json"
TX="$(python3 - "${OUT}/applied-status.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
pending = status.get("pending_transaction")
assert isinstance(pending, dict) and pending.get("transaction_id"), status
assert status.get("active_profile") is None, status
assert status.get("recovery_required") is False, status
print(pending["transaction_id"])
PY
)"
[[ "${TX}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || { echo "ERROR: Invalid transaction ID '${TX}'" >&2; exit 1; }
printf '%s\n' "${TX}" > "${OUT}/transaction-id.txt"
printf 'Transaction: %s\n' "${TX}"

capture "${OUT}/applied-interfaces.txt"
python3 - "${OUT}/baseline-interfaces.txt" "${OUT}/applied-interfaces.txt" <<'PY'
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
print(f"PASS: all/default and {non_lo_values} non-lo values are 1/0; lo is unchanged")
PY
printf 'APPLY_CHECK_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"

SNAPSHOTS_ROOT="${SECURE_PROFILED_TEST_SNAPSHOTS_DIR:-/var/lib/secure-profiled/snapshots}"
SNAP="${SNAPSHOTS_ROOT}/${TX}/sysctl-interfaces-live.json"
[[ -r "${SNAP}" ]] || { echo "ERROR: Interface snapshot ${SNAP} is not readable" >&2; exit 1; }
cp -- "${SNAP}" "${OUT}/sysctl-interfaces-live.json"
python3 - "${OUT}/baseline-interfaces.txt" "${OUT}/sysctl-interfaces-live.json" <<'PY'
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as stream:
        return dict(line.rstrip("\n").rsplit("=", 1) for line in stream)


baseline = load(sys.argv[1])
expected = {}
for key, value in baseline.items():
    scope, parameter = key.removeprefix("net.ipv4.conf.").rsplit(".", 1)
    if scope not in {"all", "default", "lo"}:
        expected[(scope, parameter)] = value
with open(sys.argv[2], encoding="utf-8") as stream:
    entries = json.load(stream)
assert isinstance(entries, list) and entries, entries
actual = {}
for entry in entries:
    assert isinstance(entry, dict), entry
    key = (entry.get("interface"), entry.get("parameter"))
    assert key[0] != "lo", entry
    assert key not in actual, entry
    actual[key] = str(entry.get("value"))
assert actual == expected, {"expected": expected, "actual": actual}
print(f"PASS: snapshot contains the exact original values for {len(actual)} non-lo sysctls")
PY
printf 'SNAPSHOT_CHECK_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"

echo "APPLY_PHASE_OK: run script 2 within 30 minutes on the same boot; do not run confirm"
