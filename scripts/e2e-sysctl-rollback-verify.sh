#!/usr/bin/env bash
set -euo pipefail

OUT=""
YES_DISPOSABLE_VM=0

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/e2e-sysctl-rollback-verify.sh --dir /var/tmp/sp-interface-rollback-RUN_ID --yes-disposable-vm

Run within 30 minutes on the same boot after e2e-sysctl-rollback-apply.sh
completed successfully with the same --dir. Verifies the pending transaction,
explicitly rolls it back, and requires exact restoration of every captured
all/default and per-interface log_martians/secure_redirects value.

Do not run confirm. Preserve the evidence directory and revert the disposable
VM snapshot after the test. A failure can leave runtime or kernel state that
this script does not cover, so revert the snapshot rather than retrying blindly.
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

for cmd in secureprofilectl systemctl python3 id tee diff grep sort; do
    command -v "${cmd}" >/dev/null 2>&1 || { echo "ERROR: Required command '${cmd}' is unavailable" >&2; exit 2; }
done
[[ -d "${OUT}" ]] || { echo "ERROR: Run script 1 successfully first" >&2; exit 2; }
for file in transaction-id.txt baseline-interfaces.txt applied-interfaces.txt sysctl-interfaces-live.json boot-id.txt exit-kody.txt; do
    [[ -r "${OUT}/${file}" ]] || { echo "ERROR: Missing readable evidence file ${OUT}/${file}; run script 1 successfully first" >&2; exit 2; }
done
grep -qx 'APPLY_PHASE_EXIT=0' "${OUT}/exit-kody.txt" || { echo "ERROR: Script 1 did not complete successfully" >&2; exit 2; }
[[ ! -e "${OUT}/after-rollback-status.json" ]] || { echo "ERROR: Rollback evidence already exists in ${OUT}; choose a new test directory" >&2; exit 2; }
exec > >(tee -a "${OUT}/console.log") 2>&1

cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    printf 'ROLLBACK_PHASE_EXIT=%d\n' "${rc}" | tee -a "${OUT}/exit-kody.txt"
    if [[ "${rc}" -ne 0 ]]; then
        echo "ERROR: Preserve the logs and revert the VM snapshot; do not retry blindly" >&2
    fi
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

TX="$(< "${OUT}/transaction-id.txt")"
[[ "${TX}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || { echo "ERROR: Invalid transaction ID '${TX}'" >&2; exit 1; }
BOOT_ID_FILE="${SECURE_PROFILED_TEST_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}"
[[ -r "${BOOT_ID_FILE}" ]] || { echo "ERROR: Boot ID file ${BOOT_ID_FILE} is not readable" >&2; exit 1; }
[[ "$(< "${BOOT_ID_FILE}")" == "$(< "${OUT}/boot-id.txt")" ]] || { echo "ERROR: Boot ID changed; revert the snapshot and start with a new evidence directory" >&2; exit 1; }
printf 'BOOT_ID_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"

secureprofilectl status > "${OUT}/pre-rollback-status.json"
python3 - "${OUT}/pre-rollback-status.json" "${TX}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
pending = status.get("pending_transaction")
assert isinstance(pending, dict) and pending.get("transaction_id") == sys.argv[2], status
assert status.get("active_profile") is None, status
assert status.get("recovery_required") is False, status
PY
printf 'PRE_ROLLBACK_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"

ROLLBACK_EXIT=0
secureprofilectl rollback --transaction "${TX}" || ROLLBACK_EXIT=$?
printf 'ROLLBACK_EXIT=%d\n' "${ROLLBACK_EXIT}" | tee -a "${OUT}/exit-kody.txt"
[[ "${ROLLBACK_EXIT}" -eq 0 ]] || exit "${ROLLBACK_EXIT}"

secureprofilectl status > "${OUT}/after-rollback-status.json"
capture "${OUT}/after-rollback-interfaces.txt"
INTERFACE_DIFF_EXIT=0
diff -u "${OUT}/baseline-interfaces.txt" "${OUT}/after-rollback-interfaces.txt" > "${OUT}/interface-restore.diff" || INTERFACE_DIFF_EXIT=$?
printf 'INTERFACE_DIFF_EXIT=%d\n' "${INTERFACE_DIFF_EXIT}" | tee -a "${OUT}/exit-kody.txt"
cat "${OUT}/interface-restore.diff"
[[ "${INTERFACE_DIFF_EXIT}" -eq 0 ]] || exit "${INTERFACE_DIFF_EXIT}"

python3 - "${OUT}/after-rollback-status.json" "${TX}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
assert status.get("active_profile") is None, status
assert status.get("pending_transaction") is None, status
assert status.get("recovery_required") is False, status
assert status.get("pending_reboot") is False, status
last = status.get("last_transaction")
assert isinstance(last, dict), status
assert last.get("transaction_id") == sys.argv[2], status
assert last.get("outcome") == "rolled_back", status
PY
printf 'STATUS_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"
systemctl is-active --quiet secure-profiled.service
printf 'DAEMON_STATUS_EXIT=0\n' | tee -a "${OUT}/exit-kody.txt"

echo "PASS: explicit rollback restored every captured value and preserved clean transaction status"
