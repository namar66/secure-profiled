#!/usr/bin/env bash
set -euo pipefail

# Read-only post-boot verification script for secure-profiled.
# Does NOT switch, apply, confirm, or roll back any profile.
# Intended to be run after switching to a profile and rebooting the machine,
# verifying that persistent `/etc` drop-ins, `systemd-sysctl`, `systemd-resolved`,
# `firewalld`, and `systemd` unit hardening converged cleanly on boot with 0 drift
# and that `pending_reboot` automatically cleared for the new `boot_id`.

LOG_FILE=""
REQUIRE_SELINUX_ENFORCING=0

usage() {
    cat << 'EOF'
Usage: ./scripts/live-boot-verify.sh [OPTIONS]

Options:
  --log <path>                    Output log file path (default: ./secure-profiled-boot-verify-<profile>-<ts>.log)
  --require-selinux-enforcing     Require Enforcing mode and no AVC denials since boot
  -h, --help                      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --log)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--log requires a non-empty path" >&2; exit 1; }
            LOG_FILE="$2"
            shift 2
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
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

for cmd in secureprofilectl python3; do
    command -v "${cmd}" >/dev/null 2>&1 || { echo "Required command '${cmd}' is unavailable" >&2; exit 1; }
done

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

STATUS_JSON="$(secureprofilectl status)"
ACTIVE_PROFILE="$(json_query "${STATUS_JSON}" active_profile)"
[[ "${ACTIVE_PROFILE}" != "null" ]] || ACTIVE_PROFILE=""
PROFILE_LABEL="${ACTIVE_PROFILE:-none}"

if [[ -z "${LOG_FILE}" ]]; then
    LOG_FILE="./secure-profiled-boot-verify-${PROFILE_LABEL}-$(date +%Y%m%d-%H%M%S).log"
fi

log_line() {
    printf '%s\n' "$*" | tee -a "${LOG_FILE}"
}

run_logged() {
    local desc="$1"
    shift
    log_line ""
    log_line ">>> [${desc}] $*"
    set +e
    "$@" 2>&1 | tee -a "${LOG_FILE}"
    local rc=${PIPESTATUS[0]}
    set -e
    log_line "<<< exit_code=${rc}"
    return "${rc}"
}

: > "${LOG_FILE}"
log_line "========================================================================"
log_line "secure-profiled Post-Boot Verification - $(date -Iseconds)"
log_line "Host          : $(uname -a)"
log_line "Boot ID       : $(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
log_line "Uptime        : $(uptime -p 2>/dev/null || uptime)"
log_line "Active profile: ${ACTIVE_PROFILE:-<none>}"
log_line "========================================================================"

PASS_CHECKS=0
FAIL_CHECKS=0

# 1. Status & post-boot state flags
log_line ""
log_line ">>> [status] secureprofilectl status"
printf '%s\n' "${STATUS_JSON}" | tee -a "${LOG_FILE}"

PENDING_REBOOT="$(json_query "${STATUS_JSON}" pending_reboot)"
RECOVERY_REQ="$(json_query "${STATUS_JSON}" recovery_required)"

if [[ "${PENDING_REBOOT}" == "false" && "${RECOVERY_REQ}" == "false" ]]; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 2. Preflight doctor
if run_logged "doctor" secureprofilectl doctor; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 3. Daemon & systemd-sysctl boot service state
if run_logged "systemd units" systemctl is-active secure-profiled.service systemd-sysctl.service; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 4. Audit & diff against confirmed active profile (read-only)
if [[ -n "${ACTIVE_PROFILE}" ]]; then
    if run_logged "lint ${ACTIVE_PROFILE}" secureprofilectl --offline lint "${ACTIVE_PROFILE}"; then
        PASS_CHECKS=$((PASS_CHECKS + 1))
    else
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    fi

    if run_logged "diff ${ACTIVE_PROFILE}" secureprofilectl diff "${ACTIVE_PROFILE}"; then
        PASS_CHECKS=$((PASS_CHECKS + 1))
    else
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    fi

    if run_logged "audit ${ACTIVE_PROFILE}" secureprofilectl audit; then
        PASS_CHECKS=$((PASS_CHECKS + 1))
    else
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    fi
else
    log_line ""
    log_line "ERROR: No active profile is currently confirmed; lint/diff/audit cannot pass."
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 5. Live posture evaluation
POSTURE_OUT="$(secureprofilectl posture --color never 2>&1)" && POSTURE_RC=0 || POSTURE_RC=$?
log_line ""
log_line ">>> [posture] secureprofilectl posture --color never"
printf '%s\n' "${POSTURE_OUT}" | tee -a "${LOG_FILE}"
log_line "<<< exit_code=${POSTURE_RC}"
if [[ "${POSTURE_RC}" -eq 0 ]]; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
    if ! command -v getenforce >/dev/null 2>&1; then
        log_line "ERROR: getenforce is required for --require-selinux-enforcing"
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    else
        SELINUX_RC=0
        SELINUX_MODE="$(getenforce 2>&1)" || SELINUX_RC=$?
        log_line "SELinux mode: ${SELINUX_MODE}"
        if [[ "${SELINUX_RC}" -eq 0 && "${SELINUX_MODE}" == "Enforcing" ]]; then
            PASS_CHECKS=$((PASS_CHECKS + 1))
        else
            log_line "ERROR: SELinux is not Enforcing"
            FAIL_CHECKS=$((FAIL_CHECKS + 1))
        fi
    fi

    if ! command -v ausearch >/dev/null 2>&1; then
        log_line "ERROR: ausearch is required for --require-selinux-enforcing"
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    else
        AVC_RC=0
        AVC_OUT="$(ausearch -m AVC,USER_AVC -ts boot 2>&1)" || AVC_RC=$?
        printf '%s\n' "${AVC_OUT}" | tee -a "${LOG_FILE}"
        if printf '%s\n' "${AVC_OUT}" | grep -Eq 'type=(AVC|USER_AVC)|avc:.*denied'; then
            log_line "ERROR: SELinux AVC denial found since boot"
            FAIL_CHECKS=$((FAIL_CHECKS + 1))
        elif [[ ("${AVC_RC}" -ne 0 && "${AVC_OUT}" != *"<no matches>"*) ||
                (-n "${AVC_OUT}" && "${AVC_OUT}" != *"<no matches>"*) ]]; then
            log_line "ERROR: ausearch did not return a usable empty result"
            FAIL_CHECKS=$((FAIL_CHECKS + 1))
        else
            PASS_CHECKS=$((PASS_CHECKS + 1))
        fi
    fi
fi

# 6. Kernel dmesg / journalctl -k diagnostics (errors, warnings, SELinux AVC, lockdown)
log_line ""
log_line ">>> [dmesg] kernel ring buffer (err/warn/audit/selinux)"
if dmesg -T --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
    dmesg -T --level=emerg,alert,crit,err,warn 2>&1 | tee -a "${LOG_FILE}" || true
elif command -v journalctl >/dev/null 2>&1; then
    journalctl -k -b --no-pager -p warning 2>&1 | tee -a "${LOG_FILE}" || true
else
    log_line "dmesg restricted (kernel.dmesg_restrict=1) and journalctl unavailable"
fi

SCORE_LINE="$(printf '%s\n' "${POSTURE_OUT}" | grep '^Score:' || true)"

log_line ""
log_line "========================================================================"
log_line "BOOT VERIFICATION SUMMARY"
log_line "  Profile        : ${ACTIVE_PROFILE:-<none>}"
log_line "  pending_reboot : ${PENDING_REBOOT}"
log_line "  recovery_req   : ${RECOVERY_REQ}"
log_line "  ${SCORE_LINE:-Score: n/a}"
log_line "  Checks passed  : ${PASS_CHECKS}, failed: ${FAIL_CHECKS}"
log_line "  Log saved to   : ${LOG_FILE}"
log_line "========================================================================"

if [[ "${FAIL_CHECKS}" -gt 0 ]]; then
    exit 1
fi
