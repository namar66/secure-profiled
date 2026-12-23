#!/usr/bin/env bash
set -euo pipefail

# Live-host profile matrix verification script for secure-profiled.
# Cycles through all available security profiles on a live system (e.g. a Fedora VM),
# applies and confirms each one, records `status` (including `pending_reboot` and
# `pending_reboot_reasons`), `audit`, and `posture` summaries into a timestamped log,
# and finally restores the originally active profile (or `--restore <profile>`).
#
# NOTE: Applying `cis-server-l1`, `cis-server-l2`, or `server-hardened` writes one-way
# kernel locks (`kernel.kexec_load_disabled = 1`, `kernel.unprivileged_bpf_disabled = 1`)
# that remain active in the running kernel until the VM is rebooted.

LOG_FILE="./secure-profiled-live-matrix-$(date +%Y%m%d-%H%M%S).log"
RESTORE_PROFILE=""
AUTO_YES=0

usage() {
    cat << 'EOF'
Usage: ./scripts/live-profile-matrix-test.sh [OPTIONS]

Options:
  --log <path>        Output log file path (default: ./secure-profiled-live-matrix-<ts>.log)
  --restore <profile> Profile to restore after testing (default: previously active profile or desktop-gaming)
  --yes               Skip interactive confirmation prompt
  -h, --help          Show this help message

Environment:
  CUPS_QUIET_SECONDS  Delay after CUPS reset before apply (default: 2; use 0 in hermetic tests)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --log)
            LOG_FILE="$2"
            shift 2
            ;;
        --restore)
            RESTORE_PROFILE="$2"
            shift 2
            ;;
        --yes)
            AUTO_YES=1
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

CUPS_QUIET_SECONDS="${CUPS_QUIET_SECONDS:-2}"
CUPS_QUIET_ACTIVE=0
CUPS_SOCKET_WAS_ACTIVE=0
CUPS_PATH_WAS_ACTIVE=0

cups_unit_exists() {
    systemctl cat "$1" >/dev/null 2>&1
}

cups_unit_is_active() {
    [[ "$(systemctl is-active "$1" 2>/dev/null || true)" == "active" ]]
}

begin_cups_quiet_window() {
    if [[ "${CUPS_QUIET_ACTIVE}" -ne 0 ]]; then
        return 0
    fi

    local unit
    local -a stop_units=()
    local -a reset_units=()
    CUPS_SOCKET_WAS_ACTIVE=0
    CUPS_PATH_WAS_ACTIVE=0

    for unit in cups.socket cups.path cups.service; do
        if ! cups_unit_exists "${unit}"; then
            continue
        fi
        reset_units+=("${unit}")
        if [[ "${unit}" != "cups.service" ]] && cups_unit_is_active "${unit}"; then
            stop_units+=("${unit}")
            case "${unit}" in
                cups.socket) CUPS_SOCKET_WAS_ACTIVE=1 ;;
                cups.path) CUPS_PATH_WAS_ACTIVE=1 ;;
            esac
        fi
    done

    if [[ "${#reset_units[@]}" -eq 0 ]]; then
        return 0
    fi

    CUPS_QUIET_ACTIVE=1
    if [[ "${#stop_units[@]}" -gt 0 ]]; then
        log_line "Quiescing CUPS activation during profile mutation"
        run_logged "stop CUPS activation units" systemctl stop "${stop_units[@]}" || true
    fi
    run_logged "reset CUPS start limits" systemctl reset-failed "${reset_units[@]}" || true
    sleep "${CUPS_QUIET_SECONDS}"
}

end_cups_quiet_window() {
    if [[ "${CUPS_QUIET_ACTIVE}" -eq 0 ]]; then
        return 0
    fi

    if [[ "${CUPS_SOCKET_WAS_ACTIVE}" -eq 1 ]] && cups_unit_exists cups.socket; then
        run_logged "restore cups.socket" systemctl start cups.socket || true
    fi
    if [[ "${CUPS_PATH_WAS_ACTIVE}" -eq 1 ]] && cups_unit_exists cups.path; then
        run_logged "restore cups.path" systemctl start cups.path || true
    fi

    CUPS_QUIET_ACTIVE=0
    CUPS_SOCKET_WAS_ACTIVE=0
    CUPS_PATH_WAS_ACTIVE=0
    return 0
}

if [[ "${AUTO_YES}" -ne 1 ]]; then
    cat << 'WARN'
WARNING: This test will cycle through all profiles on this live host (including
`server-hardened`, `cis-server-l1`, and `cis-server-l2`). Those profiles engage
one-way kernel sysctl locks (`kexec_load_disabled=1`, `unprivileged_bpf_disabled=1`)
which persist until you reboot the machine. Active cups.socket/cups.path units are briefly
stopped around each apply/confirm and restored afterwards, so printing may be paused during
those windows.
WARN
    read -r -p "Continue? [y/N] " reply
    if [[ ! "${reply}" =~ ^[Yy]$ ]]; then
        echo "Aborted."
        exit 0
    fi
fi

: > "${LOG_FILE}"
log_line "========================================================================"
log_line "secure-profiled Live Profile Matrix Test - $(date -Iseconds)"
log_line "Host: $(uname -a)"
log_line "========================================================================"

INITIAL_STATUS="$(secureprofilectl status 2>/dev/null || true)"
INITIAL_ACTIVE="$(printf '%s\n' "${INITIAL_STATUS}" | sed -n 's/.*"active_profile":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
if [[ -z "${RESTORE_PROFILE}" ]]; then
    RESTORE_PROFILE="${INITIAL_ACTIVE:-desktop-gaming}"
fi

log_line "Initial active profile : ${INITIAL_ACTIVE:-<none>}"
log_line "Target restore profile : ${RESTORE_PROFILE}"

run_logged "Preflight doctor" secureprofilectl doctor

mapfile -t PROFILES < <(secureprofilectl list)
log_line "Discovered profiles (${#PROFILES[@]}): ${PROFILES[*]}"

PASS_COUNT=0
FAIL_COUNT=0
declare -a SUMMARY_ROWS=()
trap end_cups_quiet_window EXIT

for prof in "${PROFILES[@]}"; do
    log_line ""
    log_line "========================================================================"
    log_line "TESTING PROFILE: ${prof}"
    log_line "========================================================================"

    if ! run_logged "lint ${prof}" secureprofilectl lint "${prof}"; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | LINT_FAILED | - | -")
        continue
    fi

    run_logged "diff ${prof}" secureprofilectl diff "${prof}" || true

    begin_cups_quiet_window
    if ! run_logged "apply ${prof}" secureprofilectl apply "${prof}" --timeout 60; then
        end_cups_quiet_window
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | APPLY_FAILED | - | -")
        continue
    fi

    if ! run_logged "confirm ${prof}" secureprofilectl confirm; then
        end_cups_quiet_window
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | CONFIRM_FAILED | - | -")
        continue
    fi
    end_cups_quiet_window

    AUDIT_OUT="$(secureprofilectl audit 2>&1)" && AUDIT_RC=0 || AUDIT_RC=$?
    printf '%s\n' "${AUDIT_OUT}" | tee -a "${LOG_FILE}"
    AUDIT_SUMMARY="$(printf '%s\n' "${AUDIT_OUT}" | tail -n1)"

    POSTURE_OUT="$(secureprofilectl posture --color never 2>&1)"
    printf '%s\n' "${POSTURE_OUT}" | tee -a "${LOG_FILE}"
    SCORE_LINE="$(printf '%s\n' "${POSTURE_OUT}" | grep '^Score:' || true)"

    STATUS_JSON="$(secureprofilectl status)"
    printf '%s\n' "${STATUS_JSON}" | tee -a "${LOG_FILE}"
    PENDING_REBOOT="$(printf '%s\n' "${STATUS_JSON}" | grep -Eo '"pending_reboot":[[:space:]]*(true|false)' | awk '{print $2}')"
    REBOOT_REASONS="$(printf '%s\n' "${STATUS_JSON}" | tr '\n' ' ' | sed -n 's/.*"pending_reboot_reasons":[[:space:]]*\[\([^]]*\)\].*/\1/p' | xargs)"

    if [[ "${AUDIT_RC}" -eq 0 ]]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        STATE_LABEL="OK"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        STATE_LABEL="AUDIT_DRIFT"
    fi

    SUMMARY_ROWS+=("${prof} | ${STATE_LABEL} | ${AUDIT_SUMMARY} | ${SCORE_LINE} | pending_reboot=${PENDING_REBOOT} (${REBOOT_REASONS:-none})")
done

log_line ""
log_line "========================================================================"
log_line "RESTORING PROFILE: ${RESTORE_PROFILE}"
log_line "========================================================================"
begin_cups_quiet_window
run_logged "apply restore ${RESTORE_PROFILE}" secureprofilectl apply "${RESTORE_PROFILE}" --timeout 60
run_logged "confirm restore ${RESTORE_PROFILE}" secureprofilectl confirm
end_cups_quiet_window
run_logged "final status" secureprofilectl status
run_logged "final posture" secureprofilectl posture --color never
log_line ""
log_line ">>> [dmesg] kernel ring buffer (err/warn)"
if dmesg -T --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
    dmesg -T --level=emerg,alert,crit,err,warn 2>&1 | tee -a "${LOG_FILE}" || true
elif command -v journalctl >/dev/null 2>&1; then
    journalctl -k -b --no-pager -p warning 2>&1 | tee -a "${LOG_FILE}" || true
fi

log_line ""
log_line "========================================================================"
log_line "MATRIX SUMMARY (passed=${PASS_COUNT}, failed=${FAIL_COUNT})"
log_line "========================================================================"
for row in "${SUMMARY_ROWS[@]}"; do
    log_line "  - ${row}"
done
log_line "Full log saved to: ${LOG_FILE}"
