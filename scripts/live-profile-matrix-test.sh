#!/usr/bin/env bash
set -euo pipefail

# Live-host profile matrix verification script for secure-profiled.
# Cycles through all available security profiles on a disposable VM, applies and
# confirms each one, records status, audit, and posture summaries, and restores
# the originally active profile or the explicit --restore target.
#
# NOTE: Applying `cis-server-l1`, `cis-server-l2`, or `server-hardened` writes one-way
# kernel locks (`kernel.kexec_load_disabled = 1`, `kernel.unprivileged_bpf_disabled = 1`)
# that remain active in the running kernel until the VM is rebooted. Revert the VM
# snapshot to guarantee restoration of the original machine state.

LOG_FILE="./secure-profiled-live-matrix-$(date +%Y%m%d-%H%M%S).log"
RESTORE_PROFILE=""
YES_DISPOSABLE_VM=0
ACKNOWLEDGE_ONE_WAY=0
REQUIRE_SELINUX_ENFORCING=0

usage() {
    cat << 'EOF'
Usage: ./scripts/live-profile-matrix-test.sh --yes-disposable-vm --acknowledge-one-way [OPTIONS]

Options:
  --log <path>                   Output log file path (default: ./secure-profiled-live-matrix-<ts>.log)
  --restore <profile>            Profile to restore (default: previously active profile; required if none)
  --yes-disposable-vm            Confirm that live changes are allowed on a disposable VM with a fresh snapshot
  --acknowledge-one-way          Acknowledge the reviewed one-way kernel locks used by the matrix
  --require-selinux-enforcing    Require SELinux Enforcing mode after every confirmed profile
  -h, --help                     Show this help message

Environment:
  CUPS_QUIET_SECONDS  Delay after CUPS reset before apply (default: 2; use 0 in hermetic tests)

One-way kernel locks survive profile restoration and rollback. Revert the VM snapshot
to guarantee recovery of the original state.
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --log)
            [[ $# -ge 2 && -n "$2" ]] || fail "--log requires a non-empty path"
            LOG_FILE="$2"
            shift 2
            ;;
        --restore)
            [[ $# -ge 2 && -n "$2" ]] || fail "--restore requires a non-empty profile"
            RESTORE_PROFILE="$2"
            shift 2
            ;;
        --yes-disposable-vm)
            YES_DISPOSABLE_VM=1
            shift
            ;;
        --acknowledge-one-way)
            ACKNOWLEDGE_ONE_WAY=1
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
            fail "Unknown option: $1"
            usage >&2
            exit 1
            ;;
    esac
done

[[ "${YES_DISPOSABLE_VM}" -eq 1 ]] || fail "Refusing live profile changes without --yes-disposable-vm"
[[ "${ACKNOWLEDGE_ONE_WAY}" -eq 1 ]] || fail "The profile matrix requires explicit --acknowledge-one-way after review"
for cmd in secureprofilectl systemctl python3; do
    command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
done
if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
    command -v getenforce >/dev/null 2>&1 || fail "getenforce is required for --require-selinux-enforcing"
fi

log_line() {
    printf '%s\n' "$*" | tee -a "${LOG_FILE}"
}

run_logged() {
    local desc="$1" rc=0
    local -a pipe_status=()
    shift
    log_line ""
    log_line ">>> [${desc}] $*"
    if "$@" 2>&1 | tee -a "${LOG_FILE}"; then
        rc=0
    else
        pipe_status=("${PIPESTATUS[@]}")
        rc="${pipe_status[0]}"
        if [[ "${rc}" -eq 0 ]]; then
            rc="${pipe_status[1]}"
        fi
    fi
    log_line "<<< exit_code=${rc}"
    return "${rc}"
}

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
        run_logged "stop CUPS activation units" systemctl stop "${stop_units[@]}" || return 1
    fi
    run_logged "reset CUPS start limits" systemctl reset-failed "${reset_units[@]}" || return 1
    sleep "${CUPS_QUIET_SECONDS}"
}

end_cups_quiet_window() {
    if [[ "${CUPS_QUIET_ACTIVE}" -eq 0 ]]; then
        return 0
    fi

    local rc=0
    if [[ "${CUPS_SOCKET_WAS_ACTIVE}" -eq 1 ]]; then
        if ! cups_unit_exists cups.socket; then
            log_line "ERROR: cups.socket disappeared before restoration"
            rc=1
        elif run_logged "restore cups.socket" systemctl start cups.socket; then
            CUPS_SOCKET_WAS_ACTIVE=0
        else
            rc=1
        fi
    fi
    if [[ "${CUPS_PATH_WAS_ACTIVE}" -eq 1 ]]; then
        if ! cups_unit_exists cups.path; then
            log_line "ERROR: cups.path disappeared before restoration"
            rc=1
        elif run_logged "restore cups.path" systemctl start cups.path; then
            CUPS_PATH_WAS_ACTIVE=0
        else
            rc=1
        fi
    fi

    if [[ "${rc}" -eq 0 ]]; then
        CUPS_QUIET_ACTIVE=0
    fi
    return "${rc}"
}

: > "${LOG_FILE}"
exec 2> >(tee -a "${LOG_FILE}" >&2)
log_line "========================================================================"
log_line "secure-profiled Live Profile Matrix Test - $(date -Iseconds)"
log_line "Host: $(uname -a)"
log_line "========================================================================"

INITIAL_STATUS_RC=0
INITIAL_STATUS="$(secureprofilectl status 2>&1)" || INITIAL_STATUS_RC=$?
printf '%s\n' "${INITIAL_STATUS}" | tee -a "${LOG_FILE}"
[[ "${INITIAL_STATUS_RC}" -eq 0 ]] || fail "Cannot read initial secureprofilectl status (exit ${INITIAL_STATUS_RC})"
INITIAL_ACTIVE_RC=0
INITIAL_ACTIVE="$(json_query "${INITIAL_STATUS}" active_profile 2>&1)" || INITIAL_ACTIVE_RC=$?
if [[ "${INITIAL_ACTIVE_RC}" -ne 0 ]]; then
    printf '%s\n' "${INITIAL_ACTIVE}" | tee -a "${LOG_FILE}"
    fail "Cannot parse initial secureprofilectl status JSON"
fi
[[ "$(json_query "${INITIAL_STATUS}" pending_transaction)" == "null" ]] || fail "A transaction is already pending"
[[ "$(json_query "${INITIAL_STATUS}" recovery_required)" == "false" ]] || fail "The VM is in recovery-required state"
[[ "${INITIAL_ACTIVE}" != "null" ]] || INITIAL_ACTIVE=""
if [[ -z "${RESTORE_PROFILE}" ]]; then
    RESTORE_PROFILE="${INITIAL_ACTIVE}"
fi
[[ -n "${RESTORE_PROFILE}" ]] || fail "No active profile is available for restoration; pass --restore <profile>"

log_line "Initial active profile : ${INITIAL_ACTIVE:-<none>}"
log_line "Target restore profile : ${RESTORE_PROFILE}"
run_logged "Preflight doctor" secureprofilectl doctor
run_logged "Lint restore profile" secureprofilectl --offline lint "${RESTORE_PROFILE}"
PROFILES_OUTPUT="$(secureprofilectl list)"
mapfile -t PROFILES <<< "${PROFILES_OUTPUT}"
[[ "${#PROFILES[@]}" -gt 0 && -n "${PROFILES[0]}" ]] || fail "No profiles were discovered"
log_line "Discovered profiles (${#PROFILES[@]}): ${PROFILES[*]}"

PASS_COUNT=0
FAIL_COUNT=0
BASELINE_READY=1
RESTORE_NEEDED=0
SUCCESS=0
TX=""
declare -a SUMMARY_ROWS=()

restore_baseline() {
    local status
    begin_cups_quiet_window || return 1
    run_logged "apply restore ${RESTORE_PROFILE}" secureprofilectl apply "${RESTORE_PROFILE}" --timeout 60 --acknowledge-one-way || {
        end_cups_quiet_window || true
        return 1
    }
    status="$(secureprofilectl status)" || {
        end_cups_quiet_window || true
        return 1
    }
    TX="$(json_query "${status}" pending_transaction.transaction_id)"
    if [[ -z "${TX}" || "${TX}" == "null" ]]; then
        log_line "ERROR: No pending transaction after applying restore profile '${RESTORE_PROFILE}'"
        end_cups_quiet_window || true
        return 1
    fi
    run_logged "confirm restore ${RESTORE_PROFILE}" secureprofilectl confirm --transaction "${TX}" || {
        end_cups_quiet_window || true
        return 1
    }
    end_cups_quiet_window || return 1
    status="$(secureprofilectl status)" || return 1
    [[ "$(json_query "${status}" pending_transaction)" == "null" ]] || return 1
    [[ "$(json_query "${status}" active_profile)" == "${RESTORE_PROFILE}" ]] || return 1
    RESTORE_NEEDED=0
}

cleanup() {
    local rc=$? cleanup_rc=0 status status_rc pending
    trap - EXIT
    set +e
    end_cups_quiet_window || cleanup_rc=1
    if [[ "${BASELINE_READY}" -eq 1 && "${SUCCESS}" -eq 0 && "${RESTORE_NEEDED}" -eq 1 ]]; then
        status_rc=0
        status="$(secureprofilectl status 2>/dev/null)" || status_rc=$?
        if [[ "${status_rc}" -ne 0 ]]; then
            log_line "ERROR: Cannot read status during cleanup"
            cleanup_rc=1
        else
            pending="$(json_query "${status}" pending_transaction.transaction_id 2>/dev/null)"
            if [[ -n "${pending}" && "${pending}" != "null" ]]; then
                run_logged "rollback pending transaction ${pending}" secureprofilectl rollback --transaction "${pending}" || cleanup_rc=1
            fi
        fi
        restore_baseline || cleanup_rc=1
    fi
    if [[ "${cleanup_rc}" -ne 0 ]]; then
        log_line "ERROR: Automatic cleanup failed; revert the disposable VM snapshot"
        [[ "${rc}" -ne 0 ]] || rc=1
    fi
    exit "${rc}"
}
trap cleanup EXIT

for prof in "${PROFILES[@]}"; do
    log_line ""
    log_line "========================================================================"
    log_line "TESTING PROFILE: ${prof}"
    log_line "========================================================================"

    if ! run_logged "lint ${prof}" secureprofilectl --offline lint "${prof}"; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | LINT_FAILED | - | - | -")
        continue
    fi

    run_logged "diff ${prof}" secureprofilectl diff "${prof}" || true
    if ! begin_cups_quiet_window; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | CUPS_PREPARE_FAILED | - | - | -")
        log_line "RESULT: ${prof} | CUPS_PREPARE_FAILED"
        exit 1
    fi

    RESTORE_NEEDED=1
    if ! run_logged "apply ${prof}" secureprofilectl apply "${prof}" --timeout 60 --acknowledge-one-way; then
        end_cups_quiet_window || true
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | APPLY_FAILED | - | - | -")
        log_line "RESULT: ${prof} | APPLY_FAILED"
        exit 1
    fi

    STATUS_JSON="$(secureprofilectl status)" || {
        end_cups_quiet_window || true
        exit 1
    }
    TX="$(json_query "${STATUS_JSON}" pending_transaction.transaction_id)"
    if [[ -z "${TX}" || "${TX}" == "null" ]]; then
        log_line "ERROR: No pending transaction after applying '${prof}'"
        end_cups_quiet_window || true
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | NO_TRANSACTION | - | - | -")
        exit 1
    fi

    if ! run_logged "confirm ${prof}" secureprofilectl confirm --transaction "${TX}"; then
        end_cups_quiet_window || true
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | CONFIRM_FAILED | - | - | -")
        log_line "RESULT: ${prof} | CONFIRM_FAILED"
        exit 1
    fi
    if ! end_cups_quiet_window; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | CUPS_RESTORE_FAILED | - | - | -")
        log_line "RESULT: ${prof} | CUPS_RESTORE_FAILED"
        exit 1
    fi

    AUDIT_RC=0
    AUDIT_OUT="$(secureprofilectl audit 2>&1)" || AUDIT_RC=$?
    printf '%s\n' "${AUDIT_OUT}" | tee -a "${LOG_FILE}"
    AUDIT_SUMMARY="$(printf '%s\n' "${AUDIT_OUT}" | tail -n1)"

    POSTURE_RC=0
    POSTURE_OUT="$(secureprofilectl posture --color never 2>&1)" || POSTURE_RC=$?
    printf '%s\n' "${POSTURE_OUT}" | tee -a "${LOG_FILE}"
    SCORE_LINE="$(printf '%s\n' "${POSTURE_OUT}" | grep '^Score:' || true)"

    STATUS_RC=0
    STATUS_JSON="$(secureprofilectl status 2>&1)" || STATUS_RC=$?
    printf '%s\n' "${STATUS_JSON}" | tee -a "${LOG_FILE}"

    SELINUX_RC=0
    SELINUX_MODE=""
    if [[ "${REQUIRE_SELINUX_ENFORCING}" -eq 1 ]]; then
        SELINUX_MODE="$(getenforce 2>&1)" || SELINUX_RC=$?
        log_line "SELinux mode after ${prof}: ${SELINUX_MODE}"
    fi

    PENDING_REBOOT=""
    REBOOT_REASONS=""
    ACTIVE_AFTER=""
    if [[ "${STATUS_RC}" -eq 0 ]]; then
        PENDING_REBOOT="$(json_query "${STATUS_JSON}" pending_reboot 2>/dev/null)" || STATUS_RC=$?
        REBOOT_REASONS="$(json_query "${STATUS_JSON}" pending_reboot_reasons 2>/dev/null)" || STATUS_RC=$?
        ACTIVE_AFTER="$(json_query "${STATUS_JSON}" active_profile 2>/dev/null)" || STATUS_RC=$?
        if [[ "${ACTIVE_AFTER}" != "${prof}" ]]; then
            STATUS_RC=1
        fi
    fi

    if [[ "${AUDIT_RC}" -ne 0 || "${POSTURE_RC}" -ne 0 || "${STATUS_RC}" -ne 0 ||
          "${SELINUX_RC}" -ne 0 || ( "${REQUIRE_SELINUX_ENFORCING}" -eq 1 && "${SELINUX_MODE}" != "Enforcing" ) ]]; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        STATE_LABEL="CHECK_FAILED"
    else
        PASS_COUNT=$((PASS_COUNT + 1))
        STATE_LABEL="OK"
    fi

    SUMMARY_ROWS+=("${prof} | ${STATE_LABEL} | ${AUDIT_SUMMARY} | ${SCORE_LINE} | pending_reboot=${PENDING_REBOOT} (${REBOOT_REASONS:-none})")
    if [[ "${STATE_LABEL}" != "OK" ]]; then
        log_line "RESULT: ${prof} | ${STATE_LABEL}"
        exit 1
    fi
done

if [[ "${RESTORE_NEEDED}" -eq 1 ]]; then
    log_line ""
    log_line "========================================================================"
    log_line "RESTORING PROFILE: ${RESTORE_PROFILE}"
    log_line "========================================================================"
    restore_baseline || exit 1
fi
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

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
    exit 1
fi
SUCCESS=1
