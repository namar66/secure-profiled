#!/usr/bin/env bash
set -euo pipefail

# Live VM E2E test for extended [network.resolved] options:
#   - Verifies that setting `dns_stub_listener = "no"` with `verify_dns_host`
#     triggers an automatic pre-confirm rollback when DNS resolution breaks,
#     leaving no persistent /etc drop-in and restoring systemd-resolved cleanly.
#   - Optional: passes `--verify-host <domain>` to override the probe domain
#     (default: non-existent `.invalid` hostname or unreachable DNS test).
#
# Intended to be run as root inside a disposable test VM (Fedora / AlmaLinux)
# with an active `systemd-resolved.service` and `secure-profiled.service`.

RUN_ID="$(date +%s%N)-$$-${RANDOM}"
PROFILE_NAME="e2e-resolved-rollback-${RUN_ID}"
PROFILE_PATH="/etc/secure-profiled/profiles/${PROFILE_NAME}.toml"
PENDING_DROPIN="/run/systemd/resolved.conf.d/85-secure-profiled-pending.conf"
MANAGED_DROPIN="/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf"
VERIFY_HOST="nonexistent.example.invalid"
YES_DISPOSABLE_VM=0
KEEP_PROFILE=0
PROFILE_CREATED=0
APPLY_ATTEMPTED=0
SUCCESS=0
INITIAL_ACTIVE=""

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/e2e-resolved-rollback.sh --yes-disposable-vm [OPTIONS]

Options:
  --yes-disposable-vm     Confirm that live changes are allowed on a disposable VM
  --verify-host <domain>  Domain for [checks].verify_dns_host (default: nonexistent.example.invalid)
  --keep-profile          Keep the unique temporary profile in /etc/secure-profiled/profiles/
  -h, --help              Show this help message

A fresh VM snapshot is required. If rollback or baseline restoration fails, revert the snapshot.
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    return 1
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

while [[ $# -gt 0 ]]; do
    case "$1" in
        --yes-disposable-vm)
            YES_DISPOSABLE_VM=1
            shift
            ;;
        --verify-host)
            [[ $# -ge 2 && -n "$2" ]] || fail "--verify-host requires a non-empty domain"
            VERIFY_HOST="$2"
            shift 2
            ;;
        --keep-profile)
            KEEP_PROFILE=1
            shift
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

[[ "${YES_DISPOSABLE_VM}" -eq 1 ]] || fail "Refusing live resolved changes without --yes-disposable-vm"
[[ "${EUID}" -eq 0 ]] || fail "Run this live VM E2E script as root (sudo)."
[[ -n "${VERIFY_HOST}" && ${#VERIFY_HOST} -le 253 && "${VERIFY_HOST}" =~ ^[a-zA-Z0-9.-]+$ ]] ||
    fail "Invalid verify host '${VERIFY_HOST}'"

for cmd in secureprofilectl systemctl resolvectl python3 sha256sum awk; do
    command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is unavailable"
done

systemctl is-active --quiet systemd-resolved.service || fail "systemd-resolved.service must be active for this test"
systemctl is-active --quiet secure-profiled.service || fail "secure-profiled.service must be active for this test"
[[ ! -e "${PENDING_DROPIN}" ]] || fail "Pending drop-in '${PENDING_DROPIN}' already exists"
[[ ! -e "${PROFILE_PATH}" ]] || fail "Refusing to overwrite existing profile '${PROFILE_PATH}'"

INITIAL_STATUS="$(secureprofilectl status)"
[[ "$(json_query "${INITIAL_STATUS}" pending_transaction)" == "null" ]] || fail "A transaction is already pending"
[[ "$(json_query "${INITIAL_STATUS}" recovery_required)" == "false" ]] || fail "The VM is in recovery-required state"
INITIAL_ACTIVE="$(json_query "${INITIAL_STATUS}" active_profile)"
[[ "${INITIAL_ACTIVE}" != "null" ]] || INITIAL_ACTIVE=""

cleanup() {
    local rc=$? status status_rc query_rc pending current_active restore_rc
    trap - EXIT
    set +e
    if [[ "${APPLY_ATTEMPTED}" -eq 1 && "${SUCCESS}" -eq 0 ]]; then
        status_rc=0
        status="$(secureprofilectl status 2>/dev/null)" || status_rc=$?
        if [[ "${status_rc}" -ne 0 ]]; then
            printf 'ERROR: Cannot read status during cleanup; revert the VM snapshot\n' >&2
            [[ "${rc}" -ne 0 ]] || rc=1
        else
            pending="$(json_query "${status}" pending_transaction.transaction_id 2>/dev/null)"
            query_rc=$?
            if [[ "${query_rc}" -ne 0 ]]; then
                printf 'ERROR: Cannot parse status during cleanup; revert the VM snapshot\n' >&2
                [[ "${rc}" -ne 0 ]] || rc=1
            elif [[ -n "${pending}" && "${pending}" != "null" ]]; then
                secureprofilectl rollback --transaction "${pending}"
                restore_rc=$?
                if [[ "${restore_rc}" -ne 0 ]]; then
                    printf 'ERROR: Rollback during cleanup failed; revert the VM snapshot\n' >&2
                    [[ "${rc}" -ne 0 ]] || rc=1
                fi
            fi
            status_rc=0
            status="$(secureprofilectl status 2>/dev/null)" || status_rc=$?
            if [[ "${status_rc}" -ne 0 ]]; then
                printf 'ERROR: Cannot refresh status during cleanup; revert the VM snapshot\n' >&2
                [[ "${rc}" -ne 0 ]] || rc=1
            else
                current_active="$(json_query "${status}" active_profile 2>/dev/null)"
                query_rc=$?
                if [[ "${query_rc}" -ne 0 ]]; then
                    printf 'ERROR: Cannot parse refreshed status during cleanup; revert the VM snapshot\n' >&2
                    [[ "${rc}" -ne 0 ]] || rc=1
                else
                    [[ "${current_active}" != "null" ]] || current_active=""
                    if [[ "${current_active}" != "${INITIAL_ACTIVE}" && -n "${INITIAL_ACTIVE}" ]]; then
                        secureprofilectl apply "${INITIAL_ACTIVE}" --timeout 20 && secureprofilectl confirm
                        restore_rc=$?
                        if [[ "${restore_rc}" -ne 0 ]]; then
                            printf 'ERROR: Failed to restore active profile %s; revert the VM snapshot\n' "${INITIAL_ACTIVE}" >&2
                            [[ "${rc}" -ne 0 ]] || rc=1
                        fi
                    elif [[ "${current_active}" != "${INITIAL_ACTIVE}" ]]; then
                        printf 'ERROR: Active profile changed and no original profile was available; revert the VM snapshot\n' >&2
                        [[ "${rc}" -ne 0 ]] || rc=1
                    fi
                fi
            fi
        fi
    fi
    if [[ "${KEEP_PROFILE}" -eq 0 && "${PROFILE_CREATED}" -eq 1 ]]; then
        rm -f -- "${PROFILE_PATH}"
        restore_rc=$?
        if [[ "${restore_rc}" -ne 0 ]]; then
            printf 'ERROR: Failed to remove temporary profile %s\n' "${PROFILE_PATH}" >&2
            [[ "${rc}" -ne 0 ]] || rc=1
        fi
    fi
    if [[ "${rc}" -ne 0 ]]; then
        printf 'ERROR: Resolved E2E failed; revert the disposable VM snapshot to guarantee baseline restoration\n' >&2
    fi
    exit "${rc}"
}

echo "==> [1/5] Recording baseline systemd-resolved state..."
PREV_MANAGED_EXISTS=0
PREV_MANAGED_HASH=""
if [[ -f "${MANAGED_DROPIN}" ]]; then
    PREV_MANAGED_EXISTS=1
    PREV_MANAGED_HASH="$(sha256sum "${MANAGED_DROPIN}" | awk '{print $1}')"
fi
PREV_RESOLVED_STATUS="$(resolvectl status)"
trap cleanup EXIT

echo "==> [2/5] Writing unique temporary profile ${PROFILE_PATH} (dns_stub_listener=\"no\" + verify_dns_host)..."
mkdir -p "$(dirname "${PROFILE_PATH}")"
set -o noclobber
cat > "${PROFILE_PATH}" << EOF
[meta]
name = "${PROFILE_NAME}"
description = "Temporary E2E rollback test for extended [network.resolved] options"
rollback_timeout = 15

[network.resolved]
required = true
dns_stub_listener = "no"
read_etc_hosts = "yes"
cache = "no-negative"
cache_from_localhost = "no"
resolve_unicast_single_label = "no"
dns = ["192.0.2.1"]
fallback_dns = ["198.51.100.1"]

[checks]
verify_default_route = false
verify_dns_host = "${VERIFY_HOST}"
EOF
set +o noclobber
PROFILE_CREATED=1

secureprofilectl --offline lint "${PROFILE_NAME}"
echo "==> [3/5] Previewing diff..."
secureprofilectl diff "${PROFILE_NAME}" || true

echo "==> [4/5] Applying ${PROFILE_NAME} (expecting automatic rollback due to verify_dns_host failure)..."
APPLY_RC=0
APPLY_ATTEMPTED=1
APPLY_OUT="$(secureprofilectl apply "${PROFILE_NAME}" --timeout 20 2>&1)" || APPLY_RC=$?
printf '%s\n' "${APPLY_OUT}"
if [[ "${APPLY_RC}" -eq 0 ]]; then
    fail "apply unexpectedly succeeded; cleanup will roll back the pending transaction"
    exit 1
fi

echo "==> [5/5] Verifying clean rollback and exact systemd-resolved baseline..."
[[ ! -f "${PENDING_DROPIN}" ]] || fail "Pending drop-in ${PENDING_DROPIN} was NOT removed by rollback!"

if [[ "${PREV_MANAGED_EXISTS}" -eq 1 ]]; then
    [[ -f "${MANAGED_DROPIN}" ]] || fail "Persistent ${MANAGED_DROPIN} disappeared during failed apply"
    NOW_MANAGED_HASH="$(sha256sum "${MANAGED_DROPIN}" | awk '{print $1}')"
    [[ "${PREV_MANAGED_HASH}" == "${NOW_MANAGED_HASH}" ]] || fail "Persistent ${MANAGED_DROPIN} changed during failed apply"
elif [[ -f "${MANAGED_DROPIN}" ]]; then
    fail "Persistent ${MANAGED_DROPIN} was created despite failed health check"
fi

POST_STATUS="$(secureprofilectl status)"
[[ "$(json_query "${POST_STATUS}" pending_transaction)" == "null" ]] || fail "pending_transaction is still set after rollback"
POST_ACTIVE="$(json_query "${POST_STATUS}" active_profile)"
[[ "${POST_ACTIVE}" != "null" ]] || POST_ACTIVE=""
[[ "${POST_ACTIVE}" == "${INITIAL_ACTIVE}" ]] || fail "Active profile changed from '${INITIAL_ACTIVE}' to '${POST_ACTIVE}'"

POST_RESOLVED_STATUS="$(resolvectl status)"
if [[ "${POST_RESOLVED_STATUS}" != "${PREV_RESOLVED_STATUS}" ]]; then
    diff -u <(printf '%s\n' "${PREV_RESOLVED_STATUS}") <(printf '%s\n' "${POST_RESOLVED_STATUS}") || true
    fail "systemd-resolved runtime status differs from the captured baseline"
fi

systemctl is-active --quiet systemd-resolved.service || fail "systemd-resolved.service is not active after rollback"

SUCCESS=1
echo "==> SUCCESS: [network.resolved] dns_stub_listener=\"no\" + verify_dns_host triggered a clean rollback and preserved the exact baseline."
