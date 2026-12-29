#!/usr/bin/env bash
set -euo pipefail

umask 022

VM_TARGET=""
COCKPIT_URL=""
TARGET_ZONE="drop"
LOG_FILE="./secure-profiled-firewalld-$(date +%Y%m%d-%H%M%S).log"
YES_DISPOSABLE_VM=0
COCKPIT_CA=""
COCKPIT_INSECURE=0
LOCAL_DIR=""
RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
TARGET_PROFILE="f04-target-${RUN_ID}"
RESTORE_PROFILE="f04-restore-${RUN_ID}"
REMOTE_PROFILE_DIR="/etc/secure-profiled/profiles"
REMOTE_TARGET="${REMOTE_PROFILE_DIR}/${TARGET_PROFILE}.toml"
REMOTE_RESTORE="${REMOTE_PROFILE_DIR}/${RESTORE_PROFILE}.toml"
SSH_BASE_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10)
SSH_OPTS=("${SSH_BASE_OPTS[@]}" -T)
CURL_OPTS=(-sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10)
ORIGINAL_ACTIVE=""
INITIAL_ZONE=""
INITIAL_RUNTIME_SERVICES=""
INITIAL_PERMANENT_SERVICES=""
TARGET_RUNTIME_SERVICES=""
TARGET_PERMANENT_SERVICES=""
CURRENT_TX=""
LAST_APPLY_TX=""
ACTIVE_BEFORE_APPLY=""
BASELINE_READY=0
SCENARIO_STARTED=0
SUCCESS=0
STATE_RUNTIME_ZONE=""
STATE_PERMANENT_ZONE=""
STATE_INITIAL_RUNTIME=""
STATE_INITIAL_PERMANENT=""
STATE_TARGET_RUNTIME=""
STATE_TARGET_PERMANENT=""

usage() {
    cat <<'EOF'
Usage: ./scripts/vm-firewalld-transaction-test.sh --vm-target root@VM --cockpit-url https://VM:9090 --yes-disposable-vm [OPTIONS]

Run from a second control host against a disposable AlmaLinux/RHEL 10 VM.

Required:
  --vm-target <root@host>       Root SSH target for the disposable VM
  --cockpit-url <https://url>   Cockpit URL checked from this control host
  --yes-disposable-vm          Confirm that the target is disposable

Options:
  --target-zone <zone>         Restrictive target zone (default: drop)
  --cockpit-ca <path>          CA certificate used to verify Cockpit TLS
  --cockpit-insecure           Disable Cockpit TLS verification; reachability only
  --log <path>                 Log path (default: ./secure-profiled-firewalld-<ts>.log)
  -h, --help                   Show this help

The test applies and confirms only generated standalone firewall profiles. It keeps
those profiles on the VM and leaves the generated restore profile active. Revert the
VM snapshot to restore the original active profile and all other system state.
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    return 1
}

log() {
    printf '\n==> %s\n' "$*"
}

validate_token() {
    local value="$1" label="$2"
    [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || fail "Invalid ${label} '${value}'"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --vm-target)
            [[ $# -ge 2 ]] || fail "--vm-target requires a value"
            VM_TARGET="$2"
            shift 2
            ;;
        --cockpit-url)
            [[ $# -ge 2 ]] || fail "--cockpit-url requires a value"
            COCKPIT_URL="$2"
            shift 2
            ;;
        --target-zone)
            [[ $# -ge 2 ]] || fail "--target-zone requires a value"
            TARGET_ZONE="$2"
            shift 2
            ;;
        --cockpit-ca)
            [[ $# -ge 2 ]] || fail "--cockpit-ca requires a value"
            COCKPIT_CA="$2"
            shift 2
            ;;
        --cockpit-insecure)
            COCKPIT_INSECURE=1
            shift
            ;;
        --log)
            [[ $# -ge 2 ]] || fail "--log requires a value"
            LOG_FILE="$2"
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
            fail "Unknown option '$1'"
            usage >&2
            exit 1
            ;;
    esac
done

[[ -n "$VM_TARGET" ]] || fail "--vm-target is required"
[[ -n "$COCKPIT_URL" ]] || fail "--cockpit-url is required"
[[ "$VM_TARGET" == root@?* && "$VM_TARGET" != *[[:space:]]* ]] || fail "--vm-target must be a root@host SSH target without whitespace"
[[ "$COCKPIT_URL" == https://?* && "$COCKPIT_URL" != *[[:space:]]* ]] || fail "--cockpit-url must be an HTTPS URL without whitespace"
validate_token "$TARGET_ZONE" "target zone"
[[ "$YES_DISPOSABLE_VM" -eq 1 ]] || fail "Refusing live firewall changes without --yes-disposable-vm"
[[ -z "$COCKPIT_CA" || -r "$COCKPIT_CA" ]] || fail "Cockpit CA '$COCKPIT_CA' is not readable"
[[ "$COCKPIT_INSECURE" -eq 0 || -z "$COCKPIT_CA" ]] || fail "Use only one of --cockpit-ca and --cockpit-insecure"

for cmd in ssh scp curl python3; do
    command -v "$cmd" >/dev/null 2>&1 || fail "Required local command '$cmd' not found"
done

if [[ -n "$COCKPIT_CA" ]]; then
    CURL_OPTS+=(--cacert "$COCKPIT_CA")
elif [[ "$COCKPIT_INSECURE" -eq 1 ]]; then
    CURL_OPTS+=(--insecure)
fi

: > "$LOG_FILE"
exec > >(tee -a "$LOG_FILE") 2>&1

remote() {
    ssh "${SSH_OPTS[@]}" "$VM_TARGET" "$@"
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

normalize_list() {
    python3 -c 'import sys; print("\n".join(sorted(set(sys.stdin.read().split()))))'
}

service_in_list() {
    local list="$1" expected="$2" item
    while IFS= read -r item; do
        [[ "$item" == "$expected" ]] && return 0
    done <<< "$list"
    return 1
}

validate_list() {
    local list="$1" label="$2" item
    while IFS= read -r item; do
        [[ -z "$item" ]] || validate_token "$item" "$label" || return 1
    done <<< "$list"
}

toml_array() {
    python3 -c 'import json, sys; print(json.dumps(sys.stdin.read().split()))' <<< "$1"
}

runtime_services() {
    local zone="$1"
    remote firewall-cmd --zone="$zone" --list-services | normalize_list
}

permanent_services() {
    local zone="$1"
    remote firewall-cmd --permanent --zone="$zone" --list-services | normalize_list
}

permanent_default_zone() {
    remote cat /etc/firewalld/firewalld.conf | python3 -c '
import sys
values = []
for raw in sys.stdin:
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    key, separator, value = line.partition("=")
    if separator and key.strip() == "DefaultZone":
        values.append(value.strip())
if len(values) != 1 or not values[0]:
    raise SystemExit("Expected exactly one non-empty DefaultZone in /etc/firewalld/firewalld.conf")
print(values[0])
'
}

read_firewall_state() {
    STATE_RUNTIME_ZONE="$(remote firewall-cmd --get-default-zone)" || return 1
    STATE_PERMANENT_ZONE="$(permanent_default_zone)" || return 1
    validate_token "$STATE_RUNTIME_ZONE" "runtime default zone" || return 1
    validate_token "$STATE_PERMANENT_ZONE" "permanent default zone" || return 1
    STATE_INITIAL_RUNTIME="$(runtime_services "$INITIAL_ZONE")" || return 1
    STATE_INITIAL_PERMANENT="$(permanent_services "$INITIAL_ZONE")" || return 1
    STATE_TARGET_RUNTIME="$(runtime_services "$TARGET_ZONE")" || return 1
    STATE_TARGET_PERMANENT="$(permanent_services "$TARGET_ZONE")" || return 1
}

wait_for_firewalld() {
    local attempt
    for attempt in {1..30}; do
        if remote systemctl is-active --quiet firewalld.service &&
            read_firewall_state >/dev/null 2>&1; then
            log "firewalld is active and its D-Bus configuration queries are ready"
            return 0
        fi
        sleep 1
    done
    fail "firewalld did not become ready within 30 seconds; inspect journalctl -u firewalld.service on the VM"
}

assert_equal() {
    local expected="$1" actual="$2" label="$3"
    [[ "$actual" == "$expected" ]] || fail "${label}: expected '${expected}', got '${actual}'"
}

assert_firewall_baseline() {
    read_firewall_state || return 1
    assert_equal "$INITIAL_ZONE" "$STATE_RUNTIME_ZONE" "runtime default zone" || return 1
    assert_equal "$INITIAL_ZONE" "$STATE_PERMANENT_ZONE" "permanent default zone" || return 1
    assert_equal "$INITIAL_RUNTIME_SERVICES" "$STATE_INITIAL_RUNTIME" "initial zone runtime services" || return 1
    assert_equal "$INITIAL_PERMANENT_SERVICES" "$STATE_INITIAL_PERMANENT" "initial zone permanent services" || return 1
    assert_equal "$TARGET_RUNTIME_SERVICES" "$STATE_TARGET_RUNTIME" "target zone runtime services" || return 1
    assert_equal "$TARGET_PERMANENT_SERVICES" "$STATE_TARGET_PERMANENT" "target zone permanent services" || return 1
}

firewall_baseline_matches() {
    read_firewall_state || return 1
    [[ "$STATE_RUNTIME_ZONE" == "$INITIAL_ZONE" &&
       "$STATE_PERMANENT_ZONE" == "$INITIAL_ZONE" &&
       "$STATE_INITIAL_RUNTIME" == "$INITIAL_RUNTIME_SERVICES" &&
       "$STATE_INITIAL_PERMANENT" == "$INITIAL_PERMANENT_SERVICES" &&
       "$STATE_TARGET_RUNTIME" == "$TARGET_RUNTIME_SERVICES" &&
       "$STATE_TARGET_PERMANENT" == "$TARGET_PERMANENT_SERVICES" ]]
}

assert_pending() {
    local tx="$1" profile="$2" status
    status="$(remote secureprofilectl status)" || return 1
    assert_equal "$tx" "$(json_query "$status" pending_transaction.transaction_id)" "pending transaction" || return 1
    assert_equal "$profile" "$(json_query "$status" pending_transaction.target_profile)" "pending profile" || return 1
    assert_equal "false" "$(json_query "$status" recovery_required)" "recovery_required" || return 1
}

assert_completed() {
    local tx="$1" outcome="$2" active="$3" status
    status="$(remote secureprofilectl status)" || return 1
    assert_equal "null" "$(json_query "$status" pending_transaction)" "pending_transaction" || return 1
    assert_equal "false" "$(json_query "$status" recovery_required)" "recovery_required" || return 1
    assert_equal "$active" "$(json_query "$status" active_profile)" "active_profile" || return 1
    assert_equal "$tx" "$(json_query "$status" last_transaction.transaction_id)" "last transaction" || return 1
    assert_equal "$outcome" "$(json_query "$status" last_transaction.outcome)" "last transaction outcome" || return 1
}

assert_apply_state() {
    local tx="$1"
    assert_pending "$tx" "$TARGET_PROFILE" || return 1
    read_firewall_state || return 1
    assert_equal "$INITIAL_ZONE" "$STATE_RUNTIME_ZONE" "runtime default zone after apply" || return 1
    assert_equal "$INITIAL_ZONE" "$STATE_PERMANENT_ZONE" "permanent default zone after apply" || return 1
    assert_equal "$INITIAL_RUNTIME_SERVICES" "$STATE_INITIAL_RUNTIME" "initial runtime services after apply" || return 1
    assert_equal "$INITIAL_PERMANENT_SERVICES" "$STATE_INITIAL_PERMANENT" "initial permanent services after apply" || return 1
    assert_equal "$TARGET_PERMANENT_SERVICES" "$STATE_TARGET_PERMANENT" "target permanent services after apply" || return 1
    service_in_list "$STATE_TARGET_RUNTIME" ssh || fail "SSH was not prepared in target runtime zone" || return 1
    service_in_list "$STATE_TARGET_RUNTIME" cockpit || fail "Cockpit was not prepared in target runtime zone" || return 1
}

assert_reloaded_state() {
    local tx="$1"
    assert_pending "$tx" "$TARGET_PROFILE" || return 1
    assert_firewall_baseline || return 1
}

assert_target_confirmed() {
    local tx="$1"
    assert_completed "$tx" confirmed "$TARGET_PROFILE" || return 1
    read_firewall_state || return 1
    assert_equal "$TARGET_ZONE" "$STATE_RUNTIME_ZONE" "confirmed runtime default zone" || return 1
    assert_equal "$TARGET_ZONE" "$STATE_PERMANENT_ZONE" "confirmed permanent default zone" || return 1
    assert_equal "$INITIAL_RUNTIME_SERVICES" "$STATE_INITIAL_RUNTIME" "initial runtime services after target confirm" || return 1
    assert_equal "$INITIAL_PERMANENT_SERVICES" "$STATE_INITIAL_PERMANENT" "initial permanent services after target confirm" || return 1
    for list_name in STATE_TARGET_RUNTIME STATE_TARGET_PERMANENT; do
        local list="${!list_name}"
        service_in_list "$list" ssh || fail "SSH missing from confirmed ${list_name}" || return 1
        service_in_list "$list" cockpit || fail "Cockpit missing from confirmed ${list_name}" || return 1
    done
    remote secureprofilectl audit --quiet || return 1
}

check_ssh() {
    if ! remote true; then
        fail "SSH connectivity from the control host failed"
        return 1
    fi
    log "SSH connectivity from the control host is OK"
}

check_cockpit() {
    local attempt code
    for attempt in 1 2 3 4 5 6; do
        if code="$(curl "${CURL_OPTS[@]}" "$COCKPIT_URL")"; then
            case "$code" in
                200|301|302|401|403)
                    log "Cockpit reachability is OK (HTTP ${code})"
                    return 0
                    ;;
            esac
        fi
        sleep 2
    done
    fail "Cockpit did not return an accepted HTTP status (200/301/302/401/403)"
}

check_connectivity() {
    check_ssh || return 1
    check_cockpit || return 1
}

apply_profile() {
    local profile="$1" timeout="$2" output rc tx status
    status="$(remote secureprofilectl status)" || return 1
    ACTIVE_BEFORE_APPLY="$(json_query "$status" active_profile)" || return 1
    SCENARIO_STARTED=1
    set +e
    output="$(remote secureprofilectl apply "$profile" --timeout "$timeout" 2>&1)"
    rc=$?
    set -e
    printf '%s\n' "$output"
    tx="$(printf '%s\n' "$output" | sed -n 's/.*transaction: \([A-Za-z0-9][A-Za-z0-9_-]*\).*/\1/p' | head -n1)"
    if [[ -n "$tx" ]]; then
        CURRENT_TX="$tx"
        LAST_APPLY_TX="$tx"
    fi
    [[ "$rc" -eq 0 ]] || fail "apply '${profile}' failed with exit code ${rc}" || return 1
    [[ -n "$tx" ]] || fail "Could not parse transaction ID for '${profile}'" || return 1
    assert_pending "$tx" "$profile" || return 1
}

confirm_profile() {
    local tx="$1" profile="$2"
    remote secureprofilectl confirm --transaction "$tx" || return 1
    assert_completed "$tx" confirmed "$profile" || return 1
}

rollback_profile() {
    local tx="$1"
    remote secureprofilectl rollback --transaction "$tx" || return 1
    assert_completed "$tx" rolled_back "$ACTIVE_BEFORE_APPLY" || return 1
}

clear_completed_scenario() {
    CURRENT_TX=""
    LAST_APPLY_TX=""
    ACTIVE_BEFORE_APPLY=""
    SCENARIO_STARTED=0
}

restore_baseline() {
    local tx
    log "Restoring the initial firewall state with ${RESTORE_PROFILE}"
    apply_profile "$RESTORE_PROFILE" 60 || return 1
    tx="$LAST_APPLY_TX"
    confirm_profile "$tx" "$RESTORE_PROFILE" || return 1
    assert_firewall_baseline || return 1
    remote secureprofilectl audit --quiet || return 1
    check_connectivity || return 1
    clear_completed_scenario
}

manual_recovery() {
    cat >&2 <<EOF
MANUAL RECOVERY REQUIRED on ${VM_TARGET}:
  1. Run: secureprofilectl status
  2. If a generated target or restore transaction is pending, run:
     secureprofilectl rollback --transaction <transaction-id>
  3. If ${TARGET_PROFILE} is active, apply and confirm ${RESTORE_PROFILE}.
  4. Verify runtime and permanent default zones and service lists with firewall-cmd.
  5. Revert the disposable VM snapshot to restore the original active profile.
Generated profiles were retained at ${REMOTE_TARGET} and ${REMOTE_RESTORE}.
EOF
}

cleanup() {
    local rc=$? status pending pending_target active recovery output tx cleanup_ok
    trap - EXIT
    set +e
    if [[ "$SUCCESS" -ne 1 && "$SCENARIO_STARTED" -eq 1 && "$BASELINE_READY" -eq 1 ]]; then
        printf '\n==> Attempting failure cleanup; original exit code %s will be preserved\n' "$rc" >&2
        status="$(remote secureprofilectl status 2>&1)"
        if [[ $? -eq 0 ]]; then
            pending="$(json_query "$status" pending_transaction.transaction_id 2>/dev/null)"
            pending_target="$(json_query "$status" pending_transaction.target_profile 2>/dev/null)"
            if [[ "$pending" != "null" && -n "$pending" ]]; then
                if [[ "$pending" == "$CURRENT_TX" || "$pending_target" == "$TARGET_PROFILE" || "$pending_target" == "$RESTORE_PROFILE" ]]; then
                    remote secureprofilectl rollback --transaction "$pending"
                else
                    printf 'ERROR: unexpected pending transaction %s\n' "$pending" >&2
                fi
            fi
            status="$(remote secureprofilectl status 2>&1)"
            if [[ $? -eq 0 ]]; then
                active="$(json_query "$status" active_profile 2>/dev/null)"
                recovery="$(json_query "$status" recovery_required 2>/dev/null)"
                pending="$(json_query "$status" pending_transaction 2>/dev/null)"
                if [[ "$pending" == "null" && "$recovery" == "false" ]] && { [[ "$active" == "$TARGET_PROFILE" ]] || ! firewall_baseline_matches; }; then
                    output="$(remote secureprofilectl apply "$RESTORE_PROFILE" --timeout 60 2>&1)"
                    printf '%s\n' "$output" >&2
                    tx="$(printf '%s\n' "$output" | sed -n 's/.*transaction: \([A-Za-z0-9][A-Za-z0-9_-]*\).*/\1/p' | head -n1)"
                    if [[ -n "$tx" ]]; then
                        remote secureprofilectl confirm --transaction "$tx"
                    fi
                fi
            fi
        fi
        cleanup_ok=1
        status="$(remote secureprofilectl status 2>/dev/null)"
        if [[ $? -ne 0 ]]; then
            cleanup_ok=0
        else
            [[ "$(json_query "$status" pending_transaction 2>/dev/null)" == "null" ]] || cleanup_ok=0
            [[ "$(json_query "$status" recovery_required 2>/dev/null)" == "false" ]] || cleanup_ok=0
        fi
        firewall_baseline_matches || cleanup_ok=0
        if [[ "$cleanup_ok" -ne 1 ]]; then
            printf 'ERROR: automatic cleanup did not restore a consistent initial state\n' >&2
            manual_recovery
        else
            printf 'Failure cleanup restored a consistent initial firewall state\n' >&2
        fi
    fi
    if [[ -n "$LOCAL_DIR" && -d "$LOCAL_DIR" ]]; then
        rm -rf -- "$LOCAL_DIR"
    fi
    exit "$rc"
}

trap cleanup EXIT

log "Checking control-host and disposable-VM preflight"
remote true || fail "SSH preflight failed for ${VM_TARGET}"
assert_equal "0" "$(remote id -u)" "remote UID"
for cmd in secureprofilectl firewall-cmd systemctl restorecon; do
    remote command -v "$cmd" >/dev/null 2>&1 || fail "Required remote command '$cmd' not found"
done

OS_RELEASE="$(remote cat /etc/os-release)"
OS_ID="$(printf '%s\n' "$OS_RELEASE" | sed -n 's/^ID=//p' | head -n1 | tr -d '"')"
OS_VERSION="$(printf '%s\n' "$OS_RELEASE" | sed -n 's/^VERSION_ID=//p' | head -n1 | tr -d '"')"
[[ "$OS_ID" == "almalinux" || "$OS_ID" == "rhel" ]] || fail "F-04 requires AlmaLinux/RHEL 10, got ID '${OS_ID}'"
[[ "$OS_VERSION" == "10" || "$OS_VERSION" == 10.* ]] || fail "F-04 requires AlmaLinux/RHEL 10, got VERSION_ID '${OS_VERSION}'"

for unit in firewalld.service secure-profiled.service polkit.service sshd.service cockpit.socket; do
    remote systemctl is-active --quiet "$unit" || fail "Required unit '${unit}' is not active"
done

FIREWALLD_POLKIT_RULES="$(remote grep -R -l 'org\.fedoraproject\.FirewallD1\.' /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d 2>/dev/null || true)"
[[ -z "$FIREWALLD_POLKIT_RULES" ]] || fail "Live test requires no firewalld Polkit override; found: ${FIREWALLD_POLKIT_RULES}"
log "Restarting polkit to load rules without a firewalld override"
remote systemctl restart polkit.service || fail "Could not restart polkit.service"
remote systemctl is-active --quiet polkit.service || fail "polkit.service is not active after restart"

STATUS="$(remote secureprofilectl status)"
assert_equal "null" "$(json_query "$STATUS" pending_transaction)" "initial pending_transaction"
assert_equal "false" "$(json_query "$STATUS" recovery_required)" "initial recovery_required"
SIGNATURE_POLICY="$(json_query "$STATUS" signature_policy)"
[[ "$SIGNATURE_POLICY" == "off" || "$SIGNATURE_POLICY" == "warn" ]] || fail "Generated unsigned profiles require signature_policy off or warn, got '${SIGNATURE_POLICY}'"
ORIGINAL_ACTIVE="$(json_query "$STATUS" active_profile)"
log "Original active profile: ${ORIGINAL_ACTIVE}"

INITIAL_ZONE="$(remote firewall-cmd --get-default-zone)"
PERMANENT_INITIAL_ZONE="$(permanent_default_zone)"
validate_token "$INITIAL_ZONE" "initial zone"
assert_equal "$INITIAL_ZONE" "$PERMANENT_INITIAL_ZONE" "initial runtime/permanent default zone"
[[ "$TARGET_ZONE" != "$INITIAL_ZONE" ]] || fail "Target zone must differ from initial zone '${INITIAL_ZONE}'"
AVAILABLE_ZONES="$(remote firewall-cmd --get-zones | normalize_list)"
service_in_list "$AVAILABLE_ZONES" "$TARGET_ZONE" || fail "Target zone '${TARGET_ZONE}' does not exist"

INITIAL_RUNTIME_SERVICES="$(runtime_services "$INITIAL_ZONE")"
INITIAL_PERMANENT_SERVICES="$(permanent_services "$INITIAL_ZONE")"
TARGET_RUNTIME_SERVICES="$(runtime_services "$TARGET_ZONE")"
TARGET_PERMANENT_SERVICES="$(permanent_services "$TARGET_ZONE")"
for list_name in INITIAL_RUNTIME_SERVICES INITIAL_PERMANENT_SERVICES TARGET_RUNTIME_SERVICES TARGET_PERMANENT_SERVICES; do
    validate_list "${!list_name}" "firewalld service"
done
assert_equal "$INITIAL_RUNTIME_SERVICES" "$INITIAL_PERMANENT_SERVICES" "initial zone runtime/permanent services"
assert_equal "$TARGET_RUNTIME_SERVICES" "$TARGET_PERMANENT_SERVICES" "target zone runtime/permanent services"
for list_name in INITIAL_RUNTIME_SERVICES INITIAL_PERMANENT_SERVICES; do
    service_in_list "${!list_name}" ssh || fail "Initial zone ${list_name} must contain ssh"
    service_in_list "${!list_name}" cockpit || fail "Initial zone ${list_name} must contain cockpit"
done
BASELINE_READY=1

for path in "$REMOTE_TARGET" "$REMOTE_RESTORE" "${REMOTE_TARGET}.sig" "${REMOTE_RESTORE}.sig"; do
    if remote test -e "$path"; then
        fail "Refusing to overwrite existing remote path '${path}'"
    fi
done
remote test -d "$REMOTE_PROFILE_DIR" || fail "Remote profile directory '${REMOTE_PROFILE_DIR}' does not exist"
check_connectivity || exit 1

LOCAL_DIR="$(mktemp -d /tmp/secure-profiled-f04.XXXXXXXX)"
cat > "${LOCAL_DIR}/${TARGET_PROFILE}.toml" <<EOF
[meta]
name = "${TARGET_PROFILE}"
description = "Temporary F-04 live firewalld target"
rollback_timeout = 60

[network.firewall]
required = true
default_zone = "${TARGET_ZONE}"
open_services = []
preserve_ssh = true
preserve_cockpit = true
EOF
cat > "${LOCAL_DIR}/${RESTORE_PROFILE}.toml" <<EOF
[meta]
name = "${RESTORE_PROFILE}"
description = "Temporary F-04 live firewalld baseline restoration"
rollback_timeout = 60

[network.firewall]
required = true
default_zone = "${INITIAL_ZONE}"
open_services = $(toml_array "$INITIAL_RUNTIME_SERVICES")
preserve_ssh = false
preserve_cockpit = false
EOF
chmod 0644 "${LOCAL_DIR}/${TARGET_PROFILE}.toml" "${LOCAL_DIR}/${RESTORE_PROFILE}.toml"

log "Copying and linting generated standalone profiles"
scp "${SSH_BASE_OPTS[@]}" "${LOCAL_DIR}/${TARGET_PROFILE}.toml" "${LOCAL_DIR}/${RESTORE_PROFILE}.toml" "${VM_TARGET}:${REMOTE_PROFILE_DIR}/"
remote chmod 0644 "$REMOTE_TARGET" "$REMOTE_RESTORE"
remote restorecon "$REMOTE_TARGET" "$REMOTE_RESTORE"
remote secureprofilectl --offline lint "$TARGET_PROFILE"
remote secureprofilectl --offline lint "$RESTORE_PROFILE"

log "Scenario 1/4: apply, firewalld reload, explicit rollback"
apply_profile "$TARGET_PROFILE" 60
TX="$LAST_APPLY_TX"
assert_apply_state "$TX"
check_connectivity
remote firewall-cmd --reload
wait_for_firewalld
assert_reloaded_state "$TX"
check_connectivity
rollback_profile "$TX"
assert_firewall_baseline
check_connectivity
clear_completed_scenario

log "Scenario 2/4: apply, firewalld reload, confirm, then restore"
apply_profile "$TARGET_PROFILE" 60
TX="$LAST_APPLY_TX"
assert_apply_state "$TX"
remote firewall-cmd --reload
wait_for_firewalld
assert_reloaded_state "$TX"
check_connectivity
confirm_profile "$TX" "$TARGET_PROFILE"
assert_target_confirmed "$TX"
check_connectivity
restore_baseline

log "Scenario 3/4: apply, firewalld restart, confirm, then restore"
apply_profile "$TARGET_PROFILE" 60
TX="$LAST_APPLY_TX"
assert_apply_state "$TX"
remote systemctl restart firewalld.service
wait_for_firewalld
assert_reloaded_state "$TX"
check_connectivity
confirm_profile "$TX" "$TARGET_PROFILE"
assert_target_confirmed "$TX"
check_connectivity
restore_baseline

log "Scenario 4/4: simulated controller outage before confirm; watchdog rollback"
printf 'No confirm command will be sent. This simulates a controller outage; it does not shut down an SSH interface.\n'
apply_profile "$TARGET_PROFILE" 8
TX="$LAST_APPLY_TX"
assert_apply_state "$TX"
check_connectivity
ROLLED_BACK=0
for attempt in $(seq 1 30); do
    STATUS="$(remote secureprofilectl status)"
    if [[ "$(json_query "$STATUS" pending_transaction)" == "null" ]]; then
        ROLLED_BACK=1
        break
    fi
    sleep 1
done
[[ "$ROLLED_BACK" -eq 1 ]] || fail "Watchdog did not clear transaction '${TX}' within 30 seconds"
assert_completed "$TX" rolled_back "$ACTIVE_BEFORE_APPLY"
assert_firewall_baseline
check_connectivity
clear_completed_scenario

assert_firewall_baseline
STATUS="$(remote secureprofilectl status)"
assert_equal "null" "$(json_query "$STATUS" pending_transaction)" "final pending_transaction"
assert_equal "false" "$(json_query "$STATUS" recovery_required)" "final recovery_required"
assert_equal "$RESTORE_PROFILE" "$(json_query "$STATUS" active_profile)" "final active profile"
SUCCESS=1
log "F-04 PASS: all four live firewalld scenarios passed; initial firewall state was restored"
printf 'Generated restore profile remains active: %s\n' "$RESTORE_PROFILE"
printf 'Generated profiles retained on the VM: %s %s\n' "$REMOTE_TARGET" "$REMOTE_RESTORE"
printf 'Revert the disposable VM snapshot to restore the original active profile (%s) and all other state.\n' "$ORIGINAL_ACTIVE"
printf 'Full log: %s\n' "$LOG_FILE"
