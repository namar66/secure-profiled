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

PROFILE_NAME="e2e-resolved-rollback-tmp"
PROFILE_PATH="/etc/secure-profiled/profiles/${PROFILE_NAME}.toml"
PENDING_DROPIN="/run/systemd/resolved.conf.d/85-secure-profiled-pending.conf"
MANAGED_DROPIN="/etc/systemd/resolved.conf.d/80-secure-profiled-managed.conf"
VERIFY_HOST="nonexistent.example.invalid"
KEEP_PROFILE=0

usage() {
    cat << 'EOF'
Usage: sudo ./scripts/e2e-resolved-rollback.sh [OPTIONS]

Options:
  --verify-host <domain>  Domain for [checks].verify_dns_host (default: nonexistent.example.invalid)
  --keep-profile          Keep the temporary test profile in /etc/secure-profiled/profiles/
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --verify-host)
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
            echo "ERROR: Unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Run this live VM E2E script as root (sudo)." >&2
    exit 1
fi

for cmd in secureprofilectl systemctl resolvectl; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "ERROR: Required command '${cmd}' not found." >&2
        exit 1
    fi
done

if ! systemctl is-active --quiet systemd-resolved.service; then
    echo "ERROR: systemd-resolved.service must be active for this test." >&2
    exit 1
fi

cleanup() {
    if [[ "${KEEP_PROFILE}" -eq 0 ]]; then
        rm -f "${PROFILE_PATH}"
    fi
}
trap cleanup EXIT

echo "==> [1/5] Recording baseline systemd-resolved state..."
PREV_STATUS="$(secureprofilectl status)"
PREV_MANAGED_EXISTS=0
if [[ -f "${MANAGED_DROPIN}" ]]; then
    PREV_MANAGED_EXISTS=1
    PREV_MANAGED_HASH="$(sha256sum "${MANAGED_DROPIN}" | awk '{print $1}')"
fi

echo "==> [2/5] Writing temporary profile ${PROFILE_PATH} (dns_stub_listener=\"no\" + verify_dns_host)..."
mkdir -p "$(dirname "${PROFILE_PATH}")"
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

secureprofilectl lint "${PROFILE_NAME}"
echo "==> [3/5] Previewing diff..."
secureprofilectl diff "${PROFILE_NAME}" || true

echo "==> [4/5] Applying ${PROFILE_NAME} (expecting automatic rollback due to verify_dns_host failure)..."
set +e
APPLY_OUT="$(secureprofilectl apply "${PROFILE_NAME}" --timeout 20 2>&1)"
APPLY_RC=$?
set -e
printf '%s\n' "${APPLY_OUT}"

if [[ "${APPLY_RC}" -eq 0 ]]; then
    echo "ERROR: apply unexpectedly succeeded! Rolling back manually..." >&2
    secureprofilectl rollback || true
    exit 1
fi

echo "==> [5/5] Verifying clean rollback and systemd-resolved health..."
if [[ -f "${PENDING_DROPIN}" ]]; then
    echo "ERROR: Pending drop-in ${PENDING_DROPIN} was NOT removed by rollback!" >&2
    exit 1
fi

if [[ "${PREV_MANAGED_EXISTS}" -eq 1 ]]; then
    NOW_MANAGED_HASH="$(sha256sum "${MANAGED_DROPIN}" | awk '{print $1}')"
    if [[ "${PREV_MANAGED_HASH}" != "${NOW_MANAGED_HASH}" ]]; then
        echo "ERROR: Persistent ${MANAGED_DROPIN} changed during failed apply!" >&2
        exit 1
    fi
elif [[ -f "${MANAGED_DROPIN}" ]]; then
    echo "ERROR: Persistent ${MANAGED_DROPIN} was created despite failed health check!" >&2
    exit 1
fi

POST_STATUS="$(secureprofilectl status)"
if ! printf '%s\n' "${POST_STATUS}" | grep -Eq '"pending_transaction"[[:space:]]*:[[:space:]]*null'; then
    echo "ERROR: pending_transaction is still set after rollback!" >&2
    printf '%s\n' "${POST_STATUS}" >&2
    exit 1
fi

if ! systemctl is-active --quiet systemd-resolved.service; then
    echo "ERROR: systemd-resolved.service is not active after rollback!" >&2
    exit 1
fi

echo "==> SUCCESS: [network.resolved] dns_stub_listener=\"no\" + verify_dns_host triggered a clean rollback."
