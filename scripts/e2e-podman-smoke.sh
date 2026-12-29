#!/usr/bin/env bash
set -euo pipefail

# End-to-end smoke test for secure-profiled inside a rootless Podman container running systemd.
# Base OCI images (e.g. fedora:45) omit systemd (/sbin/init), so this script builds a cached
# test image (`localhost/secure-profiled-e2e-<sanitized-base>:latest`) with systemd + Rust/Meson
# toolchain first, then boots `/usr/sbin/init` and verifies:
#   1. System D-Bus daemon startup (`io.github.namar66.SecureProfile1`), `doctor`, `diff`, `posture`
#   2. Dead-man switch rollback via transient systemd timer (`secure-profile-rollback-<tx>.timer`)
#      when `confirm` is intentionally omitted
#   3. Full two-phase `apply` -> `confirm` -> `audit` -> `posture` lifecycle and `/etc` persistence
#   4. Polkit fail-closed denial for an unprivileged user without admin authentication

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BASE_IMAGE="${E2E_IMAGE:-registry.fedoraproject.org/fedora:45}"
SANITIZED_BASE="$(printf '%s' "${BASE_IMAGE}" | tr '/:@' '---')"
E2E_TAG="localhost/secure-profiled-e2e-${SANITIZED_BASE}:latest"
CONTAINER_NAME="secure-profiled-e2e-$$"
PRESERVE_CONTAINER=0

cleanup() {
    local rc=$?
    trap - EXIT
    if [[ "${PRESERVE_CONTAINER}" -eq 1 ]]; then
        printf 'Container %s retained for diagnostics. Remove it with: podman rm -f %s\n' \
            "${CONTAINER_NAME}" "${CONTAINER_NAME}" >&2
        exit "$rc"
    fi
    podman rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    exit "$rc"
}
trap cleanup EXIT

diagnostic_exec() {
    local label="$1"
    shift
    printf '\n--- %s ---\n' "$label"
    podman exec "${CONTAINER_NAME}" "$@" 2>&1 || true
}

collect_phase6_diagnostics() {
    printf '\n==> Collecting phase 6 diagnostics from %s\n' "${CONTAINER_NAME}"
    diagnostic_exec 'secure-profiled service status' systemctl status secure-profiled.service --no-pager
    diagnostic_exec 'secure-profiled journal' journalctl -u secure-profiled.service -n 200 --no-pager
    diagnostic_exec 'D-Bus names' busctl list
    diagnostic_exec 'D-Bus service status' systemctl status dbus.service dbus-broker.service --no-pager
    diagnostic_exec 'D-Bus journal' journalctl -u dbus.service -u dbus-broker.service -n 200 --no-pager
    diagnostic_exec 'Polkit service status' systemctl status polkit.service --no-pager
    diagnostic_exec 'Polkit journal' journalctl -u polkit.service -n 200 --no-pager
    diagnostic_exec 'D-Bus policy (/etc)' cat /etc/dbus-1/system.d/io.github.namar66.SecureProfile1.conf
    diagnostic_exec 'D-Bus policy (/usr)' cat /usr/share/dbus-1/system.d/io.github.namar66.SecureProfile1.conf
    diagnostic_exec 'Polkit action policy' cat /usr/share/polkit-1/actions/io.github.namar66.SecureProfile1.policy
    diagnostic_exec 'Polkit rules (/etc)' cat /etc/polkit-1/rules.d/50-secure-profiled.rules
    diagnostic_exec 'Polkit rules (/usr)' cat /usr/share/polkit-1/rules.d/50-secure-profiled.rules
    diagnostic_exec 'Daemon status' secureprofilectl status
}

if ! command -v podman >/dev/null 2>&1; then
    echo "ERROR: podman is required for E2E systemd smoke tests." >&2
    exit 1
fi

echo "==> [1/6] Building systemd-enabled E2E image (${E2E_TAG} from ${BASE_IMAGE})..."
podman build -q -t "${E2E_TAG}" -f - "${REPO_DIR}" >/dev/null <<EOF
FROM ${BASE_IMAGE}
RUN dnf install -y -q \
        systemd dbus-daemon polkit \
        cargo rust meson ninja-build gcc pkgconf-pkg-config \
        systemd-udev iproute util-linux && \
    dnf clean all
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
EOF

echo "==> [2/6] Booting systemd container ${CONTAINER_NAME}..."
podman run -d --name "${CONTAINER_NAME}" \
    --systemd=always \
    --privileged \
    -v "${REPO_DIR}:/src:ro,Z" \
    "${E2E_TAG}" >/dev/null

READY=0
for _ in $(seq 1 30); do
    if podman exec "${CONTAINER_NAME}" busctl list >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done
if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: systemd D-Bus did not become ready after 30 attempts" >&2
    exit 1
fi

echo "==> [3/6] Compiling and installing secure-profiled via Meson inside container..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
cp -a /src /tmp/build-src
cd /tmp/build-src
meson setup /tmp/meson-build --prefix=/usr
meson compile -C /tmp/meson-build
meson install -C /tmp/meson-build
systemd-tmpfiles --create /usr/lib/tmpfiles.d/secure-profiled.conf
systemctl reload dbus
systemctl restart polkit
systemctl enable --now secure-profiled.service
EOF

echo "==> [4/6] Running preflight doctor, posture, and dead-man-switch timer rollback test..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
diag() {
    echo "--- E2E FAILURE DIAGNOSTICS ---"
    systemctl status 'secure-profile-rollback-*' secure-profiled.service --no-pager || true
    journalctl -u secure-profiled.service -n 30 --no-pager || true
    secureprofilectl status || true
}
trap diag ERR

secureprofilectl doctor
secureprofilectl posture

# Create a container-safe test profile (avoids read-only container /proc/sys knobs while
# exercising D-Bus apply, transient systemd rollback timer, /run pending drop-ins, and /etc confirm)
mkdir -p /etc/secure-profiled/profiles /etc/systemd/system
cat > /etc/systemd/system/e2e-dummy.service << 'UNIT'
[Unit]
Description=Dummy service for secure-profiled E2E test

[Service]
Type=oneshot
ExecStart=/bin/true
RemainAfterExit=yes
UNIT
systemctl daemon-reload

cat > /etc/secure-profiled/profiles/e2e-smoke.toml << 'PROF'
[meta]
name = "e2e-smoke"
description = "Container E2E verification profile"
rollback_timeout = 6

[network.resolved]
dnssec = "allow-downgrade"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "no"

[services.hardening]
targets = ["e2e-dummy.service"]

[services.hardening.directives]
ProtectSystem = "full"
PrivateTmp = true
NoNewPrivileges = true
PROF

secureprofilectl --offline lint e2e-smoke
secureprofilectl diff e2e-smoke

# Phase A: Apply with 6s timeout and do NOT confirm -> verify transient timer triggers rollback
secureprofilectl apply e2e-smoke --timeout 6
test -f /run/systemd/system/e2e-dummy.service.d/85-secure-profiled-pending.conf
test ! -f /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf

echo "    Waiting 9s for transient systemd dead-man-switch timer to fire..."
sleep 9

test ! -f /run/systemd/system/e2e-dummy.service.d/85-secure-profiled-pending.conf
test ! -f /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf
status_json="$(secureprofilectl status)"
printf '%s\n' "${status_json}" | grep -Eq '"pending_transaction"[[:space:]]*:[[:space:]]*null'
EOF

echo "==> [5/6] Testing two-phase apply -> confirm -> audit -> posture persistence..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
secureprofilectl apply e2e-smoke --timeout 30
secureprofilectl confirm

test ! -f /run/systemd/system/e2e-dummy.service.d/85-secure-profiled-pending.conf
test -f /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf
grep -q "NoNewPrivileges=yes" /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf

secureprofilectl audit
secureprofilectl posture
EOF

echo "==> [6/6] Verifying Polkit fail-closed authorization for unprivileged users..."
PHASE6_RC=0
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF' || PHASE6_RC=$?
useradd -m e2e-unpriv
CURSOR="$(journalctl -u secure-profiled.service -n 0 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')"
if [[ -z "${CURSOR}" ]]; then
    echo "ERROR: Cannot capture secure-profiled journal cursor before the Polkit test" >&2
    exit 1
fi
POLKIT_RC=0
POLKIT_OUT="$(su -s /bin/bash e2e-unpriv -c "busctl call io.github.namar66.SecureProfile1 /io/github/namar66/SecureProfile1 io.github.namar66.SecureProfile1.Manager ApplyProfile st e2e-smoke 15" 2>&1)" || POLKIT_RC=$?
printf '%s\n' "${POLKIT_OUT}"
if [[ "${POLKIT_RC}" -eq 0 ]]; then
    echo "ERROR: Unprivileged user was unexpectedly allowed to call ApplyProfile!" >&2
    exit 1
fi
if ! grep -Eiq 'Access denied|AccessDenied|Not authorized' <<< "${POLKIT_OUT}"; then
    echo "ERROR: ApplyProfile failed without an access-denied result" >&2
    exit 1
fi
DENIAL_FOUND=0
for _ in $(seq 1 5); do
    JOURNAL_RC=0
    JOURNAL_OUT="$(journalctl -u secure-profiled.service --after-cursor "${CURSOR}" --no-pager 2>&1)" || JOURNAL_RC=$?
    printf '%s\n' "${JOURNAL_OUT}"
    if [[ "${JOURNAL_RC}" -ne 0 ]]; then
        echo "ERROR: Cannot read secure-profiled journal after the ApplyProfile call" >&2
        exit 1
    fi
    if grep -Fq "Polkit denied action 'io.github.namar66.SecureProfile1.apply'" <<< "${JOURNAL_OUT}"; then
        DENIAL_FOUND=1
        break
    fi
    sleep 1
done
if [[ "${DENIAL_FOUND}" -ne 1 ]]; then
    echo "ERROR: ApplyProfile was denied, but the daemon did not log a new Polkit denial for the apply action" >&2
    exit 1
fi
echo "    Unprivileged D-Bus ApplyProfile was denied and the daemon logged the Polkit apply-action denial."
EOF

if [[ "${PHASE6_RC}" -ne 0 ]]; then
    PRESERVE_CONTAINER=1
    printf 'ERROR: Phase 6 failed with exit %d; retaining %s for diagnostics.\n' \
        "${PHASE6_RC}" "${CONTAINER_NAME}" >&2
    collect_phase6_diagnostics
    exit "${PHASE6_RC}"
fi

echo "==> SUCCESS: All secure-profiled E2E Podman/systemd checks passed!"
