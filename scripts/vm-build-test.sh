#!/usr/bin/env bash
set -euo pipefail
umask 0022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
INSTALL_DEPS=0
BUILD_PACKAGE=0
INSTALL_PACKAGE=0
DISPOSABLE_VM_CONFIRMED=0
LOG_FILE=""
WORK_PARENT="${TMPDIR:-/tmp}"
MIN_FREE_GB="${VM_MIN_FREE_GB:-10}"

usage() {
    cat << 'EOF'
Usage: ./scripts/vm-build-test.sh [OPTIONS]

Run on a disposable Debian 14, AlmaLinux/RHEL 10 or Fedora 45 VM. The default
mode checks the OS and Rust toolchain, then performs clean Cargo and Meson builds
and test runs without installing packages or applying security profiles.

Options:
  --install-deps         Install distribution build dependencies (requires --yes-disposable-vm)
  --package              Also build .deb packages on Debian or RPM packages on AlmaLinux/RHEL/Fedora
  --install-package      Build and install packages, then run read-only smoke checks
                         (requires --yes-disposable-vm; implies --package)
  --yes-disposable-vm    Confirm that system changes are allowed on a disposable VM
  --work-dir <dir>       Existing parent for build targets and package staging
  --min-free-gb <n>      Required free space in GiB before building (default: 10; 0 disables)
  --log <path>           Log path (default: <repo>/build/vm-test-<os>-<timestamp>.log)
  -h, --help             Show this help message

Environment:
  OS_RELEASE_FILE        Alternative os-release path for hermetic testing
  VM_MIN_FREE_GB         Default value for --min-free-gb
  CARGO_INCREMENTAL      Cargo incremental setting (default: 0 for clean VM builds)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-deps)
            INSTALL_DEPS=1
            shift
            ;;
        --package)
            BUILD_PACKAGE=1
            shift
            ;;
        --install-package)
            BUILD_PACKAGE=1
            INSTALL_PACKAGE=1
            shift
            ;;
        --yes-disposable-vm)
            DISPOSABLE_VM_CONFIRMED=1
            shift
            ;;
        --work-dir)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --work-dir requires a non-empty directory argument" >&2
                exit 1
            fi
            WORK_PARENT="$2"
            shift 2
            ;;
        --min-free-gb)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --min-free-gb requires a non-negative integer" >&2
                exit 1
            fi
            MIN_FREE_GB="$2"
            shift 2
            ;;
        --log)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --log requires a non-empty path" >&2
                exit 1
            fi
            LOG_FILE="$2"
            shift 2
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

if [[ ! "${MIN_FREE_GB}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: --min-free-gb requires a non-negative integer; found '${MIN_FREE_GB}'" >&2
    exit 1
fi

if [[ ! -r "${OS_RELEASE_FILE}" ]]; then
    echo "ERROR: Cannot read OS release file '${OS_RELEASE_FILE}'" >&2
    exit 1
fi

OS_ID="$(sed -n 's/^ID=//p' "${OS_RELEASE_FILE}" | head -n 1 | tr -d '"')"
OS_VERSION_ID="$(sed -n 's/^VERSION_ID=//p' "${OS_RELEASE_FILE}" | head -n 1 | tr -d '"')"
OS_VERSION_CODENAME="$(sed -n 's/^VERSION_CODENAME=//p' "${OS_RELEASE_FILE}" | head -n 1 | tr -d '"')"
OS_RELEASE_LABEL="${OS_VERSION_ID:-${OS_VERSION_CODENAME}}"

case "${OS_ID}" in
    debian)
        if [[ -n "${OS_VERSION_ID}" && "${OS_VERSION_ID}" != "14" ]]; then
            echo "ERROR: This script requires Debian 14; found VERSION_ID='${OS_VERSION_ID}'" >&2
            exit 1
        fi
        if [[ -n "${OS_VERSION_CODENAME}" && "${OS_VERSION_CODENAME}" != "forky" ]]; then
            echo "ERROR: This script requires Debian 14 (forky); found VERSION_CODENAME='${OS_VERSION_CODENAME}'" >&2
            exit 1
        fi
        if [[ -z "${OS_VERSION_ID}" && -z "${OS_VERSION_CODENAME}" ]]; then
            echo "ERROR: Cannot identify Debian 14; set VERSION_ID=14 or VERSION_CODENAME=forky in os-release." >&2
            exit 1
        fi
        ;;
    almalinux|rhel)
        if [[ "${OS_VERSION_ID}" != 10* ]]; then
            echo "ERROR: This script requires AlmaLinux/RHEL 10; found VERSION_ID='${OS_VERSION_ID}'" >&2
            exit 1
        fi
        ;;
    fedora)
        if [[ "${OS_VERSION_ID}" != "45" ]]; then
            echo "ERROR: This script requires Fedora 45; found VERSION_ID='${OS_VERSION_ID}'" >&2
            exit 1
        fi
        ;;
    *)
        echo "ERROR: Unsupported OS ID '${OS_ID}'. Use a disposable Debian 14, AlmaLinux/RHEL 10 or Fedora 45 VM." >&2
        exit 1
        ;;
esac

if [[ $((INSTALL_DEPS + INSTALL_PACKAGE)) -gt 0 && "${DISPOSABLE_VM_CONFIRMED}" -ne 1 ]]; then
    echo "ERROR: System-changing options require explicit --yes-disposable-vm confirmation." >&2
    exit 1
fi

SUDO=()
if [[ "${EUID}" -ne 0 ]]; then
    SUDO=(sudo)
fi

if [[ $((INSTALL_DEPS + INSTALL_PACKAGE)) -gt 0 && "${EUID}" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    echo "ERROR: Root privileges are required and sudo is unavailable." >&2
    exit 1
fi

if [[ -z "${LOG_FILE}" ]]; then
    LOG_FILE="${REPO_DIR}/build/vm-test-${OS_ID}-$(date +%Y%m%d-%H%M%S).log"
fi
mkdir -p "$(dirname -- "${LOG_FILE}")"
exec > >(tee -a "${LOG_FILE}") 2>&1

run() {
    printf '+++ '
    printf '%q ' "$@"
    printf '\n'
    "$@"
}

if [[ ! -d "${WORK_PARENT}" || ! -w "${WORK_PARENT}" ]]; then
    echo "ERROR: --work-dir must name an existing writable directory; found '${WORK_PARENT}'" >&2
    exit 1
fi
WORK_PARENT="$(cd -- "${WORK_PARENT}" && pwd)"

if ! command -v df >/dev/null 2>&1; then
    echo "ERROR: Required tool 'df' is not installed." >&2
    exit 1
fi

FREE_KIB="$(df -Pk "${WORK_PARENT}" | awk 'END {print $4}')"
if [[ ! "${FREE_KIB}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Cannot determine free space for '${WORK_PARENT}'" >&2
    exit 1
fi
FREE_KIB_NUM=$((10#${FREE_KIB}))
MIN_FREE_KIB=$((10#${MIN_FREE_GB} * 1048576))
FREE_GIB=$((FREE_KIB_NUM / 1048576))
FREE_INODES="$(df -Pi "${WORK_PARENT}" | awk 'END {print $4}')"
printf 'Work parent: %s (free: %s GiB, %s inodes)\n' "${WORK_PARENT}" "${FREE_GIB}" "${FREE_INODES}"

if (( MIN_FREE_KIB > 0 && FREE_KIB_NUM < MIN_FREE_KIB )); then
    echo "ERROR: Insufficient free space on '${WORK_PARENT}': ${FREE_GIB} GiB available, ${MIN_FREE_GB} GiB required. Use --work-dir <dir> on a larger filesystem or --min-free-gb <n>." >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${WORK_PARENT}/secure-profiled-vm-test.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT
export CARGO_TARGET_DIR="${WORK_DIR}/cargo-target"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
printf 'Work directory: %s\n' "${WORK_DIR}"

printf 'OS: %s %s\n' "${OS_ID}" "${OS_RELEASE_LABEL}"
printf 'Kernel: %s\n' "$(uname -a)"

if [[ "${INSTALL_DEPS}" -eq 1 ]]; then
    case "${OS_ID}" in
        debian)
            run "${SUDO[@]}" apt-get update
            run "${SUDO[@]}" apt-get install -y cargo rustc meson ninja-build build-essential pkg-config dpkg-dev dbus
            ;;
        almalinux|rhel|fedora)
            run "${SUDO[@]}" dnf install -y cargo rust meson ninja-build gcc pkgconf-pkg-config rpm-build dbus-daemon systemd-rpm-macros
            ;;
    esac
fi

for cmd in cargo rustc meson ninja awk sed sort tee date find dbus-daemon; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "ERROR: Required tool '${cmd}' is not installed. Use --install-deps on a disposable VM." >&2
        exit 1
    fi
done

run rustc --version
run cargo --version
run meson --version

RUST_VERSION="$(rustc --version | awk '{print $2}')"
if [[ "$(printf '1.89\n%s\n' "${RUST_VERSION}" | sort -V | head -n 1)" != "1.89" ]]; then
    echo "ERROR: Rust 1.89 or newer is required; found ${RUST_VERSION}" >&2
    exit 1
fi

echo "==> Clean Cargo build and tests..."
run cargo build --locked --all-targets
run cargo test --locked
run cargo test --locked --no-default-features

echo "==> Clean Meson build and tests..."
run meson setup "${WORK_DIR}/meson" "${REPO_DIR}" --prefix=/usr
run meson compile -C "${WORK_DIR}/meson"
run meson test -C "${WORK_DIR}/meson" --print-errorlogs

PACKAGE_ROOT=""
if [[ "${BUILD_PACKAGE}" -eq 1 ]]; then
    PACKAGE_ROOT="${REPO_DIR}/build/vm-packages-${OS_ID}-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "${PACKAGE_ROOT}"
    case "${OS_ID}" in
        debian)
            run env TMPDIR="${WORK_DIR}" "${SCRIPT_DIR}/build-deb.sh" --output-dir "${PACKAGE_ROOT}"
            ;;
        almalinux|rhel|fedora)
            run env TMPDIR="${WORK_DIR}" "${SCRIPT_DIR}/build-rpm.sh" -bb --topdir "${PACKAGE_ROOT}/rpmbuild"
            PACKAGE_ROOT="${PACKAGE_ROOT}/rpmbuild/RPMS"
            ;;
    esac
fi

if [[ "${INSTALL_PACKAGE}" -eq 1 ]]; then
    mapfile -t packages < <(find "${PACKAGE_ROOT}" -type f \( -name '*.deb' -o -name '*.rpm' \) -print | sort)
    if [[ "${#packages[@]}" -eq 0 ]]; then
        echo "ERROR: No packages were produced in ${PACKAGE_ROOT}" >&2
        exit 1
    fi

    case "${OS_ID}" in
        debian)
            run "${SUDO[@]}" apt-get install -y "${packages[@]}"
            ;;
        almalinux|rhel|fedora)
            run "${SUDO[@]}" dnf install -y "${packages[@]}"
            ;;
    esac

    run secureprofilectl --version
    run secureprofilectl --offline list
    run secureprofilectl status
    run systemctl is-active secure-profiled.service
    AUTOSTART_RC=0
    run systemctl is-enabled secure-profiled.service secure-profile-audit.timer || AUTOSTART_RC=$?
    if [[ "${AUTOSTART_RC}" -ne 0 ]]; then
        printf 'Note: systemctl is-enabled returned %d; boot autostart is not required for this build test (the daemon is active).\n' "${AUTOSTART_RC}"
    fi
fi

printf 'VM build/test finished successfully. Log: %s\n' "${LOG_FILE}"
if [[ -n "${PACKAGE_ROOT}" ]]; then
    printf 'Packages: %s\n' "${PACKAGE_ROOT}"
fi
