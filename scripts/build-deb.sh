#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
SPEC_SRC="${REPO_DIR}/packaging/secure-profiled.spec"
OUTPUT_DIR="${REPO_DIR}/build/deb"
OSCAP="true"
MAINTAINER="namar66 <132931319+namar66@users.noreply.github.com>"

usage() {
    cat << 'EOF'
Usage: ./scripts/build-deb.sh [OPTIONS]

Options:
  --output-dir <dir>  Directory for .deb packages (default: <repo>/build/deb)
  --no-oscap          Build the daemon without OpenSCAP support
  -h, --help          Show this help message

The script builds secure-profiled, secure-profiled-notifier,
secure-profiled-cockpit, and secure-profiled-kde without changing the host.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output-dir)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --output-dir requires a non-empty directory argument" >&2
                exit 1
            fi
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --no-oscap)
            OSCAP="false"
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

for cmd in meson ninja cargo rustc dpkg-deb dpkg awk sed install cp du find sort chmod; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "ERROR: Required tool '${cmd}' is not installed." >&2
        exit 1
    fi
done

if [[ ! -f "${SPEC_SRC}" ]]; then
    echo "ERROR: Spec file not found at ${SPEC_SRC}" >&2
    exit 1
fi

PKG_NAME="$(awk '/^Name:/ {print $2; exit}' "${SPEC_SRC}")"
PKG_VER="$(awk '/^Version:/ {print $2; exit}' "${SPEC_SRC}")"
PKG_RELEASE="$(awk '/^Release:/ {print $2; exit}' "${SPEC_SRC}" | sed 's/%{?dist}//')"
DEB_VERSION="${PKG_VER}-${PKG_RELEASE}"
ARCH="$(dpkg --print-architecture)"

if [[ -z "${PKG_NAME}" || -z "${PKG_VER}" || -z "${PKG_RELEASE}" ]]; then
    echo "ERROR: Failed to parse package metadata from ${SPEC_SRC}" >&2
    exit 1
fi

if [[ ! "${DEB_VERSION}" =~ ^[0-9][A-Za-z0-9.+:~-]*$ ]]; then
    echo "ERROR: Invalid Debian package version '${DEB_VERSION}'" >&2
    exit 1
fi

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd -- "${OUTPUT_DIR}" && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${PKG_NAME}-deb.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT
MESON_BUILD="${WORK_DIR}/meson"
FULL_ROOT="${WORK_DIR}/root"
mkdir -p "${FULL_ROOT}"

echo "==> [1/5] Configuring Meson build (oscap=${OSCAP})..."
meson setup "${MESON_BUILD}" "${REPO_DIR}" --prefix=/usr -Doscap="${OSCAP}"

echo "==> [2/5] Compiling release binaries..."
meson compile -C "${MESON_BUILD}"

echo "==> [3/5] Staging Meson installation..."
DESTDIR="${FULL_ROOT}" meson install -C "${MESON_BUILD}"
install -d -m 0755 "${FULL_ROOT}/etc/secure-profiled/profiles/overrides.d"
install -d -m 0755 "${FULL_ROOT}/etc/secure-profiled/trusted-keys.d"
install -d -m 0755 "${FULL_ROOT}/etc/secure-profiled/signatures"
install -d -m 0755 "${FULL_ROOT}/usr/share/secure-profiled/trusted-keys.d"
install -d -m 0700 "${FULL_ROOT}/var/lib/secure-profiled"

stage_path() {
    local package_root="$1"
    local relative="$2"
    if [[ ! -e "${FULL_ROOT}/${relative}" ]]; then
        echo "ERROR: Expected install path is missing: ${relative}" >&2
        exit 1
    fi
    (
        cd "${FULL_ROOT}"
        cp -a --parents "${relative}" "${package_root}/"
    )
}

stage_docs() {
    local package_root="$1"
    local package="$2"
    local doc_dir="${package_root}/usr/share/doc/${package}"
    install -d -m 0755 "${doc_dir}"
    install -m 0644 "${REPO_DIR}/README.md" "${REPO_DIR}/CHANGES.md" "${doc_dir}/"
    install -m 0644 "${REPO_DIR}/LICENSE" "${doc_dir}/copyright"
}

write_control() {
    local package_root="$1"
    local package="$2"
    local arch="$3"
    local depends="$4"
    local recommends="$5"
    local description="$6"
    local installed_size
    installed_size="$(du -sk --exclude=DEBIAN "${package_root}" | awk '{print $1}')"

    {
        printf 'Package: %s\n' "${package}"
        printf 'Version: %s\n' "${DEB_VERSION}"
        printf 'Section: admin\n'
        printf 'Priority: optional\n'
        printf 'Architecture: %s\n' "${arch}"
        printf 'Maintainer: %s\n' "${MAINTAINER}"
        printf 'Installed-Size: %s\n' "${installed_size}"
        printf 'Depends: %s\n' "${depends}"
        if [[ -n "${recommends}" ]]; then
            printf 'Recommends: %s\n' "${recommends}"
        fi
        printf 'Homepage: https://github.com/namar66/secure-profiled\n'
        printf 'Description: %s\n' "${description}"
        printf ' Transactional security profile orchestration with runtime apply, confirm, and rollback.\n'
    } > "${package_root}/DEBIAN/control"
    chmod 0644 "${package_root}/DEBIAN/control"
}

build_package() {
    local package="$1"
    local arch="$2"
    local depends="$3"
    local recommends="$4"
    local description="$5"
    shift 5
    local package_root="${WORK_DIR}/${package}"
    local relative
    mkdir -p "${package_root}/DEBIAN"

    for relative in "$@"; do
        stage_path "${package_root}" "${relative}"
    done
    stage_docs "${package_root}" "${package}"
    write_control "${package_root}" "${package}" "${arch}" "${depends}" "${recommends}" "${description}"

    if [[ "${package}" == "${PKG_NAME}" ]]; then
        local script
        for script in postinst prerm postrm; do
            install -m 0755 "${REPO_DIR}/packaging/debian/${PKG_NAME}.${script}" "${package_root}/DEBIAN/${script}"
        done
    fi

    local deb_path="${OUTPUT_DIR}/${package}_${DEB_VERSION}_${arch}.deb"
    dpkg-deb --build --root-owner-group "${package_root}" "${deb_path}" >/dev/null
    printf '  DEB: %s\n' "${deb_path}"
}

echo "==> [4/5] Building Debian packages ${DEB_VERSION}..."
build_package \
    "${PKG_NAME}" "${ARCH}" \
    "systemd, dbus, polkitd | policykit-1, policycoreutils, libc6, libgcc-s1" \
    "firewalld" \
    "Transactional security profile orchestrator for systemd-based Linux systems" \
    usr/bin/secureprofilectl \
    usr/libexec/secure-profiled \
    usr/lib/secure-profiled \
    usr/lib/systemd/system/secure-profiled.service \
    usr/lib/systemd/system/secure-profile-audit.service \
    usr/lib/systemd/system/secure-profile-audit.timer \
    usr/lib/tmpfiles.d/secure-profiled.conf \
    usr/share/dbus-1/system.d/io.github.namar66.SecureProfile1.conf \
    usr/share/dbus-1/system-services/io.github.namar66.SecureProfile1.service \
    usr/share/polkit-1/actions/io.github.namar66.SecureProfile1.policy \
    usr/share/polkit-1/rules.d/50-secure-profiled.rules \
    usr/share/bash-completion/completions/secureprofilectl.bash \
    usr/share/zsh/site-functions/_secureprofilectl \
    usr/share/fish/vendor_completions.d/secureprofilectl.fish \
    usr/share/man/man1/secureprofilectl.1 \
    usr/share/man/man8/secure-profiled.8 \
    usr/share/secure-profiled/trusted-keys.d \
    etc/secure-profiled \
    var/lib/secure-profiled

build_package \
    "${PKG_NAME}-notifier" "${ARCH}" \
    "${PKG_NAME} (= ${DEB_VERSION}), systemd, libc6, libgcc-s1" \
    "libnotify-bin, xdg-utils" \
    "Desktop session notification and system tray agent for secure-profiled" \
    usr/bin/secure-profile-notifier \
    usr/lib/systemd/user/secure-profile-notifier.service \
    usr/share/applications/io.github.namar66.SecureProfile1.desktop

build_package \
    "${PKG_NAME}-cockpit" all \
    "${PKG_NAME} (= ${DEB_VERSION}), cockpit-bridge" \
    "" \
    "Cockpit web console module for secure-profiled" \
    usr/share/cockpit/secure-profiled

build_package \
    "${PKG_NAME}-kde" all \
    "${PKG_NAME} (= ${DEB_VERSION}), ${PKG_NAME}-notifier (= ${DEB_VERSION}), python3" \
    "python3-pyqt6, kdialog" \
    "KDE Plasma desktop and System Settings integration for secure-profiled" \
    usr/bin/secure-profiled-kde \
    usr/share/secure-profiled/kde \
    usr/share/applications/io.github.namar66.SecureProfile1.kde.desktop

echo "==> [5/5] Debian package build finished:"
find "${OUTPUT_DIR}" -maxdepth 1 -type f -name '*.deb' -print | sort
