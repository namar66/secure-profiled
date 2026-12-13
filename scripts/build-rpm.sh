#!/usr/bin/env bash
set -euo pipefail

# Build RPM / SRPM packages for secure-profiled.
# Automatically prepares ~/rpmbuild/{SOURCES,SPECS} (or --topdir):
#   1. Creates clean source archive:  secure-profiled-v<version>.tar.xz
#   2. Generates Cargo.lock + vendor/ and packs: secure-profiled-<version>-vendor.tar.xz
#   3. Copies packaging/secure-profiled.spec to SPECS/
#   4. Runs `rpmbuild -bb|-bs|-ba SPECS/secure-profiled.spec`

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
SPEC_SRC="${REPO_DIR}/packaging/secure-profiled.spec"

BUILD_MODE=""
TOPDIR="${HOME}/rpmbuild"
REUSE_VENDOR=0

usage() {
    cat << 'EOF'
Usage: ./scripts/build-rpm.sh <-bb|-bs|-ba> [OPTIONS]

Build modes (same flags as rpmbuild):
  -bb                 Build binary RPM packages only
  -bs                 Build source RPM (.src.rpm) only
  -ba                 Build both binary RPMs and source RPM

Options:
  --topdir <dir>      RPM build root directory (default: ~/rpmbuild)
  --reuse-vendor      Reuse existing <topdir>/SOURCES/secure-profiled-<ver>-vendor.tar.xz
                      if present instead of re-running cargo vendor
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -bb|-bs|-ba)
            if [[ -n "${BUILD_MODE}" && "${BUILD_MODE}" != "$1" ]]; then
                echo "ERROR: Conflicting build modes '${BUILD_MODE}' and '$1'" >&2
                exit 1
            fi
            BUILD_MODE="$1"
            shift
            ;;
        --topdir)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --topdir requires a directory argument" >&2
                exit 1
            fi
            TOPDIR="$2"
            shift 2
            ;;
        --reuse-vendor)
            REUSE_VENDOR=1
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

if [[ -z "${BUILD_MODE}" ]]; then
    echo "ERROR: Missing build mode flag (-bb, -bs, or -ba)." >&2
    usage >&2
    exit 1
fi

for cmd in rpmbuild tar xz cargo; do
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

if [[ -z "${PKG_NAME}" || -z "${PKG_VER}" ]]; then
    echo "ERROR: Failed to parse Name/Version from ${SPEC_SRC}" >&2
    exit 1
fi

SOURCES_DIR="${TOPDIR}/SOURCES"
SPECS_DIR="${TOPDIR}/SPECS"
mkdir -p "${SOURCES_DIR}" "${SPECS_DIR}"

SRC_ARCHIVE="${SOURCES_DIR}/${PKG_NAME}-v${PKG_VER}.tar.xz"
VENDOR_ARCHIVE="${SOURCES_DIR}/${PKG_NAME}-${PKG_VER}-vendor.tar.xz"
SPEC_DST="${SPECS_DIR}/${PKG_NAME}.spec"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${PKG_NAME}-rpm-stage.XXXXXX")"
cleanup() {
    rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

echo "==> [1/4] Creating clean source archive ${SRC_ARCHIVE}..."
mkdir -p "${STAGE_DIR}/${PKG_NAME}"
tar -C "${REPO_DIR}"     --exclude='.git'     --exclude='./target'     --exclude='./build'     --exclude='./redhat-linux-build'     --exclude='./vendor'     --exclude='./.cargo'     --exclude='./Cargo.lock'     --exclude='*.swp'     --exclude='*.rs.bk'     -cf - . | tar -C "${STAGE_DIR}/${PKG_NAME}" -xf -

tar -C "${STAGE_DIR}" -cJf "${SRC_ARCHIVE}" "${PKG_NAME}"

if [[ "${REUSE_VENDOR}" -eq 1 && -f "${VENDOR_ARCHIVE}" ]]; then
    echo "==> [2/4] Reusing existing vendor archive ${VENDOR_ARCHIVE}..."
else
    echo "==> [2/4] Generating Cargo.lock and vendoring crates into ${VENDOR_ARCHIVE}..."
    (
        cd "${STAGE_DIR}/${PKG_NAME}"
        if [[ -f "${REPO_DIR}/Cargo.lock" ]]; then
            cp "${REPO_DIR}/Cargo.lock" ./Cargo.lock
        else
            cargo generate-lockfile
        fi
        cargo vendor vendor >/dev/null
        tar -cJf "${VENDOR_ARCHIVE}" vendor Cargo.lock
    )
fi

echo "==> [3/4] Installing spec file to ${SPEC_DST}..."
cp "${SPEC_SRC}" "${SPEC_DST}"

echo "==> [4/4] Running rpmbuild ${BUILD_MODE} --define "_topdir ${TOPDIR}" ${SPEC_DST}..."
rpmbuild "${BUILD_MODE}" --define "_topdir ${TOPDIR}" "${SPEC_DST}"

echo ""
echo "==> Build finished (${BUILD_MODE}):"
if [[ "${BUILD_MODE}" == "-bs" || "${BUILD_MODE}" == "-ba" ]]; then
    find "${TOPDIR}/SRPMS" -maxdepth 1 -name "${PKG_NAME}-${PKG_VER}-*.src.rpm" -printf "  SRPM: %p
" 2>/dev/null || true
fi
if [[ "${BUILD_MODE}" == "-bb" || "${BUILD_MODE}" == "-ba" ]]; then
    find "${TOPDIR}/RPMS" -name "${PKG_NAME}*-${PKG_VER}-*.rpm" -printf "  RPM : %p
" 2>/dev/null || true
fi
