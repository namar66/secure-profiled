#!/usr/bin/env bash
set -euo pipefail

# Build RPM / SRPM packages for secure-profiled.
# Automatically prepares ~/rpmbuild/{SOURCES,SPECS} (or --topdir):
#   1. Creates clean source archive:  secure-profiled-v<version>.tar.xz
#   2. Generates Cargo.lock + vendor/ + vendor.sha256 and packs: secure-profiled-<version>-vendor.tar.xz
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
                      if its dependency specification hash matches Cargo.toml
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
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --topdir requires a non-empty directory argument" >&2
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

for cmd in rpmbuild tar xz cargo sha256sum awk; do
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
VENDOR_SIDECAR="${VENDOR_ARCHIVE}.sha256"
SPEC_DST="${SPECS_DIR}/${PKG_NAME}.spec"

# Hash only dependency declarations from Cargo.toml so routine RC version bumps
# (`version = "1.1.0-rc.XX"`) or local Cargo.lock creation do not invalidate
# an existing vendor tarball when `--reuse-vendor` is passed.
compute_deps_hash() {
    awk '
        /^\[/ {
            in_deps = ($0 ~ /^\[(dependencies|dev-dependencies|build-dependencies|patch|replace)/)
        }
        in_deps { print }
    ' "${REPO_DIR}/Cargo.toml" | sha256sum | awk '{print $1}'
}

EXPECTED_VENDOR_HASH="$(compute_deps_hash)"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${PKG_NAME}-rpm-stage.XXXXXX")"
cleanup() {
    rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

echo "==> [1/4] Creating clean source archive ${SRC_ARCHIVE}..."
mkdir -p "${STAGE_DIR}/${PKG_NAME}"
tar -C "${REPO_DIR}" \
    --exclude='.git' \
    --exclude='./target' \
    --exclude='./build' \
    --exclude='./redhat-linux-build' \
    --exclude='./vendor' \
    --exclude='./.cargo' \
    --exclude='./Cargo.lock' \
    --exclude='*.swp' \
    --exclude='*.rs.bk' \
    -cf - . | tar -C "${STAGE_DIR}/${PKG_NAME}" -xf -

tar -C "${STAGE_DIR}" -cJf "${SRC_ARCHIVE}" "${PKG_NAME}"

NEED_VENDOR=1
if [[ "${REUSE_VENDOR}" -eq 1 && -f "${VENDOR_ARCHIVE}" ]]; then
    ARCHIVED_HASH=""
    if [[ -f "${VENDOR_SIDECAR}" ]]; then
        ARCHIVED_HASH="$(tr -d '[:space:]' < "${VENDOR_SIDECAR}" 2>/dev/null || true)"
    fi
    if [[ -z "${ARCHIVED_HASH}" ]]; then
        ARCHIVED_HASH="$(tar -xOJf "${VENDOR_ARCHIVE}" vendor.sha256 2>/dev/null | tr -d '[:space:]' || true)"
    fi
    if [[ -n "${ARCHIVED_HASH}" && "${ARCHIVED_HASH}" == "${EXPECTED_VENDOR_HASH}" ]]; then
        printf '%s\n' "${EXPECTED_VENDOR_HASH}" > "${VENDOR_SIDECAR}"
        echo "==> [2/4] Reusing verified vendor archive ${VENDOR_ARCHIVE} (deps hash: ${ARCHIVED_HASH:0:12})..."
        NEED_VENDOR=0
    else
        echo "==> [2/4] Existing vendor archive deps hash mismatch; regenerating..."
    fi
fi

if [[ "${NEED_VENDOR}" -eq 1 ]]; then
    echo "==> [2/4] Generating Cargo.lock and vendoring crates into ${VENDOR_ARCHIVE}..."
    (
        cd "${STAGE_DIR}/${PKG_NAME}"
        if [[ -f "${REPO_DIR}/Cargo.lock" ]]; then
            cp "${REPO_DIR}/Cargo.lock" ./Cargo.lock
        else
            cargo generate-lockfile
        fi
        cargo vendor vendor >/dev/null
        printf '%s\n' "${EXPECTED_VENDOR_HASH}" > vendor.sha256
        tar -cJf "${VENDOR_ARCHIVE}" vendor.sha256 Cargo.lock vendor
        printf '%s\n' "${EXPECTED_VENDOR_HASH}" > "${VENDOR_SIDECAR}"
    )
fi

echo "==> [3/4] Installing spec file to ${SPEC_DST}..."
cp "${SPEC_SRC}" "${SPEC_DST}"

echo "==> [4/4] Running rpmbuild ${BUILD_MODE} --define \"_topdir ${TOPDIR}\" ${SPEC_DST}..."
rpmbuild "${BUILD_MODE}" --define "_topdir ${TOPDIR}" "${SPEC_DST}"

echo ""
echo "==> Build finished (${BUILD_MODE}):"
if [[ "${BUILD_MODE}" == "-bs" || "${BUILD_MODE}" == "-ba" ]]; then
    find "${TOPDIR}/SRPMS" -maxdepth 1 -name "${PKG_NAME}-${PKG_VER}-*.src.rpm" -printf "  SRPM: %p\n" 2>/dev/null || true
fi
if [[ "${BUILD_MODE}" == "-bb" || "${BUILD_MODE}" == "-ba" ]]; then
    find "${TOPDIR}/RPMS" -name "${PKG_NAME}*-${PKG_VER}-*.rpm" -printf "  RPM : %p\n" 2>/dev/null || true
fi
