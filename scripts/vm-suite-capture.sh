#!/usr/bin/env bash
set -euo pipefail

umask 0022

VM_NAME=""
STORAGE_ROOT=""
LIBVIRT_URI="qemu:///system"
DISK_OVERRIDE=""
NVRAM_OVERRIDE=""
KNOWN_HOSTS_SRC=""
BACKUP_DIR=""
FORCE=0

TMP_STAGE=""

usage() {
    cat << 'EOF'
Usage: ./scripts/vm-suite-capture.sh --vm <domain> --storage-root <abs-dir> [OPTIONS]

Safely captures a read-only Layer-0 OS golden image (qcow2 disk, optional UEFI
VARS.fd, libvirt domain XML, manifest.json, and SHA256SUMS) from a shut-off
libvirt VM without using fragile internal libvirt/qcow2 snapshots.

Required options:
  --vm <name>               Libvirt domain name (alphanumeric, '.', '_', '-')
  --storage-root <dir>      Absolute path to suite image root
                            (e.g. /var/lib/libvirt/images/sp-suite)

Optional options:
  --uri <uri>               Libvirt connection URI (default: qemu:///system)
  --disk <path>             Override source qcow2 disk path (auto-detected from XML)
  --nvram <path>            Override source UEFI VARS.fd path (auto-detected from XML)
  --known-hosts <path>      Copy pre-verified SSH known_hosts file into os-golden
  --backup-dir <dir>        Also write a compressed external backup (qemu-img convert -c)
  --force                   Replace an existing os-golden/<vm> directory
  -h, --help                Show this help message
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${TMP_STAGE}" && -d "${TMP_STAGE}" ]]; then
        chmod -R u+w -- "${TMP_STAGE}" 2>/dev/null || true
        rm -rf -- "${TMP_STAGE}"
    fi
}
trap cleanup EXIT

copy_disk_image() {
    local src="$1"
    local dst="$2"
    if cp --reflink=auto --sparse=always -- "${src}" "${dst}" 2>/dev/null; then
        return 0
    fi
    cp -- "${src}" "${dst}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --vm)
            [[ $# -ge 2 && -n "$2" ]] || fail "--vm requires a domain name"
            VM_NAME="$2"
            shift 2
            ;;
        --storage-root)
            [[ $# -ge 2 && -n "$2" ]] || fail "--storage-root requires an absolute path"
            STORAGE_ROOT="$2"
            shift 2
            ;;
        --uri)
            [[ $# -ge 2 && -n "$2" ]] || fail "--uri requires a libvirt URI"
            LIBVIRT_URI="$2"
            shift 2
            ;;
        --disk)
            [[ $# -ge 2 && -n "$2" ]] || fail "--disk requires a path"
            DISK_OVERRIDE="$2"
            shift 2
            ;;
        --nvram)
            [[ $# -ge 2 && -n "$2" ]] || fail "--nvram requires a path"
            NVRAM_OVERRIDE="$2"
            shift 2
            ;;
        --known-hosts)
            [[ $# -ge 2 && -n "$2" ]] || fail "--known-hosts requires a file path"
            KNOWN_HOSTS_SRC="$2"
            shift 2
            ;;
        --backup-dir)
            [[ $# -ge 2 && -n "$2" ]] || fail "--backup-dir requires a directory path"
            BACKUP_DIR="$2"
            shift 2
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "Unknown option: $1"
            ;;
    esac
done

[[ -n "${VM_NAME}" ]] || fail "--vm is required"
[[ "${VM_NAME}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "Invalid VM name '${VM_NAME}'"
[[ -n "${STORAGE_ROOT}" && "${STORAGE_ROOT}" == /* && "${STORAGE_ROOT}" != "/" ]] || \
    fail "--storage-root must be an absolute path other than /"

if [[ -n "${BACKUP_DIR}" ]]; then
    [[ "${BACKUP_DIR}" == /* && "${BACKUP_DIR}" != "/" ]] || \
        fail "--backup-dir must be an absolute path other than /"
fi

if [[ -n "${KNOWN_HOSTS_SRC}" ]]; then
    [[ -r "${KNOWN_HOSTS_SRC}" && -f "${KNOWN_HOSTS_SRC}" ]] || \
        fail "--known-hosts file is not readable: ${KNOWN_HOSTS_SRC}"
fi

for cmd in virsh qemu-img sha256sum python3 cp chmod mv mkdir date mktemp; do
    command -v "${cmd}" >/dev/null 2>&1 || fail "Required command '${cmd}' is not installed"
done

DOMSTATE_RAW="$(virsh -c "${LIBVIRT_URI}" domstate "${VM_NAME}" 2>&1)" || \
    fail "Failed to query libvirt domain '${VM_NAME}' (${LIBVIRT_URI}): ${DOMSTATE_RAW}"
DOMSTATE="$(printf '%s' "${DOMSTATE_RAW}" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | head -n 1)"
if [[ "${DOMSTATE}" != "shut off" ]]; then
    fail "VM '${VM_NAME}' must be 'shut off' before golden capture (current state: '${DOMSTATE}')"
fi

GOLDEN_PARENT="${STORAGE_ROOT}/os-golden"
GOLDEN_DIR="${GOLDEN_PARENT}/${VM_NAME}"
if [[ -e "${GOLDEN_DIR}" && "${FORCE}" -ne 1 ]]; then
    fail "Golden directory already exists: ${GOLDEN_DIR} (pass --force to replace)"
fi

mkdir -p -- "${GOLDEN_PARENT}" "${STORAGE_ROOT}/staged" "${STORAGE_ROOT}/work"
TMP_STAGE="$(mktemp -d "${GOLDEN_PARENT}/.capture-${VM_NAME}-XXXXXX")"

DOMAIN_XML_TMP="${TMP_STAGE}/${VM_NAME}-domain.xml"
virsh -c "${LIBVIRT_URI}" dumpxml "${VM_NAME}" > "${DOMAIN_XML_TMP}" || \
    fail "Failed to dump domain XML for '${VM_NAME}'"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RUNNER_PY="${SCRIPT_DIR}/vm-suite-runner.py"
[[ -f "${RUNNER_PY}" ]] || fail "Required sibling runner script not found: ${RUNNER_PY}"

XML_PARSE_OUT=""
if ! XML_PARSE_OUT="$(python3 - "${RUNNER_PY}" "${DOMAIN_XML_TMP}" "${VM_NAME}" "${STORAGE_ROOT}" << 'PYEOF'
import importlib.util
import sys
from pathlib import Path

runner_path, xml_path, vm_name, storage_root = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("vm_suite_runner_shared", runner_path)
if spec is None or spec.loader is None:
    print(f"ERROR: Could not load shared XML validator from {runner_path}", file=sys.stderr)
    sys.exit(2)
mod = importlib.util.module_from_spec(spec)
sys.modules["vm_suite_runner_shared"] = mod
spec.loader.exec_module(mod)

try:
    disk_path, nvram_path, has_nvram_template = mod.validate_domain_xml_for_capture(
        Path(xml_path).read_text(encoding="utf-8"),
        vm_name=vm_name,
        storage_root=Path(storage_root),
    )
except Exception as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    sys.exit(2)

print(disk_path)
print(nvram_path)
print("1" if has_nvram_template else "0")
PYEOF
)"; then
    fail "Refusing to capture VM '${VM_NAME}' due to unsupported domain XML configuration"
fi
mapfile -t XML_PATHS <<< "${XML_PARSE_OUT}"

DETECTED_DISK="${XML_PATHS[0]:-}"
DETECTED_NVRAM="${XML_PATHS[1]:-}"
HAS_NVRAM_TEMPLATE="${XML_PATHS[2]:-0}"
if [[ "${HAS_NVRAM_TEMPLATE}" == "1" ]]; then
    printf '==> NOTE: Source domain XML carries UEFI <nvram template=...> alongside explicit path; run configure-vm to strip template attributes before run.\n'
fi

SOURCE_DISK="${DISK_OVERRIDE:-${DETECTED_DISK}}"
SOURCE_NVRAM="${NVRAM_OVERRIDE:-${DETECTED_NVRAM}}"

[[ -n "${SOURCE_DISK}" ]] || fail "Could not detect disk path from domain XML; pass --disk <path>"
[[ "${SOURCE_DISK}" == /* ]] || fail "Source disk must be an absolute path: ${SOURCE_DISK}"
[[ -r "${SOURCE_DISK}" && -f "${SOURCE_DISK}" ]] || fail "Source disk is not a readable file: ${SOURCE_DISK}"

printf '==> Checking source disk integrity with qemu-img check: %s\n' "${SOURCE_DISK}"
qemu-img check "${SOURCE_DISK}" || fail "qemu-img check failed on ${SOURCE_DISK}; refusing to capture corrupted image"

DISK_BASENAME="${VM_NAME}-os.qcow2"
NVRAM_BASENAME="${VM_NAME}-os-VARS.fd"
XML_BASENAME="${VM_NAME}-domain.xml"

printf '==> Copying disk image to staging area...\n'
copy_disk_image "${SOURCE_DISK}" "${TMP_STAGE}/${DISK_BASENAME}"

HAS_NVRAM=0
if [[ -n "${SOURCE_NVRAM}" ]]; then
    [[ -r "${SOURCE_NVRAM}" && -f "${SOURCE_NVRAM}" ]] || \
        fail "Source UEFI NVRAM file is not readable: ${SOURCE_NVRAM}"
    printf '==> Copying UEFI NVRAM: %s\n' "${SOURCE_NVRAM}"
    cp -- "${SOURCE_NVRAM}" "${TMP_STAGE}/${NVRAM_BASENAME}"
    HAS_NVRAM=1
fi

if [[ -n "${KNOWN_HOSTS_SRC}" ]]; then
    cp -- "${KNOWN_HOSTS_SRC}" "${TMP_STAGE}/known_hosts"
fi

CAPTURED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 - "${TMP_STAGE}/manifest.json" "${VM_NAME}" "${LIBVIRT_URI}" "${CAPTURED_AT}" \
    "${SOURCE_DISK}" "${SOURCE_NVRAM}" "${DISK_BASENAME}" "${NVRAM_BASENAME}" \
    "${XML_BASENAME}" "${HAS_NVRAM}" << 'PYEOF'
import json
import sys
from pathlib import Path

(
    out_path,
    vm_name,
    uri,
    captured_at,
    source_disk,
    source_nvram,
    disk_file,
    nvram_file,
    domain_xml,
    has_nvram,
) = sys.argv[1:]

payload = {
    "schema_version": 1,
    "vm": vm_name,
    "libvirt_uri": uri,
    "captured_at": captured_at,
    "source_disk": source_disk,
    "source_nvram": source_nvram or None,
    "disk_file": disk_file,
    "nvram_file": nvram_file if has_nvram == "1" else None,
    "domain_xml": domain_xml,
}
Path(out_path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PYEOF

printf '==> Computing SHA256SUMS...\n'
HASH_TARGETS=("${DISK_BASENAME}" "${XML_BASENAME}" "manifest.json")
if [[ "${HAS_NVRAM}" -eq 1 ]]; then
    HASH_TARGETS+=("${NVRAM_BASENAME}")
fi
if [[ -f "${TMP_STAGE}/known_hosts" ]]; then
    HASH_TARGETS+=("known_hosts")
fi
(
    cd -- "${TMP_STAGE}"
    sha256sum -- "${HASH_TARGETS[@]}" > SHA256SUMS
)

# Lock all immutable golden artifacts read-only (0444) so QEMU / accidents cannot mutate them.
chmod 0444 -- "${TMP_STAGE}/${DISK_BASENAME}" "${TMP_STAGE}/${XML_BASENAME}" \
    "${TMP_STAGE}/manifest.json" "${TMP_STAGE}/SHA256SUMS"
if [[ "${HAS_NVRAM}" -eq 1 ]]; then
    chmod 0444 -- "${TMP_STAGE}/${NVRAM_BASENAME}"
fi
if [[ -f "${TMP_STAGE}/known_hosts" ]]; then
    chmod 0444 -- "${TMP_STAGE}/known_hosts"
fi

OLD_BACKUP=""
if [[ -e "${GOLDEN_DIR}" ]]; then
    OLD_BACKUP="${GOLDEN_PARENT}/.old-${VM_NAME}-$$"
    chmod -R u+w -- "${GOLDEN_DIR}" 2>/dev/null || true
    mv -- "${GOLDEN_DIR}" "${OLD_BACKUP}"
fi

mv -- "${TMP_STAGE}" "${GOLDEN_DIR}"
TMP_STAGE=""

if [[ -n "${OLD_BACKUP}" && -d "${OLD_BACKUP}" ]]; then
    rm -rf -- "${OLD_BACKUP}"
fi

BACKUP_TARGET=""
if [[ -n "${BACKUP_DIR}" ]]; then
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    BACKUP_TARGET="${BACKUP_DIR}/${VM_NAME}-${TS}"
    mkdir -p -- "${BACKUP_TARGET}"
    printf '==> Creating compressed external backup in %s...\n' "${BACKUP_TARGET}"
    qemu-img convert -c -O qcow2 "${GOLDEN_DIR}/${DISK_BASENAME}" \
        "${BACKUP_TARGET}/${VM_NAME}-os.compressed.qcow2"
    cp -- "${GOLDEN_DIR}/${XML_BASENAME}" "${BACKUP_TARGET}/${XML_BASENAME}"
    cp -- "${GOLDEN_DIR}/manifest.json" "${BACKUP_TARGET}/manifest.json"
    BACKUP_HASH_TARGETS=("${VM_NAME}-os.compressed.qcow2" "${XML_BASENAME}" "manifest.json")
    if [[ "${HAS_NVRAM}" -eq 1 ]]; then
        cp -- "${GOLDEN_DIR}/${NVRAM_BASENAME}" "${BACKUP_TARGET}/${NVRAM_BASENAME}"
        BACKUP_HASH_TARGETS+=("${NVRAM_BASENAME}")
    fi
    if [[ -f "${GOLDEN_DIR}/known_hosts" ]]; then
        cp -- "${GOLDEN_DIR}/known_hosts" "${BACKUP_TARGET}/known_hosts"
        BACKUP_HASH_TARGETS+=("known_hosts")
    fi
    (
        cd -- "${BACKUP_TARGET}"
        sha256sum -- "${BACKUP_HASH_TARGETS[@]}" > SHA256SUMS
    )
    chmod 0444 -- "${BACKUP_TARGET}/${VM_NAME}-os.compressed.qcow2" \
        "${BACKUP_TARGET}/${XML_BASENAME}" \
        "${BACKUP_TARGET}/manifest.json" \
        "${BACKUP_TARGET}/SHA256SUMS"
    if [[ "${HAS_NVRAM}" -eq 1 ]]; then
        chmod 0444 -- "${BACKUP_TARGET}/${NVRAM_BASENAME}"
    fi
    if [[ -f "${BACKUP_TARGET}/known_hosts" ]]; then
        chmod 0444 -- "${BACKUP_TARGET}/known_hosts"
    fi
fi

cat << EOF

Golden OS image captured successfully:
  Golden dir : ${GOLDEN_DIR}
  Disk (0444): ${GOLDEN_DIR}/${DISK_BASENAME}
  UEFI VARS  : $(if [[ "${HAS_NVRAM}" -eq 1 ]]; then printf '%s' "${GOLDEN_DIR}/${NVRAM_BASENAME}"; else printf 'none (BIOS VM)'; fi)
  Domain XML : ${GOLDEN_DIR}/${XML_BASENAME}
  Checksums  : ${GOLDEN_DIR}/SHA256SUMS
$(if [[ -n "${BACKUP_TARGET}" ]]; then printf '  Backup dir : %s\n' "${BACKUP_TARGET}"; fi)

Next steps before running scripts/vm-suite-runner.py:
  1. Point libvirt domain '${VM_NAME}' at the ephemeral work paths (never at os-golden!):
       ./scripts/vm-suite-runner.py configure-vm --suite <your-suite.toml> --dry-run
       ./scripts/vm-suite-runner.py configure-vm --suite <your-suite.toml> --init-work --yes-disposable-vm
     (Or manually configure Disk -> ${STORAGE_ROOT}/work/${VM_NAME}-run.qcow2,
      NVRAM -> ${STORAGE_ROOT}/work/${VM_NAME}-run-VARS.fd,
      Serial -> <log file='${STORAGE_ROOT}/work/${VM_NAME}-serial.log' append='off'/>)
  2. Pin the VM's verified SSH host public key into a known_hosts file (read /etc/ssh/ssh_host_ed25519_key.pub
     directly over local virsh console or virt-manager before passing --known-hosts during capture,
     rather than trusting an unverified network ssh-keyscan).
  3. On SELinux hosts (Fedora), verify labels on ${STORAGE_ROOT}:
       sudo restorecon -Rv ${STORAGE_ROOT}
EOF
