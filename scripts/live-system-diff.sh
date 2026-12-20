#!/usr/bin/env bash
set -euo pipefail

# Three-phase live VM system state capture & diff verification script for secure-profiled.
# Captures structured snapshots of the host across:
#   1. `baseline`     : clean system state BEFORE applying any profile
#   2. `after-apply`  : live runtime & /etc state immediately AFTER `apply` + `confirm`
#   3. `after-reboot` : converged boot state AFTER rebooting the VM
#
# Automatically generates unified diffs (`diff -u`) for sysctls, firewalld zones/services,
# systemd-resolved configuration, systemd failed units, managed files in /etc & /run,
# network routes/DNS checks, and new journal/kernel errors so any unintended side effect
# across distributions (Fedora, RHEL/AlmaLinux, Debian/Ubuntu) is immediately visible.

OUT_DIR=""
PROFILE=""
TIMEOUT_SECS=60

usage() {
    cat << 'EOF'
Usage: ./scripts/live-system-diff.sh <COMMAND> [OPTIONS]

Commands:
  capture-and-apply   Capture `baseline`, apply & confirm `<profile>`, capture `after-apply`,
                      and generate `report-after-apply.txt` (run BEFORE rebooting).
  post-reboot         Capture `after-reboot` in the same `--dir` and generate the final
                      `report-after-reboot.txt` comparing baseline -> after-apply -> after-reboot.
  snapshot            Capture a single named snapshot (`--label <name>`) without changing anything.

Options:
  --profile <name>    Target security profile (required for `capture-and-apply`)
  --dir <path>        Output directory for snapshots and diffs
                      (default: ./sp-system-diff-<distro>-<profile>-<ts>)
  --timeout <secs>    Dead-man-switch rollback timeout in seconds (default: 60)
  --label <name>      Snapshot label when using `snapshot` command
  -h, --help          Show this help message

Typical workflow on a clean VM:
  1. sudo ./scripts/live-system-diff.sh capture-and-apply --profile cis-server-l1 --dir /var/tmp/sp-diff
  2. sudo reboot
  3. sudo ./scripts/live-system-diff.sh post-reboot --dir /var/tmp/sp-diff
EOF
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 1
fi

COMMAND="$1"
shift

LABEL=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)
            PROFILE="$2"
            shift 2
            ;;
        --dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --timeout)
            TIMEOUT_SECS="$2"
            shift 2
            ;;
        --label)
            LABEL="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

detect_distro_id() {
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        printf '%s-%s' "${ID:-linux}" "${VERSION_ID:-rolling}" | tr -cs 'a-zA-Z0-9._-' '-'
    else
        uname -s | tr '[:upper:]' '[:lower:]'
    fi
}

DISTRO_TAG="$(detect_distro_id)"

if [[ -z "${OUT_DIR}" ]]; then
    PROF_TAG="${PROFILE:-${LABEL:-snapshot}}"
    OUT_DIR="./sp-system-diff-${DISTRO_TAG}-${PROF_TAG}-$(date +%Y%m%d-%H%M%S)"
fi

capture_snapshot() {
    local snap_name="$1"
    local snap_dir="${OUT_DIR}/${snap_name}"
    mkdir -p "${snap_dir}"

    {
        echo "Snapshot : ${snap_name}"
        echo "Timestamp: $(date -Iseconds)"
        echo "Distro   : ${DISTRO_TAG}"
        echo "Kernel   : $(uname -a)"
        echo "Boot ID  : $(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
        echo "SysState : $(systemctl is-system-running 2>/dev/null || true)"
    } > "${snap_dir}/meta.txt"

    # 1. secure-profiled state, doctor, posture
    secureprofilectl status > "${snap_dir}/sp-status.json" 2>&1 || true
    secureprofilectl doctor > "${snap_dir}/sp-doctor.txt" 2>&1 || true
    secureprofilectl posture --color never > "${snap_dir}/sp-posture.txt" 2>&1 || true
    if grep -Eq '"active_profile":[[:space:]]*"[^"]+"' "${snap_dir}/sp-status.json"; then
        secureprofilectl audit > "${snap_dir}/sp-audit.txt" 2>&1 || true
    else
        echo "No active profile confirmed yet." > "${snap_dir}/sp-audit.txt"
    fi

    # 2. Kernel sysctls (security-relevant namespaces, sorted deterministically)
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -a 2>/dev/null             | grep -E '^(kernel|net\.ipv4|net\.ipv6|net\.core|net\.mptcp\.|dev\.tty\.|crypto\.af_alg_restrict|abi\.vsyscall32|fs\.protected_|fs\.suid_dumpable|vm\.max_map_count|vm\.mmap_min_addr|vm\.mmap_rnd|vm\.unprivileged_userfaultfd|vm\.memfd_noexec|user\.max_)'             | LC_ALL=C sort > "${snap_dir}/sysctl.txt" || true
    fi

    # 3. Firewalld runtime & permanent state (if active)
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld.service; then
        {
            echo "=== default-zone ==="
            firewall-cmd --get-default-zone 2>&1 || true
            echo "=== active-zones ==="
            firewall-cmd --get-active-zones 2>&1 || true
            echo "=== runtime list-all ==="
            firewall-cmd --list-all 2>&1 || true
            echo "=== permanent list-all ==="
            firewall-cmd --permanent --list-all 2>&1 || true
        } > "${snap_dir}/firewalld.txt"
    else
        echo "firewalld inactive or not installed" > "${snap_dir}/firewalld.txt"
    fi

    # 4. DNS & systemd-resolved + connectivity checks
    {
        echo "=== /etc/resolv.conf ==="
        ls -l /etc/resolv.conf 2>&1 || true
        cat /etc/resolv.conf 2>&1 || true
        echo ""
        echo "=== ip route ==="
        ip -4 route show 2>&1 || true
        ip -6 route show 2>&1 || true
        echo ""
        echo "=== resolvectl status ==="
        if command -v resolvectl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved.service; then
            resolvectl status 2>&1 || true
            echo ""
            echo "=== resolvectl query fedoraproject.org ==="
            resolvectl query fedoraproject.org 2>&1 || true
        else
            echo "systemd-resolved inactive or not installed"
        fi
    } > "${snap_dir}/network-dns.txt"

    # 5. Failed systemd units & managed drop-in inventory
    systemctl --failed --no-pager --plain > "${snap_dir}/systemd-failed.txt" 2>&1 || true

    {
        for dir in /etc/sysctl.d /etc/systemd/resolved.conf.d /run/sysctl.d /run/systemd/resolved.conf.d /var/lib/secure-profiled; do
            if [[ -e "${dir}" ]]; then
                echo "=== ${dir} ==="
                find "${dir}" -maxdepth 3 -ls 2>/dev/null | LC_ALL=C sort || true
            fi
        done
        echo "=== /etc/systemd/system/*.d ==="
        find /etc/systemd/system -maxdepth 2 -name '*.d' -ls 2>/dev/null | LC_ALL=C sort || true
        echo "=== /run/systemd/system/*.d ==="
        find /run/systemd/system -maxdepth 2 -name '*.d' -ls 2>/dev/null | LC_ALL=C sort || true
    } > "${snap_dir}/managed-files.txt"

    # 6. Listening sockets
    if command -v ss >/dev/null 2>&1; then
        ss -tulnp > "${snap_dir}/listening-sockets.txt" 2>&1 || true
    fi

    # 7. Recent errors/warnings from journalctl & dmesg
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -b --no-pager -p err..emerg > "${snap_dir}/journal-errors.txt" 2>&1 || true
    fi
    if dmesg -T --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
        dmesg -T --level=emerg,alert,crit,err,warn > "${snap_dir}/dmesg-warn.txt" 2>&1 || true
    elif command -v journalctl >/dev/null 2>&1; then
        journalctl -k -b --no-pager -p warning > "${snap_dir}/dmesg-warn.txt" 2>&1 || true
    fi
}

generate_diff_report() {
    local from_snap="$1"
    local to_snap="$2"
    local report_file="$3"

    local dir_a="${OUT_DIR}/${from_snap}"
    local dir_b="${OUT_DIR}/${to_snap}"

    : > "${report_file}"
    {
        echo "========================================================================"
        echo "secure-profiled System Diff Report: ${from_snap} -> ${to_snap}"
        echo "Generated: $(date -Iseconds)"
        echo "Directory: ${OUT_DIR}"
        echo "========================================================================"
        echo ""
        echo ">>> [${to_snap}] secureprofilectl status"
        cat "${dir_b}/sp-status.json"
        echo ""
        echo ">>> [${to_snap}] secureprofilectl audit"
        cat "${dir_b}/sp-audit.txt"
        echo ""
        echo ">>> [${to_snap}] Posture Score Summary"
        grep -E '^(Summary|Score):' "${dir_b}/sp-posture.txt" || true

        for topic in systemd-failed.txt firewalld.txt network-dns.txt managed-files.txt sysctl.txt journal-errors.txt; do
            echo ""
            echo "========================================================================"
            echo "DIFF (${from_snap} -> ${to_snap}): ${topic}"
            echo "========================================================================"
            if diff -u "${dir_a}/${topic}" "${dir_b}/${topic}" > "${OUT_DIR}/tmp.diff" 2>&1; then
                echo "(no changes)"
            else
                cat "${OUT_DIR}/tmp.diff"
            fi
            rm -f "${OUT_DIR}/tmp.diff"
        done
    } >> "${report_file}"
}

case "${COMMAND}" in
    snapshot)
        SNAP_LABEL="${LABEL:-manual-$(date +%H%M%S)}"
        echo "==> Capturing system snapshot '${SNAP_LABEL}' into ${OUT_DIR}..."
        capture_snapshot "${SNAP_LABEL}"
        echo "Saved snapshot to ${OUT_DIR}/${SNAP_LABEL}"
        ;;

    capture-and-apply)
        if [[ -z "${PROFILE}" ]]; then
            echo "ERROR: --profile <name> is required for capture-and-apply" >&2
            exit 1
        fi
        mkdir -p "${OUT_DIR}"
        printf '%s\n' "${PROFILE}" > "${OUT_DIR}/target-profile.txt"

        echo "==> [1/4] Capturing pre-apply baseline snapshot..."
        capture_snapshot "baseline"

        echo "==> [2/4] Applying and confirming profile '${PROFILE}' (timeout=${TIMEOUT_SECS}s)..."
        secureprofilectl apply "${PROFILE}" --timeout "${TIMEOUT_SECS}"
        secureprofilectl confirm

        echo "==> [3/4] Capturing post-apply snapshot..."
        capture_snapshot "after-apply"

        echo "==> [4/4] Generating baseline -> after-apply diff report..."
        REPORT_APPLY="${OUT_DIR}/report-after-apply.txt"
        generate_diff_report "baseline" "after-apply" "${REPORT_APPLY}"

        echo ""
        echo "Done! Summary:"
        grep -E '^(Audit summary|Summary|Score):' "${REPORT_APPLY}" || true
        echo "Full report saved to: ${REPORT_APPLY}"
        echo "Next step: reboot this VM and run:"
        echo "  sudo $0 post-reboot --dir ${OUT_DIR}"
        ;;

    post-reboot)
        if [[ ! -d "${OUT_DIR}/baseline" || ! -d "${OUT_DIR}/after-apply" ]]; then
            echo "ERROR: ${OUT_DIR} must contain 'baseline' and 'after-apply' snapshots first." >&2
            exit 1
        fi

        echo "==> [1/2] Capturing post-reboot snapshot..."
        capture_snapshot "after-reboot"

        echo "==> [2/2] Generating after-apply -> after-reboot and baseline -> after-reboot reports..."
        REPORT_BOOT="${OUT_DIR}/report-after-reboot.txt"
        REPORT_TOTAL="${OUT_DIR}/report-baseline-to-reboot.txt"
        generate_diff_report "after-apply" "after-reboot" "${REPORT_BOOT}"
        generate_diff_report "baseline" "after-reboot" "${REPORT_TOTAL}"

        echo ""
        echo "Done! Post-boot summary:"
        grep -E '^(Audit summary|Summary|Score):' "${REPORT_BOOT}" || true
        echo "  - Transition across reboot : ${REPORT_BOOT}"
        echo "  - Total delta vs clean VM  : ${REPORT_TOTAL}"
        ;;

    *)
        echo "Unknown command: ${COMMAND}" >&2
        usage >&2
        exit 1
        ;;
esac
