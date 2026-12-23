import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "live-profile-matrix-test.sh"


class LiveMatrixCupsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state = self.root / "state"
        self.state.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        self.apply_count = self.root / "apply-count"
        self.write_executable("secureprofilectl", r'''#!/usr/bin/env bash
set -u
printf 'ctl %s\n' "$*" >> "${CALL_LOG}"
cmd="${1:-}"
case "${cmd}" in
    status)
        printf '%s\n' '{"active_profile":"base","pending_reboot":false,"pending_reboot_reasons":[]}'
        ;;
    list)
        printf '%s\n' base desktop-gaming
        ;;
    audit)
        printf '%s\n' 'Audit OK'
        ;;
    posture)
        printf '%s\n' 'Score: 100'
        ;;
    apply)
        if [[ "${2:-}" == "base" ]]; then
            count=0
            if [[ -f "${APPLY_COUNT_FILE}" ]]; then
                count="$(cat "${APPLY_COUNT_FILE}")"
            fi
            count=$((count + 1))
            printf '%s\n' "${count}" > "${APPLY_COUNT_FILE}"
            if [[ "${FAIL_RESTORE:-0}" -eq 1 && "${count}" -ge 2 ]]; then
                exit 1
            fi
        fi
        if [[ "${FAIL_DESKTOP:-0}" -eq 1 && "${2:-}" == "desktop-gaming" ]]; then
            exit 1
        fi
        ;;
esac
exit 0
''')
        self.write_executable("systemctl", r'''#!/usr/bin/env bash
set -u
printf 'sys %s\n' "$*" >> "${CALL_LOG}"
cmd="${1:-}"
if [[ "${cmd}" == "cat" ]]; then
    if [[ "${CUPS_PRESENT:-1}" -eq 0 ]]; then
        exit 1
    fi
    exit 0
fi
if [[ "${cmd}" == "is-active" ]]; then
    if [[ -f "${STATE_DIR}/${2}.active" ]]; then
        printf '%s\n' active
    else
        printf '%s\n' inactive
    fi
    exit 0
fi
if [[ "${cmd}" == "stop" ]]; then
    shift
    for unit in "$@"; do
        rm -f "${STATE_DIR}/${unit}.active"
    done
    exit 0
fi
if [[ "${cmd}" == "start" ]]; then
    shift
    for unit in "$@"; do
        : > "${STATE_DIR}/${unit}.active"
    done
    exit 0
fi
exit 0
''')
        self.write_executable("dmesg", "#!/usr/bin/env bash\nexit 1\n")
        self.write_executable("journalctl", "#!/usr/bin/env bash\nexit 0\n")
        self.write_executable("sleep", "#!/usr/bin/env bash\nprintf 'sleep %s\\n' \"$*\" >> \"${CALL_LOG}\"\n")

    def tearDown(self):
        self.temp.cleanup()

    def write_executable(self, name, content):
        path = self.bin / name
        path.write_text(textwrap.dedent(content))
        path.chmod(0o755)

    def run_matrix(self, fail_restore=False, fail_desktop=False, cups_present=True):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "STATE_DIR": str(self.state),
            "APPLY_COUNT_FILE": str(self.apply_count),
            "CUPS_QUIET_SECONDS": "0",
            "FAIL_RESTORE": "1" if fail_restore else "0",
            "FAIL_DESKTOP": "1" if fail_desktop else "0",
            "CUPS_PRESENT": "1" if cups_present else "0",
        })
        return subprocess.run(
            ["bash", str(SCRIPT), "--yes", "--log", str(self.root / "matrix.log"), "--restore", "base"],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def calls(self):
        return self.call_log.read_text().splitlines()

    def test_active_units_are_quiesced_reset_and_restored(self):
        for unit in ("cups.socket", "cups.path"):
            (self.state / f"{unit}.active").touch()
        result = self.run_matrix()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertEqual(calls.count("sys stop cups.socket cups.path"), 3)
        self.assertEqual(calls.count("sys reset-failed cups.socket cups.path cups.service"), 3)
        self.assertEqual(calls.count("sys start cups.socket"), 3)
        self.assertEqual(calls.count("sys start cups.path"), 3)
        self.assertEqual(calls.count("sleep 0"), 3)
        first_apply = calls.index("ctl apply base --timeout 60")
        self.assertLess(calls.index("sys stop cups.socket cups.path"), first_apply)
        self.assertLess(calls.index("sys reset-failed cups.socket cups.path cups.service"), first_apply)
        first_confirm = calls.index("ctl confirm")
        self.assertGreater(calls.index("sys start cups.socket"), first_confirm)
        self.assertTrue((self.state / "cups.socket.active").exists())
        self.assertTrue((self.state / "cups.path.active").exists())

    def test_inactive_units_are_not_started(self):
        result = self.run_matrix()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertFalse(any(call.startswith("sys stop ") for call in calls))
        self.assertFalse(any(call.startswith("sys start ") for call in calls))
        self.assertEqual(calls.count("sys reset-failed cups.socket cups.path cups.service"), 3)
        self.assertEqual(calls.count("sleep 0"), 3)
        self.assertFalse((self.state / "cups.socket.active").exists())
        self.assertFalse((self.state / "cups.path.active").exists())

    def test_apply_failure_restores_units_before_next_profile(self):
        for unit in ("cups.socket", "cups.path"):
            (self.state / f"{unit}.active").touch()
        result = self.run_matrix(fail_desktop=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        failed_apply = calls.index("ctl apply desktop-gaming --timeout 60")
        self.assertGreater(calls.index("sys start cups.socket", failed_apply), failed_apply)
        self.assertGreater(calls.index("sys start cups.path", failed_apply), failed_apply)
        self.assertTrue((self.state / "cups.socket.active").exists())
        self.assertTrue((self.state / "cups.path.active").exists())

    def test_hosts_without_cups_skip_the_quiet_window(self):
        result = self.run_matrix(cups_present=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertFalse(any(call.startswith("sys stop ") for call in calls))
        self.assertFalse(any(call.startswith("sys start ") for call in calls))
        self.assertFalse(any(call.startswith("sys reset-failed ") for call in calls))
        self.assertFalse(any(call.startswith("sleep ") for call in calls))

    def test_exit_trap_restores_units_after_restore_failure(self):
        for unit in ("cups.socket", "cups.path"):
            (self.state / f"{unit}.active").touch()
        result = self.run_matrix(fail_restore=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        failed_apply = len(calls) - 1 - calls[::-1].index("ctl apply base --timeout 60")
        self.assertGreater(calls.index("sys start cups.socket", failed_apply), failed_apply)
        self.assertGreater(calls.index("sys start cups.path", failed_apply), failed_apply)
        self.assertTrue((self.state / "cups.socket.active").exists())
        self.assertTrue((self.state / "cups.path.active").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
