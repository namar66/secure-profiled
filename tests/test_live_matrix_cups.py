import json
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
        self.state_file = self.root / "state.json"
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        self.write_executable("secureprofilectl", r'''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
state_path = Path(os.environ["STATE_FILE"])
call_log = Path(os.environ["CALL_LOG"])
with call_log.open("a") as stream:
    stream.write("ctl " + " ".join(args) + "\n")
state = json.loads(state_path.read_text())
original_args = args[:]
offline = False
if args and args[0] == "--offline":
    offline = True
    args = args[1:]
cmd = args[0] if args else ""

def save():
    state_path.write_text(json.dumps(state))

if cmd == "status":
    if os.environ.get("FAIL_STATUS") == "1":
        print("simulated status failure", file=sys.stderr)
        raise SystemExit(1)
    if os.environ.get("INVALID_STATUS") == "1":
        print("not-json")
        raise SystemExit(0)
    print(json.dumps({
        "active_profile": state["active_profile"],
        "pending_transaction": state["pending_transaction"],
        "pending_reboot": False,
        "pending_reboot_reasons": [],
        "recovery_required": False,
    }))
elif cmd == "list":
    print("base")
    print("desktop-gaming")
elif cmd == "lint":
    if not offline:
        print("online lint is forbidden", file=sys.stderr)
        raise SystemExit(9)
    profile = args[1]
    if os.environ.get("FAIL_LINT_PROFILE") == profile:
        print("simulated lint failure", file=sys.stderr)
        raise SystemExit(1)
elif cmd == "apply":
    profile = args[1]
    count = state["apply_counts"].get(profile, 0) + 1
    state["apply_counts"][profile] = count
    state["tx_counter"] += 1
    tx = f"tx-{state['tx_counter']}"
    state["pending_transaction"] = {"transaction_id": tx}
    state["target_profile"] = profile
    save()
    failed = os.environ.get("FAIL_DESKTOP") == "1" and profile == "desktop-gaming"
    failed = failed or (os.environ.get("FAIL_RESTORE") == "1" and profile == "base" and count == 2)
    if failed:
        print("simulated apply failure", file=sys.stderr)
        raise SystemExit(1)
    print(f"applied {profile} as {tx}")
elif cmd == "confirm":
    if state["pending_transaction"] is None:
        raise SystemExit(1)
    state["active_profile"] = state["target_profile"]
    state["pending_transaction"] = None
    state["target_profile"] = None
    save()
    print("confirmed")
elif cmd == "rollback":
    state["pending_transaction"] = None
    state["target_profile"] = None
    save()
    print("rolled back")
elif cmd == "doctor":
    print("doctor OK")
elif cmd == "diff":
    print("diff OK")
elif cmd == "audit":
    print("Audit OK")
elif cmd == "posture":
    print("Score: 100")
else:
    print("unexpected arguments: " + " ".join(original_args), file=sys.stderr)
    raise SystemExit(2)
''')
        self.write_executable("systemctl", r'''#!/usr/bin/env bash
set -u
printf 'sys %s\n' "$*" >> "${CALL_LOG}"
cmd="${1:-}"
case "${cmd}" in
    cat)
        [[ "${CUPS_PRESENT:-1}" -eq 1 ]]
        ;;
    is-active)
        if [[ -f "${STATE_DIR}/${2}.active" ]]; then
            printf '%s\n' active
            exit 0
        fi
        printf '%s\n' inactive
        exit 3
        ;;
    stop)
        shift
        for unit in "$@"; do
            rm -f "${STATE_DIR}/${unit}.active"
        done
        ;;
    start)
        shift
        for unit in "$@"; do
            if [[ "${FAIL_START_ONCE:-}" == "$unit" && ! -f "${STATE_DIR}/${unit}.start-failed" ]]; then
                : > "${STATE_DIR}/${unit}.start-failed"
                exit 1
            fi
            : > "${STATE_DIR}/${unit}.active"
        done
        ;;
    reset-failed)
        ;;
    *)
        exit 2
        ;;
esac
''')
        self.write_executable("sleep", r'''#!/usr/bin/env bash
printf 'sleep %s\n' "$*" >> "${CALL_LOG}"
''')
        self.write_executable("dmesg", "#!/usr/bin/env bash\nexit 1\n")
        self.write_executable("journalctl", "#!/usr/bin/env bash\nexit 0\n")
        self.write_executable("getenforce", r'''#!/usr/bin/env bash
printf '%s\n' "${FAKE_SELINUX_MODE:-Enforcing}"
''')

    def tearDown(self):
        self.temp.cleanup()

    def write_executable(self, name, content):
        path = self.bin / name
        path.write_text(textwrap.dedent(content))
        path.chmod(0o755)

    def run_matrix(
        self,
        fail_restore=False,
        fail_desktop=False,
        fail_lint_profile="",
        cups_present=True,
        initial_active="base",
        restore="base",
        guards=True,
        extra_args=(),
        selinux_mode="Enforcing",
        fail_start_once="",
        fail_status=False,
        invalid_status=False,
    ):
        self.state_file.write_text(json.dumps({
            "active_profile": initial_active,
            "pending_transaction": None,
            "target_profile": None,
            "tx_counter": 0,
            "apply_counts": {},
        }))
        state_dir = self.root / "units"
        state_dir.mkdir(exist_ok=True)
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "STATE_FILE": str(self.state_file),
            "STATE_DIR": str(state_dir),
            "CUPS_QUIET_SECONDS": "0",
            "FAIL_RESTORE": "1" if fail_restore else "0",
            "FAIL_DESKTOP": "1" if fail_desktop else "0",
            "FAIL_LINT_PROFILE": fail_lint_profile,
            "CUPS_PRESENT": "1" if cups_present else "0",
            "FAKE_SELINUX_MODE": selinux_mode,
            "FAIL_START_ONCE": fail_start_once,
            "FAIL_STATUS": "1" if fail_status else "0",
            "INVALID_STATUS": "1" if invalid_status else "0",
        })
        args = ["bash", str(SCRIPT)]
        if guards:
            args += ["--yes-disposable-vm", "--acknowledge-one-way"]
        args += ["--log", str(self.root / "matrix.log")]
        if restore is not None:
            args += ["--restore", restore]
        args += list(extra_args)
        return subprocess.run(
            args,
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def calls(self):
        return self.call_log.read_text().splitlines()

    def state(self):
        return json.loads(self.state_file.read_text())

    def activate_cups(self):
        state_dir = self.root / "units"
        state_dir.mkdir(exist_ok=True)
        for unit in ("cups.socket", "cups.path"):
            (state_dir / f"{unit}.active").touch()

    def test_active_units_are_quiesced_reset_and_restored(self):
        self.activate_cups()
        result = self.run_matrix()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertEqual(calls.count("sys stop cups.socket cups.path"), 3)
        self.assertEqual(calls.count("sys reset-failed cups.socket cups.path cups.service"), 3)
        self.assertEqual(calls.count("sys start cups.socket"), 3)
        self.assertEqual(calls.count("sys start cups.path"), 3)
        self.assertEqual(calls.count("sleep 0"), 3)
        first_apply = next(i for i, call in enumerate(calls) if call.startswith("ctl apply "))
        first_confirm = next(i for i, call in enumerate(calls) if call.startswith("ctl confirm"))
        self.assertLess(calls.index("sys stop cups.socket cups.path"), first_apply)
        self.assertGreater(calls.index("sys start cups.socket"), first_confirm)
        self.assertTrue(all(call.startswith("ctl --offline lint ") for call in calls if " lint " in call))
        self.assertTrue(all("--acknowledge-one-way" in call for call in calls if call.startswith("ctl apply ")))
        self.assertEqual(self.state()["active_profile"], "base")
        self.assertIsNone(self.state()["pending_transaction"])

    def test_inactive_units_are_not_started(self):
        result = self.run_matrix()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertFalse(any(call.startswith("sys stop ") for call in calls))
        self.assertFalse(any(call.startswith("sys start ") for call in calls))
        self.assertEqual(calls.count("sys reset-failed cups.socket cups.path cups.service"), 3)
        self.assertEqual(calls.count("sleep 0"), 3)

    def test_apply_failure_returns_nonzero_rolls_back_and_restores(self):
        self.activate_cups()
        result = self.run_matrix(fail_desktop=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("APPLY_FAILED", result.stdout + result.stderr)
        calls = self.calls()
        self.assertTrue(any(call.startswith("ctl rollback ") for call in calls))
        applies = [call.split()[2] for call in calls if call.startswith("ctl apply ")]
        self.assertEqual(applies, ["base", "desktop-gaming", "base"])
        self.assertEqual(self.state()["active_profile"], "base")
        self.assertIsNone(self.state()["pending_transaction"])
        self.assertTrue((self.root / "units" / "cups.socket.active").exists())
        self.assertTrue((self.root / "units" / "cups.path.active").exists())

    def test_hosts_without_cups_skip_the_quiet_window(self):
        result = self.run_matrix(cups_present=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertFalse(any(call.startswith("sys stop ") for call in calls))
        self.assertFalse(any(call.startswith("sys start ") for call in calls))
        self.assertFalse(any(call.startswith("sys reset-failed ") for call in calls))
        self.assertFalse(any(call.startswith("sleep ") for call in calls))

    def test_restore_failure_returns_nonzero_and_cleanup_retries(self):
        self.activate_cups()
        result = self.run_matrix(fail_restore=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertTrue(any(call.startswith("ctl rollback ") for call in calls))
        applies = [call.split()[2] for call in calls if call.startswith("ctl apply ")]
        self.assertEqual(applies, ["base", "desktop-gaming", "base", "base"])
        self.assertEqual(self.state()["active_profile"], "base")
        self.assertIsNone(self.state()["pending_transaction"])
        self.assertTrue((self.root / "units" / "cups.socket.active").exists())
        self.assertTrue((self.root / "units" / "cups.path.active").exists())

    def test_lint_failure_returns_nonzero_after_restore(self):
        result = self.run_matrix(fail_lint_profile="desktop-gaming")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("failed=1", result.stdout + result.stderr)
        self.assertEqual(self.state()["active_profile"], "base")
        self.assertIsNone(self.state()["pending_transaction"])

    def test_disposable_and_one_way_guards_are_mandatory(self):
        for args in ((), ("--yes-disposable-vm",), ("--acknowledge-one-way",)):
            with self.subTest(args=args):
                self.call_log.write_text("")
                result = self.run_matrix(guards=False, extra_args=args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.calls(), [])

    def test_missing_active_and_restore_profile_fails_before_apply(self):
        result = self.run_matrix(initial_active=None, restore=None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--restore", result.stdout + result.stderr)
        self.assertFalse(any(call.startswith("ctl apply ") for call in self.calls()))
        log = (self.root / "matrix.log").read_text()
        self.assertIn("No active profile is available for restoration", log)
        self.assertIn('"active_profile": null', log)

    def test_initial_status_failure_is_written_to_log(self):
        result = self.run_matrix(fail_status=True)
        self.assertNotEqual(result.returncode, 0)
        log = (self.root / "matrix.log").read_text()
        self.assertIn("simulated status failure", log)
        self.assertIn("Cannot read initial secureprofilectl status", log)
        self.assertFalse(any(call.startswith("ctl apply ") for call in self.calls()))

    def test_invalid_initial_status_json_is_written_to_log(self):
        result = self.run_matrix(invalid_status=True)
        self.assertNotEqual(result.returncode, 0)
        log = (self.root / "matrix.log").read_text()
        self.assertIn("not-json", log)
        self.assertIn("Cannot parse initial secureprofilectl status JSON", log)
        self.assertNotIn("A transaction is already pending", log)
        self.assertFalse(any(call.startswith("ctl apply ") for call in self.calls()))

    def test_selinux_permissive_returns_nonzero_and_restores(self):
        result = self.run_matrix(
            extra_args=("--require-selinux-enforcing",),
            selinux_mode="Permissive",
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("CHECK_FAILED", result.stdout + result.stderr)
        self.assertEqual(self.state()["active_profile"], "base")
        self.assertIsNone(self.state()["pending_transaction"])

    def test_cups_start_failure_is_retried_by_exit_trap(self):
        self.activate_cups()
        result = self.run_matrix(fail_start_once="cups.socket")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertGreaterEqual(calls.count("sys start cups.socket"), 2)
        self.assertIn("CUPS_RESTORE_FAILED", result.stdout + result.stderr)
        self.assertTrue((self.root / "units" / "cups.socket.active").exists())
        self.assertTrue((self.root / "units" / "cups.path.active").exists())
        self.assertEqual(self.state()["active_profile"], "base")
        self.assertIsNone(self.state()["pending_transaction"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
