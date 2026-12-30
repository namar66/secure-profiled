import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def write_executable(path, content):
    path.write_text(textwrap.dedent(content))
    path.chmod(0o755)


def output(result):
    return result.stdout + result.stderr


class LiveBootVerifyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        write_executable(self.bin / "secureprofilectl", r'''#!/usr/bin/env bash
printf 'ctl %s\n' "$*" >> "${CALL_LOG}"
case " $* " in
    *" status "*)
        if [[ "${FAKE_ACTIVE_PROFILE}" == "null" ]]; then
            active=null
        else
            active="\"${FAKE_ACTIVE_PROFILE}\""
        fi
        printf '{"active_profile":%s,"pending_reboot":false,"recovery_required":false}\n' "${active}"
        ;;
    *" posture "*)
        printf '%s\n' 'Score: 100'
        ;;
esac
exit 0
''')
        write_executable(self.bin / "systemctl", r'''#!/usr/bin/env bash
printf 'sys %s\n' "$*" >> "${CALL_LOG}"
printf '%s\n' "${FAKE_UNIT_STATE}"
[[ "${FAKE_UNIT_STATE}" == "active" ]]
''')
        write_executable(self.bin / "getenforce", r'''#!/usr/bin/env bash
printf 'getenforce\n' >> "${CALL_LOG}"
printf '%s\n' "${FAKE_BOOT_SELINUX}"
''')
        write_executable(self.bin / "ausearch", r'''#!/usr/bin/env bash
printf 'ausearch %s\n' "$*" >> "${CALL_LOG}"
printf '%s\n' "${FAKE_AVC_OUTPUT}"
exit "${FAKE_AVC_RC}"
''')
        write_executable(self.bin / "dmesg", "#!/usr/bin/env bash\nexit 1\n")
        write_executable(self.bin / "journalctl", "#!/usr/bin/env bash\nexit 0\n")

    def tearDown(self):
        self.temp.cleanup()

    def run_verify(self, active="base", unit_state="active", extra_args=(), selinux="Enforcing", avc="<no matches>", avc_rc=0):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "FAKE_ACTIVE_PROFILE": active,
            "FAKE_UNIT_STATE": unit_state,
            "FAKE_BOOT_SELINUX": selinux,
            "FAKE_AVC_OUTPUT": avc,
            "FAKE_AVC_RC": str(avc_rc),
        })
        return subprocess.run(
            ["bash", str(ROOT / "scripts" / "live-boot-verify.sh"), "--log", str(self.root / "boot.log"), *extra_args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_success_uses_offline_lint(self):
        result = self.run_verify()
        self.assertEqual(result.returncode, 0, output(result))
        calls = self.call_log.read_text()
        self.assertIn("ctl --offline lint base", calls)
        self.assertNotIn("ctl lint base", calls)

    def test_inactive_units_return_nonzero(self):
        result = self.run_verify(unit_state="inactive")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed: 1", output(result))

    def test_missing_active_profile_returns_nonzero(self):
        result = self.run_verify(active="null")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No active profile", output(result))

    def test_selinux_enforcing_without_avc_passes(self):
        result = self.run_verify(extra_args=("--require-selinux-enforcing",))
        self.assertEqual(result.returncode, 0, output(result))
        calls = self.call_log.read_text()
        self.assertIn("getenforce", calls)
        self.assertIn("ausearch -m AVC,USER_AVC -ts boot", calls)

    def test_selinux_permissive_returns_nonzero(self):
        result = self.run_verify(extra_args=("--require-selinux-enforcing",), selinux="Permissive")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SELinux is not Enforcing", output(result))

    def test_avc_denial_returns_nonzero(self):
        result = self.run_verify(
            extra_args=("--require-selinux-enforcing",),
            avc="type=AVC msg=audit(1): avc: denied { read } for pid=1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AVC denial found", output(result))

    def test_ausearch_error_does_not_pass_as_empty_result(self):
        result = self.run_verify(
            extra_args=("--require-selinux-enforcing",),
            avc="permission denied",
            avc_rc=1,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usable empty result", output(result))


class PodmanSmokeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        write_executable(self.bin / "useradd", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "su", r'''#!/usr/bin/env bash
printf 'su %s\n' "$*" >> "${CALL_LOG}"
printf '%s\n' "${FAKE_POLKIT_OUTPUT}"
exit "${FAKE_POLKIT_RC}"
''')
        write_executable(self.bin / "journalctl", r'''#!/usr/bin/env bash
printf 'journalctl %s\n' "$*" >> "${CALL_LOG}"
if [[ " $* " == *" --show-cursor "* ]]; then
    printf '%s\n' "${FAKE_CURSOR_OUTPUT}"
    exit "${FAKE_CURSOR_RC:-0}"
fi
if [[ " $* " == *" --after-cursor "* ]]; then
    count=0
    if [[ -f "${FAKE_JOURNAL_COUNT}" ]]; then
        count="$(cat "${FAKE_JOURNAL_COUNT}")"
    fi
    count=$((count + 1))
    printf '%s\n' "${count}" > "${FAKE_JOURNAL_COUNT}"
    if [[ "${count}" -ge 2 && -n "${FAKE_JOURNAL_OUTPUT_SECOND:-}" ]]; then
        printf '%s\n' "${FAKE_JOURNAL_OUTPUT_SECOND}"
    else
        printf '%s\n' "${FAKE_JOURNAL_OUTPUT}"
    fi
    exit "${FAKE_JOURNAL_RC:-0}"
fi
exit 2
''')
        write_executable(self.bin / "sleep", "#!/usr/bin/env bash\nexit 0\n")

    def tearDown(self):
        self.temp.cleanup()

    def polkit_block(self):
        content = (ROOT / "scripts" / "e2e-podman-smoke.sh").read_text()
        marker = 'echo "==> [6/6]'
        start = content.index(marker)
        heredoc_marker = content.index("<< 'EOF'", start)
        heredoc = content.index("\n", heredoc_marker) + 1
        end = content.index("\nEOF", heredoc)
        return content[heredoc:end]

    def run_polkit_block(
        self,
        rc,
        stdout,
        journal="Polkit denied action 'io.github.namar66.SecureProfile1.apply' for caller ':1.42' (challenge=false)",
        journal_second="",
        cursor="-- cursor: fake-cursor",
        journal_rc=0,
    ):
        count_file = self.root / "journal-count"
        if count_file.exists():
            count_file.unlink()
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "FAKE_POLKIT_RC": str(rc),
            "FAKE_POLKIT_OUTPUT": stdout,
            "FAKE_JOURNAL_OUTPUT": journal,
            "FAKE_JOURNAL_OUTPUT_SECOND": journal_second,
            "FAKE_JOURNAL_COUNT": str(count_file),
            "FAKE_JOURNAL_RC": str(journal_rc),
            "FAKE_CURSOR_OUTPUT": cursor,
        })
        return subprocess.run(
            ["bash", "-euo", "pipefail"],
            input=self.polkit_block(),
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_expected_apply_access_denied_passes_with_new_journal_proof(self):
        result = self.run_polkit_block(1, "Call failed: Access denied")
        self.assertEqual(result.returncode, 0, output(result))
        calls = self.call_log.read_text()
        self.assertIn("ApplyProfile st e2e-smoke 15", calls)
        self.assertIn("--after-cursor fake-cursor", calls)
        self.assertNotIn("secureprofilectl apply", calls)
        self.assertIn("daemon logged the Polkit apply-action denial", output(result))

    def test_polkit_api_error_journal_proof_passes(self):
        result = self.run_polkit_block(
            1,
            "Call failed: Access denied",
            journal="Polkit denied action 'io.github.namar66.SecureProfile1.apply' for caller ':1.42': authentication agent unavailable",
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("daemon logged the Polkit apply-action denial", output(result))

    def test_unrelated_failure_does_not_pass_as_polkit_denial(self):
        result = self.run_polkit_block(1, "Failed to connect to bus: No such file or directory")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("without an access-denied result", output(result))

    def test_unexpected_apply_success_fails(self):
        result = self.run_polkit_block(0, "apply unexpectedly allowed")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpectedly allowed", output(result))

    def test_read_denial_does_not_prove_apply_denial(self):
        result = self.run_polkit_block(
            1,
            "Call failed: Access denied",
            journal="Polkit denied action 'io.github.namar66.SecureProfile1.read' for caller ':1.42' (challenge=false)",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not log a new Polkit denial for the apply action", output(result))

    def test_dbus_policy_denial_without_apply_journal_entry_fails(self):
        result = self.run_polkit_block(1, "Call failed: Access denied", journal="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not log a new Polkit denial for the apply action", output(result))

    def test_journal_denial_is_retried(self):
        result = self.run_polkit_block(
            1,
            "Call failed: Access denied",
            journal="no new entries",
            journal_second="Polkit denied action 'io.github.namar66.SecureProfile1.apply' for caller ':1.42' (challenge=false)",
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual((self.root / "journal-count").read_text().strip(), "2")

    def test_missing_journal_cursor_fails_before_apply_call(self):
        result = self.run_polkit_block(1, "Call failed: Access denied", cursor="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cannot capture secure-profiled journal cursor", output(result))
        self.assertNotIn("su ", self.call_log.read_text())

    def test_readiness_timeout_returns_nonzero_before_build(self):
        write_executable(self.bin / "podman", r'''#!/usr/bin/env bash
printf 'podman %s\n' "$*" >> "${CALL_LOG}"
if [[ " $* " == *" busctl list "* ]]; then
    exit 1
fi
if [[ "${1:-}" == "build" ]]; then
    cat >/dev/null
fi
exit 0
''')
        write_executable(self.bin / "sleep", "#!/usr/bin/env bash\nexit 0\n")
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
        })
        result = subprocess.run(
            ["bash", str(ROOT / "scripts" / "e2e-podman-smoke.sh")],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not become ready after 30 attempts", output(result))
        calls = self.call_log.read_text().splitlines()
        self.assertEqual(sum("busctl list" in call for call in calls), 30)
        self.assertFalse(any("podman exec -i" in call for call in calls))
        self.assertTrue(any("podman rm -f" in call for call in calls))

    def test_image_and_service_failures_are_not_ignored(self):
        content = (ROOT / "scripts" / "e2e-podman-smoke.sh").read_text()
        self.assertIn("registry.fedoraproject.org/fedora:45", content)
        self.assertNotIn("fedora:latest", content)
        self.assertIn("systemctl reload dbus\nsystemctl restart polkit", content)
        self.assertNotIn("systemctl restart polkit || true", content)
        self.assertIn("secureprofilectl --offline lint e2e-smoke", content)
        self.assertIn("--after-cursor", content)
        self.assertIn("Polkit denied action 'io.github.namar66.SecureProfile1.apply'", content)

    def run_full_with_fake_podman(self, phase6_rc, diagnostic_rc=0):
        write_executable(self.bin / "podman", r'''#!/usr/bin/env bash
printf 'podman %s\n' "$*" >> "${CALL_LOG}"
if [[ "${1:-}" == "build" ]]; then
    cat >/dev/null
    exit 0
fi
if [[ "${1:-}" == "exec" && " $* " != *" -i "* && " $* " != *" busctl list "* ]]; then
    exit "${FAKE_DIAGNOSTIC_RC}"
fi
if [[ "${1:-}" == "exec" && " $* " == *" -i "* ]]; then
    input="$(cat)"
    if [[ "${input}" == *"useradd -m e2e-unpriv"* ]]; then
        printf 'Call failed: Access denied\n'
        exit "${FAKE_PHASE6_RC}"
    fi
fi
exit 0
''')
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "FAKE_PHASE6_RC": str(phase6_rc),
            "FAKE_DIAGNOSTIC_RC": str(diagnostic_rc),
        })
        return subprocess.run(
            ["bash", str(ROOT / "scripts" / "e2e-podman-smoke.sh")],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_phase6_failure_collects_diagnostics_and_preserves_container(self):
        result = self.run_full_with_fake_podman(42, diagnostic_rc=1)
        self.assertEqual(result.returncode, 42, output(result))
        output_text = output(result)
        self.assertIn("Phase 6 failed with exit 42", output_text)
        self.assertIn("Collecting phase 6 diagnostics", output_text)
        self.assertIn("retained for diagnostics", output_text)
        for expected in (
            "secure-profiled journal",
            "D-Bus journal",
            "Polkit journal",
            "D-Bus policy (/etc)",
            "Polkit action policy",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, output_text)
        calls = self.call_log.read_text()
        self.assertIn("journalctl -u secure-profiled.service -n 200", calls)
        self.assertIn("journalctl -u dbus.service -u dbus-broker.service", calls)
        self.assertIn("journalctl -u polkit.service", calls)
        self.assertIn("cat /etc/dbus-1/system.d/io.github.namar66.SecureProfile1.conf", calls)
        self.assertNotIn("podman rm -f", calls)

    def test_phase6_success_uses_normal_cleanup(self):
        result = self.run_full_with_fake_podman(0)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("==> SUCCESS: All secure-profiled E2E Podman/systemd checks passed!", output(result))
        self.assertNotIn("Collecting phase 6 diagnostics", output(result))
        self.assertIn("podman rm -f", self.call_log.read_text())


class ResolvedRollbackScriptTest(unittest.TestCase):
    def cleanup_functions(self):
        content = (ROOT / "scripts" / "e2e-resolved-rollback.sh").read_text()
        json_start = content.index("json_query() {")
        json_end = content.index("\n}\n\nwhile", json_start) + 2
        cleanup_start = content.index("cleanup() {")
        cleanup_end = content.index('\n}\n\necho "==> [1/5]', cleanup_start) + 2
        return content[json_start:json_end] + "\n" + content[cleanup_start:cleanup_end]

    def run_cleanup(self, pending, active, invalid_json=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            call_log = root / "calls.log"
            state_file = root / "state.json"
            state_file.write_text(json.dumps({"pending": pending, "active": active, "target": None}))
            write_executable(bin_dir / "secureprofilectl", r'''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with Path(os.environ["CALL_LOG"]).open("a") as stream:
    stream.write("ctl " + " ".join(args) + "\n")
state_path = Path(os.environ["STATE_FILE"])
state = json.loads(state_path.read_text())
cmd = args[0] if args else ""
if cmd == "status":
    if os.environ.get("FAKE_INVALID_JSON") == "1":
        print("not-json")
    else:
        print(json.dumps({"pending_transaction": state["pending"], "active_profile": state["active"]}))
elif cmd == "rollback":
    state["pending"] = None
    state["target"] = None
    state_path.write_text(json.dumps(state))
elif cmd == "apply":
    state["pending"] = {"transaction_id": "tx-restore"}
    state["target"] = args[1]
    state_path.write_text(json.dumps(state))
elif cmd == "confirm":
    state["active"] = state["target"]
    state["pending"] = None
    state["target"] = None
    state_path.write_text(json.dumps(state))
''')
            env = os.environ.copy()
            env.update({
                "PATH": str(bin_dir) + os.pathsep + env["PATH"],
                "CALL_LOG": str(call_log),
                "STATE_FILE": str(state_file),
                "FAKE_INVALID_JSON": "1" if invalid_json else "0",
            })
            harness = self.cleanup_functions() + r'''
INITIAL_ACTIVE="base"
APPLY_ATTEMPTED=1
SUCCESS=0
KEEP_PROFILE=0
PROFILE_CREATED=0
PROFILE_PATH="/nonexistent"
set +e
false
cleanup
'''
            result = subprocess.run(
                ["bash", "-u"],
                input=harness,
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            calls = call_log.read_text() if call_log.exists() else ""
            state = json.loads(state_file.read_text())
            return result, calls, state

    def test_cleanup_rolls_back_pending_transaction(self):
        result, calls, state = self.run_cleanup({"transaction_id": "tx-1"}, "base")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("ctl rollback --transaction tx-1", calls)
        self.assertNotIn("ctl apply", calls)
        self.assertIsNone(state["pending"])

    def test_cleanup_restores_changed_active_profile(self):
        result, calls, state = self.run_cleanup(None, "other")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("ctl apply base --timeout 20", calls)
        self.assertIn("ctl confirm", calls)
        self.assertEqual(state["active"], "base")
        self.assertIsNone(state["pending"])

    def test_cleanup_rejects_invalid_status_json(self):
        result, calls, state = self.run_cleanup({"transaction_id": "tx-1"}, "base", invalid_json=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cannot parse", output(result))
        self.assertNotIn("ctl rollback", calls)
        self.assertNotIn("ctl apply", calls)

    def test_disposable_guard_runs_before_any_live_command(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            call_log = root / "calls.log"
            for name in ("secureprofilectl", "systemctl", "resolvectl"):
                write_executable(bin_dir / name, r'''#!/usr/bin/env bash
printf '%s\n' "$0 $*" >> "${CALL_LOG}"
exit 99
''')
            env = os.environ.copy()
            env.update({
                "PATH": str(bin_dir) + os.pathsep + env["PATH"],
                "CALL_LOG": str(call_log),
            })
            result = subprocess.run(
                ["bash", str(ROOT / "scripts" / "e2e-resolved-rollback.sh")],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--yes-disposable-vm", output(result))
            self.assertFalse(call_log.exists())

    def test_unique_profile_noclobber_offline_lint_and_baseline_are_present(self):
        content = (ROOT / "scripts" / "e2e-resolved-rollback.sh").read_text()
        for expected in (
            'RUN_ID="$(date +%s%N)-$$-${RANDOM}"',
            'PROFILE_NAME="e2e-resolved-rollback-${RUN_ID}"',
            "set -o noclobber",
            "PROFILE_CREATED=1",
            "secureprofilectl --offline lint",
            'PREV_RESOLVED_STATUS="$(resolvectl status)"',
            'POST_RESOLVED_STATUS="$(resolvectl status)"',
            "secureprofilectl rollback --transaction",
            'secureprofilectl apply "${INITIAL_ACTIVE}" --timeout 20',
            "trap cleanup EXIT",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, content)
        self.assertNotIn('PROFILE_NAME="e2e-resolved-rollback-tmp"', content)
        self.assertNotIn("secureprofilectl lint", content)


class SysctlRollbackScriptsTest(unittest.TestCase):
    TX = "11111111-1111-1111-1111-111111111111"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        self.state_file = self.root / "state.json"
        self.state_file.write_text(json.dumps({
            "active_profile": None,
            "pending_transaction": None,
            "recovery_required": False,
            "pending_reboot": False,
            "last_transaction": None,
            "baseline_scopes": {},
        }))
        self.sys_class_net = self.root / "sys-class-net"
        self.proc_conf = self.root / "proc-conf"
        self.snapshots = self.root / "snapshots"
        self.boot_id = self.root / "boot-id"
        self.boot_id.write_text("boot-1\n")
        self.sys_class_net.mkdir()
        self.snapshots.mkdir()
        for scope in ("all", "default", "lo", "enp2s0", "enp2s0.100"):
            interface_conf = self.proc_conf / scope
            interface_conf.mkdir(parents=True)
            (interface_conf / "log_martians").write_text("0\n")
            (interface_conf / "secure_redirects").write_text("1\n")
        for interface in ("lo", "enp2s0", "enp2s0.100"):
            (self.sys_class_net / interface).mkdir()
        write_executable(self.bin / "id", "#!/usr/bin/env bash\nprintf '0\\n'\n")
        write_executable(self.bin / "systemctl", r'''#!/usr/bin/env bash
printf 'sys %s\n' "$*" >> "${CALL_LOG}"
exit "${FAKE_DAEMON_RC:-0}"
''')
        write_executable(self.bin / "secureprofilectl", r'''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with Path(os.environ["CALL_LOG"]).open("a") as stream:
    stream.write("ctl " + " ".join(args) + "\n")
state_path = Path(os.environ["STATE_FILE"])
state = json.loads(state_path.read_text())
proc_conf = Path(os.environ["FAKE_PROC_CONF"])
class_net = Path(os.environ["FAKE_SYS_CLASS_NET"])
snapshots = Path(os.environ["FAKE_SNAPSHOTS_DIR"])
tx = os.environ["FAKE_TX"]
cmd = args[0] if args else ""


def read_value(scope, parameter):
    return (proc_conf / scope / parameter).read_text().strip()


def write_value(scope, parameter, value):
    (proc_conf / scope / parameter).write_text(value + "\n")


def save_state():
    state_path.write_text(json.dumps(state))


if cmd == "status":
    print(json.dumps({key: state.get(key) for key in (
        "active_profile",
        "pending_transaction",
        "recovery_required",
        "pending_reboot",
        "last_transaction",
    )}))
elif cmd == "apply":
    interfaces = sorted(path.name for path in class_net.iterdir())
    non_lo = [interface for interface in interfaces if interface != "lo"]
    baseline_scopes = {
        scope: {
            parameter: read_value(scope, parameter)
            for parameter in ("log_martians", "secure_redirects")
        }
        for scope in ("all", "default")
    }
    entries = []
    for interface in non_lo:
        for parameter in ("log_martians", "secure_redirects"):
            entries.append({
                "interface": interface,
                "parameter": parameter,
                "value": read_value(interface, parameter),
            })
    snapshot_dir = snapshots / tx
    snapshot_dir.mkdir(parents=True)
    (snapshot_dir / "sysctl-interfaces-live.json").write_text(json.dumps(entries))
    state["baseline_scopes"] = baseline_scopes
    state["active_profile"] = None
    state["pending_transaction"] = {"transaction_id": tx}
    state["recovery_required"] = False
    state["pending_reboot"] = False
    save_state()
    for scope in ("all", "default", *non_lo):
        write_value(scope, "log_martians", os.environ.get("FAKE_APPLY_LOG_MARTIANS", "1"))
        write_value(scope, "secure_redirects", os.environ.get("FAKE_APPLY_SECURE_REDIRECTS", "0"))
    if os.environ.get("FAKE_CHANGE_LO") == "1":
        write_value("lo", "log_martians", "1")
    raise SystemExit(int(os.environ.get("FAKE_APPLY_RC", "0")))
elif cmd == "rollback":
    requested = args[args.index("--transaction") + 1]
    pending = state.get("pending_transaction")
    if not isinstance(pending, dict) or pending.get("transaction_id") != requested:
        raise SystemExit(2)
    rollback_rc = int(os.environ.get("FAKE_ROLLBACK_RC", "0"))
    if rollback_rc:
        raise SystemExit(rollback_rc)
    for scope, values in state["baseline_scopes"].items():
        for parameter, value in values.items():
            write_value(scope, parameter, value)
    entries = json.loads((snapshots / requested / "sysctl-interfaces-live.json").read_text())
    for entry in entries:
        write_value(entry["interface"], entry["parameter"], entry["value"])
    if os.environ.get("FAKE_BREAK_RESTORE") == "1":
        write_value("enp2s0", "log_martians", "1")
    state["active_profile"] = None
    state["pending_transaction"] = None
    state["recovery_required"] = False
    state["pending_reboot"] = False
    state["last_transaction"] = {
        "transaction_id": requested,
        "outcome": "rolled_back",
    }
    save_state()
''')

    def tearDown(self):
        self.temp.cleanup()

    def run_script(self, name, out, disposable=True, **fake_env):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "STATE_FILE": str(self.state_file),
            "FAKE_PROC_CONF": str(self.proc_conf),
            "FAKE_SYS_CLASS_NET": str(self.sys_class_net),
            "FAKE_SNAPSHOTS_DIR": str(self.snapshots),
            "FAKE_TX": self.TX,
            "SECURE_PROFILED_TEST_SYS_CLASS_NET": str(self.sys_class_net),
            "SECURE_PROFILED_TEST_PROC_SYS_NET_IPV4_CONF": str(self.proc_conf),
            "SECURE_PROFILED_TEST_SNAPSHOTS_DIR": str(self.snapshots),
            "SECURE_PROFILED_TEST_BOOT_ID_FILE": str(self.boot_id),
        })
        env.update({key: str(value) for key, value in fake_env.items()})
        args = ["bash", str(ROOT / "scripts" / name), "--dir", str(out)]
        if disposable:
            args.append("--yes-disposable-vm")
        return subprocess.run(
            args,
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def run_apply(self, out, **fake_env):
        return self.run_script("e2e-sysctl-rollback-apply.sh", out, **fake_env)

    def run_verify(self, out, **fake_env):
        return self.run_script("e2e-sysctl-rollback-verify.sh", out, **fake_env)

    def test_two_phase_explicit_rollback_restores_exact_baseline(self):
        out = self.root / "evidence"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        self.assertIn("APPLY_PHASE_OK", output(applied))
        self.assertIn("enp2s0.100", (out / "applied-interfaces.txt").read_text())
        snapshot = json.loads((out / "sysctl-interfaces-live.json").read_text())
        self.assertEqual(len(snapshot), 4)
        self.assertTrue(all(entry["interface"] != "lo" for entry in snapshot))
        verified = self.run_verify(out)
        self.assertEqual(verified.returncode, 0, output(verified))
        self.assertIn("PASS: explicit rollback restored every captured value", output(verified))
        self.assertEqual((out / "interface-restore.diff").read_text(), "")
        status = json.loads((out / "after-rollback-status.json").read_text())
        self.assertIsNone(status["pending_transaction"])
        self.assertFalse(status["recovery_required"])
        self.assertEqual(status["last_transaction"]["transaction_id"], self.TX)
        self.assertEqual(status["last_transaction"]["outcome"], "rolled_back")
        exit_codes = (out / "exit-kody.txt").read_text()
        self.assertIn("APPLY_PHASE_EXIT=0\n", exit_codes)
        self.assertIn("ROLLBACK_EXIT=0\n", exit_codes)
        self.assertIn("INTERFACE_DIFF_EXIT=0\n", exit_codes)
        self.assertIn("ROLLBACK_PHASE_EXIT=0\n", exit_codes)
        calls = self.call_log.read_text()
        self.assertIn(f"ctl apply base --timeout 1800", calls)
        self.assertIn(f"ctl rollback --transaction {self.TX}", calls)
        self.assertNotIn("ctl confirm", calls)

    def test_disposable_guard_precedes_live_commands(self):
        for name in ("e2e-sysctl-rollback-apply.sh", "e2e-sysctl-rollback-verify.sh"):
            with self.subTest(name=name):
                out = self.root / name
                result = self.run_script(name, out, disposable=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--yes-disposable-vm", output(result))
                self.assertFalse(out.exists())
                self.assertEqual(self.call_log.read_text(), "")

    def test_existing_output_directory_is_not_overwritten(self):
        out = self.root / "existing"
        out.mkdir()
        sentinel = out / "sentinel"
        sentinel.write_text("preserve")
        result = self.run_apply(out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("choose a new evidence directory", output(result))
        self.assertEqual(sentinel.read_text(), "preserve")
        self.assertNotIn("ctl apply", self.call_log.read_text())

    def test_apply_failure_cleanup_preserves_exit_code_and_rolls_back(self):
        out = self.root / "apply-failure"
        result = self.run_apply(out, FAKE_APPLY_RC=42)
        self.assertEqual(result.returncode, 42, output(result))
        self.assertIn("CLEANUP_ROLLBACK_EXIT=0", (out / "exit-kody.txt").read_text())
        self.assertIn("APPLY_PHASE_EXIT=42", (out / "exit-kody.txt").read_text())
        self.assertIn(f"ctl rollback --transaction {self.TX}", self.call_log.read_text())
        self.assertIsNone(json.loads(self.state_file.read_text())["pending_transaction"])

    def test_apply_mismatch_triggers_cleanup_rollback(self):
        out = self.root / "apply-mismatch"
        result = self.run_apply(out, FAKE_APPLY_SECURE_REDIRECTS=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("expected 0", output(result))
        self.assertIn(f"ctl rollback --transaction {self.TX}", self.call_log.read_text())
        self.assertEqual((self.proc_conf / "enp2s0" / "secure_redirects").read_text(), "1\n")
        self.assertEqual((self.proc_conf / "all" / "secure_redirects").read_text(), "1\n")

    def test_verify_refuses_a_different_boot_before_rollback(self):
        out = self.root / "rebooted"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        self.boot_id.write_text("boot-2\n")
        calls_before = self.call_log.read_text()
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Boot ID changed", output(result))
        self.assertNotIn("ctl rollback", self.call_log.read_text()[len(calls_before):])

    def test_verify_rejects_incomplete_restoration(self):
        out = self.root / "bad-restore"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out, FAKE_BREAK_RESTORE=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("INTERFACE_DIFF_EXIT=1", (out / "exit-kody.txt").read_text())
        self.assertIn("log_martians", (out / "interface-restore.diff").read_text())
        self.assertIn("ROLLBACK_PHASE_EXIT=1", (out / "exit-kody.txt").read_text())

    def test_apply_rejects_loopback_change(self):
        out = self.root / "loopback-change"
        result = self.run_apply(out, FAKE_CHANGE_LO=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("loopback changed", output(result))
        self.assertIn(f"ctl rollback --transaction {self.TX}", self.call_log.read_text())

    def test_verify_rejects_inactive_daemon_after_rollback(self):
        out = self.root / "inactive-daemon"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out, FAKE_DAEMON_RC=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        exit_codes = (out / "exit-kody.txt").read_text()
        self.assertIn("STATUS_EXIT=0\n", exit_codes)
        self.assertNotIn("DAEMON_STATUS_EXIT=0\n", exit_codes)
        self.assertIn("ROLLBACK_PHASE_EXIT=1\n", exit_codes)
        self.assertEqual((out / "interface-restore.diff").read_text(), "")

    def test_verify_preserves_rollback_command_exit_code(self):
        out = self.root / "rollback-failure"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out, FAKE_ROLLBACK_RC=43)
        self.assertEqual(result.returncode, 43, output(result))
        self.assertIn("ROLLBACK_EXIT=43", (out / "exit-kody.txt").read_text())
        self.assertIn("ROLLBACK_PHASE_EXIT=43", (out / "exit-kody.txt").read_text())
        self.assertIsNotNone(json.loads(self.state_file.read_text())["pending_transaction"])


class RecoveryRequiredScriptTest(unittest.TestCase):
    TX = "22222222-2222-2222-2222-222222222222"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        self.etc = self.root / "etc"
        self.state_dir = self.root / "state"
        self.run_root = self.root / "run"
        self.profile_dir = self.etc / "secure-profiled" / "profiles"
        self.profile_dir.mkdir(parents=True)
        self.state_dir.mkdir()
        self.run_root.mkdir()
        self.managed_resolved = self.etc / "systemd" / "resolved.conf.d" / "80-secure-profiled-managed.conf"
        self.managed_resolved.parent.mkdir(parents=True)
        self.managed_resolved.write_text("# Managed by secure-profiled (profile: base)\n[Resolve]\nLLMNR=no\n")
        self.pending_resolved = self.run_root / "systemd" / "resolved.conf.d" / "85-secure-profiled-pending.conf"
        self.fault_path = self.etc / "systemd" / "system" / "systemd-resolved.service.d" / "99-secure-profiled-recovery-test.conf"
        self.dirty_marker = self.state_dir / "resolved-dirty.flag"
        self.boot_id = self.root / "boot-id"
        self.boot_id.write_text("boot-recovery-1\n")
        self.false_bin = self.root / "false"
        write_executable(self.false_bin, "#!/usr/bin/env bash\nexit 1\n")
        self.state_file = self.state_dir / "state.json"
        self.state_file.write_text(json.dumps({
            "active_profile": "base",
            "pending_transaction": None,
            "recovery_required": False,
            "recovery_reason": None,
            "pending_reboot": False,
            "pending_reboot_reasons": [],
            "last_transaction": None,
            "signature_policy": "warn",
            "live_llmnr": "no",
            "watchdog_active": None,
        }))
        (self.state_dir / "snapshots").mkdir()
        (self.run_root / "systemd" / "transient").mkdir(parents=True)
        (self.run_root / "systemd" / "system").mkdir(parents=True)
        write_executable(self.bin / "id", "#!/usr/bin/env bash\nprintf '0\\n'\n")
        (self.bin / "fake_common.py").write_text(textwrap.dedent(r'''
            import json
            import os
            from pathlib import Path

            ETC_ROOT = Path(os.environ["FAKE_ETC_ROOT"])
            STATE_DIR = Path(os.environ["FAKE_STATE_DIR"])
            RUN_ROOT = Path(os.environ["FAKE_RUN_ROOT"])
            FALSE_BIN = os.environ["FAKE_FALSE_BIN"]
            TX = os.environ["FAKE_TX"]
            STATE_FILE = STATE_DIR / "state.json"
            MANAGED_RESOLVED = ETC_ROOT / "systemd" / "resolved.conf.d" / "80-secure-profiled-managed.conf"
            PENDING_RESOLVED = RUN_ROOT / "systemd" / "resolved.conf.d" / "85-secure-profiled-pending.conf"
            FAULT_PATH = ETC_ROOT / "systemd" / "system" / "systemd-resolved.service.d" / "99-secure-profiled-recovery-test.conf"
            DIRTY_MARKER = STATE_DIR / "resolved-dirty.flag"


            def load():
                return json.loads(STATE_FILE.read_text())


            def save(state):
                STATE_FILE.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")


            def log(kind, args):
                with Path(os.environ["CALL_LOG"]).open("a") as stream:
                    stream.write(kind + " " + " ".join(args) + "\n")


            def status(state):
                keys = (
                    "active_profile",
                    "pending_transaction",
                    "recovery_required",
                    "recovery_reason",
                    "pending_reboot",
                    "pending_reboot_reasons",
                    "last_transaction",
                    "signature_policy",
                )
                return {key: state.get(key) for key in keys}


            def watchdog_units():
                for suffix in ("", "-confirm"):
                    for kind in ("timer", "service"):
                        yield suffix, kind, f"secure-profile-rollback-{TX}{suffix}.{kind}"


            def remove_watchdogs():
                for _, _, unit in watchdog_units():
                    for sub in ("systemd/system", "systemd/transient"):
                        (RUN_ROOT / sub / unit).unlink(missing_ok=True)


            def watchdog_is_active(unit, state):
                if not unit.endswith(".timer"):
                    return False
                suffix = "-confirm" if unit.endswith("-confirm.timer") else ""
                return unit.startswith(f"secure-profile-rollback-{TX}") and state.get("watchdog_active") == suffix
        '''))
        write_executable(self.bin / "secureprofilectl", r'''#!/usr/bin/env python3
import json
import os
import shutil
import sys
from pathlib import Path

import fake_common as c

args = sys.argv[1:]
c.log("ctl", args)
state = c.load()

if args[:2] == ["--offline", "lint"]:
    raise SystemExit(int(os.environ.get("FAKE_LINT_RC", "0")))
if args[:2] == ["--offline", "verify"]:
    raise SystemExit(int(os.environ.get("FAKE_VERIFY_RC", "0")))
if args[:2] == ["--offline", "repair"] and args[2:] == ["--exit-recovery"]:
    if state.get("live_llmnr") != "no":
        if os.environ.get("FAKE_NEGATIVE_REPAIR_SUCCESS") == "1":
            raise SystemExit(0)
        print("Refusing to exit recovery: live system still has 1 drifted control(s): resolved:LLMNR", file=sys.stderr)
        raise SystemExit(1)
    final_rc = int(os.environ.get("FAKE_FINAL_REPAIR_RC", "0"))
    if final_rc:
        raise SystemExit(final_rc)
    c.remove_watchdogs()
    state["watchdog_active"] = None
    state["pending_transaction"] = None
    state["recovery_required"] = False
    state["recovery_reason"] = None
    c.save(state)
    print("Cleared recovery_required after passing profile signature and live audit checks")
    raise SystemExit(0)

cmd = args[0] if args else ""
if cmd == "status":
    print(json.dumps(c.status(state)))
elif cmd == "apply":
    apply_rc = int(os.environ.get("FAKE_APPLY_RC", "0"))
    if apply_rc:
        raise SystemExit(apply_rc)
    profile = args[1]
    snapshot = c.STATE_DIR / "snapshots" / c.TX
    snapshot.mkdir(parents=True)
    shutil.copyfile(c.MANAGED_RESOLVED, snapshot / "resolved-etc.conf")
    (snapshot / "resolved-snapshot.flag").write_text("1\n")
    shutil.copyfile(c.ETC_ROOT / "secure-profiled" / "profiles" / f"{profile}.toml", snapshot / "resolved-profile.toml")
    (snapshot / "sysctl-live.json").write_text("{}\n")
    c.PENDING_RESOLVED.parent.mkdir(parents=True, exist_ok=True)
    c.PENDING_RESOLVED.write_text("[Resolve]\nLLMNR=yes\n")
    for _, _, unit in c.watchdog_units():
        (c.RUN_ROOT / "systemd" / "transient" / unit).write_text("[Unit]\n")
    state["watchdog_active"] = "-confirm"
    state["pending_transaction"] = {
        "transaction_id": c.TX,
        "target_profile": profile,
        "target_sha256": "fake-sha",
        "timeout_secs": 1800,
        "phase": "RuntimeApplied",
        "started_epoch_secs": 1,
    }
    state["live_llmnr"] = "yes"
    c.save(state)
elif cmd == "rollback":
    requested = args[args.index("--transaction") + 1]
    if requested != c.TX:
        raise SystemExit(2)
    c.PENDING_RESOLVED.unlink(missing_ok=True)
    if os.environ.get("FAKE_ROLLBACK_SUCCESS") == "1":
        c.remove_watchdogs()
        state["watchdog_active"] = None
        state["pending_transaction"] = None
        state["recovery_required"] = False
        state["recovery_reason"] = None
        state["live_llmnr"] = "no"
        state["last_transaction"] = {"transaction_id": c.TX, "outcome": "rolled_back"}
        c.save(state)
        raise SystemExit(0)
    if c.FAULT_PATH.exists():
        pending = state["pending_transaction"]
        pending["phase"] = "RecoveryRequired"
        state["recovery_required"] = True
        state["recovery_reason"] = "resolved: simulated reload failure"
        state["last_transaction"] = {
            "transaction_id": c.TX,
            "target_profile": pending["target_profile"],
            "outcome": "rollback_failed",
            "reason": "resolved: simulated reload failure",
        }
        c.DIRTY_MARKER.write_text("1\n")
        c.save(state)
        print("Rollback encountered errors (entered RECOVERY_REQUIRED state): resolved: simulated reload failure", file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(2)
elif cmd == "audit":
    drift = state.get("live_llmnr") != "no"
    print(json.dumps([
        {
            "subsystem": "resolved",
            "key": "LLMNR",
            "expected": "no",
            "actual": "yes" if drift else "no",
            "status": "Drift" if drift else "Pass",
            "compliant": not drift,
            "note": None,
        }
    ]))
    raise SystemExit(1 if drift else 0)
else:
    raise SystemExit(2)
''')
        write_executable(self.bin / "systemctl", r'''#!/usr/bin/env python3
import os
import sys

import fake_common as c

args = sys.argv[1:]
c.log("sys", args)
state = c.load()
cmd = args[0] if args else ""
if cmd == "is-active":
    units = [arg for arg in args[1:] if arg != "--quiet"]
    for unit in units:
        if unit in ("secure-profiled.service", "systemd-resolved.service"):
            continue
        if not c.watchdog_is_active(unit, state):
            raise SystemExit(1)
    raise SystemExit(0)
if cmd == "daemon-reload":
    raise SystemExit(0)
if cmd == "show":
    unit = args[1]
    if unit == "systemd-resolved.service" and "--property=ExecReload" in args:
        if c.FAULT_PATH.exists():
            print("ExecReload={ path=" + c.FALSE_BIN + " ; argv[]=false }")
        else:
            print("ExecReload={ path=/usr/lib/systemd/systemd-resolved ; argv[]=resolved }")
        raise SystemExit(0)
    loaded = any((c.RUN_ROOT / sub / unit).exists() for sub in ("systemd/system", "systemd/transient"))
    active = c.watchdog_is_active(unit, state)
    print(f"LoadState={'loaded' if loaded else 'not-found'}")
    print(f"ActiveState={'active' if active else 'inactive'}")
    print(f"SubState={'running' if active else 'dead'}")
    raise SystemExit(0)
if cmd == "reload" and len(args) > 1 and args[1] == "systemd-resolved.service":
    if c.FAULT_PATH.exists():
        print("Job for systemd-resolved.service failed", file=sys.stderr)
        raise SystemExit(1)
    state["live_llmnr"] = "yes" if c.PENDING_RESOLVED.exists() else "no"
    c.save(state)
    raise SystemExit(0)
if cmd == "stop":
    raise SystemExit(0)
raise SystemExit(2)
''')

    def tearDown(self):
        self.temp.cleanup()

    def run_script(self, out, disposable=True, acknowledge=True, **fake_env):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "FAKE_ETC_ROOT": str(self.etc),
            "FAKE_STATE_DIR": str(self.state_dir),
            "FAKE_RUN_ROOT": str(self.run_root),
            "FAKE_FALSE_BIN": str(self.false_bin),
            "FAKE_TX": self.TX,
            "SECURE_PROFILED_TEST_ETC_ROOT": str(self.etc),
            "SECURE_PROFILED_TEST_STATE_DIR": str(self.state_dir),
            "SECURE_PROFILED_TEST_RUN_ROOT": str(self.run_root),
            "SECURE_PROFILED_TEST_FALSE_BIN": str(self.false_bin),
            "SECURE_PROFILED_TEST_BOOT_ID_FILE": str(self.boot_id),
            "SECURE_PROFILED_TEST_RUN_ID": "test-run",
        })
        env.update({key: str(value) for key, value in fake_env.items()})
        args = ["bash", str(ROOT / "scripts" / "vm-recovery-required-test.sh"), "--dir", str(out)]
        if disposable:
            args.append("--yes-disposable-vm")
        if acknowledge:
            args.append("--acknowledge-resolved-reload-fault")
        return subprocess.run(
            args,
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_recovery_workflow_preserves_negative_evidence_and_exits_cleanly(self):
        out = self.root / "evidence"
        result = self.run_script(out)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("RECOVERY_E2E_PASS", output(result))
        exit_codes = (out / "exit-kody.txt").read_text()
        for expected in (
            "APPLY_EXIT=0\n",
            "BASELINE_AUDIT_CLI_EXIT=0\n",
            "APPLIED_AUDIT_CLI_EXIT=1\n",
            "RECOVERY_AUDIT_CLI_EXIT=1\n",
            "FINAL_AUDIT_CLI_EXIT=0\n",
            "ROLLBACK_EXIT=1\n",
            "NEGATIVE_REPAIR_EXIT=1\n",
            "NEGATIVE_STATE_PRESERVED_EXIT=0\n",
            "EXIT_RECOVERY_EXIT=0\n",
            "WATCHDOG_CLEANUP_EXIT=0\n",
            "SNAPSHOT_RETAINED_EXIT=0\n",
            "RECOVERY_PHASE_EXIT=0\n",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, exit_codes)
        self.assertTrue((out / "state-before-negative.json").is_file())
        self.assertEqual((out / "status-before-negative.json").read_bytes(), (out / "status-after-negative.json").read_bytes())
        self.assertEqual((out / "watchdogs-before-negative.txt").read_bytes(), (out / "watchdogs-after-negative.txt").read_bytes())
        self.assertEqual((out / "snapshot-negative.diff").read_text(), "")
        self.assertEqual((out / "snapshot-final.diff").read_text(), "")
        final = json.loads((out / "final-status.json").read_text())
        self.assertEqual(final["active_profile"], "base")
        self.assertIsNone(final["pending_transaction"])
        self.assertFalse(final["recovery_required"])
        self.assertEqual(final["last_transaction"]["outcome"], "rollback_failed")
        self.assertTrue((self.state_dir / "snapshots" / self.TX).is_dir())
        self.assertFalse(self.fault_path.exists())
        self.assertFalse(self.dirty_marker.exists())
        self.assertFalse((self.profile_dir / "recovery-required-resolved-test-run.toml").exists())
        calls = self.call_log.read_text()
        self.assertIn("ctl apply recovery-required-resolved-test-run --timeout 1800", calls)
        self.assertIn(f"ctl rollback --transaction {self.TX}", calls)
        self.assertEqual(calls.count("ctl --offline repair --exit-recovery"), 2)
        self.assertNotIn("ctl confirm", calls)

    def test_both_guards_are_required_before_live_commands(self):
        for disposable, acknowledge in ((False, True), (True, False), (False, False)):
            with self.subTest(disposable=disposable, acknowledge=acknowledge):
                out = self.root / f"guard-{disposable}-{acknowledge}"
                result = self.run_script(out, disposable=disposable, acknowledge=acknowledge)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(out.exists())
                self.assertEqual(self.call_log.read_text(), "")

    def test_existing_fault_dropin_is_not_overwritten(self):
        self.fault_path.parent.mkdir(parents=True)
        self.fault_path.write_text("sentinel\n")
        out = self.root / "existing-fault"
        result = self.run_script(out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to overwrite existing fault drop-in", output(result))
        self.assertEqual(self.fault_path.read_text(), "sentinel\n")
        self.assertFalse(out.exists())
        self.assertEqual(self.call_log.read_text(), "")

    def test_apply_failure_does_not_trigger_cleanup_rollback_or_repair(self):
        out = self.root / "apply-failure"
        result = self.run_script(out, FAKE_APPLY_RC=41)
        self.assertEqual(result.returncode, 41, output(result))
        calls = self.call_log.read_text()
        self.assertNotIn("ctl rollback", calls)
        self.assertNotIn("ctl --offline repair", calls)
        self.assertIn("APPLY_EXIT=41\n", (out / "exit-kody.txt").read_text())
        self.assertIn("RECOVERY_PHASE_EXIT=41\n", (out / "exit-kody.txt").read_text())

    def test_unexpected_rollback_success_fails_the_scenario(self):
        out = self.root / "rollback-success"
        result = self.run_script(out, FAKE_ROLLBACK_SUCCESS=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("Rollback unexpectedly succeeded", output(result))
        self.assertIn("ROLLBACK_EXIT=0\n", (out / "exit-kody.txt").read_text())

    def test_unexpected_negative_repair_success_fails_the_scenario(self):
        out = self.root / "negative-success"
        result = self.run_script(out, FAKE_NEGATIVE_REPAIR_SUCCESS=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("Negative exit-recovery unexpectedly succeeded", output(result))
        self.assertIn("NEGATIVE_REPAIR_EXIT=0\n", (out / "exit-kody.txt").read_text())

    def test_final_repair_failure_preserves_exit_code_and_recovery_state(self):
        out = self.root / "final-repair-failure"
        result = self.run_script(out, FAKE_FINAL_REPAIR_RC=42)
        self.assertEqual(result.returncode, 42, output(result))
        self.assertIn("EXIT_RECOVERY_EXIT=42\n", (out / "exit-kody.txt").read_text())
        self.assertIn("RECOVERY_PHASE_EXIT=42\n", (out / "exit-kody.txt").read_text())
        state = json.loads(self.state_file.read_text())
        self.assertTrue(state["recovery_required"])
        self.assertIsNotNone(state["pending_transaction"])
        self.assertEqual(self.call_log.read_text().count("ctl --offline repair --exit-recovery"), 2)

    def test_verify_failure_preserves_exit_code_before_apply(self):
        out = self.root / "verify-failure"
        result = self.run_script(out, FAKE_VERIFY_RC=23)
        self.assertEqual(result.returncode, 23, output(result))
        self.assertIn("VERIFY_BASE_PREFLIGHT_EXIT=23\n", (out / "exit-kody.txt").read_text())
        self.assertNotIn("ctl apply", self.call_log.read_text())

    def test_lint_failure_preserves_exit_code_before_apply(self):
        out = self.root / "lint-failure"
        result = self.run_script(out, FAKE_LINT_RC=24)
        self.assertEqual(result.returncode, 24, output(result))
        self.assertIn("LINT_TEMPORARY_PROFILE_EXIT=24\n", (out / "exit-kody.txt").read_text())
        self.assertNotIn("ctl apply", self.call_log.read_text())

    def test_baseline_drift_refuses_before_apply(self):
        state = json.loads(self.state_file.read_text())
        state["live_llmnr"] = "yes"
        self.state_file.write_text(json.dumps(state))
        out = self.root / "baseline-drift"
        result = self.run_script(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertNotIn("ctl apply", self.call_log.read_text())
        self.assertFalse(self.fault_path.exists())


class LiveSystemDiffTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        self.state_file = self.root / "state.json"
        self.state_file.write_text(json.dumps({"pending": None, "target": None}))
        write_executable(self.bin / "secureprofilectl", r'''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with Path(os.environ["CALL_LOG"]).open("a") as stream:
    stream.write("ctl " + " ".join(args) + "\n")
state_path = Path(os.environ["STATE_FILE"])
state = json.loads(state_path.read_text())
if args and args[0] == "--offline":
    args = args[1:]
cmd = args[0] if args else ""
if cmd == "status":
    print(json.dumps({
        "active_profile": "base",
        "pending_transaction": state["pending"],
        "recovery_required": False,
    }))
elif cmd == "apply":
    state["pending"] = {"transaction_id": "tx-1"}
    state["target"] = args[1]
    state_path.write_text(json.dumps(state))
elif cmd == "confirm":
    rc = int(os.environ.get("FAKE_CONFIRM_RC", "0"))
    if rc == 0:
        state["pending"] = None
        state["target"] = None
        state_path.write_text(json.dumps(state))
    raise SystemExit(rc)
elif cmd == "rollback":
    state["pending"] = None
    state["target"] = None
    state_path.write_text(json.dumps(state))
elif cmd == "posture":
    print("Score: 100")
elif cmd == "audit":
    print(json.dumps([
        {"subsystem": "sysctl", "key": "net.ipv4.conf.all.log_martians"},
        {"subsystem": "sysctl", "key": "net.ipv4.conf.all.secure_redirects"},
    ]))
''')
        write_executable(self.bin / "systemctl", r'''#!/usr/bin/env bash
printf 'sys %s\n' "$*" >> "${CALL_LOG}"
case "${1:-}" in
    is-system-running)
        printf '%s\n' running
        ;;
    is-active)
        exit 1
        ;;
esac
exit 0
''')
        write_executable(self.bin / "sysctl", "#!/usr/bin/env bash\nprintf '%s\\n' 'kernel.kptr_restrict = 1'\n")
        write_executable(self.bin / "find", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "ip", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "ss", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "journalctl", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "dmesg", "#!/usr/bin/env bash\nexit 1\n")
        write_executable(self.bin / "resolvectl", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "getenforce", "#!/usr/bin/env bash\nprintf '%s\\n' Enforcing\n")
        write_executable(self.bin / "sestatus", "#!/usr/bin/env bash\nprintf '%s\\n' 'SELinux status: enabled'\n")
        write_executable(self.bin / "ausearch", "#!/usr/bin/env bash\nprintf '%s\\n' '<no matches>'\n")
        self.sys_class_net = self.root / "sys-class-net"
        self.proc_conf = self.root / "proc-conf"
        for interface, log_martians, secure_redirects in (
            ("lo", "0", "1"),
            ("enp2s0", "1", "0"),
        ):
            (self.sys_class_net / interface).mkdir(parents=True)
            interface_conf = self.proc_conf / interface
            interface_conf.mkdir(parents=True)
            (interface_conf / "log_martians").write_text(log_martians + "\n")
            (interface_conf / "secure_redirects").write_text(secure_redirects + "\n")

    def tearDown(self):
        self.temp.cleanup()

    def run_diff(self, args, confirm_rc=0):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "STATE_FILE": str(self.state_file),
            "FAKE_CONFIRM_RC": str(confirm_rc),
            "SECURE_PROFILED_TEST_SYS_CLASS_NET": str(self.sys_class_net),
            "SECURE_PROFILED_TEST_PROC_SYS_NET_IPV4_CONF": str(self.proc_conf),
        })
        return subprocess.run(
            ["bash", str(ROOT / "scripts" / "live-system-diff.sh"), *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_capture_and_apply_requires_disposable_guard(self):
        out = self.root / "guarded"
        result = self.run_diff(["capture-and-apply", "--profile", "base", "--dir", str(out)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--yes-disposable-vm", output(result))
        self.assertFalse(out.exists())
        self.assertNotIn("ctl apply", self.call_log.read_text())

    def test_existing_output_directory_is_not_overwritten(self):
        out = self.root / "existing"
        out.mkdir()
        sentinel = out / "sentinel"
        sentinel.write_text("preserve")
        result = self.run_diff([
            "capture-and-apply",
            "--profile",
            "base",
            "--dir",
            str(out),
            "--yes-disposable-vm",
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite", output(result))
        self.assertEqual(sentinel.read_text(), "preserve")
        self.assertNotIn("ctl apply", self.call_log.read_text())

    def test_confirm_failure_rolls_back_pending_transaction(self):
        out = self.root / "rollback"
        result = self.run_diff([
            "capture-and-apply",
            "--profile",
            "base",
            "--dir",
            str(out),
            "--yes-disposable-vm",
            "--acknowledge-one-way",
        ], confirm_rc=1)
        self.assertNotEqual(result.returncode, 0, output(result))
        calls = self.call_log.read_text()
        self.assertIn("ctl apply base --timeout 60 --acknowledge-one-way", calls)
        self.assertIn("ctl confirm", calls)
        self.assertIn("ctl rollback", calls)
        self.assertIsNone(json.loads(self.state_file.read_text())["pending"])

    def test_snapshot_contains_selinux_and_refuses_overwrite(self):
        out = self.root / "snapshots"
        args = ["snapshot", "--dir", str(out), "--label", "baseline"]
        result = self.run_diff(args)
        self.assertEqual(result.returncode, 0, output(result))
        selinux = out / "baseline" / "selinux.txt"
        original = selinux.read_bytes()
        self.assertIn(b"Enforcing", original)
        self.assertIn(b"SELinux status: enabled", original)
        self.assertIn(b"<no matches>", original)
        result = self.run_diff(args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite", output(result))
        self.assertEqual(selinux.read_bytes(), original)

    def test_capture_and_apply_asserts_non_loopback_interfaces(self):
        out = self.root / "interface-pass"
        result = self.run_diff([
            "capture-and-apply",
            "--profile",
            "base",
            "--dir",
            str(out),
            "--yes-disposable-vm",
            "--acknowledge-one-way",
        ])
        self.assertEqual(result.returncode, 0, output(result))
        evidence = (out / "after-apply" / "interface-sysctl.txt").read_text()
        self.assertIn("PASS enp2s0 log_martians=1", evidence)
        self.assertIn("PASS enp2s0 secure_redirects=0", evidence)
        self.assertNotIn("PASS lo ", evidence)
        self.assertNotIn("FAIL lo ", evidence)
        report = (out / "report-after-apply.txt").read_text()
        self.assertIn("non-loopback interface sysctls", report)
        self.assertIn("PASS enp2s0 secure_redirects=0", report)

    def test_interface_mismatch_returns_nonzero_after_confirm(self):
        (self.proc_conf / "enp2s0" / "secure_redirects").write_text("1\n")
        out = self.root / "interface-failure"
        result = self.run_diff([
            "capture-and-apply",
            "--profile",
            "base",
            "--dir",
            str(out),
            "--yes-disposable-vm",
            "--acknowledge-one-way",
        ])
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("FAIL enp2s0 secure_redirects=1 expected=0", output(result))
        self.assertIn("confirmed profile remains applied", output(result))

    def test_post_reboot_asserts_non_loopback_interfaces(self):
        out = self.root / "interface-reboot"
        for label in ("baseline", "after-apply"):
            result = self.run_diff([
                "snapshot",
                "--dir",
                str(out),
                "--label",
                label,
            ])
            self.assertEqual(result.returncode, 0, output(result))
        result = self.run_diff(["post-reboot", "--dir", str(out)])
        self.assertEqual(result.returncode, 0, output(result))
        evidence = (out / "after-reboot" / "interface-sysctl.txt").read_text()
        self.assertIn("PASS enp2s0 log_martians=1", evidence)
        self.assertIn("PASS enp2s0 secure_redirects=0", evidence)
        self.assertNotIn("PASS lo ", evidence)

    def test_selinux_is_included_in_diff_reports(self):
        content = (ROOT / "scripts" / "live-system-diff.sh").read_text()
        self.assertIn("sysctl.txt selinux.txt journal-errors.txt", content)
        self.assertIn("trap cleanup_capture_apply EXIT", content)


class RebootPendingScriptTest(unittest.TestCase):
    TX = "33333333-3333-3333-3333-333333333333"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.call_log = self.root / "calls.log"
        self.call_log.touch()
        self.etc = self.root / "etc"
        self.state_dir = self.root / "state"
        self.run_root = self.root / "run"
        self.profile_dir = self.etc / "secure-profiled" / "profiles"
        self.profile_dir.mkdir(parents=True)
        self.state_dir.mkdir()
        self.run_root.mkdir()
        (self.state_dir / "snapshots").mkdir()
        (self.run_root / "systemd" / "transient").mkdir(parents=True)
        (self.run_root / "systemd" / "system").mkdir(parents=True)
        self.managed_sysctl = self.etc / "sysctl.d" / "80-secure-profiled-managed.conf"
        self.managed_sysctl.parent.mkdir(parents=True)
        self.managed_sysctl.write_text("# Managed by secure-profiled (profile: base)\nkernel.kptr_restrict = 1\n")
        self.managed_resolved = self.etc / "systemd" / "resolved.conf.d" / "80-secure-profiled-managed.conf"
        self.managed_resolved.parent.mkdir(parents=True)
        self.managed_resolved.write_text("# Managed by secure-profiled (profile: base)\n[Resolve]\nLLMNR=no\n")
        self.boot_id = self.root / "boot-id"
        self.boot_id.write_text("boot-reboot-1\n")
        self.uptime = self.root / "uptime"
        self.uptime.write_text("1.0 1.0\n")
        self.kptr = self.root / "kptr-restrict"
        self.kptr.write_text("1\n")
        self.state_file = self.state_dir / "state.json"
        self.state_file.write_text(json.dumps({
            "active_profile": "base",
            "profile_sha256": "base-sha",
            "pending_transaction": None,
            "recovery_required": False,
            "recovery_reason": None,
            "pending_reboot": False,
            "pending_reboot_reasons": [],
            "last_transaction": None,
            "signature_policy": "warn",
            "watchdog_active": None,
            "history": [],
        }))
        (self.state_dir / "firewalld-owned.json").write_text(json.dumps({
            "managed_zone": "public",
            "owned_runtime_services": [],
            "owned_permanent_services": [],
            "managed_services": ["ssh"],
        }))
        self.sys_class_net = self.root / "sys-class-net"
        self.proc_conf = self.root / "proc-conf"
        for scope, log_martians, secure_redirects in (
            ("all", "1", "0"),
            ("default", "1", "0"),
            ("lo", "0", "1"),
            ("enp2s0", "1", "0"),
        ):
            if scope not in {"all", "default"}:
                (self.sys_class_net / scope).mkdir(parents=True)
            scope_conf = self.proc_conf / scope
            scope_conf.mkdir(parents=True)
            (scope_conf / "log_martians").write_text(log_martians + "\n")
            (scope_conf / "secure_redirects").write_text(secure_redirects + "\n")
        write_executable(self.bin / "id", "#!/usr/bin/env bash\nprintf '0\\n'\n")
        write_executable(self.bin / "sync", "#!/usr/bin/env bash\nexit 0\n")
        write_executable(self.bin / "getenforce", "#!/usr/bin/env bash\nprintf 'Enforcing\\n'\n")
        write_executable(self.bin / "ausearch", "#!/usr/bin/env bash\nprintf '<no matches>\\n'\n")
        write_executable(self.bin / "journalctl", "#!/usr/bin/env bash\nprintf 'startup completed\\n'\n")
        (self.bin / "fake_common.py").write_text(textwrap.dedent(r'''
            import json
            import os
            from pathlib import Path

            ETC_ROOT = Path(os.environ["FAKE_ETC_ROOT"])
            STATE_DIR = Path(os.environ["FAKE_STATE_DIR"])
            RUN_ROOT = Path(os.environ["FAKE_RUN_ROOT"])
            BOOT_ID = Path(os.environ["FAKE_BOOT_ID"])
            UPTIME = Path(os.environ["FAKE_UPTIME"])
            KPTR = Path(os.environ["FAKE_KPTR"])
            TX = os.environ["FAKE_TX"]
            STATE_FILE = STATE_DIR / "state.json"


            def load():
                return json.loads(STATE_FILE.read_text())


            def save(state):
                STATE_FILE.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")


            def log(kind, args):
                with Path(os.environ["CALL_LOG"]).open("a") as stream:
                    stream.write(kind + " " + " ".join(args) + "\n")


            def status(state):
                keys = (
                    "active_profile",
                    "profile_sha256",
                    "pending_transaction",
                    "recovery_required",
                    "recovery_reason",
                    "pending_reboot",
                    "pending_reboot_reasons",
                    "last_transaction",
                    "signature_policy",
                )
                return {key: state.get(key) for key in keys}


            def watchdog_units():
                for suffix in ("", "-confirm"):
                    for kind in ("timer", "service"):
                        yield suffix, kind, f"secure-profile-rollback-{TX}{suffix}.{kind}"


            def remove_watchdogs():
                for _, _, unit in watchdog_units():
                    for sub in ("systemd/system", "systemd/transient"):
                        (RUN_ROOT / sub / unit).unlink(missing_ok=True)


            def watchdog_is_active(unit, state):
                if not unit.endswith(".timer"):
                    return False
                suffix = "-confirm" if unit.endswith("-confirm.timer") else ""
                return unit.startswith(f"secure-profile-rollback-{TX}") and state.get("watchdog_active") == suffix


            def simulate_reboot():
                state = load()
                if os.environ.get("FAKE_SKIP_BOOT_ID_CHANGE") != "1":
                    BOOT_ID.write_text("boot-reboot-2\n")
                UPTIME.write_text("0.0 0.0\n")
                for path in RUN_ROOT.rglob("*"):
                    if path.is_file():
                        path.unlink()
                state["watchdog_active"] = None
                mode = os.environ.get("FAKE_STARTUP_MODE", "rollback")
                pending = state.get("pending_transaction")
                if mode == "rollback" and isinstance(pending, dict):
                    KPTR.write_text("1\n")
                    state["pending_transaction"] = None
                    state["recovery_required"] = False
                    state["recovery_reason"] = None
                    state["last_transaction"] = {
                        "transaction_id": TX,
                        "target_profile": pending["target_profile"],
                        "outcome": "rolled_back",
                        "reason": "Rolled back via daemon-startup (user: root)",
                    }
                    state["history"].append({
                        "transaction_id": TX,
                        "action": "rollback",
                        "outcome": "success",
                        "source": "daemon-startup",
                    })
                elif mode == "confirm" and isinstance(pending, dict):
                    state["active_profile"] = pending["target_profile"]
                    state["profile_sha256"] = "temporary-sha"
                    state["pending_transaction"] = None
                    state["last_transaction"] = {
                        "transaction_id": TX,
                        "target_profile": pending["target_profile"],
                        "outcome": "confirmed",
                        "reason": None,
                    }
                    state["history"].append({
                        "transaction_id": TX,
                        "action": "confirm",
                        "outcome": "success",
                        "source": "daemon-startup",
                    })
                if os.environ.get("FAKE_SURVIVING_WATCHDOG") == "1":
                    for _, _, unit in watchdog_units():
                        (RUN_ROOT / "systemd" / "transient" / unit).write_text("[Unit]\n")
                    state["watchdog_active"] = "-confirm"
                save(state)
        '''))
        write_executable(self.bin / "secureprofilectl", r'''#!/usr/bin/env python3
import json
import os
import shutil
import sys

import fake_common as c

args = sys.argv[1:]
c.log("ctl", args)
state = c.load()
if args[:2] in (["--offline", "lint"], ["--offline", "verify"]):
    raise SystemExit(int(os.environ.get("FAKE_OFFLINE_RC", "0")))
cmd = args[0] if args else ""
if cmd == "status":
    print(json.dumps(c.status(state)))
elif cmd == "history":
    print(json.dumps(state.get("history", [])))
elif cmd == "apply":
    apply_rc = int(os.environ.get("FAKE_APPLY_RC", "0"))
    if apply_rc:
        raise SystemExit(apply_rc)
    profile = args[1]
    snapshot = c.STATE_DIR / "snapshots" / c.TX
    snapshot.mkdir(parents=True)
    shutil.copyfile(c.ETC_ROOT / "secure-profiled" / "profiles" / f"{profile}.toml", snapshot / "resolved-profile.toml")
    (snapshot / "sysctl-live.json").write_text('{"kernel.kptr_restrict": "1"}\n')
    (snapshot / "sysctl-interfaces-live.json").write_text('[]\n')
    (snapshot / "units-manifest.json").write_text('{"previous_units": [], "new_units": []}\n')
    (snapshot / "resolved-snapshot.flag").write_text("1\n")
    (snapshot / "firewalld.json").write_text('{"previous_zone": "public"}\n')
    pending_sysctl = c.RUN_ROOT / "sysctl.d" / "85-secure-profiled-pending.conf"
    pending_sysctl.parent.mkdir(parents=True, exist_ok=True)
    pending_sysctl.write_text("kernel.kptr_restrict = 2\n")
    for _, _, unit in c.watchdog_units():
        (c.RUN_ROOT / "systemd" / "transient" / unit).write_text("[Unit]\n")
    state["watchdog_active"] = "-confirm"
    state["pending_transaction"] = {
        "transaction_id": c.TX,
        "target_profile": profile,
        "target_sha256": "temporary-sha",
        "timeout_secs": 120,
        "phase": "RuntimeApplied",
        "started_epoch_secs": 1,
    }
    state["history"].append({
        "transaction_id": c.TX,
        "action": "apply",
        "outcome": "success",
        "source": "local",
    })
    c.KPTR.write_text("2\n")
    c.save(state)
elif cmd == "audit":
    actual = c.KPTR.read_text().strip()
    drift = actual != "1"
    print(json.dumps([{
        "subsystem": "sysctl",
        "key": "kernel.kptr_restrict",
        "expected": "1",
        "actual": actual,
        "status": "Drift" if drift else "Pass",
        "compliant": not drift,
    }]))
    raise SystemExit(1 if drift else 0)
elif cmd in ("confirm", "rollback", "repair"):
    raise SystemExit(97)
else:
    raise SystemExit(2)
''')
        write_executable(self.bin / "systemctl", r'''#!/usr/bin/env python3
import os
import sys

import fake_common as c

args = sys.argv[1:]
c.log("sys", args)
state = c.load()
cmd = args[0] if args else ""
if cmd == "is-active":
    units = [arg for arg in args[1:] if arg != "--quiet"]
    for unit in units:
        if unit in ("secure-profiled.service", "systemd-resolved.service"):
            continue
        if not c.watchdog_is_active(unit, state):
            raise SystemExit(1)
    raise SystemExit(0)
if cmd == "show":
    unit = args[1]
    loaded = any((c.RUN_ROOT / sub / unit).exists() for sub in ("systemd/system", "systemd/transient"))
    active = c.watchdog_is_active(unit, state)
    print(f"LoadState={'loaded' if loaded else 'not-found'}")
    print(f"ActiveState={'active' if active else 'inactive'}")
    print(f"SubState={'running' if active else 'dead'}")
    raise SystemExit(0)
if cmd == "reboot":
    rc = int(os.environ.get("FAKE_REBOOT_RC", "0"))
    if rc:
        raise SystemExit(rc)
    c.simulate_reboot()
    raise SystemExit(0)
raise SystemExit(2)
''')
        write_executable(self.bin / "sleep", r'''#!/usr/bin/env python3
import os
import sys

import fake_common as c

args = sys.argv[1:]
c.log("sleep", args)
if os.environ.get("FAKE_LATE_ROLLBACK") == "1":
    state = c.load()
    state["history"].append({
        "transaction_id": c.TX,
        "action": "rollback",
        "outcome": "success",
        "source": "watchdog",
    })
    c.save(state)
''')

    def tearDown(self):
        self.temp.cleanup()

    def run_script(self, name, out, disposable=True, acknowledge=True, selinux=True, **fake_env):
        env = os.environ.copy()
        env.update({
            "PATH": str(self.bin) + os.pathsep + env["PATH"],
            "CALL_LOG": str(self.call_log),
            "FAKE_ETC_ROOT": str(self.etc),
            "FAKE_STATE_DIR": str(self.state_dir),
            "FAKE_RUN_ROOT": str(self.run_root),
            "FAKE_BOOT_ID": str(self.boot_id),
            "FAKE_UPTIME": str(self.uptime),
            "FAKE_KPTR": str(self.kptr),
            "FAKE_TX": self.TX,
            "SECURE_PROFILED_TEST_ETC_ROOT": str(self.etc),
            "SECURE_PROFILED_TEST_STATE_DIR": str(self.state_dir),
            "SECURE_PROFILED_TEST_RUN_ROOT": str(self.run_root),
            "SECURE_PROFILED_TEST_BOOT_ID_FILE": str(self.boot_id),
            "SECURE_PROFILED_TEST_UPTIME_FILE": str(self.uptime),
            "SECURE_PROFILED_TEST_KPTR_FILE": str(self.kptr),
            "SECURE_PROFILED_TEST_SYS_CLASS_NET": str(self.sys_class_net),
            "SECURE_PROFILED_TEST_PROC_SYS_NET_IPV4_CONF": str(self.proc_conf),
            "SECURE_PROFILED_TEST_RUN_ID": "test-run",
            "SECURE_PROFILED_TEST_OBSERVE_SECONDS": "135",
        })
        env.update({key: str(value) for key, value in fake_env.items()})
        args = ["bash", str(ROOT / "scripts" / name), "--dir", str(out)]
        if disposable:
            args.append("--yes-disposable-vm")
        if acknowledge and name.endswith("apply.sh"):
            args.append("--acknowledge-reboot")
        if selinux:
            args.append("--require-selinux-enforcing")
        return subprocess.run(
            args,
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def run_apply(self, out, **kwargs):
        return self.run_script("vm-reboot-pending-apply.sh", out, **kwargs)

    def run_verify(self, out, **kwargs):
        return self.run_script("vm-reboot-pending-verify.sh", out, acknowledge=False, **kwargs)

    def test_reboot_workflow_preserves_evidence_and_cleans_watchdog(self):
        out = self.root / "evidence"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        self.assertIn("APPLY_PHASE_OK", output(applied))
        verified = self.run_verify(out)
        self.assertEqual(verified.returncode, 0, output(verified))
        self.assertIn("REBOOT_PENDING_E2E_PASS", output(verified))
        exit_codes = (out / "exit-kody.txt").read_text()
        for expected in (
            "APPLY_EXIT=0\n",
            "APPLIED_AUDIT_CLI_EXIT=1\n",
            "EVIDENCE_COMPLETE_EXIT=0\n",
            "REBOOT_COMMAND_EXIT=0\n",
            "APPLY_PHASE_EXIT=0\n",
            "BOOT_ID_CHANGED_EXIT=0\n",
            "INITIAL_HISTORY_EXIT=0\n",
            "FINAL_HISTORY_EXIT=0\n",
            "INITIAL_WATCHDOG_CLEANUP_EXIT=0\n",
            "FINAL_WATCHDOG_CLEANUP_EXIT=0\n",
            "SNAPSHOT_DIFF_EXIT=0\n",
            "FINAL_AUDIT_CLI_EXIT=0\n",
            "SELINUX_FINAL_EXIT=0\n",
            "VERIFY_PHASE_EXIT=0\n",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, exit_codes)
        self.assertEqual((out / "snapshot-after-reboot.diff").read_text(), "")
        self.assertEqual((out / "baseline-persistent.json").read_bytes(), (out / "final-persistent.json").read_bytes())
        final = json.loads((out / "final-status.json").read_text())
        self.assertEqual(final["active_profile"], "base")
        self.assertEqual(final["profile_sha256"], "base-sha")
        self.assertIsNone(final["pending_transaction"])
        self.assertEqual(final["last_transaction"]["outcome"], "rolled_back")
        history = json.loads((out / "final-history.json").read_text())
        self.assertEqual(len([entry for entry in history if entry["action"] == "rollback"]), 1)
        self.assertFalse([entry for entry in history if entry["action"] == "confirm"])
        self.assertFalse((self.profile_dir / "reboot-pending-test-run.toml").exists())
        self.assertTrue((self.state_dir / "snapshots" / self.TX).is_dir())
        calls = self.call_log.read_text()
        self.assertIn("sys reboot --no-block", calls)
        self.assertNotIn("ctl confirm", calls)
        self.assertNotIn("ctl rollback", calls)

    def test_verify_accepts_loss_of_post_reboot_exit_trap(self):
        out = self.root / "lost-exit-trap"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        exit_codes = out / "exit-kody.txt"
        lines = [
            line for line in exit_codes.read_text().splitlines()
            if not line.startswith(("APPLY_PHASE_EXIT=", "REBOOT_COMMAND_EXIT=", "REBOOT_SYNC_EXIT="))
        ]
        exit_codes.write_text("\n".join(lines) + "\n")
        verified = self.run_verify(out)
        self.assertEqual(verified.returncode, 0, output(verified))
        remaining = exit_codes.read_text()
        self.assertIn("EVIDENCE_COMPLETE_EXIT=0\n", remaining)
        self.assertIn("PRE_REBOOT_SYNC_EXIT=0\n", remaining)
        self.assertNotIn("APPLY_PHASE_EXIT=", remaining)
        self.assertNotIn("REBOOT_COMMAND_EXIT=", remaining)

    def test_verify_rejects_legacy_log_without_pre_reboot_completion_marker(self):
        out = self.root / "legacy-incomplete-log"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        exit_codes = out / "exit-kody.txt"
        lines = [
            line for line in exit_codes.read_text().splitlines()
            if not line.startswith(("EVIDENCE_COMPLETE_EXIT=", "APPLY_PHASE_EXIT=", "REBOOT_SYNC_EXIT="))
        ]
        exit_codes.write_text("\n".join(lines) + "\n")
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("missing EVIDENCE_COMPLETE_EXIT=0", output(result))
        self.assertTrue((self.profile_dir / "reboot-pending-test-run.toml").exists())

    def test_verify_rejects_recorded_reboot_failure(self):
        out = self.root / "recorded-reboot-failure"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        exit_codes = out / "exit-kody.txt"
        original = exit_codes.read_text()
        updated = original.replace("REBOOT_COMMAND_EXIT=0\n", "REBOOT_COMMAND_EXIT=42\n")
        self.assertNotEqual(original, updated)
        exit_codes.write_text(updated)
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("REBOOT_COMMAND_EXIT failure", output(result))
        self.assertTrue((self.profile_dir / "reboot-pending-test-run.toml").exists())

    def test_apply_guards_precede_live_commands(self):
        for disposable, acknowledge in ((False, True), (True, False), (False, False)):
            with self.subTest(disposable=disposable, acknowledge=acknowledge):
                out = self.root / f"guard-{disposable}-{acknowledge}"
                result = self.run_apply(out, disposable=disposable, acknowledge=acknowledge)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(out.exists())
                self.assertEqual(self.call_log.read_text(), "")

    def test_verify_guard_precedes_live_commands(self):
        out = self.root / "verify-guard"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        self.call_log.write_text("")
        result = self.run_verify(out, disposable=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--yes-disposable-vm", output(result))
        self.assertEqual(self.call_log.read_text(), "")

    def test_silent_confirm_fails_and_preserves_temporary_profile(self):
        out = self.root / "silent-confirm"
        applied = self.run_apply(out, FAKE_STARTUP_MODE="confirm")
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertTrue((self.profile_dir / "reboot-pending-test-run.toml").exists())
        self.assertNotIn("TEMP_PROFILE_CLEANUP_EXIT=0", (out / "exit-kody.txt").read_text())

    def test_pending_transaction_after_reboot_fails(self):
        out = self.root / "still-pending"
        applied = self.run_apply(out, FAKE_STARTUP_MODE="pending")
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIsNotNone(json.loads(self.state_file.read_text())["pending_transaction"])
        self.assertTrue((self.profile_dir / "reboot-pending-test-run.toml").exists())

    def test_surviving_watchdog_fails(self):
        out = self.root / "surviving-watchdog"
        applied = self.run_apply(out, FAKE_SURVIVING_WATCHDOG="1")
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("Watchdog", output(result))
        self.assertTrue((self.profile_dir / "reboot-pending-test-run.toml").exists())

    def test_changed_snapshot_evidence_fails(self):
        out = self.root / "changed-snapshot"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        snapshot_profile = self.state_dir / "snapshots" / self.TX / "resolved-profile.toml"
        snapshot_profile.write_text("changed\n")
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("SNAPSHOT_DIFF_EXIT=1", (out / "exit-kody.txt").read_text())
        self.assertNotEqual((out / "snapshot-after-reboot.diff").read_text(), "")

    def test_late_watchdog_history_fails(self):
        out = self.root / "late-watchdog"
        applied = self.run_apply(out)
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out, FAKE_LATE_ROLLBACK="1")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertNotIn("FINAL_HISTORY_EXIT=0", (out / "exit-kody.txt").read_text())

    def test_same_boot_is_rejected(self):
        out = self.root / "same-boot"
        applied = self.run_apply(out, FAKE_SKIP_BOOT_ID_CHANGE="1")
        self.assertEqual(applied.returncode, 0, output(applied))
        result = self.run_verify(out)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("Boot ID did not change", output(result))

    def test_reboot_failure_preserves_exit_code_and_evidence(self):
        out = self.root / "reboot-failure"
        result = self.run_apply(out, FAKE_REBOOT_RC="42")
        self.assertEqual(result.returncode, 42, output(result))
        exit_codes = (out / "exit-kody.txt").read_text()
        self.assertIn("REBOOT_COMMAND_EXIT=42\n", exit_codes)
        self.assertIn("APPLY_PHASE_EXIT=42\n", exit_codes)
        self.assertTrue((self.profile_dir / "reboot-pending-test-run.toml").exists())
        self.assertIsNotNone(json.loads(self.state_file.read_text())["pending_transaction"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
