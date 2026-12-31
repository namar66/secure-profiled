import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAPTURE_SH = ROOT / "scripts" / "vm-suite-capture.sh"
RUNNER_PY = ROOT / "scripts" / "vm-suite-runner.py"
FEDORA_TOML = ROOT / "scripts" / "vm-suite.fedora.toml.example"


def load_runner_module():
    spec = importlib.util.spec_from_file_location("vm_suite_runner", RUNNER_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vm_suite_runner"] = mod
    spec.loader.exec_module(mod)
    return mod


runner = load_runner_module()


def write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


class FakeEnv:
    """Hermetic fake libvirt/qemu-img/ssh/scp/cp/git environment for unit tests."""

    def __init__(self, tmp_root: Path, vm_name: str = "fedora45-sp") -> None:
        self.root = tmp_root
        self.vm_name = vm_name
        self.bin_dir = tmp_root / "fake-bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir = tmp_root / "fake-state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.storage_root = tmp_root / "sp-suite"
        self.source_dir = tmp_root / "source-vm"
        self.source_dir.mkdir(parents=True, exist_ok=True)
        self.repo_dir = tmp_root / "fake-repo"
        (self.repo_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "scripts" / "dummy.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")

        self.source_disk = self.source_dir / f"{vm_name}.qcow2"
        self.source_nvram = self.source_dir / f"{vm_name}-VARS.fd"
        self.source_disk.write_bytes(b"QCOW2-FAKE-BASE-IMAGE-BYTES")
        self.source_nvram.write_bytes(b"UEFI-VARS-CLEAN-STATE")

        self.ssh_key = tmp_root / "id_ed25519_test"
        self.ssh_key.write_text("FAKE-PRIVATE-KEY\n", encoding="utf-8")
        self.known_hosts_src = tmp_root / "known_hosts.src"
        self.known_hosts_src.write_text("192.168.122.45 ssh-ed25519 AAAAFakeKey\n", encoding="utf-8")

        self.log_file = self.state_dir / "calls.jsonl"
        self.vm_state_file = self.state_dir / "vm_state.json"
        self.xml_file = self.state_dir / "domain.xml"
        self.behavior_file = self.state_dir / "behavior.json"

        self.set_vm_state({"state": "shut off", "boot_counter": 0})
        self.set_behavior({})
        self.set_domain_xml(
            disk_path=self.source_disk,
            nvram_path=self.source_nvram,
            serial_path=self.storage_root / "work" / f"{vm_name}-serial.log",
        )
        self._install_fake_binaries()

    def set_vm_state(self, data: dict) -> None:
        self.vm_state_file.write_text(json.dumps(data), encoding="utf-8")

    def get_vm_state(self) -> dict:
        return json.loads(self.vm_state_file.read_text(encoding="utf-8"))

    def set_behavior(self, data: dict) -> None:
        self.behavior_file.write_text(json.dumps(data), encoding="utf-8")

    def set_domain_xml(self, *, disk_path: Path, nvram_path: Path | None, serial_path: Path) -> None:
        nvram_xml = f"    <nvram>{nvram_path}</nvram>\n" if nvram_path is not None else ""
        xml = textwrap.dedent(
            f"""\
            <domain type='kvm'>
              <name>{self.vm_name}</name>
              <os>
                <type arch='x86_64' machine='q35'>hvm</type>
            {nvram_xml}  </os>
              <devices>
                <disk type='file' device='disk'>
                  <driver name='qemu' type='qcow2'/>
                  <source file='{disk_path}'/>
                  <target dev='vda' bus='virtio'/>
                </disk>
                <serial type='pty'>
                  <log file='{serial_path}' append='off'/>
                  <target port='0'/>
                </serial>
              </devices>
            </domain>
            """
        )
        self.xml_file.write_text(xml, encoding="utf-8")

    def point_domain_to_work(self) -> None:
        self.set_domain_xml(
            disk_path=self.storage_root / "work" / f"{self.vm_name}-run.qcow2",
            nvram_path=self.storage_root / "work" / f"{self.vm_name}-run-VARS.fd",
            serial_path=self.storage_root / "work" / f"{self.vm_name}-serial.log",
        )

    def env(self) -> dict[str, str]:
        e = os.environ.copy()
        e["PATH"] = f"{self.bin_dir}:{e.get('PATH', '')}"
        e["FAKE_STATE_DIR"] = str(self.state_dir)
        e["FAKE_STORAGE_ROOT"] = str(self.storage_root)
        return e

    def read_calls(self) -> list[dict]:
        if not self.log_file.exists():
            return []
        return [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _install_fake_binaries(self) -> None:
        # Fake virsh
        write_executable(
            self.bin_dir / "virsh",
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import json, os, sys
                from pathlib import Path

                state_dir = Path(os.environ["FAKE_STATE_DIR"])
                vm_state_file = state_dir / "vm_state.json"
                xml_file = state_dir / "domain.xml"
                behavior_file = state_dir / "behavior.json"
                calls_file = state_dir / "calls.jsonl"

                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "virsh", "args": args}) + "\\n")

                # Strip -c <uri>
                cmd_args = list(args)
                if len(cmd_args) >= 2 and cmd_args[0] == "-c":
                    cmd_args = cmd_args[2:]

                sub = cmd_args[0] if cmd_args else ""
                st = json.loads(vm_state_file.read_text(encoding="utf-8"))
                beh = json.loads(behavior_file.read_text(encoding="utf-8"))

                if sub == "domstate":
                    print(st["state"])
                    sys.exit(0)
                elif sub == "dumpxml":
                    print(xml_file.read_text(encoding="utf-8"), end="")
                    sys.exit(0)
                elif sub == "define":
                    new_xml_path = Path(cmd_args[1])
                    xml_file.write_text(new_xml_path.read_text(encoding="utf-8"), encoding="utf-8")
                    print(f"Domain '{st.get('name', 'vm')}' defined from {new_xml_path}")
                    sys.exit(0)
                elif sub == "start":
                    st["state"] = "running"
                    st["boot_counter"] = int(st.get("boot_counter", 0)) + 1
                    vm_state_file.write_text(json.dumps(st), encoding="utf-8")
                    # Write fake serial console log
                    serial_path = Path(os.environ["FAKE_STORAGE_ROOT"]) / "work" / f"{cmd_args[1]}-serial.log"
                    serial_path.parent.mkdir(parents=True, exist_ok=True)
                    serial_path.write_text(f"BOOT #{st['boot_counter']} SERIAL CONSOLE OK\\n", encoding="utf-8")
                    sys.exit(0)
                elif sub == "reboot":
                    st["boot_counter"] = int(st.get("boot_counter", 0)) + 1
                    vm_state_file.write_text(json.dumps(st), encoding="utf-8")
                    sys.exit(0)
                elif sub in ("shutdown", "destroy"):
                    st["state"] = "shut off"
                    vm_state_file.write_text(json.dumps(st), encoding="utf-8")
                    sys.exit(0)
                elif sub == "domifaddr":
                    ip = beh.get("domifaddr_ip", "192.168.122.77")
                    print(" Name       MAC address          Protocol     Address")
                    print("-------------------------------------------------------------------------------")
                    print(f" vnet0      52:54:00:11:22:33    ipv4         {ip}/24")
                    sys.exit(0)
                else:
                    print(f"unsupported fake virsh subcommand: {sub}", file=sys.stderr)
                    sys.exit(1)
                """
            ),
        )

        # Fake qemu-img
        write_executable(
            self.bin_dir / "qemu-img",
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import json, os, shutil, sys
                from pathlib import Path

                state_dir = Path(os.environ["FAKE_STATE_DIR"])
                behavior_file = state_dir / "behavior.json"
                calls_file = state_dir / "calls.jsonl"

                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "qemu-img", "args": args}) + "\\n")

                beh = json.loads(behavior_file.read_text(encoding="utf-8"))
                sub = args[0] if args else ""
                if sub == "check":
                    if beh.get("qemu_check_fail"):
                        print("ERROR: Leaked clusters detected!", file=sys.stderr)
                        sys.exit(3)
                    print("No errors were found on the image.")
                    sys.exit(0)
                elif sub == "create":
                    # Last arg is output path
                    out = Path(args[-1])
                    backing = args[args.index("-b") + 1] if "-b" in args else ""
                    out.write_text(f"FAKE-OVERLAY backing={backing}\\n", encoding="utf-8")
                    sys.exit(0)
                elif sub == "convert":
                    src = Path(args[-2])
                    dst = Path(args[-1])
                    dst.write_bytes(b"COMPRESSED:" + src.read_bytes())
                    sys.exit(0)
                else:
                    print(f"unsupported fake qemu-img: {sub}", file=sys.stderr)
                    sys.exit(1)
                """
            ),
        )

        # Fake ssh
        write_executable(
            self.bin_dir / "ssh",
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import json, os, sys, time
                from pathlib import Path

                state_dir = Path(os.environ["FAKE_STATE_DIR"])
                vm_state_file = state_dir / "vm_state.json"
                behavior_file = state_dir / "behavior.json"
                calls_file = state_dir / "calls.jsonl"

                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "ssh", "args": args}) + "\\n")

                remote_cmd = args[-1] if args else ""
                st = json.loads(vm_state_file.read_text(encoding="utf-8"))
                beh = json.loads(behavior_file.read_text(encoding="utf-8"))

                if remote_cmd == "cat /proc/sys/kernel/random/boot_id":
                    print(f"boot-uuid-{st.get('boot_counter', 0)}")
                    sys.exit(0)
                if remote_cmd.startswith("getenforce"):
                    print(beh.get("selinux_mode", "Enforcing"))
                    sys.exit(0)
                if "ausearch -m AVC" in remote_cmd:
                    if beh.get("emit_avc"):
                        print("time->Thu Dec 31 11:00:00 2026")
                        print("type=AVC msg=audit(1:2): avc:  denied  { write } for pid=123 comm=secure-profiled")
                    else:
                        print("<no matches>")
                    sys.exit(0)
                if "journalctl" in remote_cmd:
                    print("Dec 31 11:00:00 fedora secure-profiled[1]: started")
                    sys.exit(0)
                if "cat '/var/lib/secure-profiled/state.json'" in remote_cmd or "cat /var/lib/secure-profiled/state.json" in remote_cmd:
                    print('{"active_profile": "base"}')
                    sys.exit(0)
                if "cat '/var/lib/secure-profiled/audit.jsonl'" in remote_cmd or "cat /var/lib/secure-profiled/audit.jsonl" in remote_cmd:
                    print('{"event": "confirm"}')
                    sys.exit(0)
                if "sp-scripts.tar.gz" in remote_cmd or "sp-source.tar.gz" in remote_cmd or "mkdir -p" in remote_cmd:
                    sys.exit(0)
                if "SELF_REBOOT_CMD" in remote_cmd:
                    # Simulate guest initiating reboot and dropping SSH with exit code 255
                    st["boot_counter"] = int(st.get("boot_counter", 0)) + 1
                    vm_state_file.write_text(json.dumps(st), encoding="utf-8")
                    print("Reboot requested by guest script")
                    sys.exit(255)
                if "HANG_FOREVER_CMD" in remote_cmd:
                    time.sleep(10)
                    sys.exit(0)
                if "FAIL_ONCE_CMD" in remote_cmd:
                    marker = state_dir / "fail_once_done"
                    if not marker.exists():
                        marker.write_text("1", encoding="utf-8")
                        print("transient failure on attempt 1", file=sys.stderr)
                        sys.exit(1)
                    print("passed on attempt 2")
                    sys.exit(0)
                if "ALWAYS_FAIL_CMD" in remote_cmd:
                    print("boom", file=sys.stderr)
                    sys.exit(1)
                if "STAGE_BUILD_CMD" in remote_cmd:
                    print("RPM built and installed cleanly")
                    sys.exit(0)
                if "STAGE_VERIFY_CMD" in remote_cmd:
                    print("secureprofilectl 1.6.0-beta1")
                    sys.exit(0)

                print(f"executed: {remote_cmd}")
                sys.exit(0)
                """
            ),
        )

        # Fake scp
        write_executable(
            self.bin_dir / "scp",
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import json, os, sys
                from pathlib import Path

                state_dir = Path(os.environ["FAKE_STATE_DIR"])
                calls_file = state_dir / "calls.jsonl"
                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "scp", "args": args}) + "\\n")
                # If copying from remote to local directory, drop a sample evidence file
                if len(args) >= 2 and ":" in args[-2] and ":" not in args[-1]:
                    dest = Path(args[-1])
                    dest.mkdir(parents=True, exist_ok=True)
                    (dest / "evidence.txt").write_text("collected evidence\\n", encoding="utf-8")
                sys.exit(0)
                """
            ),
        )

        # Fake git (for deterministic git rev-parse / git archive in temp repo)
        write_executable(
            self.bin_dir / "git",
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import json, os, sys, tarfile
                from pathlib import Path

                state_dir = Path(os.environ["FAKE_STATE_DIR"])
                calls_file = state_dir / "calls.jsonl"
                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "git", "args": args}) + "\\n")

                if args[:2] == ["rev-parse", "--short=12"]:
                    print("c4d0721abc12")
                    sys.exit(0)
                if args[:1] == ["archive"]:
                    out = Path(args[args.index("-o") + 1])
                    with tarfile.open(out, "w:gz") as tf:
                        readme = state_dir / "dummy-readme.txt"
                        readme.write_text("hello\\n", encoding="utf-8")
                        tf.add(readme, arcname="README.md")
                    sys.exit(0)
                print(f"unsupported fake git: {args}", file=sys.stderr)
                sys.exit(1)
                """
            ),
        )

        # Fake cp wrapper that handles --reflink=always even on ext4/tmpfs while delegating normal cp
        write_executable(
            self.bin_dir / "cp",
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import json, os, shutil, sys
                from pathlib import Path

                state_dir = Path(os.environ["FAKE_STATE_DIR"])
                calls_file = state_dir / "calls.jsonl"
                args = sys.argv[1:]
                if "--reflink=always" in args:
                    with calls_file.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"bin": "cp", "args": args}) + "\\n")
                    pos = [a for a in args if not a.startswith("-")]
                    shutil.copyfile(pos[-2], pos[-1])
                    sys.exit(0)
                os.execv("/bin/cp", ["/bin/cp", *args])
                """
            ),
        )


class VmSuiteCaptureAndRunnerTests(unittest.TestCase):
    def _capture_golden(self, fake: FakeEnv, extra_args: list[str] | None = None) -> subprocess.CompletedProcess:
        cmd = [
            str(CAPTURE_SH),
            "--vm",
            fake.vm_name,
            "--storage-root",
            str(fake.storage_root),
            "--known-hosts",
            str(fake.known_hosts_src),
        ]
        if extra_args:
            cmd.extend(extra_args)
        return subprocess.run(cmd, env=fake.env(), capture_output=True, text=True, check=False)

    def _write_suite_toml(self, fake: FakeEnv, body: str) -> Path:
        suite_path = fake.root / "suite.toml"
        suite_path.write_text(body, encoding="utf-8")
        return suite_path

    def _run_runner(self, fake: FakeEnv, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(RUNNER_PY), *args],
            env=fake.env(),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_example_fedora_toml_parses_and_expands_cleanly(self):
        cfg = runner.parse_suite_config(FEDORA_TOML)
        self.assertEqual(cfg.vm.name, "fedora45-sp")
        self.assertEqual(cfg.vm.reset_mode, "overlay")
        jobs = runner.expand_jobs(cfg)
        job_ids = [j.job_id for j in jobs]
        self.assertIn("systemd-least-privilege__run01", job_ids)
        self.assertIn("systemd-least-privilege__run02", job_ids)
        self.assertIn("profile-reboot-matrix__server-hardened__run01", job_ids)
        self.assertIn("firewalld-f04__run02", job_ids)
        reboot_test = next(t for t in cfg.tests if t.id == "reboot-pending")
        self.assertTrue(reboot_test.phases[1].expect_self_reboot)
        self.assertFalse(reboot_test.phases[1].reboot_after)
        matrix_test = next(t for t in cfg.tests if t.id == "profile-reboot-matrix")
        self.assertTrue(matrix_test.phases[0].reboot_after)
        self.assertEqual(len(matrix_test.matrix), 9)

    def test_render_template_preserves_bash_braces(self):
        rendered = runner.render_template(
            "echo ${HOME} && awk '{print $1}' {work_dir}/out && echo {item}",
            {"work_dir": "/var/tmp/sp-job/evidence", "item": "base"},
        )
        self.assertEqual(rendered, "echo ${HOME} && awk '{print $1}' /var/tmp/sp-job/evidence/out && echo base")

    def test_capture_refuses_running_vm_and_corrupted_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            fake.set_vm_state({"state": "running", "boot_counter": 1})
            res = self._capture_golden(fake)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("must be 'shut off'", res.stderr)
            self.assertFalse((fake.storage_root / "os-golden" / fake.vm_name).exists())

            fake.set_vm_state({"state": "shut off", "boot_counter": 1})
            fake.set_behavior({"qemu_check_fail": True})
            res2 = self._capture_golden(fake)
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("qemu-img check failed", res2.stderr)
            self.assertFalse((fake.storage_root / "os-golden" / fake.vm_name).exists())

    def test_capture_locks_0444_creates_backup_and_requires_force_to_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            backup_dir = Path(tmp) / "backups"
            res = self._capture_golden(fake, ["--backup-dir", str(backup_dir)])
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)

            golden_dir = fake.storage_root / "os-golden" / fake.vm_name
            for fname in (
                f"{fake.vm_name}-os.qcow2",
                f"{fake.vm_name}-os-VARS.fd",
                f"{fake.vm_name}-domain.xml",
                "manifest.json",
                "SHA256SUMS",
            ):
                p = golden_dir / fname
                self.assertTrue(p.is_file(), msg=f"Missing {fname}")
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o444)

            self.assertTrue((golden_dir / "known_hosts").is_file())
            backup_subdirs = list(backup_dir.iterdir())
            self.assertEqual(len(backup_subdirs), 1)
            self.assertTrue((backup_subdirs[0] / f"{fake.vm_name}-os.compressed.qcow2").is_file())
            self.assertTrue((backup_subdirs[0] / "SHA256SUMS").is_file())

            # Refuses overwrite without --force
            res_dup = self._capture_golden(fake)
            self.assertNotEqual(res_dup.returncode, 0)
            self.assertIn("--force", res_dup.stderr)

            # Succeeds with --force
            res_force = self._capture_golden(fake, ["--force"])
            self.assertEqual(res_force.returncode, 0, msg=res_force.stderr)

    def test_verify_golden_catches_writable_and_tampered_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "verify-test"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "t1"
                cmd = "echo ok"
                """,
            )
            res_ok = self._run_runner(fake, ["verify-golden", "--suite", str(suite)])
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)

            disk = fake.storage_root / "os-golden" / fake.vm_name / f"{fake.vm_name}-os.qcow2"
            os.chmod(disk, 0o644)
            res_writable = self._run_runner(fake, ["verify-golden", "--suite", str(suite)])
            self.assertEqual(res_writable.returncode, 2)
            self.assertIn("must be read-only", res_writable.stderr)

            disk.write_bytes(b"TAMPERED")
            os.chmod(disk, 0o444)
            res_tampered = self._run_runner(fake, ["verify-golden", "--suite", str(suite)])
            self.assertEqual(res_tampered.returncode, 2)
            self.assertIn("SHA-256 mismatch", res_tampered.stderr)

    def test_safety_guard_blocks_domain_pointing_to_golden(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            # Deliberately misconfigure domain XML to point directly at os-golden!
            fake.set_domain_xml(
                disk_path=fake.storage_root / "os-golden" / fake.vm_name / f"{fake.vm_name}-os.qcow2",
                nvram_path=fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd",
                serial_path=fake.storage_root / "work" / f"{fake.vm_name}-serial.log",
            )
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "safety-test"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "t1"
                cmd = "echo ok"
                """,
            )
            res = self._run_runner(fake, ["run", "--suite", str(suite), "--repo-root", str(fake.repo_dir)])
            self.assertEqual(res.returncode, 2)
            self.assertIn("SAFETY BLOCK", res.stderr)
            # Ensure virsh start was NEVER called
            starts = [c for c in fake.read_calls() if c["bin"] == "virsh" and "start" in c["args"]]
            self.assertEqual(starts, [])

    def test_stage_creation_and_reuse_plus_overlay_reboot_host_and_auto_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()

            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "full-flow"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "auto"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                reset_mode = "overlay"
                boot_timeout_secs = 10
                reboot_timeout_secs = 10
                shutdown_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = true
                build_cmd = "STAGE_BUILD_CMD"
                verify_cmd = "STAGE_VERIFY_CMD"
                timeout_secs = 30

                [[tests]]
                id = "reboot-host"
                mode = "guest"
                repeat = 2
                phases = [
                  {{ name = "apply", cmd = "echo apply {{work_dir}}", reboot_after = true }},
                  {{ name = "verify", cmd = "echo verify {{work_dir}}" }},
                ]

                [[tests]]
                id = "self-reboot"
                mode = "guest"
                repeat = 1
                phases = [
                  {{ name = "apply", cmd = "SELF_REBOOT_CMD {{work_dir}}", expect_self_reboot = true }},
                  {{ name = "verify", cmd = "echo post-self-reboot" }},
                ]

                [[tests]]
                id = "host-side"
                mode = "host"
                repeat = 1
                cmd = "echo host_target={{ssh_user}}@{{ssh_host}} > {{host_log_dir}}/host-proof.txt"
                """,
            )

            # 1. Stage once
            res_stage = self._run_runner(fake, ["stage", "--suite", str(suite), "--repo-root", str(fake.repo_dir)])
            self.assertEqual(res_stage.returncode, 0, msg=res_stage.stderr + res_stage.stdout)
            staged_dir = fake.storage_root / "staged" / fake.vm_name / "c4d0721abc12"
            self.assertTrue((staged_dir / f"{fake.vm_name}-staged.qcow2").is_file())
            self.assertEqual(stat.S_IMODE((staged_dir / f"{fake.vm_name}-staged.qcow2").stat().st_mode), 0o444)

            # 2. Run suite (should reuse staged image without rebuilding!)
            run_dir = Path(tmp) / "run-01"
            res_run = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--run-dir", str(run_dir), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(res_run.returncode, 0, msg=res_run.stderr + res_run.stdout)
            self.assertIn("Reusing verified staged image", res_run.stdout)

            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(len(state["jobs"]), 4)
            for j in state["jobs"]:
                self.assertEqual(j["status"], "passed", msg=j)

            # Verify boot_id changed across both reboot_after and expect_self_reboot
            rb_job = next(j for j in state["jobs"] if j["job_id"] == "reboot-host__run01")
            self.assertEqual(len(rb_job["boot_ids"]), 2)
            self.assertNotEqual(rb_job["boot_ids"][0], rb_job["boot_ids"][1])

            sr_job = next(j for j in state["jobs"] if j["job_id"] == "self-reboot__run01")
            self.assertEqual(len(sr_job["boot_ids"]), 2)
            self.assertNotEqual(sr_job["boot_ids"][0], sr_job["boot_ids"][1])

            # Verify host-mode job resolved auto IP from fake domifaddr
            host_proof = (run_dir / "artifacts" / "host-side__run01" / "host-proof.txt").read_text(encoding="utf-8")
            self.assertIn("host_target=root@192.168.122.77", host_proof)

            # Verify qemu-img create was called for stage + 4 jobs (5 times)
            creates = [c for c in fake.read_calls() if c["bin"] == "qemu-img" and c["args"][0] == "create"]
            self.assertEqual(len(creates), 5)
            # And status subcommand works
            res_status = self._run_runner(fake, ["status", "--run-dir", str(run_dir)])
            self.assertEqual(res_status.returncode, 0)
            self.assertIn("self-reboot__run01", res_status.stdout)

    def test_reflink_mode_resume_retry_failed_and_only_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()

            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "resume-flow"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                reset_mode = "reflink"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "alpha"
                cmd = "echo alpha ok"

                [[tests]]
                id = "flaky"
                cmd = "FAIL_ONCE_CMD"

                [[tests]]
                id = "beta"
                cmd = "echo beta ok"
                """,
            )
            run_dir = Path(tmp) / "run-resume"
            # Run only alpha and flaky first -> alpha passes, flaky fails, beta stays pending
            res1 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--run-dir",
                    str(run_dir),
                    "--only",
                    "alpha*,flaky*",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res1.returncode, 1)
            st1 = {j["job_id"]: j for j in json.loads((run_dir / "state.json").read_text())["jobs"]}
            self.assertEqual(st1["alpha__run01"]["status"], "passed")
            self.assertEqual(st1["flaky__run01"]["status"], "failed")
            self.assertEqual(st1["beta__run01"]["status"], "pending")

            # Verify cp --reflink=always was used
            reflinks = [c for c in fake.read_calls() if c["bin"] == "cp" and "--reflink=always" in c["args"]]
            self.assertEqual(len(reflinks), 2)

            # Resume with --retry-failed: skips alpha (stays 1 attempt), retries flaky (passes on attempt 2), runs beta
            res2 = self._run_runner(
                fake,
                ["run", "--resume", str(run_dir), "--retry-failed", "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stderr + res2.stdout)
            st2 = {j["job_id"]: j for j in json.loads((run_dir / "state.json").read_text())["jobs"]}
            self.assertEqual(st2["alpha__run01"]["attempts"], 1)
            self.assertEqual(st2["flaky__run01"]["status"], "passed")
            self.assertEqual(st2["flaky__run01"]["attempts"], 2)
            self.assertEqual(st2["beta__run01"]["status"], "passed")
            self.assertTrue((run_dir / "artifacts" / "flaky__run01" / "attempt-1" / "meta.json").is_file())

    def test_timeout_captures_serial_log_and_continues_and_selinux_avc_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            fake.set_behavior({"emit_avc": True})

            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "timeout-and-avc"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                require_selinux_enforcing = true
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "hang-test"
                timeout_secs = 1
                cmd = "HANG_FOREVER_CMD"

                [[tests]]
                id = "avc-blocked"
                timeout_secs = 10
                allow_avc = false
                cmd = "echo script exited zero"

                [[tests]]
                id = "avc-allowed"
                timeout_secs = 10
                allow_avc = true
                cmd = "echo script exited zero"
                """,
            )
            run_dir = Path(tmp) / "run-edge"
            res = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--run-dir", str(run_dir), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(res.returncode, 1)
            st = {j["job_id"]: j for j in json.loads((run_dir / "state.json").read_text())["jobs"]}

            # 1. Timed out job captured serial log and did not abort subsequent jobs
            self.assertEqual(st["hang-test__run01"]["status"], "timed_out")
            serial_artifact = run_dir / "artifacts" / "hang-test__run01" / "serial.log"
            self.assertTrue(serial_artifact.is_file())
            self.assertIn("SERIAL CONSOLE OK", serial_artifact.read_text(encoding="utf-8"))

            # 2. SELinux AVC denial failed avc-blocked even though script exited 0
            self.assertEqual(st["avc-blocked__run01"]["status"], "failed")
            self.assertEqual(st["avc-blocked__run01"]["avc_count"], 1)
            self.assertIn("AVC", st["avc-blocked__run01"]["failure_reason"])

            # 3. allow_avc = true allowed avc-allowed to pass while still recording avc_count
            self.assertEqual(st["avc-allowed__run01"]["status"], "passed")
            self.assertEqual(st["avc-allowed__run01"]["avc_count"], 1)

    def test_configure_vm_dry_run_redefines_xml_and_blocks_running_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "cfg-vm"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "t1"
                cmd = "echo ok"
                """,
            )

            # 1. Refuses configure-vm before os-golden backup exists
            res_no_golden = self._run_runner(fake, ["configure-vm", "--suite", str(suite)])
            self.assertEqual(res_no_golden.returncode, 2)
            self.assertIn("does not exist", res_no_golden.stderr)

            # Capture golden backup (domain XML still points to source-vm/)
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            original_xml = fake.xml_file.read_text(encoding="utf-8")

            # 2. Refuses configure-vm if VM is running
            fake.set_vm_state({"state": "running", "boot_counter": 1})
            res_running = self._run_runner(fake, ["configure-vm", "--suite", str(suite)])
            self.assertEqual(res_running.returncode, 2)
            self.assertIn("must be 'shut off'", res_running.stderr)
            fake.set_vm_state({"state": "shut off", "boot_counter": 1})

            # 3. --dry-run shows diff without modifying domain XML
            res_dry = self._run_runner(fake, ["configure-vm", "--suite", str(suite), "--dry-run"])
            self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
            self.assertIn(f"{fake.vm_name}-run.qcow2", res_dry.stdout)
            self.assertIn("Dry-run mode", res_dry.stdout)
            self.assertEqual(fake.xml_file.read_text(encoding="utf-8"), original_xml)

            # 4. Real configure-vm --init-work redefines XML and materializes work/ overlay + VARS.fd
            res_apply = self._run_runner(fake, ["configure-vm", "--suite", str(suite), "--init-work"])
            self.assertEqual(res_apply.returncode, 0, msg=res_apply.stderr + res_apply.stdout)
            disks, nvram, serial = runner.parse_domain_xml(fake.xml_file.read_text(encoding="utf-8"))
            self.assertEqual(disks[0], fake.storage_root / "work" / f"{fake.vm_name}-run.qcow2")
            self.assertEqual(nvram, fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd")
            self.assertEqual(serial, fake.storage_root / "work" / f"{fake.vm_name}-serial.log")
            self.assertTrue((fake.storage_root / "work" / f"{fake.vm_name}-run.qcow2").is_file())
            self.assertTrue((fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)

