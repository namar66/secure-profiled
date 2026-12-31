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
                elif sub == "shutdown":
                    st["state"] = "shut off"
                    vm_state_file.write_text(json.dumps(st), encoding="utf-8")
                    sys.exit(0)
                elif sub == "destroy":
                    if beh.get("destroy_fail"):
                        print("error: failed to destroy domain", file=sys.stderr)
                        sys.exit(1)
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
                import json, os, subprocess, sys, time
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
                    if beh.get("getenforce_fail"):
                        print("getenforce: command not found", file=sys.stderr)
                        sys.exit(127)
                    mode_seq = beh.get("selinux_mode_sequence")
                    if mode_seq:
                        idx_file = state_dir / "getenforce_idx.txt"
                        idx = int(idx_file.read_text(encoding="utf-8")) if idx_file.exists() else 0
                        idx_file.write_text(str(idx + 1), encoding="utf-8")
                        print(mode_seq[min(idx, len(mode_seq) - 1)])
                        sys.exit(0)
                    by_boot = beh.get("selinux_mode_by_boot")
                    if by_boot:
                        boot_key = str(st.get("boot_counter", 0))
                        print(by_boot.get(boot_key, beh.get("selinux_mode", "Enforcing")))
                        sys.exit(0)
                    print(beh.get("selinux_mode", "Enforcing"))
                    sys.exit(0)
                if "test -r" in remote_cmd and "sp-ausearch.ckpt" in remote_cmd:
                    if beh.get("ckpt_unreadable"):
                        sys.exit(1)
                    sys.exit(0)
                if "ausearch" in remote_cmd:
                    # Handle checkpoint initialization vs post-job query realistically
                    is_init = "rm -f" in remote_cmd and "--checkpoint" in remote_cmd
                    if beh.get("ausearch_missing"):
                        print("sudo: ausearch: command not found", file=sys.stderr)
                        sys.exit(127)
                    if is_init:
                        if beh.get("ausearch_init_empty_rc0"):
                            sys.exit(0)
                        if beh.get("ausearch_init_with_avc"):
                            print("time->Thu Dec 31 11:00:00 2026")
                            print("type=AVC msg=audit(1:1): avc:  denied  { read } for pid=42 comm=boot-init")
                            sys.exit(0)
                        # Checkpoint init always succeeds with exit 1 + <no matches> on clean boot
                        print("<no matches>", file=sys.stderr)
                        sys.exit(1)
                    if beh.get("ausearch_error"):
                        print("Error opening /var/log/audit/audit.log: Permission denied", file=sys.stderr)
                        sys.exit(1)
                    if beh.get("emit_avc") or (beh.get("emit_pre_reboot_avc") and "--checkpoint" in remote_cmd):
                        print("time->Thu Dec 31 11:00:00 2026")
                        print("type=AVC msg=audit(1:2): avc:  denied  { write } for pid=123 comm=secure-profiled")
                        sys.exit(0)
                    print("<no matches>", file=sys.stderr)
                    sys.exit(1)
                if "journalctl" in remote_cmd:
                    print("Dec 31 11:00:00 fedora secure-profiled[1]: started")
                    sys.exit(0)
                if "cat '/var/lib/secure-profiled/state.json'" in remote_cmd or "cat /var/lib/secure-profiled/state.json" in remote_cmd:
                    print('{"active_profile": "base"}')
                    sys.exit(0)
                if "cat '/var/lib/secure-profiled/audit.jsonl'" in remote_cmd or "cat /var/lib/secure-profiled/audit.jsonl" in remote_cmd:
                    print('{"event": "confirm"}')
                    sys.exit(0)
                if "sp-scripts.tar.gz" in remote_cmd:
                    if beh.get("extract_fail"):
                        # Run actual bash precedence check with tar forced to fail!
                        test_cmd = remote_cmd.replace("tar -xzf", "false")
                        test_cmd = test_cmd.replace("/var/tmp/sp-scripts", str(state_dir / "guest-scripts"))
                        proc = subprocess.run(["bash", "-c", test_cmd], capture_output=True, text=True)
                        if proc.stdout:
                            print(proc.stdout, end="")
                        if proc.stderr:
                            print(proc.stderr, end="", file=sys.stderr)
                        sys.exit(proc.returncode)
                    sys.exit(0)
                if "sp-source.tar.gz" in remote_cmd or "mkdir -p" in remote_cmd:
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
                behavior_file = state_dir / "behavior.json"
                calls_file = state_dir / "calls.jsonl"
                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "scp", "args": args}) + "\\n")
                beh = json.loads(behavior_file.read_text(encoding="utf-8"))
                # Save uploaded scripts tarball when present so tests can inspect exact contents
                if len(args) >= 2 and ":" not in args[-2] and args[-1].endswith(":/var/tmp/sp-scripts.tar.gz"):
                    import shutil
                    shutil.copyfile(args[-2], state_dir / "uploaded-scripts.tar.gz")
                # If copying from remote to local directory, drop a sample evidence file
                if len(args) >= 2 and ":" in args[-2] and ":" not in args[-1]:
                    if beh.get("scp_from_fail"):
                        print("scp: /var/tmp/sp-job: No such file or directory", file=sys.stderr)
                        sys.exit(1)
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
                behavior_file = state_dir / "behavior.json"
                calls_file = state_dir / "calls.jsonl"
                args = sys.argv[1:]
                with calls_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"bin": "git", "args": args}) + "\\n")

                beh = json.loads(behavior_file.read_text(encoding="utf-8"))
                ref_map = beh.get("git_refs", {
                    "HEAD": "c4d0721abc120000000000000000000000000000",
                    "other-ref": "9999999999990000000000000000000000000000",
                })

                if args[:1] == ["rev-parse"]:
                    raw_ref = args[-1]
                    ref = raw_ref[:-9] if raw_ref.endswith("^{commit}") else raw_ref
                    sha = ref_map.get(ref, ref if len(ref) >= 12 else "c4d0721abc120000000000000000000000000000")
                    if "--short=12" in args:
                        print(sha[:12])
                    else:
                        print(sha)
                    sys.exit(0)
                if args[:1] == ["archive"]:
                    out = Path(args[args.index("-o") + 1])
                    treeish = args[-1]
                    with tarfile.open(out, "w:gz") as tf:
                        marker = state_dir / "archive-marker.txt"
                        marker.write_text(f"treeish={treeish}\\n", encoding="utf-8")
                        tf.add(marker, arcname="archive-marker.txt")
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
                "known_hosts",
                "SHA256SUMS",
            ):
                p = golden_dir / fname
                self.assertTrue(p.is_file(), msg=f"Missing {fname}")
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o444)

            self.assertIn("known_hosts", (golden_dir / "SHA256SUMS").read_text(encoding="utf-8"))
            backup_subdirs = list(backup_dir.iterdir())
            self.assertEqual(len(backup_subdirs), 1)
            self.assertTrue((backup_subdirs[0] / f"{fake.vm_name}-os.compressed.qcow2").is_file())
            self.assertTrue((backup_subdirs[0] / "SHA256SUMS").is_file())
            self.assertIn("known_hosts", (backup_subdirs[0] / "SHA256SUMS").read_text(encoding="utf-8"))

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
            # Even if the foreign/misconfigured VM is currently RUNNING, XML safety must block BEFORE virsh destroy!
            fake.set_vm_state({"state": "running", "boot_counter": 1})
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
            res = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--yes-disposable-vm", "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn("SAFETY BLOCK", res.stderr)
            # Ensure neither virsh start NOR virsh destroy was called!
            dangerous = [
                c for c in fake.read_calls()
                if c["bin"] == "virsh" and any(op in c["args"] for op in ("start", "destroy", "shutdown"))
            ]
            self.assertEqual(dangerous, [])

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
            res_stage = self._run_runner(
                fake,
                ["stage", "--suite", str(suite), "--yes-disposable-vm", "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(res_stage.returncode, 0, msg=res_stage.stderr + res_stage.stdout)
            staged_dir = fake.storage_root / "staged" / fake.vm_name / "c4d0721abc12"
            self.assertTrue((staged_dir / f"{fake.vm_name}-staged.qcow2").is_file())
            self.assertEqual(stat.S_IMODE((staged_dir / f"{fake.vm_name}-staged.qcow2").stat().st_mode), 0o444)

            # 2. Run suite (should reuse staged image without rebuilding!)
            run_dir = Path(tmp) / "run-01"
            res_run = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res_run.returncode, 0, msg=res_run.stderr + res_run.stdout)
            self.assertIn("Reusing verified staged image", res_run.stdout)

            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(len(state["jobs"]), 4)
            self.assertEqual(state["scripts_source"], "git:c4d0721abc12")
            self.assertFalse(state["skip_hash_check"])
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
            # Verify scripts were archived from exact git commit treeish (not local working tree)
            git_script_archives = [
                c for c in fake.read_calls()
                if c["bin"] == "git" and c["args"][0] == "archive" and c["args"][-1].endswith(":scripts")
            ]
            self.assertEqual(len(git_script_archives), 3)  # 3 guest jobs
            # Verify host-mode job also materialized exact git commit tree via git archive <sha>
            git_host_archives = [
                c for c in fake.read_calls()
                if c["bin"] == "git"
                and c["args"][0] == "archive"
                and c["args"][-1] == "c4d0721abc120000000000000000000000000000"
            ]
            self.assertGreaterEqual(len(git_host_archives), 1)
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
                    "--yes-disposable-vm",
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
                [
                    "run",
                    "--resume",
                    str(run_dir),
                    "--yes-disposable-vm",
                    "--retry-failed",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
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
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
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
            res_no_golden = self._run_runner(
                fake, ["configure-vm", "--suite", str(suite), "--yes-disposable-vm"]
            )
            self.assertEqual(res_no_golden.returncode, 2)
            self.assertIn("does not exist", res_no_golden.stderr)

            # Capture golden backup (domain XML still points to source-vm/)
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            original_xml = fake.xml_file.read_text(encoding="utf-8")

            # 2. Refuses configure-vm if VM is running
            fake.set_vm_state({"state": "running", "boot_counter": 1})
            res_running = self._run_runner(
                fake, ["configure-vm", "--suite", str(suite), "--yes-disposable-vm"]
            )
            self.assertEqual(res_running.returncode, 2)
            self.assertIn("must be 'shut off'", res_running.stderr)
            fake.set_vm_state({"state": "shut off", "boot_counter": 1})

            # 3. --dry-run works without --yes-disposable-vm and does not modify domain XML
            res_dry = self._run_runner(fake, ["configure-vm", "--suite", str(suite), "--dry-run"])
            self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
            self.assertIn(f"{fake.vm_name}-run.qcow2", res_dry.stdout)
            self.assertIn("Dry-run mode", res_dry.stdout)
            self.assertEqual(fake.xml_file.read_text(encoding="utf-8"), original_xml)

            # 4. Real configure-vm --init-work requires --yes-disposable-vm and redefines XML
            res_apply = self._run_runner(
                fake, ["configure-vm", "--suite", str(suite), "--init-work", "--yes-disposable-vm"]
            )
            self.assertEqual(res_apply.returncode, 0, msg=res_apply.stderr + res_apply.stdout)
            disks, non_file, nvram, serials = runner.parse_domain_xml(fake.xml_file.read_text(encoding="utf-8"))
            self.assertEqual(non_file, [])
            self.assertEqual(disks, [fake.storage_root / "work" / f"{fake.vm_name}-run.qcow2"])
            self.assertEqual(nvram, fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd")
            self.assertEqual(serials, [fake.storage_root / "work" / f"{fake.vm_name}-serial.log"])
            self.assertTrue((fake.storage_root / "work" / f"{fake.vm_name}-run.qcow2").is_file())
            self.assertTrue((fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd").is_file())

    def test_destructive_subcommands_require_yes_disposable_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "confirm-guard"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                poll_interval_secs = 0.02

                [stage]
                enabled = true
                build_cmd = "STAGE_BUILD_CMD"

                [[tests]]
                id = "t1"
                cmd = "echo ok"
                """,
            )
            calls_before = len(fake.read_calls())
            for argv in (
                ["run", "--suite", str(suite)],
                ["stage", "--suite", str(suite)],
                ["configure-vm", "--suite", str(suite)],
            ):
                res = self._run_runner(fake, argv)
                self.assertEqual(res.returncode, 2, msg=f"Expected exit 2 for {argv}")
                self.assertIn("--yes-disposable-vm", res.stderr)
            # Zero virsh/qemu-img/ssh calls should have occurred
            self.assertEqual(len(fake.read_calls()), calls_before)

    def test_xml_guard_and_capture_reject_secondary_disk_block_disk_external_nvram_and_serial(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            work_disk = fake.storage_root / "work" / f"{fake.vm_name}-run.qcow2"
            work_nvram = fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd"
            work_serial = fake.storage_root / "work" / f"{fake.vm_name}-serial.log"

            # 1. Capture rejects multi-disk VM
            fake.xml_file.write_text(
                textwrap.dedent(
                    f"""\
                    <domain type='kvm'>
                      <name>{fake.vm_name}</name>
                      <os><type>hvm</type></os>
                      <devices>
                        <disk type='file' device='disk'>
                          <source file='{fake.source_disk}'/>
                        </disk>
                        <disk type='file' device='disk'>
                          <source file='/tmp/secondary-important.qcow2'/>
                        </disk>
                      </devices>
                    </domain>
                    """
                ),
                encoding="utf-8",
            )
            cap_multi = self._capture_golden(fake)
            self.assertNotEqual(cap_multi.returncode, 0)
            self.assertIn("multi-disk", cap_multi.stderr)

            # Capture a clean BIOS golden (no NVRAM) to test expect_nvram=False external NVRAM rejection
            fake.set_domain_xml(disk_path=fake.source_disk, nvram_path=None, serial_path=work_serial)
            self.assertEqual(self._capture_golden(fake).returncode, 0)

            vm_cfg = runner.VmConfig(
                name=fake.vm_name,
                libvirt_uri="qemu:///system",
                ssh_host="192.168.122.45",
                ssh_port=22,
                ssh_user="root",
                ssh_key=fake.ssh_key,
                known_hosts=fake.storage_root / "os-golden" / fake.vm_name / "known_hosts",
                storage_root=fake.storage_root,
                reset_mode="overlay",
                boot_timeout_secs=10,
                reboot_timeout_secs=10,
                shutdown_timeout_secs=10,
                require_selinux_enforcing=True,
                poll_interval_secs=0.02,
            )
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "xml-strict"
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

            bad_xmls = [
                # Secondary file disk
                (
                    "multi-disk",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name><os><type>hvm</type></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <disk type='file' device='disk'><source file='/tmp/secondary-important.qcow2'/></disk>
                    <serial type='pty'><log file='{work_serial}' append='off'/></serial>
                    </devices></domain>""",
                ),
                # Block disk
                (
                    "non-file disk",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name><os><type>hvm</type></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <disk type='block' device='disk'><source dev='/dev/sdb'/></disk>
                    <serial type='pty'><log file='{work_serial}' append='off'/></serial>
                    </devices></domain>""",
                ),
                # External NVRAM even when golden has no NVRAM
                (
                    "NVRAM is '/tmp/external-VARS.fd'",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name>
                    <os><type>hvm</type><nvram>/tmp/external-VARS.fd</nvram></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <serial type='pty'><log file='{work_serial}' append='off'/></serial>
                    </devices></domain>""",
                ),
                # External serial log
                (
                    "serial log is '/tmp/external-serial.log'",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name><os><type>hvm</type></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <serial type='pty'><log file='/tmp/external-serial.log' append='off'/></serial>
                    </devices></domain>""",
                ),
            ]
            for expected_msg, xml_body in bad_xmls:
                fake.xml_file.write_text(xml_body, encoding="utf-8")
                res = self._run_runner(
                    fake,
                    ["run", "--suite", str(suite), "--yes-disposable-vm", "--repo-root", str(fake.repo_dir)],
                )
                self.assertEqual(res.returncode, 2, msg=f"Should reject {expected_msg}: {res.stderr}")
                self.assertIn(expected_msg, res.stderr)
            self.assertEqual(vm_cfg.work_nvram, work_nvram)

    def test_failed_script_extraction_is_not_masked_and_fails_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            fake.set_behavior({"extract_fail": True})
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "extract-fail"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "t1"
                cmd = "echo should-not-run"
                """,
            )
            run_dir = Path(tmp) / "run-extract-fail"
            res = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res.returncode, 1)
            st = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(st["jobs"][0]["status"], "infra_error")
            self.assertIn("Failed to extract scripts", st["jobs"][0]["failure_reason"])

    def test_missing_avc_scp_failure_and_pre_reboot_avc_fail_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "evidence-strict"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                require_selinux_enforcing = true
                boot_timeout_secs = 10
                reboot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "reboot-test"
                phases = [
                  {{ name = "apply", cmd = "echo apply", reboot_after = true }},
                  {{ name = "verify", cmd = "echo verify" }},
                ]
                """,
            )

            # 1. Missing/erroring ausearch must fail (avc_count=None cannot pass!)
            fake.set_behavior({"ausearch_error": True})
            run_missing = Path(tmp) / "run-missing-avc"
            res1 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_missing),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res1.returncode, 1)
            j1 = json.loads((run_missing / "state.json").read_text())["jobs"][0]
            self.assertEqual(j1["status"], "failed")
            self.assertIsNone(j1["avc_count"])
            self.assertIn("AVC evidence missing or invalid", j1["failure_reason"])

            # 2. Failed scp workdir collection must fail passing guest job as infra_error
            fake.set_behavior({"scp_from_fail": True})
            run_scp = Path(tmp) / "run-scp-fail"
            res2 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_scp),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res2.returncode, 1)
            j2 = json.loads((run_scp / "state.json").read_text())["jobs"][0]
            self.assertEqual(j2["status"], "infra_error")
            self.assertIn("Failed to collect guest evidence via scp", j2["failure_reason"])

            # 3. Pre-reboot AVC detected via --checkpoint across reboot fails the job
            fake.set_behavior({"emit_pre_reboot_avc": True})
            run_pre_avc = Path(tmp) / "run-pre-reboot-avc"
            res3 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_pre_avc),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res3.returncode, 1)
            j3 = json.loads((run_pre_avc / "state.json").read_text())["jobs"][0]
            self.assertEqual(j3["status"], "failed")
            self.assertEqual(j3["avc_count"], 1)

    def test_resume_blocks_cross_commit_or_stage_mixing_and_records_skip_hash_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "resume-pin"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                shutdown_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = true
                build_cmd = "STAGE_BUILD_CMD"

                [[tests]]
                id = "job-a"
                cmd = "echo a"

                [[tests]]
                id = "job-b"
                cmd = "echo b"
                """,
            )
            run_dir = Path(tmp) / "run-pinned"
            res1 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--skip-hash-check",
                    "--run-dir",
                    str(run_dir),
                    "--only",
                    "job-a*",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stderr + res1.stdout)
            summary_md = (run_dir / "summary.md").read_text(encoding="utf-8")
            self.assertIn("--skip-hash-check", summary_md)
            self.assertIn("WARNING", summary_md)

            # Attempting to resume with different --git-ref, --working-tree, --skip-stage, or --force-stage must fail!
            for bad_flags in (
                ["--git-ref", "other-ref"],
                ["--working-tree"],
                ["--skip-stage"],
                ["--force-stage"],
            ):
                res_bad = self._run_runner(
                    fake,
                    [
                        "run",
                        "--resume",
                        str(run_dir),
                        "--yes-disposable-vm",
                        *bad_flags,
                        "--repo-root",
                        str(fake.repo_dir),
                    ],
                )
                self.assertEqual(res_bad.returncode, 2, msg=f"Should reject resume with {bad_flags}: {res_bad.stderr}")

            # Clean resume finishes job-b on the exact same pinned commit/stage
            res_ok = self._run_runner(
                fake,
                ["run", "--resume", str(run_dir), "--yes-disposable-vm", "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr + res_ok.stdout)
            st = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(st["stage_key"], "c4d0721abc12")
            self.assertEqual([j["status"] for j in st["jobs"]], ["passed", "passed"])

    def test_cleanup_shutdown_failure_marks_job_infra_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            fake.set_behavior({"destroy_fail": True})
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "cleanup-fail"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "t1"
                cmd = "echo passed-but-cleanup-fails"
                """,
            )
            run_dir = Path(tmp) / "run-cleanup-fail"
            res = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res.returncode, 1)
            j = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))["jobs"][0]
            self.assertEqual(j["status"], "infra_error")
            self.assertIn("VM cleanup failed", j["failure_reason"])
            meta = json.loads((run_dir / "artifacts" / "t1__run01" / "meta.json").read_text(encoding="utf-8"))
            self.assertTrue(meta["cleanup_error"])

    def test_dirty_working_tree_does_not_leak_into_exact_head_guest_or_host_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            # Use real git against a real temporary repository so git rev-parse / git archive are exercised end-to-end.
            (fake.bin_dir / "git").unlink()

            repo = fake.repo_dir
            check_script = repo / "scripts" / "check.sh"
            write_executable(check_script, "#!/usr/bin/env bash\necho FROM_COMMIT_V1\n")

            git_env = os.environ.copy()
            git_env.update(
                {
                    "GIT_AUTHOR_NAME": "Test",
                    "GIT_AUTHOR_EMAIL": "test@example.com",
                    "GIT_COMMITTER_NAME": "Test",
                    "GIT_COMMITTER_EMAIL": "test@example.com",
                }
            )
            for gcmd in (
                ["git", "init", "-b", "main"],
                ["git", "add", "."],
                ["git", "commit", "-m", "v1"],
            ):
                r = subprocess.run(gcmd, cwd=repo, env=git_env, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, msg=r.stderr)

            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, env=git_env, capture_output=True, text=True, check=True
            ).stdout.strip()

            # Introduce an uncommitted dirty change in working tree
            write_executable(check_script, "#!/usr/bin/env bash\necho FROM_DIRTY_WORKING_TREE\n")

            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "dirty-tree-isolation"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "guest-exact"
                mode = "guest"
                cmd = "echo guest-ok"

                [[tests]]
                id = "host-exact-rel"
                mode = "host"
                cmd = "./scripts/check.sh > {{host_log_dir}}/rel.out && {{scripts}}/check.sh > {{host_log_dir}}/placeholder.out"
                """,
            )
            run_dir = Path(tmp) / "run-exact"
            res = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(repo),
                ],
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            st = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(st["resolved_git_commit"], head_sha)
            self.assertEqual(st["scripts_source"], f"git:{head_sha[:12]}")

            # 1. Guest uploaded scripts tarball must contain committed v1, NOT dirty working tree!
            import tarfile
            uploaded_tar = fake.state_dir / "uploaded-scripts.tar.gz"
            self.assertTrue(uploaded_tar.is_file())
            with tarfile.open(uploaded_tar, "r:gz") as tf:
                guest_check = tf.extractfile("check.sh").read().decode("utf-8")
            self.assertIn("FROM_COMMIT_V1", guest_check)
            self.assertNotIn("FROM_DIRTY_WORKING_TREE", guest_check)

            # 2. Host-mode job (both ./scripts/... and {scripts}/...) must have run committed v1!
            rel_out = (run_dir / "artifacts" / "host-exact-rel__run01" / "rel.out").read_text(encoding="utf-8")
            ph_out = (run_dir / "artifacts" / "host-exact-rel__run01" / "placeholder.out").read_text(encoding="utf-8")
            self.assertEqual(rel_out.strip(), "FROM_COMMIT_V1")
            self.assertEqual(ph_out.strip(), "FROM_COMMIT_V1")

            # 3. With explicit --working-tree, host-mode job DOES see the dirty working tree
            run_wt = Path(tmp) / "run-wt"
            res_wt = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--working-tree",
                    "--only",
                    "host-exact-rel*",
                    "--run-dir",
                    str(run_wt),
                    "--repo-root",
                    str(repo),
                ],
            )
            self.assertEqual(res_wt.returncode, 0, msg=res_wt.stderr + res_wt.stdout)
            wt_out = (run_wt / "artifacts" / "host-exact-rel__run01" / "rel.out").read_text(encoding="utf-8")
            self.assertEqual(wt_out.strip(), "FROM_DIRTY_WORKING_TREE")

    def test_resume_working_tree_without_stage_detects_drift_and_blocks_modified_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "wt-no-stage-resume"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "job-a"
                cmd = "echo a"

                [[tests]]
                id = "job-b"
                cmd = "echo b"
                """,
            )
            run_dir = Path(tmp) / "run-wt-nostage"
            res1 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--working-tree",
                    "--only",
                    "job-a*",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stderr + res1.stdout)
            st1 = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertIsNone(st1["stage_key"])
            self.assertTrue(st1["working_tree"])
            self.assertTrue(str(st1["working_tree_digest"]).startswith("wt-"))

            # 1. Modify a file in repo_root/scripts -> resume MUST fail even without stage!
            dummy = fake.repo_dir / "scripts" / "dummy.sh"
            orig_dummy = dummy.read_text(encoding="utf-8")
            dummy.write_text(orig_dummy + "# mutated\n", encoding="utf-8")
            res_drift = self._run_runner(
                fake,
                [
                    "run",
                    "--resume",
                    str(run_dir),
                    "--yes-disposable-vm",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res_drift.returncode, 2, msg=res_drift.stderr)
            self.assertIn("Working tree changed since run started", res_drift.stderr)

            # Restore dummy.sh
            dummy.write_text(orig_dummy, encoding="utf-8")

            # 2. Passing a modified --suite on --resume MUST fail
            other_suite = fake.root / "suite-modified.toml"
            other_suite.write_text(suite.read_text(encoding="utf-8") + "\n# modified\n", encoding="utf-8")
            res_bad_suite = self._run_runner(
                fake,
                [
                    "run",
                    "--resume",
                    str(run_dir),
                    "--suite",
                    str(other_suite),
                    "--yes-disposable-vm",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res_bad_suite.returncode, 2, msg=res_bad_suite.stderr)
            self.assertIn("different --suite file", res_bad_suite.stderr)

            # 3. Clean resume with restored working tree succeeds and finishes job-b
            res_ok = self._run_runner(
                fake,
                [
                    "run",
                    "--resume",
                    str(run_dir),
                    "--yes-disposable-vm",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr + res_ok.stdout)
            st2 = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual([j["status"] for j in st2["jobs"]], ["passed", "passed"])

    def test_b1_xml_guard_rewrite_and_capture_reject_floppy_cdrom_serial_source_and_nvram_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            work_disk = fake.storage_root / "work" / f"{fake.vm_name}-run.qcow2"
            work_nvram = fake.storage_root / "work" / f"{fake.vm_name}-run-VARS.fd"
            work_serial = fake.storage_root / "work" / f"{fake.vm_name}-serial.log"

            # Capture clean UEFI golden first so we can test configure-vm too
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "b1-strict-xml"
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
            cfg = runner.parse_suite_config(suite)

            # Unsafe XML cases that MUST be rejected by guard, rewrite (configure-vm without virsh define!), and capture
            unsafe_cases = [
                (
                    "device=floppy",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name>
                    <os><type>hvm</type><nvram>{work_nvram}</nvram></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <disk type='file' device='floppy'><source file='/tmp/external-floppy.img'/></disk>
                    <serial type='pty'><log file='{work_serial}' append='off'/></serial>
                    </devices></domain>""",
                ),
                (
                    "device=cdrom",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name>
                    <os><type>hvm</type><nvram>{work_nvram}</nvram></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <disk type='file' device='cdrom'><source file='/tmp/install.iso'/></disk>
                    <serial type='pty'><log file='{work_serial}' append='off'/></serial>
                    </devices></domain>""",
                ),
                (
                    "serial",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name>
                    <os><type>hvm</type><nvram>{work_nvram}</nvram></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <serial type='file'><source path='/tmp/external-serial.log'/></serial>
                    </devices></domain>""",
                ),
                (
                    "nvram",
                    f"""<domain type='kvm'><name>{fake.vm_name}</name>
                    <os><type>hvm</type><nvram template='/tmp/external-template.fd'/></os><devices>
                    <disk type='file' device='disk'><source file='{work_disk}'/></disk>
                    <serial type='pty'><log file='{work_serial}' append='off'/></serial>
                    </devices></domain>""",
                ),
            ]
            for label, bad_xml in unsafe_cases:
                with self.assertRaises(runner.SafetyError, msg=f"Guard must reject {label}"):
                    runner.verify_domain_xml_text_safety(cfg.vm, bad_xml, expect_nvram=True)

                fake.xml_file.write_text(bad_xml, encoding="utf-8")
                calls_before = len(fake.read_calls())
                if label != "nvram":
                    # configure-vm must reject and NEVER call virsh define
                    res_cfg = self._run_runner(
                        fake, ["configure-vm", "--suite", str(suite), "--yes-disposable-vm"]
                    )
                    self.assertEqual(res_cfg.returncode, 2, msg=f"configure-vm should reject {label}: {res_cfg.stderr}")
                    define_calls = [
                        c for c in fake.read_calls()[calls_before:]
                        if c["bin"] == "virsh" and "define" in c["args"]
                    ]
                    self.assertEqual(define_calls, [], msg=f"configure-vm called virsh define for {label}!")

                # capture must reject too
                res_cap = self._capture_golden(fake, ["--force"])
                self.assertNotEqual(res_cap.returncode, 0, msg=f"capture should reject {label}")

            # NVRAM with template attribute + work path must be rejected by guard,
            # while rewrite_domain_xml_for_work strips the template attribute cleanly.
            xml_with_template = f"""<domain type='kvm'><name>{fake.vm_name}</name>
            <os><type>hvm</type><nvram template='/usr/share/edk2/ovmf/OVMF_VARS.fd'>{work_nvram}</nvram></os><devices>
            <disk type='file' device='disk'><source file='{work_disk}'/></disk>
            <serial type='pty'><log file='{work_serial}' append='off'/></serial>
            </devices></domain>"""
            with self.assertRaises(runner.SafetyError):
                runner.verify_domain_xml_text_safety(cfg.vm, xml_with_template, expect_nvram=True)
            rewritten = runner.rewrite_domain_xml_for_work(xml_with_template, cfg.vm, expect_nvram=True)
            self.assertNotIn("template=", rewritten)
            runner.verify_domain_xml_text_safety(cfg.vm, rewritten, expect_nvram=True)

    def test_b2_capture_rejects_multidisk_and_invalid_xml_even_with_disk_and_nvram_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            golden_dir = fake.storage_root / "os-golden" / fake.vm_name

            bad_xmls = [
                # Multi-disk VM
                f"""<domain type='kvm'><name>{fake.vm_name}</name><os><type>hvm</type></os><devices>
                <disk type='file' device='disk'><source file='{fake.source_disk}'/></disk>
                <disk type='file' device='disk'><source file='/tmp/secondary.qcow2'/></disk>
                </devices></domain>""",
                # Non-file block disk
                f"""<domain type='kvm'><name>{fake.vm_name}</name><os><type>hvm</type></os><devices>
                <disk type='file' device='disk'><source file='{fake.source_disk}'/></disk>
                <disk type='block' device='disk'><source dev='/dev/sdb'/></disk>
                </devices></domain>""",
                # Floppy device
                f"""<domain type='kvm'><name>{fake.vm_name}</name><os><type>hvm</type></os><devices>
                <disk type='file' device='disk'><source file='{fake.source_disk}'/></disk>
                <disk type='file' device='floppy'><source file='/tmp/floppy.img'/></disk>
                </devices></domain>""",
            ]
            for idx, xml_body in enumerate(bad_xmls):
                fake.xml_file.write_text(xml_body, encoding="utf-8")
                res = self._capture_golden(
                    fake,
                    ["--disk", str(fake.source_disk), "--nvram", str(fake.source_nvram)],
                )
                self.assertNotEqual(res.returncode, 0, msg=f"Case {idx} must fail even with --disk/--nvram override")
                self.assertFalse(golden_dir.exists(), msg=f"Case {idx} must not create golden dir")

    def test_b3_missing_commit_pin_blocks_resume_and_never_falls_back_to_working_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()

            # 1. Direct unit check: create_scripts_tarball refuses git_commit=None when working_tree=False
            with self.assertRaises(runner.SafetyError):
                runner.create_scripts_tarball(
                    fake.repo_dir,
                    Path(tmp) / "out.tar.gz",
                    git_commit=None,
                    working_tree=False,
                )

            # 2. End-to-end resume check: corrupt state.json missing resolved_git_commit must fail!
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "b3-pin"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "job-a"
                cmd = "echo a"

                [[tests]]
                id = "job-b"
                cmd = "echo b"
                """,
            )
            run_dir = Path(tmp) / "run-b3"
            res1 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--only",
                    "job-a*",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stderr)

            state_path = run_dir / "state.json"
            st = json.loads(state_path.read_text(encoding="utf-8"))
            st.pop("resolved_git_commit", None)
            state_path.write_text(json.dumps(st, indent=2), encoding="utf-8")

            res_bad = self._run_runner(
                fake,
                [
                    "run",
                    "--resume",
                    str(run_dir),
                    "--yes-disposable-vm",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res_bad.returncode, 2, msg=res_bad.stderr)
            self.assertIn("resolved_git_commit", res_bad.stderr)
            self.assertIn("hex commit SHA", res_bad.stderr)

    def test_b4_host_snapshot_cleanup_failure_still_shuts_down_vm_and_writes_meta(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "b4-cleanup"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "host-job"
                mode = "host"
                cmd = "echo host-ok"
                """,
            )
            cfg = runner.parse_suite_config(suite)
            golden = runner.verify_layer_dir(cfg.vm.golden_dir)
            job = runner.expand_jobs(cfg)[0]
            orig_cleanup = tempfile.TemporaryDirectory.cleanup

            def raising_host_cleanup(self_td):
                name = getattr(self_td, "name", "")
                orig_cleanup(self_td)
                if "sp-host-commit-" in str(name):
                    raise RuntimeError("synthetic snapshot cleanup failure")

            with mock.patch.dict(os.environ, fake.env()):
                # Case 1: snapshot cleanup fails, VM shutdown succeeds
                art1 = Path(tmp) / "art1"
                with mock.patch.object(tempfile.TemporaryDirectory, "cleanup", raising_host_cleanup):
                    meta1 = runner.execute_job(
                        cfg,
                        job,
                        golden,
                        fake.repo_dir,
                        art1,
                        git_commit="c4d0721abc120000000000000000000000000000",
                        working_tree=False,
                    )
                self.assertEqual(meta1["status"], "infra_error")
                self.assertIn("host snapshot cleanup failed", meta1["cleanup_error"])
                self.assertTrue((art1 / "meta.json").is_file())
                self.assertEqual(fake.get_vm_state()["state"], "shut off")

                # Case 2: BOTH snapshot cleanup AND VM shutdown fail
                fake.set_behavior({"destroy_fail": True})
                art2 = Path(tmp) / "art2"
                with mock.patch.object(tempfile.TemporaryDirectory, "cleanup", raising_host_cleanup):
                    meta2 = runner.execute_job(
                        cfg,
                        job,
                        golden,
                        fake.repo_dir,
                        art2,
                        git_commit="c4d0721abc120000000000000000000000000000",
                        working_tree=False,
                    )
                self.assertEqual(meta2["status"], "infra_error")
                self.assertIn("host snapshot cleanup failed", meta2["cleanup_error"])
                self.assertIn("VM cleanup failed", meta2["cleanup_error"])
                self.assertTrue((art2 / "meta.json").is_file())

    def test_b5_working_tree_digest_tracks_chmod_symlinks_and_excludes_git_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "scripts").mkdir(parents=True)
            script = repo / "scripts" / "run.sh"
            script.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
            script.chmod(0o644)

            d0 = runner.compute_working_tree_digest(repo)

            # 1. Linked worktree `.git` regular file must be excluded (digest unchanged)
            (repo / ".git").write_text("gitdir: /tmp/some-main-repo/.git/worktrees/wt1\n", encoding="utf-8")
            self.assertEqual(runner.compute_working_tree_digest(repo), d0)

            # 2. Digest matches create_source_archive(..., working_tree=True)
            tar_path = Path(tmp) / "src.tar.gz"
            self.assertEqual(
                runner.create_source_archive(repo, tar_path, git_ref="HEAD", working_tree=True),
                d0,
            )

            # 3. chmod +x MUST change digest
            script.chmod(0o755)
            d_chmod = runner.compute_working_tree_digest(repo)
            self.assertNotEqual(d_chmod, d0)

            # 4. Adding a symlink MUST change digest and be consistent with archive
            link = repo / "scripts" / "alias.sh"
            link.symlink_to("run.sh")
            d_link = runner.compute_working_tree_digest(repo)
            self.assertNotEqual(d_link, d_chmod)
            self.assertEqual(
                runner.create_source_archive(repo, tar_path, git_ref="HEAD", working_tree=True),
                d_link,
            )

            # 5. Changing symlink target MUST change digest
            link.unlink()
            link.symlink_to("other.sh")
            self.assertNotEqual(runner.compute_working_tree_digest(repo), d_link)

    def test_b6_resume_blocks_direct_frozen_suite_edit_and_preserves_relative_paths_across_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()

            dir_a = Path(tmp) / "cwd-a"
            dir_b = Path(tmp) / "cwd-b"
            (dir_a / "keys").mkdir(parents=True)
            dir_b.mkdir(parents=True)
            rel_key = dir_a / "keys" / "vm_id_ed25519"
            rel_key.write_text("FAKE-REL-KEY\n", encoding="utf-8")

            suite = dir_a / "suite.toml"
            suite.write_text(
                textwrap.dedent(
                    f"""\
                    [suite]
                    name = "b6-frozen-cwd"
                    results_root = "./runs"

                    [vm]
                    name = "{fake.vm_name}"
                    ssh_host = "192.168.122.45"
                    ssh_key = "./keys/vm_id_ed25519"
                    storage_root = "{fake.storage_root}"
                    boot_timeout_secs = 10
                    poll_interval_secs = 0.02

                    [stage]
                    enabled = false

                    [[tests]]
                    id = "job-a"
                    cmd = "echo a"

                    [[tests]]
                    id = "job-b"
                    cmd = "echo b"
                    """
                ),
                encoding="utf-8",
            )
            run_dir = Path(tmp) / "run-b6"
            res1 = subprocess.run(
                [
                    sys.executable,
                    str(RUNNER_PY),
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--only",
                    "job-a*",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
                cwd=dir_a,
                env=fake.env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stderr + res1.stdout)

            # 1. Directly edit frozen run_dir/suite.toml -> resume MUST fail!
            frozen = run_dir / "suite.toml"
            orig_frozen = frozen.read_text(encoding="utf-8")
            frozen.write_text(orig_frozen.replace("echo b", "echo TAMPERED"), encoding="utf-8")
            res_tampered = subprocess.run(
                [
                    sys.executable,
                    str(RUNNER_PY),
                    "run",
                    "--resume",
                    str(run_dir),
                    "--yes-disposable-vm",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
                cwd=dir_b,
                env=fake.env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_tampered.returncode, 2, msg=res_tampered.stderr)
            self.assertIn("Frozen suite config", res_tampered.stderr)

            # 2. Restore frozen suite and resume from a DIFFERENT cwd (dir_b):
            #    relative ssh_key must still resolve to dir_a/keys/vm_id_ed25519!
            frozen.write_text(orig_frozen, encoding="utf-8")
            calls_before = len(fake.read_calls())
            res2 = subprocess.run(
                [
                    sys.executable,
                    str(RUNNER_PY),
                    "run",
                    "--resume",
                    str(run_dir),
                    "--yes-disposable-vm",
                    "--repo-root",
                    str(fake.repo_dir),
                ],
                cwd=dir_b,
                env=fake.env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stderr + res2.stdout)
            ssh_calls = [c for c in fake.read_calls()[calls_before:] if c["bin"] == "ssh"]
            self.assertTrue(ssh_calls)
            self.assertTrue(all(str(rel_key) in c["args"] for c in ssh_calls))

    def test_b7_selinux_enforcing_across_initial_and_self_reboot_boots_and_strict_ckpt_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "b7-selinux"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                require_selinux_enforcing = true
                boot_timeout_secs = 10
                reboot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "self-reboot-se"
                phases = [
                  {{ name = "prep", cmd = "echo prep" }},
                  {{ name = "apply", cmd = "SELF_REBOOT_CMD", expect_self_reboot = true }},
                  {{ name = "verify", cmd = "echo verify" }},
                ]
                """,
            )

            # 1. Initial boot Permissive, post-reboot Enforcing -> MUST FAIL
            fake.set_vm_state({"state": "shut off", "boot_counter": 0})
            fake.set_behavior({"selinux_mode_by_boot": {"1": "Permissive", "2": "Enforcing"}})
            run1 = Path(tmp) / "run-b7-init-perm"
            r1 = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--yes-disposable-vm", "--run-dir", str(run1), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r1.returncode, 1)
            j1 = json.loads((run1 / "state.json").read_text())["jobs"][0]
            self.assertEqual(j1["status"], "failed")
            self.assertIn("Initial boot", j1["failure_reason"])

            # 2. Initial boot Enforcing, turns Permissive before expect_self_reboot, then Enforcing after reboot -> MUST FAIL
            (fake.state_dir / "getenforce_idx.txt").unlink(missing_ok=True)
            fake.set_behavior({"selinux_mode_sequence": ["Enforcing", "Permissive", "Enforcing"]})
            run2 = Path(tmp) / "run-b7-pre-self-perm"
            r2 = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--yes-disposable-vm", "--run-dir", str(run2), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r2.returncode, 1)
            j2 = json.loads((run2 / "state.json").read_text())["jobs"][0]
            self.assertEqual(j2["status"], "failed")
            self.assertIn("Pre-self-reboot", j2["failure_reason"])

            # 3. ausearch init returning empty rc=0 -> MUST FAIL
            (fake.state_dir / "getenforce_idx.txt").unlink(missing_ok=True)
            fake.set_behavior({"ausearch_init_empty_rc0": True})
            run3 = Path(tmp) / "run-b7-empty-rc0"
            r3 = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--yes-disposable-vm", "--run-dir", str(run3), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r3.returncode, 1)
            j3 = json.loads((run3 / "state.json").read_text())["jobs"][0]
            self.assertEqual(j3["status"], "failed")
            self.assertIn("checkpoint unavailable", j3["failure_reason"])

            # 4. Checkpoint file unreadable after init -> MUST FAIL
            fake.set_behavior({"ckpt_unreadable": True})
            run4 = Path(tmp) / "run-b7-ckpt-unreadable"
            r4 = self._run_runner(
                fake,
                ["run", "--suite", str(suite), "--yes-disposable-vm", "--run-dir", str(run4), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r4.returncode, 1)
            j4 = json.loads((run4 / "state.json").read_text())["jobs"][0]
            self.assertEqual(j4["status"], "failed")
            self.assertIn("missing or unreadable", j4["failure_reason"])

    def test_r1_capture_shared_validator_rejects_external_serial_log_and_strips_uefi_template_via_configure_vm(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            golden_dir = fake.storage_root / "os-golden" / fake.vm_name

            # 1. Capture MUST reject external <serial><log file='/tmp/external-serial.log'/>
            fake.set_domain_xml(
                disk_path=fake.source_disk,
                nvram_path=fake.source_nvram,
                serial_path=Path("/tmp/external-serial.log"),
            )
            res_ext = self._capture_golden(fake)
            self.assertNotEqual(res_ext.returncode, 0, msg=res_ext.stdout + res_ext.stderr)
            self.assertIn("External serial/console", res_ext.stderr)
            self.assertFalse(golden_dir.exists())

            # 2. Standard virt-manager UEFI XML (<nvram template='...'>explicit_path</nvram>):
            #    capture intentionally accepts it with NOTE, runtime guard rejects it,
            #    and configure-vm strips template= so runtime guard passes.
            work_serial = fake.storage_root / "work" / f"{fake.vm_name}-serial.log"
            uefi_xml = textwrap.dedent(
                f"""\
                <domain type='kvm'>
                  <name>{fake.vm_name}</name>
                  <os>
                    <type arch='x86_64' machine='q35'>hvm</type>
                    <nvram template='/usr/share/edk2/ovmf/OVMF_VARS.fd'>{fake.source_nvram}</nvram>
                  </os>
                  <devices>
                    <disk type='file' device='disk'>
                      <driver name='qemu' type='qcow2'/>
                      <source file='{fake.source_disk}'/>
                      <target dev='vda' bus='virtio'/>
                    </disk>
                    <serial type='pty'>
                      <log file='{work_serial}' append='off'/>
                      <target port='0'/>
                    </serial>
                  </devices>
                </domain>
                """
            )
            fake.xml_file.write_text(uefi_xml, encoding="utf-8")
            res_cap = self._capture_golden(fake)
            self.assertEqual(res_cap.returncode, 0, msg=res_cap.stderr + res_cap.stdout)
            self.assertIn("strip template attributes", res_cap.stdout)

            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "r1-uefi-transition"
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
            cfg = runner.parse_suite_config(suite)
            # Runtime guard still rejects XML prior to configure-vm
            with self.assertRaises(runner.SafetyError):
                runner.verify_domain_xml_text_safety(cfg.vm, fake.xml_file.read_text(encoding="utf-8"), expect_nvram=True)

            # configure-vm rewrites disk/nvram/serial and strips template=
            res_cfg = self._run_runner(
                fake, ["configure-vm", "--suite", str(suite), "--init-work", "--yes-disposable-vm"]
            )
            self.assertEqual(res_cfg.returncode, 0, msg=res_cfg.stderr + res_cfg.stdout)
            final_xml = fake.xml_file.read_text(encoding="utf-8")
            self.assertNotIn("template=", final_xml)
            runner.verify_domain_xml_text_safety(cfg.vm, final_xml, expect_nvram=True)

    def test_r2_resume_rejects_mutable_head_short_sha_and_missing_or_relative_base_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()

            # Direct unit guard: mutable ref 'HEAD' and short SHA rejected in create_scripts_tarball
            for bad_sha in ("HEAD", "main", "c4d0721abc12"):
                with self.assertRaises(runner.SafetyError, msg=f"Should reject {bad_sha}"):
                    runner.create_scripts_tarball(
                        fake.repo_dir,
                        Path(tmp) / "out.tar.gz",
                        git_commit=bad_sha,
                        working_tree=False,
                    )

            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "r2-state"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "job-a"
                cmd = "echo a"

                [[tests]]
                id = "job-b"
                cmd = "echo b"
                """,
            )
            run_dir = Path(tmp) / "run-r2"
            res1 = self._run_runner(
                fake,
                [
                    "run",
                    "--suite",
                    str(suite),
                    "--yes-disposable-vm",
                    "--only",
                    "job-a*",
                    "--run-dir",
                    str(run_dir),
                    "--repo-root",
                    str(fake.repo_dir),
                ],
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stderr)
            state_path = run_dir / "state.json"
            orig_state = json.loads(state_path.read_text(encoding="utf-8"))

            for label, mutator, expected_err in (
                ("HEAD", lambda s: s.__setitem__("resolved_git_commit", "HEAD"), "hex commit SHA"),
                ("short-sha", lambda s: s.__setitem__("resolved_git_commit", "c4d0721abc12"), "hex commit SHA"),
                ("missing-base-dir", lambda s: s.pop("base_dir", None), "missing or relative base_dir"),
                ("relative-base-dir", lambda s: s.__setitem__("base_dir", "./relative"), "missing or relative base_dir"),
            ):
                mutated = json.loads(json.dumps(orig_state))
                mutator(mutated)
                state_path.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
                res_bad = self._run_runner(
                    fake,
                    ["run", "--resume", str(run_dir), "--yes-disposable-vm", "--repo-root", str(fake.repo_dir)],
                )
                self.assertEqual(res_bad.returncode, 2, msg=f"{label}: expected exit 2, got {res_bad.stderr}")
                self.assertIn(expected_err, res_bad.stderr, msg=label)

    def test_r3_directory_symlinks_included_in_digest_and_archives_without_following(self):
        import tarfile

        with tempfile.TemporaryDirectory() as tmp:
            ext_dir = Path(tmp) / "external-target"
            ext_dir.mkdir()
            (ext_dir / "outside-secret.txt").write_text("DO_NOT_COPY\n", encoding="utf-8")

            repo = Path(tmp) / "repo"
            (repo / "scripts" / "sub").mkdir(parents=True)
            (repo / "scripts" / "sub" / "helper.sh").write_text("echo hi\n", encoding="utf-8")

            d0 = runner.compute_working_tree_digest(repo)

            # 1. External directory symlink MUST change digest
            ext_link = repo / "scripts" / "ext-dir-link"
            ext_link.symlink_to(ext_dir)
            d1 = runner.compute_working_tree_digest(repo)
            self.assertNotEqual(d1, d0)

            # 2. Internal directory symlink MUST also change digest
            int_link = repo / "scripts" / "int-dir-link"
            int_link.symlink_to("sub")
            d2 = runner.compute_working_tree_digest(repo)
            self.assertNotEqual(d2, d1)

            # 3. create_source_archive matches digest AND stores dir symlinks as links without following external target
            src_tar = Path(tmp) / "src.tar.gz"
            arch_digest = runner.create_source_archive(repo, src_tar, git_ref="HEAD", working_tree=True)
            self.assertEqual(arch_digest, d2)
            with tarfile.open(src_tar, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("scripts/ext-dir-link", names)
                self.assertIn("scripts/int-dir-link", names)
                self.assertNotIn("scripts/ext-dir-link/outside-secret.txt", names)
                self.assertTrue(tf.getmember("scripts/ext-dir-link").issym())
                self.assertEqual(tf.getmember("scripts/ext-dir-link").linkname, str(ext_dir))

            # 4. create_scripts_tarball in working_tree mode also stores dir symlinks without following
            scripts_tar = Path(tmp) / "scripts.tar.gz"
            runner.create_scripts_tarball(repo, scripts_tar, working_tree=True)
            with tarfile.open(scripts_tar, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("ext-dir-link", names)
                self.assertNotIn("ext-dir-link/outside-secret.txt", names)
                self.assertTrue(tf.getmember("ext-dir-link").issym())

    def test_r4_initial_boot_avc_and_post_reboot_permissive_fail_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()

            suite_self = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "r4-selinux-self"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                require_selinux_enforcing = true
                boot_timeout_secs = 10
                reboot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "self-reboot-r4"
                phases = [
                  {{ name = "apply", cmd = "SELF_REBOOT_CMD", expect_self_reboot = true }},
                  {{ name = "verify", cmd = "echo verify-restores-enforcing" }},
                ]
                """,
            )

            # 1. R4a: AVC present at checkpoint init (post-checkpoint clean) MUST fail job with avc_count=1
            fake.set_behavior({"ausearch_init_with_avc": True})
            run_init_avc = Path(tmp) / "run-r4a"
            r1 = self._run_runner(
                fake,
                ["run", "--suite", str(suite_self), "--yes-disposable-vm", "--run-dir", str(run_init_avc), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r1.returncode, 1)
            j1 = json.loads((run_init_avc / "state.json").read_text())["jobs"][0]
            self.assertEqual(j1["status"], "failed")
            self.assertEqual(j1["avc_count"], 1)
            self.assertIn("AVC", j1["failure_reason"])
            m1 = json.loads((run_init_avc / "artifacts" / "self-reboot-r4__run01" / "meta.json").read_text())
            self.assertEqual(m1["initial_avc_count"], 1)
            self.assertEqual(m1["post_checkpoint_avc_count"], 0)

            # 2. R4b (expect_self_reboot): boot1 Enforcing -> pre-self Enforcing -> boot2 Permissive -> final Enforcing -> MUST FAIL
            (fake.state_dir / "getenforce_idx.txt").unlink(missing_ok=True)
            fake.set_behavior({"selinux_mode_sequence": ["Enforcing", "Enforcing", "Permissive", "Enforcing"]})
            run_self_post = Path(tmp) / "run-r4b-self"
            r2 = self._run_runner(
                fake,
                ["run", "--suite", str(suite_self), "--yes-disposable-vm", "--run-dir", str(run_self_post), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r2.returncode, 1)
            j2 = json.loads((run_self_post / "state.json").read_text())["jobs"][0]
            self.assertEqual(j2["status"], "failed")
            self.assertIn("Post-reboot (boot02)", j2["failure_reason"])

            # 3. R4b (reboot_after): boot1 Enforcing -> pre-reboot Enforcing -> boot2 Permissive -> final Enforcing -> MUST FAIL
            suite_host_rb = fake.root / "suite-r4-rb.toml"
            suite_host_rb.write_text(
                f"""
                [suite]
                name = "r4-selinux-rb"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                require_selinux_enforcing = true
                boot_timeout_secs = 10
                reboot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "host-reboot-r4"
                phases = [
                  {{ name = "apply", cmd = "echo apply", reboot_after = true }},
                  {{ name = "verify", cmd = "echo verify-restores-enforcing" }},
                ]
                """,
                encoding="utf-8",
            )
            (fake.state_dir / "getenforce_idx.txt").unlink(missing_ok=True)
            fake.set_behavior({"selinux_mode_sequence": ["Enforcing", "Enforcing", "Permissive", "Enforcing"]})
            run_rb_post = Path(tmp) / "run-r4b-rb"
            r3 = self._run_runner(
                fake,
                ["run", "--suite", str(suite_host_rb), "--yes-disposable-vm", "--run-dir", str(run_rb_post), "--repo-root", str(fake.repo_dir)],
            )
            self.assertEqual(r3.returncode, 1)
            j3 = json.loads((run_rb_post / "state.json").read_text())["jobs"][0]
            self.assertEqual(j3["status"], "failed")
            self.assertIn("Post-reboot (boot02)", j3["failure_reason"])

    def test_r5_top_level_scripts_symlink_rejected_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ext_scripts = Path(tmp) / "external-scripts"
            ext_scripts.mkdir()
            (ext_scripts / "top.sh").write_text("#!/usr/bin/env bash\necho TOP_EXTERN\n", encoding="utf-8")

            # 1. External top-level repo/scripts symlink -> SafetyError in create_scripts_tarball
            repo_ext = Path(tmp) / "repo-ext"
            repo_ext.mkdir()
            (repo_ext / "scripts").symlink_to(ext_scripts)
            with self.assertRaises(runner.SafetyError):
                runner.create_scripts_tarball(repo_ext, Path(tmp) / "ext.tar.gz", working_tree=True)

            # 2. Internal top-level repo/scripts -> real-scripts symlink -> SafetyError too
            repo_int = Path(tmp) / "repo-int"
            (repo_int / "real-scripts").mkdir(parents=True)
            (repo_int / "real-scripts" / "ok.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
            (repo_int / "scripts").symlink_to("real-scripts")
            with self.assertRaises(runner.SafetyError):
                runner.create_scripts_tarball(repo_int, Path(tmp) / "int.tar.gz", working_tree=True)

            # 3. End-to-end cmd_run --working-tree rejects top-level scripts symlink before starting VM (guest & host)
            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "r5-top-symlink"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = false

                [[tests]]
                id = "guest-job"
                mode = "guest"
                cmd = "echo guest"

                [[tests]]
                id = "host-job"
                mode = "host"
                cmd = "echo host"
                """,
            )
            calls_before = len(fake.read_calls())
            for only_pat in ("guest-job*", "host-job*"):
                res = self._run_runner(
                    fake,
                    [
                        "run",
                        "--suite",
                        str(suite),
                        "--yes-disposable-vm",
                        "--working-tree",
                        "--only",
                        only_pat,
                        "--repo-root",
                        str(repo_ext),
                    ],
                )
                self.assertEqual(res.returncode, 2, msg=f"{only_pat}: {res.stderr}")
                self.assertIn("top-level symlinked scripts directory", res.stderr)
            started = [
                c for c in fake.read_calls()[calls_before:]
                if c["bin"] == "virsh" and "start" in c["args"]
            ]
            self.assertEqual(started, [])

    def test_r6_stage_and_run_with_stage_enabled_reject_top_level_scripts_symlink_before_vm_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            ext_scripts = Path(tmp) / "external-scripts"
            ext_scripts.mkdir()
            (ext_scripts / "top.sh").write_text("#!/usr/bin/env bash\necho TOP_EXTERN\n", encoding="utf-8")

            repo_ext = Path(tmp) / "repo-ext"
            repo_ext.mkdir()
            (repo_ext / "scripts").symlink_to(ext_scripts)

            repo_int = Path(tmp) / "repo-int"
            (repo_int / "real-scripts").mkdir(parents=True)
            (repo_int / "real-scripts" / "ok.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
            (repo_int / "scripts").symlink_to("real-scripts")

            # Direct create_source_archive(..., working_tree=True) must also reject top-level symlink
            for label, bad_repo in (("external", repo_ext), ("internal", repo_int)):
                with self.assertRaises(runner.SafetyError, msg=f"create_source_archive should reject {label}"):
                    runner.create_source_archive(
                        bad_repo, Path(tmp) / f"{label}-src.tar.gz", git_ref="HEAD", working_tree=True
                    )

            fake = FakeEnv(Path(tmp))
            self.assertEqual(self._capture_golden(fake).returncode, 0)
            fake.point_domain_to_work()
            suite = self._write_suite_toml(
                fake,
                f"""
                [suite]
                name = "r6-stage-symlink"
                results_root = "{tmp}/runs"

                [vm]
                name = "{fake.vm_name}"
                ssh_host = "192.168.122.45"
                ssh_key = "{fake.ssh_key}"
                storage_root = "{fake.storage_root}"
                boot_timeout_secs = 10
                shutdown_timeout_secs = 10
                poll_interval_secs = 0.02

                [stage]
                enabled = true
                build_cmd = "STAGE_BUILD_CMD"

                [[tests]]
                id = "t1"
                mode = "guest"
                cmd = "echo ok"
                """,
            )
            calls_before = len(fake.read_calls())
            for label, bad_repo in (("external", repo_ext), ("internal", repo_int)):
                # 1. stage --working-tree MUST reject before any VM reset/start
                res_stage = self._run_runner(
                    fake,
                    [
                        "stage",
                        "--suite",
                        str(suite),
                        "--yes-disposable-vm",
                        "--working-tree",
                        "--repo-root",
                        str(bad_repo),
                    ],
                )
                self.assertEqual(res_stage.returncode, 2, msg=f"stage {label}: {res_stage.stderr}")
                self.assertIn("top-level symlinked scripts directory", res_stage.stderr)

                # 2. run --working-tree with stage.enabled=true MUST reject before any stage VM reset/start
                res_run = self._run_runner(
                    fake,
                    [
                        "run",
                        "--suite",
                        str(suite),
                        "--yes-disposable-vm",
                        "--working-tree",
                        "--run-dir",
                        str(Path(tmp) / f"run-{label}"),
                        "--repo-root",
                        str(bad_repo),
                    ],
                )
                self.assertEqual(res_run.returncode, 2, msg=f"run {label}: {res_run.stderr}")
                self.assertIn("top-level symlinked scripts directory", res_run.stderr)

            dangerous = [
                c for c in fake.read_calls()[calls_before:]
                if (c["bin"] == "virsh" and any(op in c["args"] for op in ("start", "destroy", "shutdown")))
                or (c["bin"] == "qemu-img" and "create" in c["args"])
            ]
            self.assertEqual(dangerous, [], msg=f"Unexpected VM operations occurred: {dangerous}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
