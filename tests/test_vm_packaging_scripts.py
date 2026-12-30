import os
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
BUILD_DEB = ROOT / "scripts" / "build-deb.sh"
VM_BUILD_TEST = ROOT / "scripts" / "vm-build-test.sh"
VM_FIREWALLD_TEST = ROOT / "scripts" / "vm-firewalld-transaction-test.sh"
VM_SYSTEMD_TEST = ROOT / "scripts" / "vm-systemd-least-privilege-test.sh"
MAINTAINER_SCRIPTS = [
    ROOT / "packaging" / "debian" / f"secure-profiled.{script}"
    for script in ("postinst", "prerm", "postrm")
]


def run_command(args, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, **kwargs)


def write_executable(path, content):
    path.write_text(textwrap.dedent(content))
    path.chmod(0o755)


class VmPackagingScriptTest(unittest.TestCase):
    def test_shell_syntax(self):
        for script in (BUILD_DEB, VM_BUILD_TEST, VM_FIREWALLD_TEST, VM_SYSTEMD_TEST):
            with self.subTest(script=script.name):
                result = run_command(["bash", "-n", str(script)])
                self.assertEqual(result.returncode, 0, result.stderr)
        for script in MAINTAINER_SCRIPTS:
            with self.subTest(script=script.name):
                result = run_command(["sh", "-n", str(script)])
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_vm_script_installs_and_checks_dbus_daemon(self):
        content = VM_BUILD_TEST.read_text()
        self.assertIn("pkg-config dpkg-dev dbus", content)
        self.assertIn("pkgconf-pkg-config rpm-build dbus-daemon", content)
        self.assertRegex(content, r"(?m)^for cmd in .*dbus-daemon; do$")

    def run_fake_install_build(self, active_state, active_rc, autostart_state, autostart_rc):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scripts = root / "scripts"
            scripts.mkdir()
            script = scripts / "vm-build-test.sh"
            script.write_text(VM_BUILD_TEST.read_text())
            script.chmod(0o755)
            write_executable(scripts / "build-rpm.sh", r'''#!/usr/bin/env bash
set -euo pipefail
topdir=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --topdir)
            topdir="$2"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done
mkdir -p "${topdir}/RPMS/x86_64"
printf 'fake rpm\n' > "${topdir}/RPMS/x86_64/secure-profiled-1.6.0-0.6.beta1.fc45.x86_64.rpm"
''')
            fake_bin = root / "bin"
            fake_bin.mkdir()
            write_executable(fake_bin / "sudo", "#!/usr/bin/env bash\nexec \"$@\"\n")
            write_executable(fake_bin / "dnf", "#!/usr/bin/env bash\nexit 0\n")
            write_executable(fake_bin / "cargo", r'''#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    printf '%s\n' 'cargo 1.100.1 (fake)'
fi
exit 0
''')
            write_executable(fake_bin / "rustc", r'''#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    printf '%s\n' 'rustc 1.100.1 (fake)'
fi
exit 0
''')
            write_executable(fake_bin / "meson", r'''#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    printf '%s\n' '1.12.1'
fi
exit 0
''')
            for name in ("ninja", "dbus-daemon"):
                write_executable(fake_bin / name, "#!/usr/bin/env bash\nexit 0\n")
            write_executable(fake_bin / "secureprofilectl", r'''#!/usr/bin/env bash
case " $* " in
    *" --version "*)
        printf '%s\n' 'secureprofilectl 1.6.0-beta1'
        ;;
    *" --offline list "*)
        printf '%s\n' base
        ;;
    *" status "*)
        printf '%s\n' '{"active_profile":null,"pending_transaction":null,"recovery_required":false,"signature_policy":"warn"}'
        ;;
esac
exit 0
''')
            write_executable(fake_bin / "systemctl", r'''#!/usr/bin/env bash
case "${1:-}" in
    is-active)
        printf '%s\n' "${FAKE_ACTIVE_STATE}"
        exit "${FAKE_ACTIVE_RC}"
        ;;
    is-enabled)
        printf '%s\n' "${FAKE_AUTOSTART_STATE}" "${FAKE_AUTOSTART_STATE}"
        exit "${FAKE_AUTOSTART_RC}"
        ;;
esac
exit 2
''')
            os_release = root / "os-release"
            os_release.write_text('ID="fedora"\nVERSION_ID="45"\n')
            log_file = root / "build.log"
            env = os.environ.copy()
            env.update({
                "PATH": str(fake_bin) + os.pathsep + env["PATH"],
                "OS_RELEASE_FILE": str(os_release),
                "FAKE_ACTIVE_STATE": active_state,
                "FAKE_ACTIVE_RC": str(active_rc),
                "FAKE_AUTOSTART_STATE": autostart_state,
                "FAKE_AUTOSTART_RC": str(autostart_rc),
            })
            result = run_command(
                [
                    str(script),
                    "--install-deps",
                    "--install-package",
                    "--yes-disposable-vm",
                    "--work-dir",
                    str(root),
                    "--min-free-gb",
                    "0",
                    "--log",
                    str(log_file),
                ],
                env=env,
                timeout=30,
            )
            log = log_file.read_text() if log_file.exists() else ""
            return result, log

    def test_install_build_accepts_disabled_autostart_with_active_daemon(self):
        result, log = self.run_fake_install_build("active", 0, "disabled", 1)
        output = result.stdout + result.stderr + log
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("boot autostart is not required for this build test", output)
        self.assertIn("VM build/test finished successfully", output)

    def test_install_build_still_rejects_inactive_daemon(self):
        result, log = self.run_fake_install_build("inactive", 1, "disabled", 1)
        output = result.stdout + result.stderr + log
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotIn("VM build/test finished successfully", output)

    def test_vm_script_rejects_unsupported_os(self):
        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            os_release.write_text('ID="ubuntu"\nVERSION_ID="24.04"\n')
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)
            result = run_command([str(VM_BUILD_TEST)], env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unsupported OS ID 'ubuntu'", result.stderr)

    def test_vm_script_rejects_wrong_release(self):
        cases = (("debian", "13"), ("almalinux", "9"))
        for os_id, version in cases:
            with self.subTest(os_id=os_id), tempfile.TemporaryDirectory() as temp:
                os_release = Path(temp) / "os-release"
                os_release.write_text(f'ID="{os_id}"\nVERSION_ID="{version}"\n')
                env = os.environ.copy()
                env["OS_RELEASE_FILE"] = str(os_release)
                result = run_command([str(VM_BUILD_TEST)], env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("requires", result.stderr)

    def test_fedora_45_preflight_and_rpm_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)

            os_release.write_text('ID="fedora"\nVERSION_ID="45"\n')
            result = run_command([str(VM_BUILD_TEST), "--install-deps"], env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--yes-disposable-vm", result.stderr)
            self.assertNotIn("Unsupported OS ID", result.stderr)

            os_release.write_text('ID="fedora"\nVERSION_ID="44"\n')
            for script in (VM_BUILD_TEST, VM_SYSTEMD_TEST):
                with self.subTest(script=script.name):
                    args = [str(script)]
                    if script == VM_SYSTEMD_TEST:
                        args.append("--yes-disposable-vm")
                    result = run_command(args, env=env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("requires Fedora 45", result.stderr)

        build_content = VM_BUILD_TEST.read_text()
        self.assertEqual(build_content.count("almalinux|rhel|fedora)"), 3)
        self.assertIn("rpm-build dbus-daemon systemd-rpm-macros", build_content)
        systemd_content = VM_SYSTEMD_TEST.read_text()
        self.assertIn('fedora)\n        [[ "$OS_VERSION_ID" == "45" ]]', systemd_content)
        spec = (ROOT / "packaging" / "secure-profiled.spec").read_text()
        self.assertIn("%if 0%{?rhel} || 0%{?fedora}", spec)

    def test_vm_script_accepts_debian_codename_without_version_id(self):
        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            os_release.write_text(
                'PRETTY_NAME="Debian GNU/Linux forky/sid"\n'
                'NAME="Debian GNU/Linux"\n'
                "VERSION_CODENAME=forky\n"
                "ID=debian\n"
            )
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)
            result = run_command([str(VM_BUILD_TEST), "--install-deps"], env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--yes-disposable-vm", result.stderr)
            self.assertNotIn("requires Debian 14", result.stderr)

    def test_vm_script_rejects_invalid_debian_release_metadata(self):
        cases = (
            ("VERSION_CODENAME=bookworm\n", "VERSION_CODENAME='bookworm'"),
            ("VERSION_ID=13\nVERSION_CODENAME=forky\n", "VERSION_ID='13'"),
            ("", "Cannot identify Debian 14"),
        )
        for metadata, expected in cases:
            with self.subTest(metadata=metadata), tempfile.TemporaryDirectory() as temp:
                os_release = Path(temp) / "os-release"
                os_release.write_text("ID=debian\n" + metadata)
                env = os.environ.copy()
                env["OS_RELEASE_FILE"] = str(os_release)
                result = run_command([str(VM_BUILD_TEST)], env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

    def test_vm_script_disk_guard_uses_selected_work_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            log_file = Path(temp) / "vm.log"
            os_release.write_text("ID=debian\nVERSION_CODENAME=forky\n")
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)
            result = run_command(
                [
                    str(VM_BUILD_TEST),
                    "--work-dir",
                    temp,
                    "--min-free-gb",
                    "999999999",
                    "--log",
                    str(log_file),
                ],
                env=env,
            )
            self.assertNotEqual(result.returncode, 0)
            output = result.stdout + result.stderr + log_file.read_text()
            self.assertIn("Insufficient free space", output)
            self.assertIn(temp, output)
            self.assertIn("--work-dir", output)

    def test_vm_script_rejects_invalid_min_free_gb(self):
        result = run_command([str(VM_BUILD_TEST), "--min-free-gb", "invalid"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-negative integer", result.stderr)

    def test_system_changes_require_disposable_vm_confirmation(self):
        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            os_release.write_text('ID="debian"\nVERSION_ID="14"\n')
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)
            for option in ("--install-deps", "--install-package"):
                with self.subTest(option=option):
                    result = run_command([str(VM_BUILD_TEST), option], env=env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("--yes-disposable-vm", result.stderr)

    def test_firewalld_script_validates_arguments_and_disposable_confirmation(self):
        target = "root@192.0.2.10"
        url = "https://192.0.2.10:9090"
        cases = (
            ([], "--vm-target is required"),
            (["--vm-target", target], "--cockpit-url is required"),
            (
                ["--vm-target", target, "--cockpit-url", url],
                "--yes-disposable-vm",
            ),
            (
                [
                    "--vm-target",
                    target,
                    "--cockpit-url",
                    url,
                    "--target-zone",
                    "drop; reboot",
                    "--yes-disposable-vm",
                ],
                "Invalid target zone",
            ),
        )
        for args, expected in cases:
            with self.subTest(expected=expected):
                result = run_command([str(VM_FIREWALLD_TEST), *args])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

    def test_firewalld_script_covers_live_scenarios_with_standalone_profiles(self):
        content = VM_FIREWALLD_TEST.read_text()
        for expected in (
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "polkit.service",
            "FIREWALLD_POLKIT_RULES",
            "remote systemctl restart polkit.service",
            "remote secureprofilectl --offline lint",
            "remote firewall-cmd --reload",
            "permanent_default_zone",
            "DefaultZone",
            "wait_for_firewalld",
            "read_firewall_state >/dev/null 2>&1",
            "remote systemctl restart firewalld.service",
            "secureprofilectl apply",
            "secureprofilectl confirm --transaction",
            "secureprofilectl rollback --transaction",
            'apply_profile "$TARGET_PROFILE" 8',
            "rolled_back",
            "open_services = []",
            "preserve_ssh = true",
            "preserve_ssh = false",
            "preserve_cockpit = true",
            "preserve_cockpit = false",
            "check_connectivity",
            "scp",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, content)
        self.assertEqual(content.count("wait_for_firewalld"), 4)
        self.assertNotIn("inherits =", content)
        self.assertNotIn("--permanent --get-default-zone", content)
        self.assertNotIn("firewall-cmd --set-default-zone", content)
        self.assertNotIn("remote secureprofilectl lint", content)
        for curated in ("server-hardened", "cis-server-l1", "desktop-gaming"):
            self.assertNotIn(curated, content)

    def test_systemd_least_privilege_unit_directives(self):
        main = (ROOT / "systemd" / "secure-profiled.service").read_text()
        rw_line = next(
            line for line in main.splitlines() if line.startswith("ReadWritePaths=")
        )
        paths = set(rw_line.split("=", 1)[1].split())
        self.assertNotIn("/run", paths)
        for path in (
            "/run/secure-profiled",
            "/run/sysctl.d",
            "/run/systemd/system",
            "/run/systemd/transient",
            "/run/systemd/resolved.conf.d",
        ):
            with self.subTest(path=path):
                self.assertIn(path, paths)
        self.assertIn("RemoveIPC=yes", main)
        self.assertIn("Environment=RUST_LOG=error,secure_profiled::polkit=warn", main)
        self.assertIn("CAP_SETGID", main)
        systemd_script = VM_SYSTEMD_TEST.read_text()
        self.assertIn(
            'FIXTURE_UNIT="secure-profiled-least-privilege-fixture-${RUN_ID}.service"',
            systemd_script,
        )
        self.assertIn('[[ ! -e "$path" ]] || fail "Refusing to overwrite existing test path', systemd_script)

        tmpfiles = (ROOT / "systemd" / "secure-profiled-tmpfiles.conf").read_text()
        for path in (
            "/run/secure-profiled",
            "/run/sysctl.d",
            "/run/systemd/system",
            "/run/systemd/transient",
            "/run/systemd/resolved.conf.d",
        ):
            with self.subTest(tmpfiles_path=path):
                self.assertIn(f"d {path} 0755 root root -", tmpfiles)

        audit = (ROOT / "systemd" / "secure-profile-audit.service").read_text()
        self.assertIn("RemoveIPC=yes", audit)
        capability_line = next(
            line
            for line in audit.splitlines()
            if line.startswith("CapabilityBoundingSet=")
        )
        capabilities = set(capability_line.split("=", 1)[1].split())
        self.assertEqual(
            capabilities,
            {
                "CAP_DAC_OVERRIDE",
                "CAP_CHOWN",
                "CAP_FOWNER",
                "CAP_SETGID",
                "CAP_SYS_PTRACE",
            },
        )

    def test_systemd_vm_script_validates_arguments_and_disposable_confirmation(self):
        result = run_command([str(VM_SYSTEMD_TEST)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--yes-disposable-vm", result.stderr)

        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            os_release.write_text('ID="ubuntu"\nVERSION_ID="26.04"\n')
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)
            result = run_command(
                [str(VM_SYSTEMD_TEST), "--yes-disposable-vm"], env=env
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unsupported OS ID 'ubuntu'", result.stderr)

    def test_systemd_vm_script_covers_live_scenarios_and_restores_baseline(self):
        content = VM_SYSTEMD_TEST.read_text()
        for expected in (
            "--yes-disposable-vm",
            "cmp -s",
            "systemd-analyze verify",
            "secureprofilectl apply",
            "secureprofilectl confirm --transaction",
            "secureprofilectl rollback --transaction",
            'apply_profile "$RESTORE_PROFILE"',
            'confirm_profile "$RESTORE_PROFILE"',
            'apply_profile "$RESTORE_PROFILE"\nrollback_profile "$TEST_PROFILE"\nrestore_baseline',
            "secureprofilectl --offline lint",
            "secure-profiled-tmpfiles.conf",
            "export-facts --if-enabled --stdout",
            "trap cleanup EXIT",
            'systemctl reset-failed "$FIXTURE_UNIT" 2>/dev/null || true',
            "Retaining generated restore profile",
            "[network.resolved]",
            "[kernel.sysctl]",
            "[services.hardening]",
            "systemctl restart secure-profiled.service",
            "run rm -f /run/secure-profiled/facts.json",
            "systemctl start secure-profile-audit.service",
            "/run/secure-profiled/facts.json",
            "SUCCESS=1",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, content)
        self.assertNotIn("apply_profile base", content)

    def test_vm_script_does_not_apply_or_roll_back_profiles(self):
        content = VM_BUILD_TEST.read_text()
        for command in (
            "secureprofilectl apply",
            "secureprofilectl confirm",
            "secureprofilectl rollback",
            "firewall-cmd --set-default-zone",
        ):
            self.assertNotIn(command, content)

    def test_vm_script_scopes_tmpdir_to_package_builds(self):
        content = VM_BUILD_TEST.read_text()
        self.assertNotIn("export TMPDIR=", content)
        self.assertIn('run env TMPDIR="${WORK_DIR}" "${SCRIPT_DIR}/build-deb.sh"', content)
        self.assertIn('run env TMPDIR="${WORK_DIR}" "${SCRIPT_DIR}/build-rpm.sh"', content)

    def test_vm_script_sets_deterministic_umask(self):
        with tempfile.TemporaryDirectory() as temp:
            os_release = Path(temp) / "os-release"
            log_file = Path(temp) / "vm.log"
            os_release.write_text("ID=debian\nVERSION_CODENAME=forky\n")
            env = os.environ.copy()
            env["OS_RELEASE_FILE"] = str(os_release)
            result = run_command(
                [
                    str(VM_BUILD_TEST),
                    "--work-dir",
                    temp,
                    "--min-free-gb",
                    "999999999",
                    "--log",
                    str(log_file),
                ],
                env=env,
                preexec_fn=lambda: os.umask(0),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(stat.S_IMODE(log_file.stat().st_mode), 0o644)

    def test_maintainer_scripts_preserve_profiles_and_state(self):
        for script in MAINTAINER_SCRIPTS:
            content = script.read_text()
            self.assertNotIn("rm -rf", content)
            self.assertNotIn("rm -r /etc", content)
            self.assertNotIn("rm -r /var/lib", content)

    def test_build_deb_packages_and_signed_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            fixture_root = temp_path / "fixture-root"
            fake_bin = temp_path / "bin"
            output_dir = temp_path / "out"
            fake_bin.mkdir()

            files = [
                "usr/bin/secureprofilectl",
                "usr/bin/secure-profile-notifier",
                "usr/bin/secure-profiled-kde",
                "usr/libexec/secure-profiled",
                "usr/lib/secure-profiled/profiles/base.toml",
                "usr/lib/secure-profiled/profiles/base.toml.sig",
                "usr/lib/systemd/system/secure-profiled.service",
                "usr/lib/systemd/system/secure-profile-audit.service",
                "usr/lib/systemd/system/secure-profile-audit.timer",
                "usr/lib/systemd/user/secure-profile-notifier.service",
                "usr/lib/tmpfiles.d/secure-profiled.conf",
                "usr/share/dbus-1/system.d/io.github.namar66.SecureProfile1.conf",
                "usr/share/dbus-1/system-services/io.github.namar66.SecureProfile1.service",
                "usr/share/polkit-1/actions/io.github.namar66.SecureProfile1.policy",
                "usr/share/polkit-1/rules.d/50-secure-profiled.rules",
                "usr/share/bash-completion/completions/secureprofilectl.bash",
                "usr/share/zsh/site-functions/_secureprofilectl",
                "usr/share/fish/vendor_completions.d/secureprofilectl.fish",
                "usr/share/man/man1/secureprofilectl.1",
                "usr/share/man/man8/secure-profiled.8",
                "usr/share/secure-profiled/trusted-keys.d/namar66-2026.pub",
                "usr/share/secure-profiled/kde/helpers.py",
                "usr/share/secure-profiled/kde/builder_tab.py",
                "usr/share/applications/io.github.namar66.SecureProfile1.desktop",
                "usr/share/applications/io.github.namar66.SecureProfile1.kde.desktop",
                "usr/share/cockpit/secure-profiled/manifest.json",
                "usr/share/cockpit/secure-profiled/index.html",
                "usr/share/cockpit/secure-profiled/secure-profiled.css",
                "usr/share/cockpit/secure-profiled/secure-profiled.js",
            ]
            for relative in files:
                path = fixture_root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(relative + "\n")
                if relative.startswith("usr/bin/") or relative.startswith("usr/libexec/"):
                    path.chmod(0o755)

            meson = fake_bin / "meson"
            meson.write_text(
                "#!/usr/bin/env python3\n"
                "import os, pathlib, shutil, sys\n"
                "args = sys.argv[1:]\n"
                "if args[0] == 'setup':\n"
                "    pathlib.Path(args[1]).mkdir(parents=True, exist_ok=True)\n"
                "elif args[0] == 'compile':\n"
                "    pass\n"
                "elif args[0] == 'install':\n"
                "    shutil.copytree(os.environ['FAKE_MESON_ROOT'], os.environ['DESTDIR'], dirs_exist_ok=True)\n"
                "else:\n"
                "    raise SystemExit(2)\n"
            )
            meson.chmod(0o755)

            for tool in ("cargo", "rustc", "ninja"):
                path = fake_bin / tool
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)

            dpkg = fake_bin / "dpkg"
            dpkg.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = \"--print-architecture\" ]; then\n"
                "    echo amd64\n"
                "else\n"
                "    exit 1\n"
                "fi\n"
            )
            dpkg.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
            env["FAKE_MESON_ROOT"] = str(fixture_root)
            result = run_command(
                [str(BUILD_DEB), "--output-dir", str(output_dir)], env=env
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            spec = (ROOT / "packaging" / "secure-profiled.spec").read_text()
            version = re.search(r"^Version:\s*(\S+)", spec, re.MULTILINE).group(1)
            release = re.search(r"^Release:\s*(\S+)", spec, re.MULTILINE).group(1)
            release = release.replace("%{?dist}", "")
            deb_version = f"{version}-{release}"
            expected = {
                f"secure-profiled_{deb_version}_amd64.deb",
                f"secure-profiled-notifier_{deb_version}_amd64.deb",
                f"secure-profiled-cockpit_{deb_version}_all.deb",
                f"secure-profiled-kde_{deb_version}_all.deb",
            }
            self.assertEqual({path.name for path in output_dir.glob("*.deb")}, expected)

            main_deb = output_dir / f"secure-profiled_{deb_version}_amd64.deb"
            fields = run_command(["dpkg-deb", "-f", str(main_deb)])
            self.assertEqual(fields.returncode, 0, fields.stderr)
            self.assertIn(f"Version: {deb_version}", fields.stdout)
            self.assertIn("Architecture: amd64", fields.stdout)
            self.assertIn("polkitd | policykit-1", fields.stdout)

            contents = run_command(["dpkg-deb", "-c", str(main_deb)])
            self.assertEqual(contents.returncode, 0, contents.stderr)
            self.assertIn("usr/lib/secure-profiled/profiles/base.toml.sig", contents.stdout)
            self.assertIn("usr/share/secure-profiled/trusted-keys.d/namar66-2026.pub", contents.stdout)
            self.assertIn("var/lib/secure-profiled", contents.stdout)

            control_dir = temp_path / "control"
            extracted = run_command(["dpkg-deb", "-e", str(main_deb), str(control_dir)])
            self.assertEqual(extracted.returncode, 0, extracted.stderr)
            for script in ("postinst", "prerm", "postrm"):
                path = control_dir / script
                self.assertTrue(path.is_file(), script)
                self.assertTrue(path.stat().st_mode & stat.S_IXUSR, script)

            for package in ("notifier", "cockpit", "kde"):
                deb = next(output_dir.glob(f"secure-profiled-{package}_*.deb"))
                package_fields = run_command(["dpkg-deb", "-f", str(deb), "Depends"])
                self.assertEqual(package_fields.returncode, 0, package_fields.stderr)
                self.assertIn(f"secure-profiled (= {deb_version})", package_fields.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
