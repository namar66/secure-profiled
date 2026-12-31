#!/usr/bin/env python3
"""Host-side libvirt/QEMU VM test-suite orchestrator for secure-profiled.

Replaces fragile internal libvirt/qcow2 snapshots with immutable read-only
Layer-0 (os-golden) and Layer-1 (staged/<git-sha>) images plus ephemeral
per-job overlays (qcow2 backing file or Btrfs/XFS reflink) and fresh UEFI
VARS.fd copies.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import difflib
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
GIT_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
IPV4_CIDR_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?\b")
SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")

GUEST_SCRIPTS_DIR = "/var/tmp/sp-scripts"
GUEST_JOB_ROOT = "/var/tmp/sp-job"
GUEST_WORK_DIR = f"{GUEST_JOB_ROOT}/evidence"
GUEST_LOG_DIR = f"{GUEST_JOB_ROOT}/logs"
GUEST_SRC_DIR = "/var/tmp/sp-src"


class SuiteError(Exception):
    """Base error for suite orchestration failures."""


class ConfigError(SuiteError):
    """Raised when configuration or CLI arguments are invalid."""


class SafetyError(SuiteError):
    """Raised when an invariant protecting golden/staged images is violated."""


class InfraError(SuiteError):
    """Raised on libvirt, image, or SSH infrastructure failures."""


@dataclasses.dataclass(frozen=True)
class VmConfig:
    name: str
    libvirt_uri: str
    ssh_host: str
    ssh_port: int
    ssh_user: str
    ssh_key: Path
    known_hosts: Path
    storage_root: Path
    reset_mode: str
    boot_timeout_secs: int
    reboot_timeout_secs: int
    shutdown_timeout_secs: int
    require_selinux_enforcing: bool
    poll_interval_secs: float

    @property
    def golden_dir(self) -> Path:
        return self.storage_root / "os-golden" / self.name

    @property
    def staged_root(self) -> Path:
        return self.storage_root / "staged" / self.name

    @property
    def work_dir(self) -> Path:
        return self.storage_root / "work"

    @property
    def work_disk(self) -> Path:
        return self.work_dir / f"{self.name}-run.qcow2"

    @property
    def work_nvram(self) -> Path:
        return self.work_dir / f"{self.name}-run-VARS.fd"

    @property
    def work_serial(self) -> Path:
        return self.work_dir / f"{self.name}-serial.log"


@dataclasses.dataclass(frozen=True)
class StageConfig:
    enabled: bool
    build_cmd: str
    verify_cmd: str
    timeout_secs: int


@dataclasses.dataclass(frozen=True)
class PhaseSpec:
    name: str
    cmd: str
    reboot_after: bool = False
    expect_self_reboot: bool = False
    timeout_secs: int | None = None


@dataclasses.dataclass(frozen=True)
class TestSpec:
    id: str
    mode: str
    repeat: int
    matrix: tuple[str, ...]
    timeout_secs: int
    phases: tuple[PhaseSpec, ...]
    allow_avc: bool
    require_selinux_enforcing: bool | None
    enabled: bool


@dataclasses.dataclass(frozen=True)
class SuiteConfig:
    name: str
    results_root: Path
    vm: VmConfig
    stage: StageConfig
    tests: tuple[TestSpec, ...]
    source_path: Path


@dataclasses.dataclass(frozen=True)
class JobSpec:
    job_id: str
    test: TestSpec
    variant: str | None
    repeat_index: int


@dataclasses.dataclass(frozen=True)
class LayerAssets:
    layer_dir: Path
    disk_path: Path
    nvram_path: Path | None
    manifest: dict[str, Any]


@dataclasses.dataclass(frozen=True)
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_safe_name(value: str, label: str) -> str:
    if not isinstance(value, str) or not SAFE_NAME_RE.match(value):
        raise ConfigError(f"Invalid {label} '{value}': must match {SAFE_NAME_RE.pattern}")
    return value


def validate_git_commit_sha(value: Any, label: str = "resolved_git_commit") -> str:
    if not isinstance(value, str) or not GIT_COMMIT_SHA_RE.match(value.strip()):
        raise ConfigError(
            f"Invalid {label} '{value}': expected a full 40- or 64-character hex commit SHA"
        )
    return value.strip().lower()


def sanitize_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-")
    if not cleaned:
        raise ConfigError(f"Cannot derive safe identifier from '{value}'")
    return cleaned


def expand_path(raw: str, base_dir: Path | None = None) -> Path:
    p = Path(os.path.expanduser(raw))
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    return p


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, indent=2, sort_keys=False) + "\n")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(parent.resolve(strict=False))
        return True
    except ValueError:
        return False


def safe_unlink_in_dir(target: Path, allowed_parent: Path) -> None:
    if not target.exists() and not target.is_symlink():
        return
    if target.is_symlink():
        raise SafetyError(f"Refusing to follow or remove symlink inside work dir: {target}")
    if not is_within(target, allowed_parent):
        raise SafetyError(f"Refusing to remove path outside {allowed_parent}: {target}")
    target.unlink()


def render_template(template: str, mapping: dict[str, str]) -> str:
    result = template
    for key, value in mapping.items():
        result = result.replace("{" + key + "}", value)
    return result


def parse_suite_config(path: Path, *, base_dir: Path | None = None) -> SuiteConfig:
    if not path.is_file():
        raise ConfigError(f"Suite config file not found: {path}")
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}") from exc

    suite_tbl = raw.get("suite")
    vm_tbl = raw.get("vm")
    stage_tbl = raw.get("stage", {})
    tests_raw = raw.get("tests", [])

    if not isinstance(suite_tbl, dict):
        raise ConfigError("Missing [suite] section")
    if not isinstance(vm_tbl, dict):
        raise ConfigError("Missing [vm] section")
    if not isinstance(stage_tbl, dict):
        raise ConfigError("[stage] must be a table")
    if not isinstance(tests_raw, list) or not tests_raw:
        raise ConfigError("At least one [[tests]] entry is required")

    effective_base = base_dir if base_dir is not None else Path.cwd()

    suite_name = validate_safe_name(str(suite_tbl.get("name", "")), "suite.name")
    results_root = expand_path(str(suite_tbl.get("results_root", "./vm-test-runs")), effective_base)

    vm_name = validate_safe_name(str(vm_tbl.get("name", "")), "vm.name")
    libvirt_uri = str(vm_tbl.get("libvirt_uri", "qemu:///system")).strip()
    if not libvirt_uri:
        raise ConfigError("vm.libvirt_uri must not be empty")

    ssh_host = str(vm_tbl.get("ssh_host", "")).strip()
    if not ssh_host:
        raise ConfigError("vm.ssh_host is required (IP/hostname or 'auto')")

    ssh_port = int(vm_tbl.get("ssh_port", 22))
    if not (1 <= ssh_port <= 65535):
        raise ConfigError(f"Invalid vm.ssh_port: {ssh_port}")

    ssh_user = str(vm_tbl.get("ssh_user", "root")).strip()
    if not ssh_user:
        raise ConfigError("vm.ssh_user must not be empty")

    ssh_key_raw = str(vm_tbl.get("ssh_key", "")).strip()
    if not ssh_key_raw:
        raise ConfigError("vm.ssh_key is required")
    ssh_key = expand_path(ssh_key_raw, effective_base)

    storage_root_raw = str(vm_tbl.get("storage_root", "")).strip()
    if not storage_root_raw:
        raise ConfigError("vm.storage_root is required")
    storage_root = expand_path(storage_root_raw)
    if not storage_root.is_absolute() or storage_root == Path("/"):
        raise ConfigError(f"vm.storage_root must be an absolute path other than /: {storage_root}")

    known_hosts_raw = vm_tbl.get("known_hosts")
    if known_hosts_raw:
        known_hosts = expand_path(str(known_hosts_raw), effective_base)
    else:
        known_hosts = storage_root / "os-golden" / vm_name / "known_hosts"

    reset_mode = str(vm_tbl.get("reset_mode", "overlay")).strip()
    if reset_mode not in ("overlay", "reflink"):
        raise ConfigError(f"Unsupported vm.reset_mode '{reset_mode}' (use 'overlay' or 'reflink')")

    boot_timeout_secs = int(vm_tbl.get("boot_timeout_secs", 120))
    reboot_timeout_secs = int(vm_tbl.get("reboot_timeout_secs", 180))
    shutdown_timeout_secs = int(vm_tbl.get("shutdown_timeout_secs", 90))
    poll_interval_secs = float(vm_tbl.get("poll_interval_secs", 2.0))
    if boot_timeout_secs <= 0 or reboot_timeout_secs <= 0 or shutdown_timeout_secs <= 0:
        raise ConfigError("VM timeout settings must be positive integers")
    if poll_interval_secs <= 0:
        raise ConfigError("vm.poll_interval_secs must be positive")

    vm_cfg = VmConfig(
        name=vm_name,
        libvirt_uri=libvirt_uri,
        ssh_host=ssh_host,
        ssh_port=ssh_port,
        ssh_user=ssh_user,
        ssh_key=ssh_key,
        known_hosts=known_hosts,
        storage_root=storage_root,
        reset_mode=reset_mode,
        boot_timeout_secs=boot_timeout_secs,
        reboot_timeout_secs=reboot_timeout_secs,
        shutdown_timeout_secs=shutdown_timeout_secs,
        require_selinux_enforcing=bool(vm_tbl.get("require_selinux_enforcing", True)),
        poll_interval_secs=poll_interval_secs,
    )

    stage_enabled = bool(stage_tbl.get("enabled", True))
    stage_build_cmd = str(stage_tbl.get("build_cmd", "")).strip()
    stage_verify_cmd = str(stage_tbl.get("verify_cmd", "")).strip()
    stage_timeout = int(stage_tbl.get("timeout_secs", 1800))
    if stage_enabled and not stage_build_cmd:
        raise ConfigError("[stage] enabled = true requires stage.build_cmd")
    if stage_timeout <= 0:
        raise ConfigError("stage.timeout_secs must be positive")

    stage_cfg = StageConfig(
        enabled=stage_enabled,
        build_cmd=stage_build_cmd,
        verify_cmd=stage_verify_cmd,
        timeout_secs=stage_timeout,
    )

    tests: list[TestSpec] = []
    seen_test_ids: set[str] = set()
    for idx, item in enumerate(tests_raw):
        if not isinstance(item, dict):
            raise ConfigError(f"tests[{idx}] must be a table")
        tid = validate_safe_name(str(item.get("id", "")), f"tests[{idx}].id")
        if tid in seen_test_ids:
            raise ConfigError(f"Duplicate test id '{tid}'")
        seen_test_ids.add(tid)

        mode = str(item.get("mode", "guest")).strip()
        if mode not in ("guest", "host"):
            raise ConfigError(f"Test '{tid}': invalid mode '{mode}' (use 'guest' or 'host')")

        repeat = int(item.get("repeat", 1))
        if repeat < 1:
            raise ConfigError(f"Test '{tid}': repeat must be >= 1")

        matrix_raw = item.get("matrix", [])
        if not isinstance(matrix_raw, list):
            raise ConfigError(f"Test '{tid}': matrix must be a list of strings")
        matrix = tuple(str(v) for v in matrix_raw)

        timeout_secs = int(item.get("timeout_secs", 300))
        if timeout_secs <= 0:
            raise ConfigError(f"Test '{tid}': timeout_secs must be positive")

        cmd = item.get("cmd")
        phases_raw = item.get("phases")
        if cmd and phases_raw:
            raise ConfigError(f"Test '{tid}': specify either 'cmd' or 'phases', not both")
        if not cmd and not phases_raw:
            raise ConfigError(f"Test '{tid}': must specify either 'cmd' or 'phases'")

        phases: list[PhaseSpec] = []
        if cmd is not None:
            cmd_str = str(cmd).strip()
            if not cmd_str:
                raise ConfigError(f"Test '{tid}': cmd must not be empty")
            phases.append(PhaseSpec(name="run", cmd=cmd_str))
        else:
            if not isinstance(phases_raw, list) or not phases_raw:
                raise ConfigError(f"Test '{tid}': phases must be a non-empty list")
            for p_idx, p_raw in enumerate(phases_raw):
                if not isinstance(p_raw, dict):
                    raise ConfigError(f"Test '{tid}': phases[{p_idx}] must be a table")
                p_name = validate_safe_name(
                    str(p_raw.get("name", f"phase{p_idx + 1}")),
                    f"tests[{tid}].phases[{p_idx}].name",
                )
                p_cmd = str(p_raw.get("cmd", "")).strip()
                if not p_cmd:
                    raise ConfigError(f"Test '{tid}': phase '{p_name}' requires non-empty cmd")
                reboot_after = bool(p_raw.get("reboot_after", False))
                expect_self_reboot = bool(p_raw.get("expect_self_reboot", False))
                if reboot_after and expect_self_reboot:
                    raise ConfigError(
                        f"Test '{tid}': phase '{p_name}' cannot set both reboot_after and expect_self_reboot"
                    )
                p_timeout_raw = p_raw.get("timeout_secs")
                p_timeout = int(p_timeout_raw) if p_timeout_raw is not None else None
                if p_timeout is not None and p_timeout <= 0:
                    raise ConfigError(f"Test '{tid}': phase '{p_name}' timeout_secs must be positive")
                phases.append(
                    PhaseSpec(
                        name=p_name,
                        cmd=p_cmd,
                        reboot_after=reboot_after,
                        expect_self_reboot=expect_self_reboot,
                        timeout_secs=p_timeout,
                    )
                )

        req_selinux = item.get("require_selinux_enforcing")
        tests.append(
            TestSpec(
                id=tid,
                mode=mode,
                repeat=repeat,
                matrix=matrix,
                timeout_secs=timeout_secs,
                phases=tuple(phases),
                allow_avc=bool(item.get("allow_avc", False)),
                require_selinux_enforcing=bool(req_selinux) if req_selinux is not None else None,
                enabled=bool(item.get("enabled", True)),
            )
        )

    return SuiteConfig(
        name=suite_name,
        results_root=results_root,
        vm=vm_cfg,
        stage=stage_cfg,
        tests=tuple(tests),
        source_path=path.resolve(),
    )


def expand_jobs(cfg: SuiteConfig) -> list[JobSpec]:
    jobs: list[JobSpec] = []
    seen_ids: set[str] = set()
    for test in cfg.tests:
        if not test.enabled:
            continue
        variants: list[str | None] = list(test.matrix) if test.matrix else [None]
        for variant in variants:
            for rep in range(1, test.repeat + 1):
                if variant is not None:
                    job_id = f"{test.id}__{sanitize_id(variant)}__run{rep:02d}"
                else:
                    job_id = f"{test.id}__run{rep:02d}"
                if job_id in seen_ids:
                    raise ConfigError(f"Duplicate expanded job_id '{job_id}'")
                seen_ids.add(job_id)
                jobs.append(JobSpec(job_id=job_id, test=test, variant=variant, repeat_index=rep))
    return jobs


def run_cmd(
    argv: list[str],
    *,
    timeout: float | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> CmdResult:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CmdResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
        err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr.decode("utf-8", "replace") if exc.stderr else "")
        return CmdResult(returncode=124, stdout=out, stderr=err, timed_out=True)


def verify_layer_dir(layer_dir: Path, *, check_hashes: bool = True) -> LayerAssets:
    if not layer_dir.is_dir():
        raise SafetyError(f"Image layer directory does not exist: {layer_dir}")

    sums_path = layer_dir / "SHA256SUMS"
    manifest_path = layer_dir / "manifest.json"
    if not sums_path.is_file():
        raise SafetyError(f"Missing SHA256SUMS in {layer_dir}")
    if not manifest_path.is_file():
        raise SafetyError(f"Missing manifest.json in {layer_dir}")

    sums_mode = sums_path.stat().st_mode & 0o777
    if sums_mode & 0o222:
        raise SafetyError(f"SHA256SUMS must be read-only (0444), got {oct(sums_mode)}: {sums_path}")

    expected_hashes: dict[str, str] = {}
    for lineno, raw_line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = SHA256_LINE_RE.match(line)
        if not match:
            raise SafetyError(f"Malformed SHA256SUMS line {lineno} in {sums_path}")
        digest, rel_name = match.group(1).lower(), match.group(2).strip()
        if "/" in rel_name or "\\" in rel_name or rel_name in (".", ".."):
            raise SafetyError(f"Unsafe filename '{rel_name}' in {sums_path}")
        expected_hashes[rel_name] = digest

    if not expected_hashes:
        raise SafetyError(f"Empty SHA256SUMS in {layer_dir}")

    for rel_name, expected_digest in expected_hashes.items():
        fpath = layer_dir / rel_name
        if fpath.is_symlink() or not fpath.is_file():
            raise SafetyError(f"Listed golden file is missing or symlink: {fpath}")
        fmode = fpath.stat().st_mode & 0o777
        if fmode & 0o222:
            raise SafetyError(
                f"Immutable layer file must be read-only (0444), got {oct(fmode)}: {fpath}"
            )
        if check_hashes:
            actual_digest = sha256_file(fpath)
            if actual_digest != expected_digest:
                raise SafetyError(
                    f"SHA-256 mismatch for {fpath}: expected {expected_digest}, got {actual_digest}"
                )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SafetyError(f"Invalid manifest.json in {layer_dir}: {exc}") from exc

    disk_name = manifest.get("disk_file")
    if not isinstance(disk_name, str) or disk_name not in expected_hashes:
        raise SafetyError(f"manifest.json disk_file '{disk_name}' is not covered by SHA256SUMS in {layer_dir}")
    disk_path = layer_dir / disk_name

    nvram_name = manifest.get("nvram_file")
    nvram_path: Path | None = None
    if nvram_name:
        if not isinstance(nvram_name, str) or nvram_name not in expected_hashes:
            raise SafetyError(
                f"manifest.json nvram_file '{nvram_name}' is not covered by SHA256SUMS in {layer_dir}"
            )
        nvram_path = layer_dir / nvram_name

    return LayerAssets(
        layer_dir=layer_dir,
        disk_path=disk_path,
        nvram_path=nvram_path,
        manifest=manifest,
    )


@dataclasses.dataclass(frozen=True)
class ParsedDomainXml:
    file_disks: list[Path]
    unsupported_disks: list[str]
    nvram_present: bool
    nvram_path: Path | None
    nvram_issues: list[str]
    serial_logs: list[Path]
    serial_issues: list[str]


def inspect_domain_xml(xml_text: str) -> ParsedDomainXml:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise InfraError(f"Failed to parse libvirt domain XML: {exc}") from exc

    file_disks: list[Path] = []
    unsupported_disks: list[str] = []
    for disk in root.findall("./devices/disk"):
        device_type = disk.attrib.get("device", "")
        disk_type = disk.attrib.get("type", "")
        src = disk.find("source")
        if device_type != "disk":
            detail = f"device={device_type or 'unknown'}"
            if src is not None and src.attrib:
                detail += f"({','.join(f'{k}={v}' for k, v in sorted(src.attrib.items()))})"
            unsupported_disks.append(detail)
            continue
        if disk_type == "file" and src is not None and src.attrib.get("file"):
            file_disks.append(Path(src.attrib["file"].strip()))
        else:
            detail = disk_type or "unknown"
            if src is not None and src.attrib:
                detail = f"{detail}({','.join(f'{k}={v}' for k, v in sorted(src.attrib.items()))})"
            unsupported_disks.append(detail)

    nvram_elems = root.findall("./os/nvram")
    nvram_present = len(nvram_elems) > 0
    nvram_path: Path | None = None
    nvram_issues: list[str] = []
    if len(nvram_elems) > 1:
        nvram_issues.append(f"multiple <nvram> elements ({len(nvram_elems)})")
    elif nvram_elems:
        nvram = nvram_elems[0]
        nvram_type = nvram.attrib.get("type", "")
        if nvram_type not in ("", "file"):
            nvram_issues.append(f"unsupported NVRAM type '{nvram_type}'")
        for forbidden_attr in ("template", "templateFormat"):
            if forbidden_attr in nvram.attrib:
                nvram_issues.append(f"forbidden NVRAM attribute {forbidden_attr}='{nvram.attrib[forbidden_attr]}'")
        src = nvram.find("source")
        if src is not None:
            extra_keys = [k for k in src.attrib if k != "file"]
            if extra_keys:
                nvram_issues.append(f"unsupported NVRAM <source> attributes {sorted(extra_keys)}")
            if src.attrib.get("file"):
                nvram_path = Path(src.attrib["file"].strip())
            else:
                nvram_issues.append("<nvram><source> is missing file attribute")
        elif nvram.text and nvram.text.strip():
            nvram_path = Path(nvram.text.strip())
        else:
            nvram_issues.append("<nvram> is missing an explicit file path")

    serial_logs: list[Path] = []
    serial_issues: list[str] = []
    for tag in ("serial", "console"):
        for elem in root.findall(f"./devices/{tag}"):
            stype = elem.attrib.get("type", "")
            if stype not in ("", "pty"):
                serial_issues.append(f"<{tag}> has unsupported type '{stype}'")
            src = elem.find("source")
            if src is not None:
                bad_keys = [k for k in src.attrib if k in ("path", "file", "dev", "host", "service")]
                if bad_keys:
                    attrs = ",".join(f"{k}={src.attrib[k]}" for k in sorted(bad_keys))
                    serial_issues.append(f"<{tag}><source {attrs}> is not permitted")
            for log_elem in elem.findall("log"):
                fattr = log_elem.attrib.get("file")
                if fattr and fattr.strip():
                    serial_logs.append(Path(fattr.strip()))
                else:
                    serial_issues.append(f"<{tag}><log> is missing file attribute")

    return ParsedDomainXml(
        file_disks=file_disks,
        unsupported_disks=unsupported_disks,
        nvram_present=nvram_present,
        nvram_path=nvram_path,
        nvram_issues=nvram_issues,
        serial_logs=serial_logs,
        serial_issues=serial_issues,
    )


def parse_domain_xml(xml_text: str) -> tuple[list[Path], list[str], Path | None, list[Path]]:
    parsed = inspect_domain_xml(xml_text)
    return parsed.file_disks, parsed.unsupported_disks, parsed.nvram_path, parsed.serial_logs


def validate_domain_xml_for_capture(
    xml_text: str,
    *,
    vm_name: str,
    storage_root: Path,
) -> tuple[str, str, bool]:
    """Shared fail-closed XML validation for vm-suite-capture.sh using inspect_domain_xml().

    Intentional capture-only exception vs runtime guard:
    Standard libvirt/virt-manager UEFI VMs commonly include `template=` / `templateFormat=`
    on `<os><nvram>` alongside an explicit NVRAM file path. Because capture only reads the
    shut-off VM's VARS file into immutable `os-golden/` and never boots the VM, capture
    permits `template`/`templateFormat` ONLY when an explicit NVRAM file path is present
    (template-only auto-NVRAM is still rejected). `configure-vm` then strips `template`
    attributes, and runtime `verify_domain_xml_text_safety()` strictly rejects them.
    """
    parsed = inspect_domain_xml(xml_text)

    if parsed.unsupported_disks:
        raise SafetyError(
            f"Unsupported disk(s) in domain XML ({', '.join(parsed.unsupported_disks)}); "
            "refusing incomplete golden capture"
        )
    if len(parsed.file_disks) > 1:
        raise SafetyError(
            f"Domain XML defines {len(parsed.file_disks)} disks "
            f"({', '.join(str(d) for d in parsed.file_disks)}); "
            "multi-disk VMs are not supported for atomic golden capture"
        )

    has_nvram_template = False
    fatal_nvram_issues: list[str] = []
    for issue in parsed.nvram_issues:
        if issue.startswith("forbidden NVRAM attribute template") and parsed.nvram_path is not None:
            has_nvram_template = True
        else:
            fatal_nvram_issues.append(issue)
    if fatal_nvram_issues:
        raise SafetyError(
            f"Unsupported <nvram> in domain XML ({'; '.join(fatal_nvram_issues)}); refusing capture"
        )

    if parsed.serial_issues:
        raise SafetyError(
            f"Unsupported serial/console device in domain XML ({'; '.join(parsed.serial_issues)}); refusing capture"
        )

    expected_work_serial = (storage_root / "work" / f"{vm_name}-serial.log").resolve(strict=False)
    for slog in parsed.serial_logs:
        if slog.resolve(strict=False) != expected_work_serial:
            raise SafetyError(
                f"External serial/console <log file='{slog}'> is not confined to '{expected_work_serial}'; "
                "refusing capture"
            )

    disk_str = str(parsed.file_disks[0]) if parsed.file_disks else ""
    nvram_str = str(parsed.nvram_path) if parsed.nvram_path is not None else ""
    return disk_str, nvram_str, has_nvram_template


def verify_domain_xml_text_safety(vm: VmConfig, xml_text: str, *, expect_nvram: bool) -> Path:
    """Strictly require every disk, NVRAM, and serial/console element to stay confined to work/."""
    parsed = inspect_domain_xml(xml_text)

    golden_root = vm.storage_root / "os-golden"
    staged_root = vm.storage_root / "staged"

    if parsed.unsupported_disks:
        raise SafetyError(
            f"SAFETY BLOCK: Domain '{vm.name}' has unsupported/non-file disk(s) "
            f"({', '.join(parsed.unsupported_disks)}); refusing to run against non-ephemeral storage"
        )

    if len(parsed.file_disks) == 0:
        raise SafetyError(f"Domain '{vm.name}' has no file-backed disk in libvirt XML")

    if len(parsed.file_disks) > 1:
        raise SafetyError(
            f"SAFETY BLOCK: Domain '{vm.name}' defines {len(parsed.file_disks)} disks "
            f"({', '.join(str(d) for d in parsed.file_disks)}); multi-disk VMs are not permitted"
        )

    disk = parsed.file_disks[0]
    if is_within(disk, golden_root) or is_within(disk, staged_root):
        raise SafetyError(
            f"SAFETY BLOCK: Domain '{vm.name}' disk points into immutable layer: {disk}"
        )
    if disk.resolve(strict=False) != vm.work_disk.resolve(strict=False):
        raise SafetyError(
            f"SAFETY BLOCK: Domain '{vm.name}' primary disk is '{disk}', "
            f"expected ephemeral work disk '{vm.work_disk}'"
        )

    if parsed.nvram_issues:
        raise SafetyError(
            f"SAFETY BLOCK: Domain '{vm.name}' has unsafe/unsupported <nvram>: "
            f"{'; '.join(parsed.nvram_issues)}"
        )

    if parsed.nvram_present:
        nvram_path = parsed.nvram_path
        assert nvram_path is not None
        if is_within(nvram_path, golden_root) or is_within(nvram_path, staged_root):
            raise SafetyError(
                f"SAFETY BLOCK: Domain '{vm.name}' NVRAM points into immutable layer: {nvram_path}"
            )
        if nvram_path.resolve(strict=False) != vm.work_nvram.resolve(strict=False):
            raise SafetyError(
                f"SAFETY BLOCK: Domain '{vm.name}' NVRAM is '{nvram_path}', "
                f"expected ephemeral work NVRAM '{vm.work_nvram}'"
            )
        if not expect_nvram:
            raise SafetyError(
                f"SAFETY BLOCK: Domain '{vm.name}' defines <nvram> '{nvram_path}', "
                "but golden/staged layer has no UEFI VARS.fd"
            )
    elif expect_nvram:
        raise SafetyError(
            f"SAFETY BLOCK: Golden image has UEFI VARS.fd but domain '{vm.name}' XML has no <nvram>"
        )

    if parsed.serial_issues:
        raise SafetyError(
            f"SAFETY BLOCK: Domain '{vm.name}' has unsafe/unsupported serial/console device: "
            f"{'; '.join(parsed.serial_issues)}"
        )

    for slog in parsed.serial_logs:
        if is_within(slog, golden_root) or is_within(slog, staged_root):
            raise SafetyError(
                f"SAFETY BLOCK: Domain '{vm.name}' serial log points into immutable layer: {slog}"
            )
        if not is_within(slog, vm.work_dir) or slog.resolve(strict=False) != vm.work_serial.resolve(strict=False):
            raise SafetyError(
                f"SAFETY BLOCK: Domain '{vm.name}' serial log is '{slog}', "
                f"expected ephemeral work serial log '{vm.work_serial}'"
            )

    return parsed.serial_logs[0] if parsed.serial_logs else vm.work_serial


def rewrite_domain_xml_for_work(xml_text: str, vm: VmConfig, *, expect_nvram: bool) -> str:
    """Rewrite a libvirt domain XML so disk, NVRAM, and serial log point to storage_root/work/."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise InfraError(f"Failed to parse libvirt domain XML: {exc}") from exc

    devices = root.find("devices")
    if devices is None:
        raise SafetyError(f"Domain '{vm.name}' XML is missing <devices>")

    file_disk_elems = []
    unsupported_disks = []
    for disk in devices.findall("disk"):
        device_type = disk.attrib.get("device", "")
        disk_type = disk.attrib.get("type", "")
        src = disk.find("source")
        if device_type != "disk":
            unsupported_disks.append(f"device={device_type or 'unknown'}")
            continue
        if disk_type == "file" and src is not None and src.attrib.get("file"):
            file_disk_elems.append(disk)
        else:
            unsupported_disks.append(f"type={disk_type or 'unknown'}")

    if unsupported_disks:
        raise SafetyError(
            f"Domain '{vm.name}' XML has unsupported/non-file disk(s): {', '.join(unsupported_disks)}"
        )
    if len(file_disk_elems) != 1:
        raise SafetyError(
            f"Domain '{vm.name}' XML must have exactly 1 file-backed <disk device='disk'>, "
            f"found {len(file_disk_elems)}"
        )

    primary_disk = file_disk_elems[0]
    src = primary_disk.find("source")
    assert src is not None
    src.attrib["file"] = str(vm.work_disk)
    driver = primary_disk.find("driver")
    if driver is not None and not driver.attrib.get("type"):
        driver.attrib["type"] = "qcow2"

    nvram_elems = root.findall("./os/nvram")
    if len(nvram_elems) > 1:
        raise SafetyError(f"Domain '{vm.name}' XML defines multiple <os><nvram> elements")
    nvram = nvram_elems[0] if nvram_elems else None

    if expect_nvram:
        if nvram is None:
            raise SafetyError(
                f"Golden image for '{vm.name}' includes UEFI VARS.fd, but domain XML has no <os><nvram>"
            )
        nvram_type = nvram.attrib.get("type", "")
        if nvram_type not in ("", "file"):
            raise SafetyError(f"Domain '{vm.name}' XML has unsupported non-file <nvram type='{nvram_type}'>")
        # Strip template attributes so libvirt never copies external firmware templates behind our back.
        nvram.attrib.pop("template", None)
        nvram.attrib.pop("templateFormat", None)
        nvram_src = nvram.find("source")
        if nvram_src is not None:
            extra_keys = [k for k in nvram_src.attrib if k != "file"]
            if extra_keys or "file" not in nvram_src.attrib:
                raise SafetyError(
                    f"Domain '{vm.name}' XML has unsupported <nvram><source> attributes: {sorted(nvram_src.attrib)}"
                )
            nvram_src.attrib["file"] = str(vm.work_nvram)
        else:
            nvram.text = str(vm.work_nvram)
    elif nvram is not None:
        raise SafetyError(
            f"Domain '{vm.name}' XML defines <os><nvram>, but golden image has no UEFI VARS.fd"
        )

    # Reject any unsafe serial/console type or external <source path/file/dev> before rewriting logs.
    for tag in ("serial", "console"):
        for elem in devices.findall(tag):
            stype = elem.attrib.get("type", "")
            if stype not in ("", "pty"):
                raise SafetyError(
                    f"Domain '{vm.name}' XML has unsupported <{tag} type='{stype}'>; expected pty"
                )
            csrc = elem.find("source")
            if csrc is not None and any(k in csrc.attrib for k in ("path", "file", "dev", "host", "service")):
                raise SafetyError(
                    f"Domain '{vm.name}' XML has external <{tag}><source> target; refusing unsafe rewrite"
                )

    # Ensure every existing serial/console <log> points to work_serial, and add one if absent.
    existing_logs = devices.findall("./serial/log") + devices.findall("./console/log")
    if existing_logs:
        for log_elem in existing_logs:
            log_elem.attrib["file"] = str(vm.work_serial)
            log_elem.attrib["append"] = "off"
    else:
        serial = devices.find("serial")
        if serial is None:
            serial = ET.SubElement(devices, "serial", {"type": "pty"})
            ET.SubElement(serial, "target", {"port": "0"})
        log_elem = ET.SubElement(serial, "log")
        log_elem.attrib["file"] = str(vm.work_serial)
        log_elem.attrib["append"] = "off"

    ET.indent(root, space="  ")
    rewritten = ET.tostring(root, encoding="unicode") + "\n"
    # Validate the rewritten XML BEFORE caller can ever pass it to `virsh define`.
    verify_domain_xml_text_safety(vm, rewritten, expect_nvram=expect_nvram)
    return rewritten


class ExclusiveFileLock:
    """Non-blocking advisory flock context manager."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fh: Any = None

    def __enter__(self) -> "ExclusiveFileLock":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.lock_path.open("a+", encoding="utf-8")
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._fh.close()
            self._fh = None
            raise InfraError(f"Another vm-suite-runner instance holds lock: {self.lock_path}") from exc
        self._fh.seek(0)
        self._fh.truncate()
        self._fh.write(f"pid={os.getpid()} started={utc_now()}\n")
        self._fh.flush()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._fh is not None:
            try:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            finally:
                self._fh.close()
                self._fh = None


class LibvirtController:
    def __init__(self, vm: VmConfig) -> None:
        self.vm = vm

    def _virsh(self, *args: str, timeout: float = 30.0) -> CmdResult:
        return run_cmd(["virsh", "-c", self.vm.libvirt_uri, *args], timeout=timeout)

    def domstate(self) -> str:
        res = self._virsh("domstate", self.vm.name)
        if res.returncode != 0:
            raise InfraError(
                f"virsh domstate {self.vm.name} failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        return lines[0] if lines else ""

    def dumpxml(self) -> str:
        res = self._virsh("dumpxml", self.vm.name)
        if res.returncode != 0:
            raise InfraError(
                f"virsh dumpxml {self.vm.name} failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        return res.stdout

    def define_xml(self, xml_text: str) -> None:
        with tempfile.TemporaryDirectory(prefix="sp-virsh-define-") as tmp:
            xml_path = Path(tmp) / f"{self.vm.name}.xml"
            xml_path.write_text(xml_text, encoding="utf-8")
            res = self._virsh("define", str(xml_path), timeout=30.0)
            if res.returncode != 0:
                raise InfraError(
                    f"virsh define {self.vm.name} failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
                )

    def verify_domain_xml_safety(self, *, expect_nvram: bool) -> Path:
        """Strictly require every disk, NVRAM, and serial log path to stay confined to work/."""
        return verify_domain_xml_text_safety(self.vm, self.dumpxml(), expect_nvram=expect_nvram)

    def ensure_shut_off(self, *, graceful: bool = False) -> None:
        state = self.domstate()
        if state == "shut off":
            return

        if graceful:
            self._virsh("shutdown", self.vm.name)
            deadline = time.monotonic() + self.vm.shutdown_timeout_secs
            while time.monotonic() < deadline:
                if self.domstate() == "shut off":
                    return
                time.sleep(self.vm.poll_interval_secs)
            # Fall through to destroy if graceful shutdown timed out
            self._virsh("destroy", self.vm.name)
            raise InfraError(
                f"VM '{self.vm.name}' did not reach 'shut off' cleanly within {self.vm.shutdown_timeout_secs}s"
            )

        res = self._virsh("destroy", self.vm.name)
        if res.returncode != 0 and self.domstate() != "shut off":
            raise InfraError(
                f"virsh destroy {self.vm.name} failed ({res.returncode}): {res.stderr.strip()}"
            )
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self.domstate() == "shut off":
                return
            time.sleep(self.vm.poll_interval_secs)
        raise InfraError(f"VM '{self.vm.name}' did not reach 'shut off' after destroy")

    def reset_work_from_layer(self, layer: LayerAssets) -> Path:
        # Verify XML safety BEFORE issuing virsh destroy so a misconfigured or foreign VM is never killed.
        serial_log_path = self.verify_domain_xml_safety(expect_nvram=layer.nvram_path is not None)
        self.ensure_shut_off(graceful=False)
        self.vm.work_dir.mkdir(parents=True, exist_ok=True)

        safe_unlink_in_dir(self.vm.work_disk, self.vm.work_dir)
        safe_unlink_in_dir(self.vm.work_nvram, self.vm.work_dir)
        safe_unlink_in_dir(serial_log_path, self.vm.work_dir)

        if self.vm.reset_mode == "overlay":
            res = run_cmd(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "qcow2",
                    "-b",
                    str(layer.disk_path),
                    "-F",
                    "qcow2",
                    str(self.vm.work_disk),
                ],
                timeout=60.0,
            )
            if res.returncode != 0:
                raise InfraError(
                    f"qemu-img create overlay failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
                )
        elif self.vm.reset_mode == "reflink":
            res = run_cmd(
                ["cp", "--reflink=always", "--", str(layer.disk_path), str(self.vm.work_disk)],
                timeout=120.0,
            )
            if res.returncode != 0:
                raise InfraError(
                    f"cp --reflink=always failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
                )
            os.chmod(self.vm.work_disk, 0o644)
        else:
            raise ConfigError(f"Unsupported reset_mode '{self.vm.reset_mode}'")

        if layer.nvram_path is not None:
            shutil.copyfile(layer.nvram_path, self.vm.work_nvram)
            os.chmod(self.vm.work_nvram, 0o644)

        return serial_log_path

    def start(self, *, expect_nvram: bool) -> Path:
        serial_log_path = self.verify_domain_xml_safety(expect_nvram=expect_nvram)
        res = self._virsh("start", self.vm.name, timeout=60.0)
        if res.returncode != 0:
            raise InfraError(
                f"virsh start {self.vm.name} failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        return serial_log_path

    def reboot(self) -> None:
        res = self._virsh("reboot", self.vm.name, timeout=30.0)
        if res.returncode != 0:
            raise InfraError(
                f"virsh reboot {self.vm.name} failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )

    def resolve_ip(self) -> str | None:
        if self.vm.ssh_host != "auto":
            return self.vm.ssh_host
        for extra in ([], ["--source", "agent"]):
            res = self._virsh("domifaddr", self.vm.name, *extra, timeout=15.0)
            if res.returncode != 0:
                continue
            for line in res.stdout.splitlines():
                for match in IPV4_CIDR_RE.finditer(line):
                    ip = match.group(1)
                    if ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
                        continue
                    return ip
        return None


class SshClient:
    def __init__(self, vm: VmConfig, host: str) -> None:
        self.vm = vm
        self.host = host

    def _base_opts(self) -> list[str]:
        return [
            "-i",
            str(self.vm.ssh_key),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.vm.known_hosts}",
        ]

    def run(self, remote_cmd: str, *, timeout: float = 300.0) -> CmdResult:
        argv = [
            "ssh",
            "-p",
            str(self.vm.ssh_port),
            *self._base_opts(),
            f"{self.vm.ssh_user}@{self.host}",
            remote_cmd,
        ]
        return run_cmd(argv, timeout=timeout)

    def copy_to(self, local_path: Path, remote_path: str, *, timeout: float = 120.0) -> CmdResult:
        argv = [
            "scp",
            "-P",
            str(self.vm.ssh_port),
            *self._base_opts(),
            str(local_path),
            f"{self.vm.ssh_user}@{self.host}:{remote_path}",
        ]
        return run_cmd(argv, timeout=timeout)

    def copy_from(
        self,
        remote_path: str,
        local_path: Path,
        *,
        recursive: bool = False,
        timeout: float = 60.0,
    ) -> CmdResult:
        argv = ["scp", "-P", str(self.vm.ssh_port)]
        if recursive:
            argv.append("-r")
        argv.extend(
            [
                *self._base_opts(),
                f"{self.vm.ssh_user}@{self.host}:{remote_path}",
                str(local_path),
            ]
        )
        return run_cmd(argv, timeout=timeout)

    def read_boot_id(self, *, timeout: float = 15.0) -> str | None:
        res = self.run("cat /proc/sys/kernel/random/boot_id", timeout=timeout)
        if res.returncode != 0:
            return None
        val = res.stdout.strip()
        return val if val else None


def wait_for_vm_ssh(
    libvirt: LibvirtController,
    *,
    timeout_secs: int,
    previous_boot_id: str | None = None,
) -> tuple[SshClient, str]:
    deadline = time.monotonic() + timeout_secs
    last_ip: str | None = None
    while time.monotonic() < deadline:
        ip = libvirt.resolve_ip()
        if ip:
            last_ip = ip
            client = SshClient(libvirt.vm, ip)
            boot_id = client.read_boot_id(timeout=min(15.0, max(2.0, deadline - time.monotonic())))
            if boot_id:
                if previous_boot_id is None or boot_id != previous_boot_id:
                    return client, boot_id
        time.sleep(libvirt.vm.poll_interval_secs)

    if previous_boot_id is not None:
        raise InfraError(
            f"VM '{libvirt.vm.name}' did not come back with a new boot_id within {timeout_secs}s "
            f"(previous={previous_boot_id}, host={last_ip or libvirt.vm.ssh_host})"
        )
    raise InfraError(
        f"VM '{libvirt.vm.name}' SSH did not become reachable within {timeout_secs}s "
        f"(host={last_ip or libvirt.vm.ssh_host})"
    )


GUEST_AVC_CHECKPOINT = "/var/tmp/sp-ausearch.ckpt"


def resolve_git_commit(repo_root: Path, git_ref: str) -> tuple[str, str]:
    """Return (full_sha, short12_sha) for a git ref, requiring a full hex commit SHA."""
    full_res = run_cmd(["git", "rev-parse", "--verify", f"{git_ref}^{{commit}}"], cwd=repo_root, timeout=30.0)
    if full_res.returncode != 0:
        raise InfraError(f"git rev-parse {git_ref} failed: {full_res.stderr.strip() or full_res.stdout.strip()}")
    full_sha = validate_git_commit_sha(full_res.stdout.strip(), f"git_ref({git_ref})")
    return full_sha, full_sha[:12]


def ensure_working_tree_scripts_dir(repo_root: Path) -> Path:
    """Validate that repo_root/scripts is a real directory (not a symlink) in working-tree mode."""
    scripts_dir = repo_root / "scripts"
    if scripts_dir.is_symlink():
        raise SafetyError(
            f"Refusing to follow top-level symlinked scripts directory in working-tree mode: {scripts_dir}"
        )
    if not scripts_dir.is_dir():
        raise InfraError(f"Repository scripts directory not found: {scripts_dir}")
    return scripts_dir


def create_scripts_tarball(
    repo_root: Path,
    dest_tar: Path,
    *,
    git_commit: str | None = None,
    working_tree: bool = False,
) -> None:
    if not working_tree:
        if not git_commit or not GIT_COMMIT_SHA_RE.match(str(git_commit).strip()):
            raise SafetyError(
                f"Refusing to pack scripts without a pinned full hex git_commit (got {git_commit!r})"
            )
        pinned_sha = str(git_commit).strip().lower()
        arch = run_cmd(
            ["git", "archive", "--format=tar.gz", "-o", str(dest_tar), f"{pinned_sha}:scripts"],
            cwd=repo_root,
            timeout=120.0,
        )
        if arch.returncode != 0:
            raise InfraError(f"git archive {pinned_sha}:scripts failed: {arch.stderr.strip()}")
        return

    scripts_dir = ensure_working_tree_scripts_dir(repo_root)
    with tarfile.open(dest_tar, "w:gz") as tf:
        for full, rel, _kind in iter_working_tree_entries(scripts_dir):
            tf.add(full, arcname=str(rel), recursive=False)


def sync_scripts_to_guest(
    ssh: SshClient,
    repo_root: Path,
    *,
    git_commit: str | None = None,
    working_tree: bool = False,
) -> None:
    with tempfile.TemporaryDirectory(prefix="sp-scripts-tar-") as tmp:
        tar_path = Path(tmp) / "sp-scripts.tar.gz"
        create_scripts_tarball(
            repo_root,
            tar_path,
            git_commit=git_commit,
            working_tree=working_tree,
        )
        remote_tar = "/var/tmp/sp-scripts.tar.gz"
        res_cp = ssh.copy_to(tar_path, remote_tar, timeout=60.0)
        if res_cp.returncode != 0:
            raise InfraError(f"Failed to upload scripts tarball: {res_cp.stderr.strip()}")
        # Group chmod fallback inside `{ ... || true; }` so failures in rm/mkdir/tar are NEVER masked.
        extract_cmd = (
            f"rm -rf {shlex.quote(GUEST_SCRIPTS_DIR)} && "
            f"mkdir -p {shlex.quote(GUEST_SCRIPTS_DIR)} && "
            f"tar -xzf {shlex.quote(remote_tar)} -C {shlex.quote(GUEST_SCRIPTS_DIR)} && "
            f"rm -f {shlex.quote(remote_tar)} && "
            f"{{ chmod +x {shlex.quote(GUEST_SCRIPTS_DIR)}/*.sh 2>/dev/null || true; }}"
        )
        res_ex = ssh.run(extract_cmd, timeout=60.0)
        if res_ex.returncode != 0:
            raise InfraError(f"Failed to extract scripts inside VM: {res_ex.stderr.strip() or res_ex.stdout.strip()}")


WORKING_TREE_EXCLUDED_NAMES = {".git", "target", "vm-test-runs", "__pycache__", ".pytest_cache"}


def _safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(tar_path, "r:*") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(path=dest_dir, filter="data")
            return
        for member in tf.getmembers():
            if member.isdev() or member.isfifo() or member.issym() or member.islnk():
                raise InfraError(f"Refusing unsafe archive member '{member.name}' in {tar_path}")
            target = (dest_dir / member.name).resolve(strict=False)
            if not is_within(target, dest_resolved):
                raise InfraError(f"Refusing archive path traversal member '{member.name}' in {tar_path}")
        tf.extractall(path=dest_dir)


def materialize_host_commit_tree(repo_root: Path, dest_dir: Path, *, git_commit: str) -> None:
    """Extract an exact git commit tree into a temporary host directory for host-mode jobs."""
    with tempfile.TemporaryDirectory(prefix="sp-host-tar-") as tmp:
        tar_path = Path(tmp) / "host-commit.tar.gz"
        arch = run_cmd(
            ["git", "archive", "--format=tar.gz", "-o", str(tar_path), git_commit],
            cwd=repo_root,
            timeout=120.0,
        )
        if arch.returncode != 0:
            raise InfraError(f"git archive {git_commit} failed: {arch.stderr.strip()}")
        dest_dir.mkdir(parents=True, exist_ok=True)
        _safe_extract_tar(tar_path, dest_dir)


def iter_working_tree_entries(root_dir: Path) -> list[tuple[Path, Path, str]]:
    """Return deterministic (full_path, rel_path, kind) for regular files and all symlinks (file or dir)."""
    entries: list[tuple[Path, Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        real_subdirs: list[str] = []
        for d in sorted(dirnames):
            if d in WORKING_TREE_EXCLUDED_NAMES:
                continue
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                entries.append((full_d, full_d.relative_to(root_dir), "symlink"))
            else:
                real_subdirs.append(d)
        dirnames[:] = real_subdirs

        for fname in sorted(filenames):
            if fname in WORKING_TREE_EXCLUDED_NAMES:
                continue
            full = Path(dirpath) / fname
            rel = full.relative_to(root_dir)
            if full.is_symlink():
                entries.append((full, rel, "symlink"))
            elif full.is_file():
                entries.append((full, rel, "file"))
    entries.sort(key=lambda item: str(item[1]))
    return entries


def _update_entry_digest(digest: "hashlib._Hash", full: Path, rel: Path, kind: str) -> None:
    if kind == "symlink":
        target = os.readlink(full)
        digest.update(b"L\0")
        digest.update(str(rel).encode("utf-8"))
        digest.update(b"\0")
        digest.update(target.encode("utf-8"))
        digest.update(b"\0")
        return
    mode = stat.S_IMODE(full.lstat().st_mode)
    digest.update(b"F\0")
    digest.update(str(rel).encode("utf-8"))
    digest.update(f"\0{mode:o}\0".encode("ascii"))
    digest.update(full.read_bytes())
    digest.update(b"\0")


def compute_working_tree_digest(repo_root: Path) -> str:
    digest = hashlib.sha256()
    for full, rel, kind in iter_working_tree_entries(repo_root):
        _update_entry_digest(digest, full, rel, kind)
    return f"wt-{digest.hexdigest()[:12]}"


def create_source_archive(
    repo_root: Path,
    dest_tar: Path,
    *,
    git_ref: str,
    working_tree: bool,
) -> str:
    if not working_tree:
        full_sha, short_sha = resolve_git_commit(repo_root, git_ref)
        arch = run_cmd(
            ["git", "archive", "--format=tar.gz", "-o", str(dest_tar), full_sha],
            cwd=repo_root,
            timeout=120.0,
        )
        if arch.returncode != 0:
            raise InfraError(f"git archive {full_sha} failed: {arch.stderr.strip()}")
        return short_sha

    ensure_working_tree_scripts_dir(repo_root)
    digest = hashlib.sha256()
    with tarfile.open(dest_tar, "w:gz") as tf:
        for full, rel, kind in iter_working_tree_entries(repo_root):
            tf.add(full, arcname=str(rel), recursive=False)
            _update_entry_digest(digest, full, rel, kind)
    return f"wt-{digest.hexdigest()[:12]}"


def count_avc_denials(ausearch_stdout: str) -> int:
    count = 0
    for line in ausearch_stdout.splitlines():
        if "type=AVC" in line or "type=USER_AVC" in line:
            count += 1
    return count


def parse_ausearch_result(res: CmdResult) -> tuple[int | None, str]:
    """Strictly parse `ausearch` exit code and output without masking command failures.

    Returns `(avc_count, error_message)`:
    - exit 0 -> matched records; requires at least one AVC/USER_AVC line (otherwise error).
    - exit 1 with '<no matches>' -> 0 AVCs.
    - any other exit code or timeout -> `(None, reason)`.
    """
    if res.timed_out:
        return None, "ausearch timed out"
    combined = f"{res.stdout}\n{res.stderr}"
    if res.returncode == 0:
        count = count_avc_denials(res.stdout)
        if count > 0:
            return count, ""
        # Some callers/environments print '<no matches>' with exit 0 only if wrapped; treat as error unless explicit
        if "<no matches>" in combined:
            return 0, ""
        return None, "ausearch exited 0 without recognizable AVC records or '<no matches>'"
    if res.returncode == 1 and "<no matches>" in combined:
        return 0, ""
    detail = (res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}")
    return None, f"ausearch failed ({res.returncode}): {detail}"


def init_avc_checkpoint(
    ssh: SshClient,
    out_file: Path | None = None,
) -> tuple[bool, int | None, str]:
    """Initialize a persistent ausearch checkpoint in /var/tmp and return (ok, initial_avc_count, err)."""
    cmd = (
        f"sudo rm -f {shlex.quote(GUEST_AVC_CHECKPOINT)} && "
        f"sudo ausearch --checkpoint {shlex.quote(GUEST_AVC_CHECKPOINT)} -m AVC,USER_AVC"
    )
    res = ssh.run(cmd, timeout=20.0)
    if out_file is not None:
        out_file.write_text(
            f"# cmd={cmd}\n# exit_code={res.returncode} timed_out={res.timed_out}\n"
            f"=== STDOUT ===\n{res.stdout}\n=== STDERR ===\n{res.stderr}\n",
            encoding="utf-8",
        )
    count, err = parse_ausearch_result(res)
    if count is None:
        return False, None, f"Failed to initialize ausearch checkpoint: {err}"
    chk = ssh.run(f"sudo test -r {shlex.quote(GUEST_AVC_CHECKPOINT)}", timeout=15.0)
    if chk.timed_out or chk.returncode != 0:
        detail = chk.stderr.strip() or chk.stdout.strip() or f"exit code {chk.returncode}"
        return False, None, f"ausearch checkpoint file missing or unreadable after init: {detail}"
    return True, count, ""


def probe_selinux_enforcing(ssh: SshClient, out_file: Path) -> tuple[str | None, str]:
    res = ssh.run("getenforce", timeout=20.0)
    out_file.write_text(
        f"# exit_code={res.returncode} timed_out={res.timed_out}\n{res.stdout}{res.stderr}",
        encoding="utf-8",
    )
    if res.timed_out:
        return None, "getenforce timed out"
    if res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return None, f"getenforce failed ({res.returncode}): {detail}"
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if not lines:
        return None, "getenforce returned empty output"
    return lines[0], ""


def probe_selinux_avc(
    ssh: SshClient,
    out_file: Path,
    *,
    use_checkpoint: bool,
) -> tuple[int | None, str]:
    if use_checkpoint:
        cmd = f"sudo ausearch --checkpoint {shlex.quote(GUEST_AVC_CHECKPOINT)} -m AVC,USER_AVC"
    else:
        cmd = "sudo ausearch -m AVC,USER_AVC -ts boot"
    res = ssh.run(cmd, timeout=20.0)
    out_file.write_text(
        f"# cmd={cmd}\n# exit_code={res.returncode} timed_out={res.timed_out}\n"
        f"=== STDOUT ===\n{res.stdout}\n=== STDERR ===\n{res.stderr}\n",
        encoding="utf-8",
    )
    return parse_ausearch_result(res)


def collect_guest_diagnostics(
    ssh: SshClient | None,
    artifact_dir: Path,
    serial_log_path: Path | None,
    *,
    use_avc_checkpoint: bool = False,
    expect_workdir: bool = True,
) -> dict[str, Any]:
    collected_dir = artifact_dir / "collected"
    collected_dir.mkdir(parents=True, exist_ok=True)

    diag: dict[str, Any] = {
        "selinux_mode": None,
        "selinux_error": "",
        "avc_count": None,
        "avc_error": "",
        "serial_captured": False,
        "ssh_diagnostics_ok": False,
        "workdir_collected": False,
        "workdir_collect_error": "",
    }

    if serial_log_path is not None and serial_log_path.is_file():
        shutil.copyfile(serial_log_path, artifact_dir / "serial.log")
        diag["serial_captured"] = True

    if ssh is None:
        diag["selinux_error"] = "SSH session unavailable"
        diag["avc_error"] = "SSH session unavailable"
        diag["workdir_collect_error"] = "SSH session unavailable"
        return diag

    # 1. SELinux enforcing mode (strict, no `|| true`)
    mode, mode_err = probe_selinux_enforcing(ssh, collected_dir / "getenforce.txt")
    diag["selinux_mode"] = mode
    diag["selinux_error"] = mode_err
    if mode is not None:
        diag["ssh_diagnostics_ok"] = True

    # 2. SELinux AVC denials across entire job (checkpoint spans reboots) or current boot
    avc_count, avc_err = probe_selinux_avc(
        ssh,
        collected_dir / "selinux-avc.log",
        use_checkpoint=use_avc_checkpoint,
    )
    diag["avc_count"] = avc_count
    diag["avc_error"] = avc_err

    # 3. Daemon journal (best effort)
    jnl = ssh.run("sudo journalctl -u secure-profiled.service --no-pager", timeout=25.0)
    (collected_dir / "journal-secure-profiled.log").write_text(
        jnl.stdout + (f"\n--- stderr (exit={jnl.returncode}) ---\n{jnl.stderr}" if jnl.stderr else ""),
        encoding="utf-8",
    )

    # 4. Daemon state & audit trail (best effort)
    for remote_file, local_name in (
        ("/var/lib/secure-profiled/state.json", "daemon-state.json"),
        ("/var/lib/secure-profiled/audit.jsonl", "audit.jsonl"),
    ):
        cat_res = ssh.run(f"sudo cat {shlex.quote(remote_file)}", timeout=15.0)
        if cat_res.returncode == 0 and cat_res.stdout:
            (collected_dir / local_name).write_text(cat_res.stdout, encoding="utf-8")

    # 5. Job workdir (/var/tmp/sp-job) — check scp exit status explicitly for guest jobs
    if expect_workdir:
        workdir_dest = collected_dir / "workdir"
        workdir_dest.mkdir(parents=True, exist_ok=True)
        cp_res = ssh.copy_from(GUEST_JOB_ROOT, workdir_dest, recursive=True, timeout=45.0)
        if cp_res.returncode == 0 and not cp_res.timed_out:
            diag["workdir_collected"] = True
        else:
            diag["workdir_collected"] = False
            diag["workdir_collect_error"] = (
                cp_res.stderr.strip() or cp_res.stdout.strip() or f"scp exit code {cp_res.returncode}"
            )
    else:
        diag["workdir_collected"] = True

    return diag


def prepare_stage_layer(
    cfg: SuiteConfig,
    repo_root: Path,
    *,
    git_ref: str,
    working_tree: bool,
    force_stage: bool,
    skip_hash_check: bool,
    stage_log_dir: Path | None = None,
) -> tuple[str, LayerAssets]:
    if working_tree:
        ensure_working_tree_scripts_dir(repo_root)
    golden = verify_layer_dir(cfg.vm.golden_dir, check_hashes=not skip_hash_check)

    with tempfile.TemporaryDirectory(prefix="sp-stage-src-") as tmp:
        src_tar = Path(tmp) / "source.tar.gz"
        stage_key = create_source_archive(
            repo_root,
            src_tar,
            git_ref=git_ref,
            working_tree=working_tree,
        )
        stage_dir = cfg.vm.staged_root / stage_key

        if stage_dir.is_dir() and not force_stage:
            assets = verify_layer_dir(stage_dir, check_hashes=not skip_hash_check)
            print(f"==> Reusing verified staged image: {stage_dir}")
            return stage_key, assets

        print(f"==> Building staged image '{stage_key}' from {golden.layer_dir}...")
        libvirt = LibvirtController(cfg.vm)
        serial_log_path = libvirt.reset_work_from_layer(golden)

        build_log_chunks: list[str] = []
        try:
            libvirt.start(expect_nvram=golden.nvram_path is not None)
            ssh, _boot_id = wait_for_vm_ssh(libvirt, timeout_secs=cfg.vm.boot_timeout_secs)

            remote_tar = "/var/tmp/sp-source.tar.gz"
            cp_res = ssh.copy_to(src_tar, remote_tar, timeout=120.0)
            if cp_res.returncode != 0:
                raise InfraError(f"Failed to upload source archive to VM: {cp_res.stderr.strip()}")

            prep_cmd = (
                f"rm -rf {shlex.quote(GUEST_SRC_DIR)} && "
                f"mkdir -p {shlex.quote(GUEST_SRC_DIR)} && "
                f"tar -xzf {shlex.quote(remote_tar)} -C {shlex.quote(GUEST_SRC_DIR)} && "
                f"rm -f {shlex.quote(remote_tar)}"
            )
            prep_res = ssh.run(prep_cmd, timeout=120.0)
            if prep_res.returncode != 0:
                raise InfraError(f"Failed to unpack source archive in VM: {prep_res.stderr.strip()}")

            full_build_cmd = f"cd {shlex.quote(GUEST_SRC_DIR)} && {cfg.stage.build_cmd}"
            build_res = ssh.run(full_build_cmd, timeout=float(cfg.stage.timeout_secs))
            build_log_chunks.append(
                f"=== stage build_cmd (exit={build_res.returncode}, timed_out={build_res.timed_out}) ===\n"
                f"--- stdout ---\n{build_res.stdout}\n"
                f"--- stderr ---\n{build_res.stderr}\n"
            )
            if build_res.returncode != 0 or build_res.timed_out:
                raise InfraError(
                    f"Stage build command failed (exit={build_res.returncode}, timed_out={build_res.timed_out})"
                )

            if cfg.stage.verify_cmd:
                ver_res = ssh.run(cfg.stage.verify_cmd, timeout=60.0)
                build_log_chunks.append(
                    f"=== stage verify_cmd (exit={ver_res.returncode}) ===\n"
                    f"--- stdout ---\n{ver_res.stdout}\n"
                    f"--- stderr ---\n{ver_res.stderr}\n"
                )
                if ver_res.returncode != 0:
                    raise InfraError(f"Stage verify_cmd failed (exit={ver_res.returncode})")

            if cfg.vm.require_selinux_enforcing:
                ge = ssh.run("getenforce", timeout=20.0)
                mode = ge.stdout.strip().splitlines()[0].strip() if ge.stdout.strip() else ""
                if ge.returncode != 0 or mode != "Enforcing":
                    raise InfraError(f"Stage SELinux check failed: got '{mode}', expected 'Enforcing'")

            # Clean shutdown before capturing staged image so filesystem is consistent.
            libvirt.ensure_shut_off(graceful=True)
        finally:
            if stage_log_dir is not None:
                stage_log_dir.mkdir(parents=True, exist_ok=True)
                (stage_log_dir / "build-install.log").write_text("".join(build_log_chunks), encoding="utf-8")
                if serial_log_path.is_file():
                    shutil.copyfile(serial_log_path, stage_log_dir / "serial.log")
            # Guarantee VM is not left running on error
            if libvirt.domstate() != "shut off":
                libvirt.ensure_shut_off(graceful=False)

        chk = run_cmd(["qemu-img", "check", str(cfg.vm.work_disk)], timeout=120.0)
        if chk.returncode != 0:
            raise InfraError(f"qemu-img check failed on staged disk: {chk.stderr.strip() or chk.stdout.strip()}")

        cfg.vm.staged_root.mkdir(parents=True, exist_ok=True)
        tmp_stage_dir = Path(tempfile.mkdtemp(prefix=f".staging-{stage_key}-", dir=str(cfg.vm.staged_root)))
        try:
            disk_name = f"{cfg.vm.name}-staged.qcow2"
            nvram_name = f"{cfg.vm.name}-staged-VARS.fd" if golden.nvram_path is not None else None
            shutil.move(str(cfg.vm.work_disk), str(tmp_stage_dir / disk_name))
            if nvram_name is not None:
                shutil.move(str(cfg.vm.work_nvram), str(tmp_stage_dir / nvram_name))
            (tmp_stage_dir / "build.log").write_text("".join(build_log_chunks), encoding="utf-8")

            manifest = {
                "schema_version": 1,
                "vm": cfg.vm.name,
                "stage_key": stage_key,
                "git_ref": git_ref,
                "working_tree": working_tree,
                "parent_golden": str(golden.layer_dir),
                "created_at": utc_now(),
                "disk_file": disk_name,
                "nvram_file": nvram_name,
            }
            (tmp_stage_dir / "manifest.json").write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )

            hash_targets = [disk_name, "manifest.json"]
            if nvram_name is not None:
                hash_targets.append(nvram_name)
            sums_lines = [f"{sha256_file(tmp_stage_dir / name)}  {name}" for name in hash_targets]
            (tmp_stage_dir / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

            for name in (*hash_targets, "SHA256SUMS", "build.log"):
                os.chmod(tmp_stage_dir / name, 0o444)

            old_dir: Path | None = None
            if stage_dir.exists():
                old_dir = cfg.vm.staged_root / f".old-{stage_key}-{os.getpid()}"
                for p in stage_dir.rglob("*"):
                    if p.is_file():
                        os.chmod(p, 0o644)
                os.replace(stage_dir, old_dir)

            os.replace(tmp_stage_dir, stage_dir)
            if old_dir is not None and old_dir.exists():
                shutil.rmtree(old_dir, ignore_errors=True)
        except BaseException:
            if tmp_stage_dir.exists():
                for p in tmp_stage_dir.rglob("*"):
                    if p.is_file():
                        os.chmod(p, 0o644)
                shutil.rmtree(tmp_stage_dir, ignore_errors=True)
            raise

        assets = verify_layer_dir(stage_dir, check_hashes=True)
        print(f"==> Staged image ready (0444 + SHA256SUMS): {stage_dir}")
        return stage_key, assets


def archive_previous_attempt(artifact_dir: Path, attempt_number: int) -> None:
    if not artifact_dir.exists():
        return
    entries = [p for p in artifact_dir.iterdir() if not p.name.startswith("attempt-")]
    if not entries:
        return
    dest = artifact_dir / f"attempt-{attempt_number}"
    while dest.exists():
        attempt_number += 1
        dest = artifact_dir / f"attempt-{attempt_number}"
    dest.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        shutil.move(str(entry), str(dest / entry.name))


def write_reports(run_dir: Path, state: dict[str, Any]) -> None:
    jobs = state["jobs"]
    counts: dict[str, int] = {}
    for job in jobs:
        st = job["status"]
        counts[st] = counts.get(st, 0) + 1

    summary_payload = {
        "schema_version": 1,
        "run_id": state["run_id"],
        "suite_name": state["suite_name"],
        "vm_name": state["vm_name"],
        "git_ref": state.get("git_ref"),
        "resolved_git_commit": state.get("resolved_git_commit"),
        "working_tree": bool(state.get("working_tree", False)),
        "working_tree_digest": state.get("working_tree_digest"),
        "suite_sha256": state.get("suite_sha256"),
        "scripts_source": state.get("scripts_source"),
        "stage_key": state.get("stage_key"),
        "skip_hash_check": bool(state.get("skip_hash_check", False)),
        "updated_at": utc_now(),
        "total": len(jobs),
        "counts": counts,
        "jobs": jobs,
    }
    atomic_write_json(run_dir / "summary.json", summary_payload)

    warnings: list[str] = []
    if summary_payload["skip_hash_check"]:
        warnings.append("SHA-256 verification of golden/staged images was SKIPPED (`--skip-hash-check`).")
    if summary_payload["working_tree"]:
        warnings.append("Run used local working-tree sources/scripts (`--working-tree`), not an exact git commit.")

    commit_label = state.get("resolved_git_commit")
    if not commit_label:
        wt_digest = state.get("working_tree_digest")
        commit_label = f"working-tree ({wt_digest})" if wt_digest else "working-tree"

    lines = [
        f"# VM Test Suite Report: {state['suite_name']}",
        "",
        f"- **Run ID:** `{state['run_id']}`",
        f"- **VM:** `{state['vm_name']}`",
        f"- **Stage:** `{state.get('stage_key') or 'os-golden'}`",
        f"- **Commit:** `{commit_label}`",
        f"- **Scripts source:** `{state.get('scripts_source') or 'unknown'}`",
        f"- **Hash check verified:** `{'no (--skip-hash-check)' if summary_payload['skip_hash_check'] else 'yes'}`",
        f"- **Updated:** `{summary_payload['updated_at']}`",
        f"- **Totals:** {len(jobs)} jobs — "
        + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())),
    ]
    if warnings:
        lines.append("")
        for warn in warnings:
            lines.append(f"> **WARNING:** {warn}")
    lines.extend(
        [
            "",
            "| Job ID | Mode | Status | Attempts | Duration (s) | SELinux | AVC | Notes |",
            "| :--- | :--- | :--- | ---: | ---: | :--- | ---: | :--- |",
        ]
    )
    for job in jobs:
        dur = f"{job['duration_secs']:.1f}" if job.get("duration_secs") is not None else "-"
        avc = str(job["avc_count"]) if job.get("avc_count") is not None else "-"
        selinux = job.get("selinux_mode") or "-"
        note = (job.get("failure_reason") or "").replace("\n", " ").replace("|", "\\|")
        lines.append(
            f"| `{job['job_id']}` | {job['mode']} | **{job['status']}** | "
            f"{job.get('attempts', 0)} | {dur} | {selinux} | {avc} | {note} |"
        )
    lines.append("")
    atomic_write_text(run_dir / "summary.md", "\n".join(lines))


def execute_job(
    cfg: SuiteConfig,
    job: JobSpec,
    base_layer: LayerAssets,
    repo_root: Path,
    artifact_dir: Path,
    *,
    git_commit: str | None = None,
    working_tree: bool = False,
) -> dict[str, Any]:
    libvirt = LibvirtController(cfg.vm)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    collected_dir = artifact_dir / "collected"
    collected_dir.mkdir(parents=True, exist_ok=True)
    t_start = time.monotonic()
    started_at = utc_now()

    boot_ids: list[str] = []
    phase_records: list[dict[str, Any]] = []
    pre_reboot_selinux_failures: list[str] = []
    status = "passed"
    failure_reason = ""
    ssh: SshClient | None = None
    serial_log_path: Path | None = None
    vm_safety_verified = False
    avc_checkpoint_ready = False
    initial_avc_count: int | None = None
    avc_checkpoint_error = ""
    cleanup_error = ""
    host_snapshot_tmp: tempfile.TemporaryDirectory[str] | None = None
    host_cwd = repo_root
    scripts_placeholder = GUEST_SCRIPTS_DIR
    diag: dict[str, Any] = {
        "selinux_mode": None,
        "selinux_error": "",
        "avc_count": None,
        "avc_error": "",
        "serial_captured": False,
        "ssh_diagnostics_ok": False,
        "workdir_collected": False,
        "workdir_collect_error": "",
    }

    effective_require_selinux = (
        job.test.require_selinux_enforcing
        if job.test.require_selinux_enforcing is not None
        else cfg.vm.require_selinux_enforcing
    )

    if not working_tree:
        if not git_commit or not GIT_COMMIT_SHA_RE.match(str(git_commit).strip()):
            raise SafetyError(
                f"Refusing to execute exact-commit job without a pinned full hex git_commit (got {git_commit!r})"
            )
        git_commit = str(git_commit).strip().lower()
    else:
        ensure_working_tree_scripts_dir(repo_root)

    try:
        serial_log_path = libvirt.reset_work_from_layer(base_layer)
        vm_safety_verified = True
        libvirt.start(expect_nvram=base_layer.nvram_path is not None)
        ssh, initial_boot_id = wait_for_vm_ssh(libvirt, timeout_secs=cfg.vm.boot_timeout_secs)
        boot_ids.append(initial_boot_id)

        if effective_require_selinux:
            init_mode, init_mode_err = probe_selinux_enforcing(
                ssh, collected_dir / "getenforce-boot01.txt"
            )
            if init_mode != "Enforcing":
                pre_reboot_selinux_failures.append(
                    f"Initial boot (boot01) SELinux mode is '{init_mode}' "
                    f"({init_mode_err or 'expected Enforcing'})"
                )
            avc_checkpoint_ready, initial_avc_count, avc_checkpoint_error = init_avc_checkpoint(
                ssh, collected_dir / "selinux-avc-init.log"
            )

        if job.test.mode == "guest":
            sync_scripts_to_guest(
                ssh,
                repo_root,
                git_commit=git_commit,
                working_tree=working_tree,
            )
            prep = ssh.run(
                f"rm -rf {shlex.quote(GUEST_JOB_ROOT)} && mkdir -p {shlex.quote(GUEST_LOG_DIR)}",
                timeout=30.0,
            )
            if prep.returncode != 0:
                raise InfraError(f"Failed to prepare guest job directory: {prep.stderr.strip()}")
        else:
            if not working_tree:
                assert git_commit is not None
                host_snapshot_tmp = tempfile.TemporaryDirectory(prefix="sp-host-commit-")
                host_cwd = Path(host_snapshot_tmp.name)
                materialize_host_commit_tree(repo_root, host_cwd, git_commit=git_commit)
            else:
                host_cwd = repo_root
            scripts_placeholder = str(host_cwd / "scripts")

        placeholders = {
            "scripts": scripts_placeholder,
            "work_dir": GUEST_WORK_DIR,
            "evidence_dir": GUEST_WORK_DIR,
            "log_dir": GUEST_LOG_DIR,
            "host_log_dir": str(artifact_dir),
            "ssh_host": ssh.host,
            "ssh_user": cfg.vm.ssh_user,
            "ssh_key": str(cfg.vm.ssh_key),
            "known_hosts": str(cfg.vm.known_hosts),
            "vm_name": cfg.vm.name,
            "job_id": job.job_id,
            "item": job.variant or "",
            "repeat_index": str(job.repeat_index),
        }

        for idx, phase in enumerate(job.test.phases, start=1):
            rendered_cmd = render_template(phase.cmd, placeholders)
            phase_timeout = float(phase.timeout_secs or job.test.timeout_secs)
            p_start = time.monotonic()

            if phase.expect_self_reboot and effective_require_selinux:
                boot_tag = f"boot{len(boot_ids):02d}"
                pre_mode, pre_mode_err = probe_selinux_enforcing(
                    ssh, collected_dir / f"getenforce-{boot_tag}-before-phase{idx:02d}.txt"
                )
                if pre_mode != "Enforcing":
                    pre_reboot_selinux_failures.append(
                        f"Pre-self-reboot ({boot_tag}) SELinux mode is '{pre_mode}' "
                        f"({pre_mode_err or 'expected Enforcing'})"
                    )

            if job.test.mode == "guest":
                res = ssh.run(rendered_cmd, timeout=phase_timeout)
            else:
                res = run_cmd(["bash", "-lc", rendered_cmd], timeout=phase_timeout, cwd=host_cwd)

            p_dur = round(time.monotonic() - p_start, 2)
            log_file = artifact_dir / f"phase-{idx:02d}-{phase.name}.log"
            log_file.write_text(
                f"# phase: {phase.name}\n"
                f"# mode: {job.test.mode}\n"
                f"# command: {rendered_cmd}\n"
                f"# exit_code: {res.returncode}\n"
                f"# timed_out: {res.timed_out}\n"
                f"# duration_secs: {p_dur}\n\n"
                f"=== STDOUT ===\n{res.stdout}\n\n"
                f"=== STDERR ===\n{res.stderr}\n",
                encoding="utf-8",
            )
            phase_records.append(
                {
                    "index": idx,
                    "name": phase.name,
                    "exit_code": res.returncode,
                    "timed_out": res.timed_out,
                    "duration_secs": p_dur,
                    "log_file": log_file.name,
                }
            )

            if res.timed_out:
                status = "timed_out"
                failure_reason = f"Phase '{phase.name}' timed out after {int(phase_timeout)}s"
                break

            if phase.expect_self_reboot:
                # Self-rebooting guest scripts may exit 0 (async reboot) or drop SSH (255/143).
                if res.returncode not in (0, 255, 143):
                    status = "failed"
                    failure_reason = (
                        f"Phase '{phase.name}' exited with {res.returncode} before expected self-reboot"
                    )
                    break
                prev_boot_id = boot_ids[-1]
                try:
                    ssh, new_boot_id = wait_for_vm_ssh(
                        libvirt,
                        timeout_secs=cfg.vm.reboot_timeout_secs,
                        previous_boot_id=prev_boot_id,
                    )
                    boot_ids.append(new_boot_id)
                    if effective_require_selinux:
                        boot_tag = f"boot{len(boot_ids):02d}"
                        post_mode, post_mode_err = probe_selinux_enforcing(
                            ssh, collected_dir / f"getenforce-{boot_tag}-after-reboot.txt"
                        )
                        if post_mode != "Enforcing":
                            pre_reboot_selinux_failures.append(
                                f"Post-reboot ({boot_tag}) SELinux mode is '{post_mode}' "
                                f"({post_mode_err or 'expected Enforcing'})"
                            )
                except InfraError as exc:
                    status = "timed_out"
                    failure_reason = str(exc)
                    break
            else:
                if res.returncode != 0:
                    status = "failed"
                    failure_reason = f"Phase '{phase.name}' failed with exit code {res.returncode}"
                    break
                if phase.reboot_after:
                    if effective_require_selinux:
                        boot_tag = f"boot{len(boot_ids):02d}"
                        pre_mode, pre_mode_err = probe_selinux_enforcing(
                            ssh, collected_dir / f"getenforce-{boot_tag}.txt"
                        )
                        if pre_mode != "Enforcing":
                            pre_reboot_selinux_failures.append(
                                f"Pre-reboot ({boot_tag}) SELinux mode is '{pre_mode}' "
                                f"({pre_mode_err or 'expected Enforcing'})"
                            )
                    prev_boot_id = boot_ids[-1]
                    libvirt.reboot()
                    try:
                        ssh, new_boot_id = wait_for_vm_ssh(
                            libvirt,
                            timeout_secs=cfg.vm.reboot_timeout_secs,
                            previous_boot_id=prev_boot_id,
                        )
                        boot_ids.append(new_boot_id)
                        if effective_require_selinux:
                            boot_tag = f"boot{len(boot_ids):02d}"
                            post_mode, post_mode_err = probe_selinux_enforcing(
                                ssh, collected_dir / f"getenforce-{boot_tag}-after-reboot.txt"
                            )
                            if post_mode != "Enforcing":
                                pre_reboot_selinux_failures.append(
                                    f"Post-reboot ({boot_tag}) SELinux mode is '{post_mode}' "
                                    f"({post_mode_err or 'expected Enforcing'})"
                                )
                    except InfraError as exc:
                        status = "timed_out"
                        failure_reason = str(exc)
                        break

        diag = collect_guest_diagnostics(
            ssh,
            artifact_dir,
            serial_log_path,
            use_avc_checkpoint=avc_checkpoint_ready,
            expect_workdir=(job.test.mode == "guest"),
        )
        post_checkpoint_avc_count = diag.get("avc_count")
        if avc_checkpoint_ready and initial_avc_count is not None and post_checkpoint_avc_count is not None:
            diag["initial_avc_count"] = initial_avc_count
            diag["post_checkpoint_avc_count"] = post_checkpoint_avc_count
            diag["avc_count"] = initial_avc_count + post_checkpoint_avc_count

        if status == "passed" and effective_require_selinux:
            selinux_mode = diag.get("selinux_mode")
            avc_count = diag.get("avc_count")
            if pre_reboot_selinux_failures:
                status = "failed"
                failure_reason = "; ".join(pre_reboot_selinux_failures)
            elif selinux_mode != "Enforcing":
                detail = diag.get("selinux_error") or "expected 'Enforcing'"
                status = "failed"
                failure_reason = f"SELinux mode is '{selinux_mode}' ({detail})"
            elif not avc_checkpoint_ready:
                status = "failed"
                failure_reason = f"SELinux AVC checkpoint unavailable: {avc_checkpoint_error}"
            elif avc_count is None:
                detail = diag.get("avc_error") or "missing AVC output"
                status = "failed"
                failure_reason = f"SELinux AVC evidence missing or invalid: {detail}"
            elif avc_count > 0 and not job.test.allow_avc:
                status = "failed"
                failure_reason = f"Detected {avc_count} unexpected SELinux AVC denial(s)"

        if status == "passed" and job.test.mode == "guest" and not diag.get("workdir_collected"):
            status = "infra_error"
            failure_reason = (
                f"Failed to collect guest evidence via scp: {diag.get('workdir_collect_error') or 'unknown error'}"
            )

    except SafetyError:
        raise
    except InfraError as exc:
        status = "infra_error"
        failure_reason = str(exc)
        diag = collect_guest_diagnostics(
            None,
            artifact_dir,
            serial_log_path,
            use_avc_checkpoint=False,
            expect_workdir=False,
        )
    finally:
        cleanup_errors: list[str] = []
        if host_snapshot_tmp is not None:
            try:
                host_snapshot_tmp.cleanup()
            except Exception as exc:
                cleanup_errors.append(f"host snapshot cleanup failed: {exc}")
        if vm_safety_verified:
            try:
                libvirt.ensure_shut_off(graceful=False)
            except Exception as exc:
                cleanup_errors.append(f"VM cleanup failed: {exc}")
        if cleanup_errors:
            cleanup_error = "; ".join(cleanup_errors)

    if cleanup_error:
        status = "infra_error"
        if failure_reason:
            failure_reason = f"{failure_reason}; {cleanup_error}"
        else:
            failure_reason = cleanup_error

    finished_at = utc_now()
    duration_secs = round(time.monotonic() - t_start, 2)
    meta = {
        "job_id": job.job_id,
        "test_id": job.test.id,
        "variant": job.variant,
        "repeat_index": job.repeat_index,
        "mode": job.test.mode,
        "status": status,
        "failure_reason": failure_reason,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_secs": duration_secs,
        "boot_ids": boot_ids,
        "selinux_mode": diag.get("selinux_mode"),
        "avc_count": diag.get("avc_count"),
        "initial_avc_count": diag.get("initial_avc_count", initial_avc_count),
        "post_checkpoint_avc_count": diag.get("post_checkpoint_avc_count"),
        "avc_error": diag.get("avc_error", ""),
        "workdir_collected": diag.get("workdir_collected", False),
        "serial_captured": diag.get("serial_captured", False),
        "cleanup_error": cleanup_error,
        "phases": phase_records,
    }
    atomic_write_json(artifact_dir / "meta.json", meta)
    return meta


def matches_only_filters(job_id: str, test_id: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    for pat in patterns:
        if fnmatch.fnmatch(job_id, pat) or fnmatch.fnmatch(test_id, pat):
            return True
    return False


def require_disposable_confirmation(args: argparse.Namespace, action: str) -> None:
    if not getattr(args, "yes_disposable_vm", False):
        raise ConfigError(
            f"Refusing destructive VM operation '{action}' without --yes-disposable-vm"
        )


def cmd_verify_golden(args: argparse.Namespace) -> int:
    cfg = parse_suite_config(Path(args.suite))
    golden = verify_layer_dir(cfg.vm.golden_dir, check_hashes=not args.skip_hash_check)
    print(f"OK os-golden: {golden.layer_dir} (disk={golden.disk_path.name}, nvram={golden.nvram_path.name if golden.nvram_path else 'none'})")
    if args.stage_key:
        staged = verify_layer_dir(cfg.vm.staged_root / args.stage_key, check_hashes=not args.skip_hash_check)
        print(f"OK staged   : {staged.layer_dir} (disk={staged.disk_path.name})")
    return 0


def cmd_stage(args: argparse.Namespace) -> int:
    require_disposable_confirmation(args, "stage")
    cfg = parse_suite_config(Path(args.suite))
    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    if args.working_tree:
        ensure_working_tree_scripts_dir(repo_root)
    vm_lock = cfg.vm.work_dir / f".{cfg.vm.name}.lock"
    with ExclusiveFileLock(vm_lock):
        stage_key, assets = prepare_stage_layer(
            cfg,
            repo_root,
            git_ref=args.git_ref,
            working_tree=args.working_tree,
            force_stage=args.force_stage,
            skip_hash_check=args.skip_hash_check,
        )
    print(f"Stage ready: key={stage_key} path={assets.layer_dir}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    state_path = run_dir / "state.json"
    if not state_path.is_file():
        raise ConfigError(f"state.json not found in {run_dir}")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    print(
        f"Run: {state['run_id']}  Suite: {state['suite_name']}  VM: {state['vm_name']}  "
        f"Stage: {state.get('stage_key') or 'os-golden'}  Scripts: {state.get('scripts_source') or 'unknown'}"
    )
    print(f"{'JOB ID':44} {'STATUS':12} {'ATT':3} {'DUR(s)':8} {'SELINUX':10} {'AVC':4} NOTES")
    for job in state["jobs"]:
        dur = f"{job['duration_secs']:.1f}" if job.get("duration_secs") is not None else "-"
        avc = str(job["avc_count"]) if job.get("avc_count") is not None else "-"
        sel = job.get("selinux_mode") or "-"
        note = (job.get("failure_reason") or "").replace("\n", " ")
        print(f"{job['job_id']:44} {job['status']:12} {job.get('attempts', 0):3d} {dur:8} {sel:10} {avc:4} {note}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    require_disposable_confirmation(args, "run")
    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent

    run_base_dir = Path.cwd().resolve()
    frozen_suite_sha256: str | None = None

    if args.resume:
        run_dir = Path(args.resume).resolve()
        state_path = run_dir / "state.json"
        if not state_path.is_file():
            raise ConfigError(f"Cannot resume: missing {state_path}")
        frozen_suite = run_dir / "suite.toml"
        if not frozen_suite.is_file():
            raise ConfigError(f"Cannot resume: missing frozen {frozen_suite}")
        try:
            pre_state = json.loads(state_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Corrupt state.json in {run_dir}: {exc}") from exc
        expected_suite_sha = pre_state.get("suite_sha256")
        if not isinstance(expected_suite_sha, str) or len(expected_suite_sha) != 64:
            raise ConfigError(f"Corrupt state.json in {run_dir}: missing suite_sha256")
        actual_suite_sha = sha256_file(frozen_suite)
        if actual_suite_sha != expected_suite_sha:
            raise ConfigError(
                f"Frozen suite config {frozen_suite} was modified since run started "
                f"(expected SHA-256 {expected_suite_sha}, got {actual_suite_sha})"
            )
        if args.suite:
            req_suite = Path(args.suite).resolve()
            if req_suite != frozen_suite.resolve():
                if not req_suite.is_file() or req_suite.read_bytes() != frozen_suite.read_bytes():
                    raise ConfigError(
                        f"Cannot resume with a different --suite file than frozen {frozen_suite}; "
                        "omit --suite when using --resume"
                    )
        saved_base_dir = pre_state.get("base_dir")
        if not isinstance(saved_base_dir, str) or not saved_base_dir.strip() or not Path(saved_base_dir).is_absolute():
            raise ConfigError(
                f"Corrupt state.json in {run_dir}: missing or relative base_dir ({saved_base_dir!r})"
            )
        cfg = parse_suite_config(frozen_suite, base_dir=Path(saved_base_dir))
    else:
        if not args.suite:
            raise ConfigError("--suite is required when starting a new run")
        cfg = parse_suite_config(Path(args.suite), base_dir=run_base_dir)
        if args.run_dir:
            run_dir = Path(args.run_dir).resolve()
            if (run_dir / "state.json").exists():
                raise ConfigError(f"Run directory already contains state.json: {run_dir} (use --resume)")
        else:
            ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            run_dir = (cfg.results_root / f"{ts}_{cfg.name}").resolve()
        run_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(cfg.source_path, run_dir / "suite.toml")
        frozen_suite_sha256 = sha256_file(run_dir / "suite.toml")

    vm_lock = cfg.vm.work_dir / f".{cfg.vm.name}.lock"
    run_lock = run_dir / "runner.lock"

    only_patterns: list[str] = []
    for raw_pat in args.only or []:
        for part in raw_pat.split(","):
            part = part.strip()
            if part:
                only_patterns.append(part)

    with ExclusiveFileLock(vm_lock), ExclusiveFileLock(run_lock):
        expanded = expand_jobs(cfg)
        job_spec_map = {j.job_id: j for j in expanded}
        state_path = run_dir / "state.json"

        if args.resume:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            pinned_working_tree = bool(state.get("working_tree", False))
            pinned_skip_stage = bool(state.get("skip_stage", False))
            pinned_git_commit = state.get("resolved_git_commit")
            pinned_stage_key = state.get("stage_key")
            pinned_base_layer_dir = state.get("base_layer_dir")

            if args.force_stage:
                raise ConfigError("Cannot combine --resume with --force-stage (would mix evidence across stages)")
            if args.working_tree and not pinned_working_tree:
                raise ConfigError(
                    "Cannot resume an exact-commit run with --working-tree (would mix commits in one report)"
                )
            if args.skip_stage and not pinned_skip_stage:
                raise ConfigError(
                    "Cannot resume a staged run with --skip-stage (would mix os-golden and staged evidence)"
                )
            if not pinned_working_tree:
                pinned_git_commit = validate_git_commit_sha(pinned_git_commit, "resolved_git_commit")
                verified_commit, _ = resolve_git_commit(repo_root, pinned_git_commit)
                if verified_commit != pinned_git_commit:
                    raise ConfigError(
                        f"Pinned commit '{pinned_git_commit}' resolved unexpectedly to '{verified_commit}'"
                    )
            if args.git_ref is not None:
                if pinned_working_tree:
                    raise ConfigError("Cannot override --git-ref when resuming a --working-tree run")
                req_full, _req_short = resolve_git_commit(repo_root, args.git_ref)
                if req_full != pinned_git_commit:
                    raise ConfigError(
                        f"Cannot resume run pinned to commit '{pinned_git_commit}' using different ref "
                        f"'{args.git_ref}' (resolved to '{req_full}')"
                    )
            if not pinned_base_layer_dir:
                raise ConfigError(f"Corrupt state.json in {run_dir}: missing base_layer_dir")

            if pinned_working_tree:
                ensure_working_tree_scripts_dir(repo_root)
                expected_wt_digest = state.get("working_tree_digest") or pinned_stage_key
                if not expected_wt_digest:
                    raise ConfigError(f"Corrupt state.json in {run_dir}: missing working_tree_digest")
                cur_wt_digest = compute_working_tree_digest(repo_root)
                if cur_wt_digest != expected_wt_digest:
                    raise ConfigError(
                        f"Working tree changed since run started (expected '{expected_wt_digest}', "
                        f"current '{cur_wt_digest}'); start a new run instead of resuming across changes"
                    )

            base_layer = verify_layer_dir(
                Path(pinned_base_layer_dir),
                check_hashes=not args.skip_hash_check,
            )
            effective_working_tree = pinned_working_tree
            effective_git_commit = pinned_git_commit
            if args.skip_hash_check:
                state["skip_hash_check"] = True
        else:
            effective_git_ref = args.git_ref or "HEAD"
            effective_working_tree = bool(args.working_tree)
            if effective_working_tree:
                ensure_working_tree_scripts_dir(repo_root)
                effective_git_commit = None
                working_tree_digest = compute_working_tree_digest(repo_root)
                scripts_source = f"working-tree:{working_tree_digest}"
            else:
                effective_git_commit, short_sha = resolve_git_commit(repo_root, effective_git_ref)
                working_tree_digest = None
                scripts_source = f"git:{short_sha}"

            if cfg.stage.enabled and not args.skip_stage:
                stage_key, base_layer = prepare_stage_layer(
                    cfg,
                    repo_root,
                    git_ref=effective_git_commit or effective_git_ref,
                    working_tree=effective_working_tree,
                    force_stage=args.force_stage,
                    skip_hash_check=args.skip_hash_check,
                    stage_log_dir=run_dir / "stage",
                )
                if effective_working_tree:
                    working_tree_digest = stage_key
                    scripts_source = f"working-tree:{working_tree_digest}"
            else:
                stage_key = None
                base_layer = verify_layer_dir(cfg.vm.golden_dir, check_hashes=not args.skip_hash_check)

            state = {
                "schema_version": 1,
                "run_id": run_dir.name,
                "suite_name": cfg.name,
                "suite_file": str(run_dir / "suite.toml"),
                "suite_sha256": frozen_suite_sha256,
                "base_dir": str(run_base_dir),
                "vm_name": cfg.vm.name,
                "git_ref": effective_git_ref,
                "resolved_git_commit": effective_git_commit,
                "working_tree": effective_working_tree,
                "working_tree_digest": working_tree_digest,
                "scripts_source": scripts_source,
                "skip_stage": bool(args.skip_stage),
                "skip_hash_check": bool(args.skip_hash_check),
                "stage_key": stage_key,
                "base_layer_dir": str(base_layer.layer_dir),
                "created_at": utc_now(),
                "updated_at": utc_now(),
                "jobs": [
                    {
                        "job_id": j.job_id,
                        "test_id": j.test.id,
                        "variant": j.variant,
                        "repeat_index": j.repeat_index,
                        "mode": j.test.mode,
                        "status": "pending",
                        "attempts": 0,
                        "started_at": None,
                        "finished_at": None,
                        "duration_secs": None,
                        "failure_reason": "",
                        "boot_ids": [],
                        "selinux_mode": None,
                        "avc_count": None,
                        "artifact_dir": f"artifacts/{j.job_id}",
                    }
                    for j in expanded
                ],
            }
            atomic_write_json(state_path, state)
            write_reports(run_dir, state)

        any_failed = False
        for entry in state["jobs"]:
            jid = entry["job_id"]
            if not matches_only_filters(jid, entry["test_id"], only_patterns):
                continue

            cur_status = entry["status"]
            if cur_status == "passed":
                continue
            if cur_status in ("failed", "timed_out", "infra_error") and not args.retry_failed:
                any_failed = True
                continue

            job_spec = job_spec_map.get(jid)
            if job_spec is None:
                raise ConfigError(f"Job '{jid}' from state.json is no longer present in suite config")

            artifact_dir = run_dir / entry["artifact_dir"]
            if entry.get("attempts", 0) > 0:
                archive_previous_attempt(artifact_dir, int(entry["attempts"]))

            entry["status"] = "running"
            entry["attempts"] = int(entry.get("attempts", 0)) + 1
            entry["started_at"] = utc_now()
            entry["failure_reason"] = ""
            state["updated_at"] = utc_now()
            atomic_write_json(state_path, state)

            print(f"==> [{entry['attempts']}] Running job {jid} (mode={job_spec.test.mode})...")
            meta = execute_job(
                cfg,
                job_spec,
                base_layer,
                repo_root,
                artifact_dir,
                git_commit=effective_git_commit,
                working_tree=effective_working_tree,
            )

            entry["status"] = meta["status"]
            entry["finished_at"] = meta["finished_at"]
            entry["duration_secs"] = meta["duration_secs"]
            entry["failure_reason"] = meta["failure_reason"]
            entry["boot_ids"] = meta["boot_ids"]
            entry["selinux_mode"] = meta["selinux_mode"]
            entry["avc_count"] = meta["avc_count"]
            state["updated_at"] = utc_now()
            atomic_write_json(state_path, state)
            write_reports(run_dir, state)

            print(
                f"<== Job {jid}: {entry['status']} ({entry['duration_secs']:.1f}s)"
                + (f" — {entry['failure_reason']}" if entry["failure_reason"] else "")
            )
            if entry["status"] != "passed":
                any_failed = True

        print(f"\nRun complete: {run_dir / 'summary.md'}")
        return 1 if any_failed else 0


def cmd_configure_vm(args: argparse.Namespace) -> int:
    if not args.dry_run:
        require_disposable_confirmation(args, "configure-vm")
    cfg = parse_suite_config(Path(args.suite))
    golden = verify_layer_dir(cfg.vm.golden_dir, check_hashes=not args.skip_hash_check)
    libvirt = LibvirtController(cfg.vm)

    state = libvirt.domstate()
    if state != "shut off":
        raise SafetyError(
            f"VM '{cfg.vm.name}' must be 'shut off' before configure-vm (current state: '{state}')"
        )

    old_xml = libvirt.dumpxml()
    new_xml = rewrite_domain_xml_for_work(
        old_xml,
        cfg.vm,
        expect_nvram=golden.nvram_path is not None,
    )

    diff = "".join(
        difflib.unified_diff(
            old_xml.splitlines(keepends=True),
            new_xml.splitlines(keepends=True),
            fromfile=f"{cfg.vm.name}-before.xml",
            tofile=f"{cfg.vm.name}-work.xml",
        )
    )
    if diff:
        print(diff, end="")
    else:
        print(f"Domain '{cfg.vm.name}' XML already points to {cfg.vm.work_dir}")

    if args.dry_run:
        print("Dry-run mode: domain XML was NOT modified.")
        return 0

    vm_lock = cfg.vm.work_dir / f".{cfg.vm.name}.lock"
    with ExclusiveFileLock(vm_lock):
        libvirt.define_xml(new_xml)
        libvirt.verify_domain_xml_safety(expect_nvram=golden.nvram_path is not None)
        if args.init_work:
            libvirt.reset_work_from_layer(golden)

    print(
        f"Updated domain '{cfg.vm.name}' to use ephemeral work paths in {cfg.vm.work_dir} "
        f"(original XML backup preserved in {golden.layer_dir})."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Automated libvirt/QEMU VM test-suite orchestrator for secure-profiled"
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_verify = sub.add_parser("verify-golden", help="Verify read-only permissions and SHA256SUMS of golden/staged images")
    p_verify.add_argument("--suite", required=True, help="Path to suite TOML file")
    p_verify.add_argument("--stage-key", default="", help="Optional staged/<key> to verify as well")
    p_verify.add_argument("--skip-hash-check", action="store_true", help="Check 0444 permissions and structure without hashing")
    p_verify.set_defaults(func=cmd_verify_golden)

    p_cfg_vm = sub.add_parser(
        "configure-vm",
        help="Safely rewrite libvirt domain XML so disk, NVRAM, and serial log point to storage_root/work/",
    )
    p_cfg_vm.add_argument("--suite", required=True, help="Path to suite TOML file")
    p_cfg_vm.add_argument("--dry-run", action="store_true", help="Show XML diff without calling virsh define")
    p_cfg_vm.add_argument(
        "--init-work",
        action="store_true",
        help="Also materialize an initial ephemeral overlay + VARS.fd in work/ from os-golden",
    )
    p_cfg_vm.add_argument("--yes-disposable-vm", action="store_true", help="Confirm target VM is disposable (required unless --dry-run)")
    p_cfg_vm.add_argument("--skip-hash-check", action="store_true", help="Skip SHA-256 verification of os-golden")
    p_cfg_vm.set_defaults(func=cmd_configure_vm)

    p_stage = sub.add_parser("stage", help="Build and install commit once into read-only staged/<sha>/ image")
    p_stage.add_argument("--suite", required=True, help="Path to suite TOML file")
    p_stage.add_argument("--yes-disposable-vm", action="store_true", help="Confirm target VM is disposable and may be reset/destroyed")
    p_stage.add_argument("--git-ref", default="HEAD", help="Git ref to archive and build (default: HEAD)")
    p_stage.add_argument("--working-tree", action="store_true", help="Archive current working tree instead of git archive")
    p_stage.add_argument("--force-stage", action="store_true", help="Rebuild staged image even if it already exists")
    p_stage.add_argument("--skip-hash-check", action="store_true", help="Skip SHA-256 verification of os-golden/staged")
    p_stage.add_argument("--repo-root", default="", help="Override repository root path")
    p_stage.set_defaults(func=cmd_stage)

    p_run = sub.add_parser("run", help="Execute (or resume) a VM test-suite run")
    p_run.add_argument("--suite", default="", help="Path to suite TOML file (required unless --resume)")
    p_run.add_argument("--yes-disposable-vm", action="store_true", help="Confirm target VM is disposable and may be reset/destroyed")
    p_run.add_argument("--run-dir", default="", help="Explicit output directory for a new run")
    p_run.add_argument("--resume", default="", help="Resume an existing run directory using its state.json")
    p_run.add_argument("--retry-failed", action="store_true", help="With --resume, retry failed/timed_out/infra_error jobs")
    p_run.add_argument("--only", action="append", default=[], help="Glob filter on job_id or test_id (repeatable)")
    p_run.add_argument("--git-ref", default=None, help="Git ref for exact-head stage and scripts (default: HEAD on new runs)")
    p_run.add_argument("--working-tree", action="store_true", help="Use local working tree instead of exact git commit")
    p_run.add_argument("--force-stage", action="store_true", help="Force rebuilding staged image (new runs only)")
    p_run.add_argument("--skip-stage", action="store_true", help="Run directly on os-golden without staging")
    p_run.add_argument("--skip-hash-check", action="store_true", help="Skip SHA-256 checks on os-golden/staged (recorded in report)")
    p_run.add_argument("--repo-root", default="", help="Override repository root path")
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="Display current job table for a run directory")
    p_status.add_argument("--run-dir", required=True, help="Path to run directory containing state.json")
    p_status.set_defaults(func=cmd_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigError, SafetyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except SuiteError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
