"""Pure helper functions (D-Bus CLI wrapper, TOML generation, Repair formatting) for secure-profiled-kde."""

import json
import re
import subprocess
from typing import Any

BUS_NAME = "io.github.namar66.SecureProfile1"
OBJ_PATH = "/io/github/namar66/SecureProfile1"
IFACE = "io.github.namar66.SecureProfile1.Manager"


def irreversible_sysctl_selections(
    catalog: list[dict[str, Any]],
    selected: dict[str, int],
) -> list[dict[str, Any]]:
    entries = {str(entry.get("key", "")): entry for entry in catalog}
    selections = []
    for key, value in selected.items():
        entry = entries.get(key)
        if entry is None:
            continue
        for choice in entry.get("choices") or []:
            if (
                str(choice.get("value", "")) == str(value)
                and choice.get("irreversible") is True
            ):
                selections.append({
                    "key": key,
                    "value": value,
                    "label": str(choice.get("label", "")),
                })
                break
    return selections


def format_one_way_selection(selection: dict[str, Any]) -> str:
    label = str(selection.get("label", "")).strip()
    detail = f" — {label}" if label else ""
    return (
        f"{selection.get('key', '')}={selection.get('value', '')}{detail}; "
        "lowering this value requires a reboot."
    )


def bus_call(method: str, *args: str, timeout: int = 10) -> Any:
    cmd = ["busctl", "--json=short", "call", BUS_NAME, OBJ_PATH, IFACE, method, "--", *args]
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or f"busctl {method} failed")
    out = res.stdout.strip()
    if not out:
        return None
    payload = json.loads(out)
    data = payload.get("data", [])
    return data[0] if len(data) == 1 else data


def _toml_escape(value: str) -> str:
    value.encode("utf-8")
    escaped = json.dumps(value, ensure_ascii=False)[1:-1]
    return escaped.replace("\x7f", "\\u007F")


def suggest_custom_profile_name(
    active_profile: str,
    existing_profiles: list[str] | None = None,
) -> str:
    base = re.sub(r"[^a-zA-Z0-9_-]", "-", active_profile.strip())
    if not base or base == "-none-":
        candidate = "custom-host"
        base_stem = "custom-host"
    else:
        base_stem = re.sub(r"-custom(-\d+)?$", "", base)
        if not base_stem:
            base_stem = "custom-host"
            candidate = "custom-host"
        else:
            candidate = f"{base_stem}-custom"
    if not existing_profiles:
        return candidate
    if candidate not in existing_profiles and candidate != active_profile:
        return candidate

    n = 2
    while True:
        numbered = f"{base_stem}-custom-{n}"
        if numbered not in existing_profiles and numbered != active_profile:
            return numbered
        n += 1


def build_derived_profile_toml(
    name: str,
    inherits: str,
    subsystem: str,
    key: str,
    value: str | None = None,
    rationale: str | None = None,
    rollback_timeout: int = 30,
) -> str:
    """Build a valid minimal TOML profile inheriting from `inherits` with one override."""
    safe_timeout = max(5, min(3600, int(rollback_timeout)))
    safe_inherits = inherits.strip()
    lines = [
        "[meta]",
        f'name = "{_toml_escape(name)}"',
        f'description = "Custom profile derived from {_toml_escape(safe_inherits)} via KDE GUI"',
    ]
    if safe_inherits and safe_inherits not in ("<none>", name):
        lines.append(f'inherits = "{_toml_escape(safe_inherits)}"')
    lines.extend([
        f"rollback_timeout = {safe_timeout}",
        "",
    ])

    if value is not None:
        v = value.strip()
        if subsystem == "sysctl":
            lines.append("[kernel.sysctl]")
            if re.fullmatch(r"-?\d+", v):
                lines.append(f'"{_toml_escape(key)}" = {v}')
            else:
                lines.append(f'"{_toml_escape(key)}" = "{_toml_escape(v)}"')
            lines.append("")
        elif subsystem == "resolved":
            field_map = {
                "DNSSEC": "dnssec",
                "DNSOverTLS": "dns_over_tls",
                "LLMNR": "llmnr",
                "MulticastDNS": "multicast_dns",
            }
            field = field_map.get(key)
            if field:
                lines.append("[network.resolved]")
                lines.append(f'{field} = "{_toml_escape(v)}"')
                lines.append("")
        elif subsystem == "firewalld" and key == "default_zone":
            lines.append("[network.firewall]")
            lines.append(f'default_zone = "{_toml_escape(v)}"')
            lines.append("")

    if rationale and rationale.strip():
        rat_key = key if subsystem == "sysctl" else f"{subsystem}.{key}"
        lines.append("[rationale]")
        lines.append(f'"{_toml_escape(rat_key)}" = "{_toml_escape(rationale.strip())}"')
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


DEFAULT_FIREWALL_ZONES = ["drop", "block", "public", "home", "work", "internal"]


def detect_firewalld_zones() -> list[str]:
    """Query live firewalld zones via firewall-cmd, falling back to standard defaults."""
    try:
        res = subprocess.run(
            ["firewall-cmd", "--get-zones"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if res.returncode == 0:
            zones = [z for z in res.stdout.strip().split() if z]
            if zones:
                return zones
    except Exception:
        pass
    return list(DEFAULT_FIREWALL_ZONES)


def format_repair_report(raw: str) -> str:
    """Format RepairScan JSON into a human-readable summary, falling back to raw text."""
    try:
        rep = json.loads(raw)
    except Exception:
        return raw
    if not isinstance(rep, dict):
        return raw

    lines = [
        "=== Repair Scan Summary ===",
        f"Active profile     : {rep.get('active_profile') or '<none>'}",
        f"Recovery required  : {rep.get('recovery_required')}",
        f"Pending tx         : {rep.get('pending_transaction_id') or '<none>'}",
        f"Repairable         : {rep.get('repairable')}",
        "",
        "Component Health:",
        f"  - state.json         : {str(rep.get('state', 'unknown')).upper()}",
        f"  - audit.jsonl        : {str(rep.get('audit_log', 'unknown')).upper()}",
        f"  - firewalld manifest : {str(rep.get('firewalld_manifest', 'unknown')).upper()}",
        f"  - signatures         : {str(rep.get('signatures', 'unknown')).upper()}",
    ]

    for label, key in (
        ("Snapshots", "snapshots"),
        ("Orphaned .tmp files", "orphaned_tmp_files"),
        ("Orphaned dirty markers", "orphaned_dirty_markers"),
        ("Orphaned watchdogs", "orphaned_watchdogs"),
    ):
        items = rep.get(key) or []
        if items:
            lines.append(f"  - {label}: {', '.join(str(x) for x in items)}")

    findings = rep.get("findings") or []
    if findings:
        lines.append("")
        lines.append("Findings:")
        for f in findings:
            st = str(f.get("status", "unknown")).upper()
            comp = f.get("component", "unknown")
            msg = f.get("message", "")
            lines.append(f"  [{st}] {comp}: {msg}")
            action = f.get("suggested_action")
            if action:
                lines.append(f"      -> {action}")

    actions = rep.get("suggested_actions") or []
    if actions:
        lines.append("")
        lines.append("Suggested actions:")
        for a in actions:
            lines.append(f"  - {a}")

    return "\n".join(lines)


def _parse_recommended_sysctl(rec: str) -> str:
    m = re.search(r"-?\d+", rec or "")
    return m.group(0) if m else "1"
