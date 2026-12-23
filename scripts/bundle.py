#!/usr/bin/env python3
"""Pack a repository directory into a single Markdown bundle or unpack it back."""

import argparse
import os
import re
import sys
from pathlib import Path

EXCLUDE_DIRS = {".git", "target", "build", "vendor", "__pycache__"}
EXCLUDE_FILES = {".DS_Store", "logo.jpeg"}

EXT_LANG = {
    ".rs": "rust",
    ".toml": "toml",
    ".md": "markdown",
    ".spec": "rpm-spec",
    ".xml": "xml",
    ".policy": "xml",
    ".sh": "bash",
    ".py": "python",
    ".service": "ini",
    ".timer": "ini",
    ".json": "json",
    ".yml": "yaml",
    ".yaml": "yaml",
}


def fence_for(text: str) -> str:
    runs = [len(m.group(0)) for m in re.finditer(r"`+", text)]
    return "`" * max(3, (max(runs) + 1) if runs else 3)


def lang_for(path: Path) -> str:
    if path.name in {"meson.build", "meson_options.txt"}:
        return "meson"
    return EXT_LANG.get(path.suffix, "text")


def cmd_pack(src_dir: Path, out_file: Path) -> None:
    src_dir = src_dir.resolve()
    root_name = src_dir.name
    collected: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        for fname in sorted(filenames):
            if fname in EXCLUDE_FILES or fname.endswith((".swp", ".rs.bk", "-bundle.md")):
                continue
            collected.append(Path(dirpath) / fname)

    lines = [
        f"# {root_name} — Sloučený zdrojový kód\n\n",
        "## Obsah repozitáře\n\n```text\n",
    ]
    for fpath in collected:
        rel = f"{root_name}/{fpath.relative_to(src_dir).as_posix()}"
        lines.append(f"{rel}\n")
    lines.append("```\n\n---\n\n")

    for fpath in collected:
        rel = f"{root_name}/{fpath.relative_to(src_dir).as_posix()}"
        with fpath.open("r", encoding="utf-8", newline="") as _f:
            content = _f.read()
        fence = fence_for(content)
        lang = lang_for(fpath)
        no_eof_newline = bool(content) and not content.endswith(("\n", "\r"))
        body = content + "\n" if no_eof_newline else content
        marker = " no-eof-newline" if no_eof_newline else ""
        lines.append(f"## `{rel}`\n\n{fence}{lang}{marker}\n{body}{fence}\n\n---\n\n")

    with out_file.open("w", encoding="utf-8", newline="") as _f:
        _f.write("".join(lines).removesuffix("\n"))
    print(f"Zabaleno {len(collected)} souborů -> {out_file}")


def cmd_unpack(bundle_file: Path, out_dir: Path) -> None:
    out_dir = out_dir.resolve()
    header_re = re.compile(r"^##\s+`([^`]+)`\s*$")
    open_fence_re = re.compile(r"^(`{3,})([a-zA-Z0-9_-]*)(?:\s+(no-eof-newline))?\s*$")

    current_rel: str | None = None
    fence_len = 0
    no_eof_newline = False
    buf: list[str] = []
    written = 0

    with bundle_file.open("r", encoding="utf-8", newline="") as _f:
        _raw_lines = _f.read().splitlines(keepends=True)
    for raw_line in _raw_lines:
        stripped = raw_line.rstrip("\r\n")

        if fence_len == 0:
            m_head = header_re.match(stripped)
            if m_head:
                current_rel = m_head.group(1)
                continue
            if current_rel is not None:
                m_open = open_fence_re.match(stripped)
                if m_open:
                    fence_len = len(m_open.group(1))
                    no_eof_newline = m_open.group(3) is not None
                    buf = []
        else:
            if stripped.startswith("`" * fence_len) and stripped.strip("`") == "":
                assert current_rel is not None
                if no_eof_newline and buf and buf[-1].endswith("\n"):
                    buf[-1] = buf[-1][:-1]
                target = (out_dir / current_rel).resolve()
                if out_dir not in target.parents and target != out_dir:
                    raise ValueError(f"Neplatná cesta mimo cílový adresář: {current_rel}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("w", encoding="utf-8", newline="") as _f:
                    _f.write("".join(buf))
                written += 1
                current_rel = None
                fence_len = 0
                no_eof_newline = False
                buf = []
            else:
                buf.append(raw_line)

    if fence_len != 0:
        raise RuntimeError(f"Neukončený blok kódu pro soubor: {current_rel}")

    print(f"Rozbaleno {written} souborů do {out_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Pack/unpack Markdown code bundle")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="Zabalí adresář projektu do .md souboru")
    p_pack.add_argument("src_dir", type=Path, help="Cesta ke složce secure-profiled")
    p_pack.add_argument("out_file", type=Path, help="Výstupní .md soubor")

    p_unpack = sub.add_parser("unpack", help="Rozbalí .md soubor na zdrojové soubory")
    p_unpack.add_argument("bundle_file", type=Path, help="Vstupní .md bundle")
    p_unpack.add_argument(
        "out_dir",
        type=Path,
        nargs="?",
        default=Path("."),
        help="Cílový nadřazený adresář (výchozí: aktuální složka)",
    )

    args = parser.parse_args()
    if args.cmd == "pack":
        cmd_pack(args.src_dir, args.out_file)
    else:
        cmd_unpack(args.bundle_file, args.out_dir)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Chyba: {exc}", file=sys.stderr)
        sys.exit(1)
