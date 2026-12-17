#!/usr/bin/env python3
"""Audit every Mach-O in a staged app before shipping an Intel Ventura DMG."""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

# Thin and universal headers, in both byte orders, including fat64.
MACHO_MAGIC = {
    bytes.fromhex(value)
    for value in ("feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca")
}


def version(value: str) -> tuple[int, int, int]:
    if not re.fullmatch(r"\d+(?:\.\d+){0,2}", value):
        raise ValueError(f"invalid macOS version: {value!r}")
    parts = [int(part) for part in value.split(".")]
    return tuple((parts + [0, 0])[:3])


def parse_load_commands(output: str) -> dict[str, list[str]]:
    """Read deployment and dyld fields from `otool -arch x86_64 -l`."""
    result: dict[str, list[str]] = {"minimum_versions": [], "dependencies": [], "rpaths": []}
    blocks = re.split(r"(?m)^\s*Load command \d+\s*$", output)[1:]
    if not blocks:
        raise ValueError("otool returned no load commands")
    for block in blocks:
        match = re.search(r"(?m)^\s*cmd\s+(LC_\w+)\s*$", block)
        if match is None:
            raise ValueError("load command has no cmd field")
        command = match[1]

        def field(name: str, block: str = block, command: str = command) -> str:
            match = re.search(rf"(?m)^\s*{name}\s+(.+?)\s*$", block)
            if match is None:
                raise ValueError(f"{command} has no {name} field")
            return match[1]

        if command == "LC_BUILD_VERSION":
            platform = field("platform")
            if platform not in {"1", "MACOS", "macos"}:
                raise ValueError(f"not a macOS binary: platform {platform}")
            result["minimum_versions"].append(field("minos"))
        elif command == "LC_VERSION_MIN_MACOSX":
            result["minimum_versions"].append(field("version"))
        elif command.startswith("LC_VERSION_MIN_"):
            raise ValueError(f"not a macOS binary: {command}")
        elif command == "LC_ID_DYLIB":
            # A library's own install-name is metadata, not a file dyld loads.
            # Delocated wheels can keep /DLC/... here while every LOAD_DYLIB
            # correctly points at @loader_path. Audit actual loads below.
            continue
        elif command == "LC_RPATH" or command.endswith("_DYLIB") or command == "LC_LOAD_DYLINKER":
            name = field("path" if command == "LC_RPATH" else "name")
            match = re.fullmatch(r"(.+?)\s+\(offset \d+\)", name)
            if match is None:
                raise ValueError(f"malformed {command} path: {name!r}")
            result["rpaths" if command == "LC_RPATH" else "dependencies"].append(match[1])
    if not result["minimum_versions"]:
        raise ValueError("missing macOS deployment load command")
    for minimum in result["minimum_versions"]:
        version(minimum)
    return result


def allowed_path(value: str, binary: Path, app: Path) -> bool:
    """System libraries or bundle-relative dyld paths only, including RPATHs."""
    if not value or any(character in value for character in "\x00\r\n"):
        return False
    if value.startswith("/"):
        normalized = posixpath.normpath(value)
        return any(normalized == base or normalized.startswith(base + "/") for base in ("/usr/lib", "/System/Library"))
    for token, base in (("@loader_path", binary.parent), ("@executable_path", app / "Contents/MacOS")):
        if value == token or value.startswith(token + "/"):
            target = (base / value[len(token) :].lstrip("/")).resolve()
            return target.is_relative_to(app.resolve())
    if value.startswith("@rpath/"):
        suffix = value[len("@rpath/") :]
        return bool(suffix) and not suffix.startswith("/") and ".." not in suffix.split("/") and "@" not in suffix
    return False


def check_output(output: str, binary: Path, app: Path, maximum: str = "13.3") -> dict:
    details = parse_load_commands(output)
    errors = [
        f"minimum macOS {minimum} exceeds {maximum}"
        for minimum in details["minimum_versions"]
        if version(minimum) > version(maximum)
    ]
    for key in ("dependencies", "rpaths"):
        errors.extend(f"unsafe {key}: {value}" for value in details[key] if not allowed_path(value, binary, app))
    return dict(details, errors=errors)


def run_tool(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def audit(app: Path, maximum: str = "13.3") -> dict:
    app = app.resolve()
    version(maximum)
    report: dict = {"app": app.name, "architecture": "x86_64", "maximum_macos": maximum, "binaries": [], "errors": []}
    if not app.is_dir():
        report["errors"].append(f"app directory does not exist: {app}")
        return report

    def walk_error(error: OSError) -> None:
        report["errors"].append(str(error))

    for folder, directories, files in os.walk(app, onerror=walk_error, followlinks=False):
        for name in sorted(directories + files):
            path = Path(folder) / name
            relative = path.relative_to(app).as_posix()
            try:
                if path.is_symlink():
                    if not path.resolve(strict=True).is_relative_to(app):
                        report["errors"].append(f"{relative}: symlink escapes app")
                    continue  # The real file is visited once; directory aliases are not followed.
                if not path.is_file():
                    continue
                with path.open("rb") as stream:
                    if stream.read(4) not in MACHO_MAGIC:
                        continue
                entry: dict = {"path": relative, "errors": []}
                report["binaries"].append(entry)
                architectures = run_tool("/usr/bin/lipo", "-archs", str(path)).split()
                entry["architectures"] = architectures
                if "x86_64" not in architectures:
                    entry["errors"].append("missing x86_64 slice")
                else:
                    entry.update(
                        check_output(run_tool("/usr/bin/otool", "-arch", "x86_64", "-l", str(path)), path, app, maximum)
                    )
                report["errors"].extend(f"{relative}: {error}" for error in entry["errors"])
            except (OSError, ValueError, subprocess.CalledProcessError) as error:
                detail = (
                    error.stderr.strip()
                    if isinstance(error, subprocess.CalledProcessError) and error.stderr
                    else str(error)
                )
                report["errors"].append(f"{relative}: {detail}")
    report["binaries"].sort(key=lambda entry: entry["path"])
    if not report["binaries"]:
        report["errors"].append("no Mach-O files found")
    report["ok"] = not report["errors"]
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--max-version", default="13.3")
    parser.add_argument("--output", type=Path, help="JSON audit (also written on failure)")
    args = parser.parse_args(argv)
    try:
        report = audit(args.app, args.max_version)
    except ValueError as error:
        parser.error(str(error))
    content = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf-8")
    print(content, end="")
    return 0 if report.get("ok", False) else 1


if __name__ == "__main__":
    sys.exit(main())
