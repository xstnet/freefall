"""Hash-checked Ventura wheels and a statically linked Intel cryptography.

Only the Intel DMG path calls this helper. Existing runtime dependency pins
stay unchanged; build tools and source archives are fixed here as well.
"""

from __future__ import annotations

import json
import hashlib
import base64
import csv
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

from dmg_brain import parse_lock, sha256

OPENSSL_VERSION = "3.5.10"
OPENSSL_SHA = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
CRYPTO_VERSION = "51.0.1"
CRYPTO_SHA = "1f763c5bcb70bd3edcf94ba085ea576de3e1f8ca77703b7c06838a67762d7483"
CRYPTO_URL = (
    "https://files.pythonhosted.org/packages/e5/a7/3c9b78fd33e9c264b88fb9233dba784eb3516c892386b404f93e4cb5c68b/"
    "cryptography-51.0.1.tar.gz"
)
MATURIN_VERSION = "1.14.1"
MATURIN_HASHES = (
    "ffe5ad71f21d1e6603c4dd75f7fee34adf5ed5ebcebb692886549888ebb329ed",
    "f3306078070c1508fd715b9116070cbcaff5959024272a9f1e6f5cb29768b86c",
)
TARGET = "13.3"


def remove_unused_toolchain_rpaths(app: Path) -> list[dict[str, str]]:
    """Do not ship Swift's build-tool search directory with a system-only app."""
    from check_macos_target import parse_load_commands

    executable = app / "Contents/MacOS/Freefall"
    details = parse_load_commands(
        subprocess.run(
            ["/usr/bin/otool", "-arch", "x86_64", "-l", str(executable)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    compiler = Path(
        subprocess.run(["xcrun", "--find", "swiftc"], check=True, capture_output=True, text=True).stdout.strip()
    )
    toolchain_lib = compiler.resolve().parents[1] / "lib"
    changes = []
    for path in details["rpaths"]:
        if not path.startswith("/") or not Path(path).resolve().is_relative_to(toolchain_lib):
            continue
        if any(dependency.startswith("@rpath/") for dependency in details["dependencies"]):
            raise SystemExit("error: app needs a bundled Swift compatibility library before removing toolchain RPATH")
        subprocess.run(["/usr/bin/install_name_tool", "-delete_rpath", path, str(executable)], check=True)
        changes.append(
            {
                "file": executable.relative_to(app).as_posix(),
                "removed_rpath_sha256": hashlib.sha256(path.encode()).hexdigest(),
            }
        )
    return changes


def normalize_build_sboms(runtime: Path, build_root: Path, build_home: Path) -> list[dict[str, str]]:
    """Keep Cargo's complete SBOM, mapping local package IDs consistently.

    Maturin's SBOM includes path+file:// IDs for workspace crates. These are
    build metadata, not runtime file locations. Components and dependency
    references must receive the same mapping, and RECORD must match the file.
    """
    mappings = [(str(build_root.resolve()), "/freefall-build"), (str(build_home.resolve()), "/build-home")]

    def normalized(value):
        if isinstance(value, str):
            for source, destination in mappings:
                value = value.replace(source, destination)
            return value
        if isinstance(value, list):
            return [normalized(item) for item in value]
        if isinstance(value, dict):
            result = {normalized(key): normalized(item) for key, item in value.items()}
            if len(result) != len(value):
                raise ValueError("SBOM path mapping would merge distinct keys")
            return result
        return value

    changes = []
    for sbom in sorted(runtime.glob("lib/python*/site-packages/cryptography-*.dist-info/sboms/*.json")):
        before = sbom.read_bytes()
        data = json.loads(before)
        mapped = normalized(data)
        if data == mapped:
            continue
        sbom.write_text(json.dumps(mapped, indent=2) + "\n", encoding="utf-8")
        record = sbom.parents[1] / "RECORD"
        site = record.parent.parent
        relative = sbom.relative_to(site).as_posix()
        digest = base64.urlsafe_b64encode(hashlib.sha256(sbom.read_bytes()).digest()).decode().rstrip("=")
        with record.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.reader(stream))
        found = False
        for row in rows:
            if row[0] == relative:
                row[1:] = ["sha256=" + digest, str(sbom.stat().st_size)]
                found = True
        if not found:
            raise ValueError(f"SBOM missing from package RECORD: {relative}")
        with record.open("w", newline="", encoding="utf-8") as stream:
            csv.writer(stream).writerows(rows)
        changes.append(
            {"file": relative, "sha256_before": hashlib.sha256(before).hexdigest(), "sha256_after": sha256(sbom)}
        )
    return changes


def remove_unused_build_rpaths(runtime: Path) -> list[dict[str, str]]:
    """Remove nonexistent vendor build search paths before the final signature.

    Actual linked dependencies stay untouched and must pass the final audit.
    A real external directory is refused instead of silently changing a load.
    """
    from check_macos_target import MACHO_MAGIC, allowed_path, parse_load_commands

    changes = []
    for binary in sorted(runtime.rglob("*")):
        if binary.is_symlink() or not binary.is_file():
            continue
        with binary.open("rb") as stream:
            if stream.read(4) not in MACHO_MAGIC:
                continue
        output = subprocess.run(
            ["/usr/bin/otool", "-arch", "x86_64", "-l", str(binary)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        for path in parse_load_commands(output)["rpaths"]:
            if allowed_path(path, binary, runtime):
                continue
            if not path.startswith("/") or Path(path).exists():
                raise SystemExit(f"error: cannot discard a live or relative external RPATH in {binary.name}")
            subprocess.run(["/usr/bin/install_name_tool", "-delete_rpath", path, str(binary)], check=True)
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(binary)], check=True)
            changes.append(
                {
                    "file": binary.relative_to(runtime).as_posix(),
                    "removed_rpath_sha256": hashlib.sha256(path.encode()).hexdigest(),
                }
            )
    return changes


def requirement(name: str, version: str, hashes: list[str] | tuple[str, ...]) -> str:
    if not hashes:
        raise ValueError(f"no archive hash for {name}")
    return f"{name}=={version} " + " ".join(f"--hash=sha256:{h}" for h in hashes) + "\n"


def fetch(url: str, digest: str, destination: Path, env: dict[str, str]) -> None:
    subprocess.run(
        ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "2", "-o", str(destination), url],
        check=True,
        env=env,
    )
    if sha256(destination) != digest:
        destination.unlink()
        raise SystemExit(f"error: SHA-256 mismatch for {destination.name}")


def prepare(py: Path, work: Path, pins: dict[str, str], lock_path: Path, env: dict[str, str]) -> tuple[Path, Path]:
    if pins.get("cryptography") != CRYPTO_VERSION:
        raise SystemExit("error: update the reviewed Intel cryptography source pin before building")
    lock = parse_lock(lock_path.read_text(encoding="utf-8"))
    if CRYPTO_SHA not in lock["cryptography"][1]:
        raise SystemExit("error: Intel cryptography source is absent from the reviewed hash lock")
    wheelhouse = work / "wheelhouse"
    wheelhouse.mkdir()
    binary_lock = work / "binary-requirements.txt"
    binary_lock.write_text(
        "".join(requirement(n, v, lock[n][1]) for n, v in sorted(pins.items()) if n != "cryptography"),
        encoding="utf-8",
    )
    build_lock = work / "build-requirements.txt"
    build_names = ("cffi", "pycparser", "setuptools")
    build_lock.write_text(
        requirement("maturin", MATURIN_VERSION, MATURIN_HASHES)
        + "".join(requirement(n, pins[n], lock[n][1]) for n in build_names),
        encoding="utf-8",
    )
    # pip's host is macOS 15 in CI. Its default would admit 14+ wheels even
    # though MACOSX_DEPLOYMENT_TARGET is set; select the target explicitly.
    for requirements in (binary_lock, build_lock):
        subprocess.run(
            [
                str(py),
                "-I",
                "-m",
                "pip",
                "download",
                "--no-deps",
                "--require-hashes",
                "--only-binary=:all:",
                "--platform",
                "macosx_13_0_x86_64",
                "--python-version",
                "3.13",
                "--implementation",
                "cp",
                "--abi",
                "cp313",
                "--abi",
                "abi3",
                "--abi",
                "none",
                "--index-url",
                "https://pypi.org/simple",
                "--dest",
                str(wheelhouse),
                "-r",
                str(requirements),
            ],
            check=True,
            env=env,
        )

    build_env = dict(env, MACOSX_DEPLOYMENT_TARGET=TARGET)
    root = Path(__file__).resolve().parent.parent
    mappings = [(str(root), "/freefall-build"), (os.path.expanduser("~"), "/build-home")]
    build_env["CFLAGS"] = " ".join(
        [f"-mmacosx-version-min={TARGET}", "-g0"] + [f"-ffile-prefix-map={a}={b}" for a, b in mappings]
    )
    build_env["RUSTFLAGS"] = " ".join(f"--remap-path-prefix={a}={b}" for a, b in mappings)
    build_env["CARGO_BUILD_TARGET"] = "x86_64-apple-darwin"
    build_env["OPENSSL_STATIC"] = "1"
    build_env["OPENSSL_NO_VENDOR"] = "1"

    openssl_archive = work / f"openssl-{OPENSSL_VERSION}.tar.gz"
    fetch(
        f"https://github.com/openssl/openssl/releases/download/openssl-{OPENSSL_VERSION}/{openssl_archive.name}",
        OPENSSL_SHA,
        openssl_archive,
        build_env,
    )
    with tarfile.open(openssl_archive) as archive:
        archive.extractall(work, filter="data")
    source = work / f"openssl-{OPENSSL_VERSION}"
    # The compiled default directories must not contain runner paths.
    # DESTDIR stages the fixed prefix privately; only static archives link.
    # OpenSSL embeds its CFLAGS in compiler_flags[]. Unlike Rust debug paths,
    # a prefix-map argument would itself leak the build root in that string.
    openssl_env = dict(build_env, CFLAGS=f"-mmacosx-version-min={TARGET} -g0")
    subprocess.run(
        [
            "perl",
            "Configure",
            "darwin64-x86_64-cc",
            "no-shared",
            "no-module",
            "no-tests",
            "--prefix=/freefall/openssl",
            "--openssldir=/etc/ssl",
            "--libdir=lib",
        ],
        cwd=source,
        env=openssl_env,
        check=True,
    )
    subprocess.run(["make", "-j4"], cwd=source, env=openssl_env, check=True)
    subprocess.run(["make", "install_sw", f"DESTDIR={work / 'openssl-stage'}"], cwd=source, env=openssl_env, check=True)
    build_env["OPENSSL_DIR"] = str(work / "openssl-stage/freefall/openssl")

    crypto_source = work / f"cryptography-{CRYPTO_VERSION}.tar.gz"
    fetch(CRYPTO_URL, CRYPTO_SHA, crypto_source, build_env)
    builder = work / "crypto-builder"
    subprocess.run([str(py), "-I", "-m", "venv", str(builder)], check=True, env=build_env)
    builder_py = builder / "bin/python"
    subprocess.run(
        [
            str(builder_py),
            "-I",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(wheelhouse),
            "--no-deps",
            "--require-hashes",
            "-r",
            str(build_lock),
        ],
        env=build_env,
        check=True,
    )
    subprocess.run(
        [
            str(builder_py),
            "-I",
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--no-cache-dir",
            "--wheel-dir",
            str(wheelhouse),
            str(crypto_source),
        ],
        env=build_env,
        check=True,
    )
    crypto_wheels = list(wheelhouse.glob("cryptography-*.whl"))
    if len(crypto_wheels) != 1:
        raise SystemExit("error: expected exactly one locally built cryptography wheel")
    crypto_wheel = crypto_wheels[0]
    built_lock = work / "intel-built-lock.txt"
    built_lock.write_text(
        binary_lock.read_text(encoding="utf-8") + requirement("cryptography", CRYPTO_VERSION, [sha256(crypto_wheel)]),
        encoding="utf-8",
    )
    # A build-only tool must not be installed or shipped with the brain.
    for wheel in wheelhouse.glob("maturin-*.whl"):
        wheel.unlink()
    provenance = {
        "target": f"x86_64-macos-{TARGET}",
        "openssl": {"version": OPENSSL_VERSION, "sha256": OPENSSL_SHA, "static": True},
        "cryptography": {
            "version": CRYPTO_VERSION,
            "source_sha256": CRYPTO_SHA,
            "wheel": crypto_wheel.name,
            "wheel_sha256": sha256(crypto_wheel),
        },
        "maturin": {"version": MATURIN_VERSION, "accepted_archive_sha256": MATURIN_HASHES},
        "wheels": {p.name: sha256(p) for p in sorted(wheelhouse.glob("*.whl"))},
    }
    (work / "intel-build-provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(built_lock, work / "intel-install-lock.txt")
    return wheelhouse, built_lock
