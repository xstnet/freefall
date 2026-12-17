"""Synthetic otool fixtures: no macOS tools or network needed."""

import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "check_macos_target", Path(__file__).resolve().parents[1] / "scripts/check_macos_target.py"
)
target = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(target)

APP = Path("/Applications/Freefall.app")
BINARY = APP / "Contents/MacOS/Freefall"
BUILD = """Freefall (architecture x86_64):
Load command 0
      cmd LC_BUILD_VERSION
  cmdsize 32
 platform 1
    minos 13.3
      sdk 15.5
   ntools 1
Load command 1
          cmd LC_LOAD_DYLIB
      cmdsize 56
         name /usr/lib/libSystem.B.dylib (offset 24)
   time stamp 2 Thu Jan  1 00:00:02 1970
      current version 1351.0.0
compatibility version 1.0.0
Load command 2
          cmd LC_RPATH
      cmdsize 48
         path @executable_path/../Frameworks (offset 12)
"""
LEGACY = """libextension.so:
Load command 0
      cmd LC_VERSION_MIN_MACOSX
  cmdsize 16
  version 10.9
      sdk 14.0
"""


def test_modern_load_commands_ignore_sdk_and_dylib_current_version():
    result = target.check_output(BUILD, BINARY, APP)
    assert result["minimum_versions"] == ["13.3"]
    assert result["dependencies"] == ["/usr/lib/libSystem.B.dylib"]
    assert result["rpaths"] == ["@executable_path/../Frameworks"]
    assert result["errors"] == []


def test_legacy_version_command_is_supported():
    assert target.check_output(LEGACY, BINARY, APP)["errors"] == []


def test_a_delocated_library_id_is_not_a_loaded_dependency():
    own_id = "Load command 3\n cmd LC_ID_DYLIB\n name /DLC/PIL/.dylibs/libjpeg.dylib (offset 24)\n"
    assert target.check_output(BUILD + own_id, BINARY, APP)["errors"] == []
    actual_load = own_id.replace("LC_ID_DYLIB", "LC_LOAD_WEAK_DYLIB")
    assert any(
        "unsafe dependencies" in error for error in target.check_output(BUILD + actual_load, BINARY, APP)["errors"]
    )


@pytest.mark.parametrize("minimum", ["13.3.1", "13.10", "14.0"])
def test_newer_deployment_target_is_rejected(minimum):
    result = target.check_output(BUILD.replace("minos 13.3", f"minos {minimum}"), BINARY, APP)
    assert result["errors"] == [f"minimum macOS {minimum} exceeds 13.3"]


@pytest.mark.parametrize(
    "path",
    [
        "/opt/homebrew/lib/libssl.dylib",
        "/usr/local/opt/openssl/lib/libssl.dylib",
        "/Users/runner/work/freefall/lib.dylib",
        "/Library/Frameworks/Python.framework/Python",
        "/System/LibraryFake/lib.dylib",
        "/usr/lib/../../Library/lib.dylib",
        "libssl.dylib",
        "@rpath/../../outside.dylib",
        "@loader_path/../../../../outside.dylib",
    ],
)
def test_external_dependencies_and_rpaths_are_rejected(path):
    dependency = BUILD.replace("/usr/lib/libSystem.B.dylib", path)
    assert any("unsafe dependencies" in error for error in target.check_output(dependency, BINARY, APP)["errors"])
    rpath = BUILD.replace("@executable_path/../Frameworks", path)
    assert any("unsafe rpaths" in error for error in target.check_output(rpath, BINARY, APP)["errors"])


@pytest.mark.parametrize(
    "path",
    [
        "/usr/lib/libSystem.B.dylib",
        "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
        "@loader_path/../Frameworks/lib.dylib",
        "@executable_path/../Frameworks/lib.dylib",
        "@rpath/libpython3.13.dylib",
    ],
)
def test_system_and_bundle_paths_are_accepted(path):
    assert target.allowed_path(path, BINARY, APP)


@pytest.mark.parametrize(
    "output",
    [
        "",
        BUILD.replace("platform 1", "platform 2"),
        BUILD.replace("minos 13.3", "minos unknown"),
        BUILD.replace("minos 13.3", ""),
        LEGACY.replace("LC_VERSION_MIN_MACOSX", "LC_VERSION_MIN_IPHONEOS"),
        "Load command 0\n      cmd LC_UUID\n  cmdsize 24\n",
    ],
)
def test_missing_or_invalid_deployment_information_fails_closed(output):
    with pytest.raises(ValueError):
        target.parse_load_commands(output)


def test_audit_visits_extensionless_macho_and_requests_intel_slice(tmp_path, monkeypatch):
    app = tmp_path / "Freefall.app"
    app.mkdir()
    (app / "python3").write_bytes(bytes.fromhex("cffaedfe") + b"fixture")
    (app / "readme.txt").write_text("not a Mach-O")
    calls = []

    def tool(*args):
        calls.append(args)
        return "x86_64 arm64\n" if args[0] == "/usr/bin/lipo" else BUILD

    monkeypatch.setattr(target, "run_tool", tool)
    report = target.audit(app)
    assert report["ok"]
    assert [entry["path"] for entry in report["binaries"]] == ["python3"]
    assert calls[1][0:5] == ("/usr/bin/otool", "-arch", "x86_64", "-l", str(app / "python3"))


def test_arm_only_binary_is_rejected(tmp_path, monkeypatch):
    app = tmp_path / "Freefall.app"
    app.mkdir()
    (app / "native.so").write_bytes(bytes.fromhex("cffaedfe"))
    monkeypatch.setattr(target, "run_tool", lambda *args: "arm64\n")
    report = target.audit(app)
    assert not report["ok"]
    assert report["errors"] == ["native.so: missing x86_64 slice"]


def test_empty_bundle_is_rejected(tmp_path):
    report = target.audit(tmp_path)
    assert not report["ok"]
    assert report["errors"] == ["no Mach-O files found"]
