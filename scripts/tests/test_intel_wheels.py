"""Exercise the Intel packaging boundary without network or compilers."""

import io
import base64
import csv
import hashlib
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import intel_wheels as intel  # noqa: E402


class IntelWheelTests(unittest.TestCase):
    def test_toolchain_rpath_is_removed_only_without_rpath_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory)
            compiler = (
                "/Applications/Xcode_26.6.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc"
            )
            rpath = str(Path(compiler).parents[1] / "lib/swift-6.2/macosx")
            output = (
                "Load command 0\n cmd LC_BUILD_VERSION\n platform 1\n minos 13.3\n"
                "Load command 1\n cmd LC_LOAD_DYLIB\n name /usr/lib/swift/libswiftCore.dylib (offset 24)\n"
                f"Load command 2\n cmd LC_RPATH\n path {rpath} (offset 12)\n"
            )

            def run(command, **kwargs):
                return type("Result", (), {"stdout": compiler if command[0] == "xcrun" else output})()

            with patch.object(intel.subprocess, "run", side_effect=run) as tool:
                changes = intel.remove_unused_toolchain_rpaths(app)
                self.assertEqual(changes[0]["file"], "Contents/MacOS/Freefall")
                self.assertIn("-delete_rpath", tool.call_args_list[-1].args[0])
            output = output.replace("/usr/lib/swift/libswiftCore.dylib", "@rpath/libswiftCompatibilitySpan.dylib")
            with patch.object(intel.subprocess, "run", side_effect=run) as tool:
                with self.assertRaisesRegex(SystemExit, "needs a bundled Swift compatibility library"):
                    intel.remove_unused_toolchain_rpaths(app)
                self.assertEqual(tool.call_count, 2)

    def test_sbom_keeps_component_graph_and_hashes_while_remapping_local_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            runtime = root / "runtime"
            build = root / "home/build"
            dist = runtime / "lib/python3.13/site-packages/cryptography-51.0.1.dist-info"
            sbom = dist / "sboms/cryptography-rust.cyclonedx.json"
            sbom.parent.mkdir(parents=True)
            ref = f"path+file://{build}/src/rust#crypto@51.0.1"
            data = {
                "components": [
                    {"bom-ref": ref, "version": "51.0.1", "hashes": [{"alg": "SHA-256", "content": "a" * 64}]}
                ],
                "dependencies": [{"ref": ref, "dependsOn": ["registry+https://crates.io#lib@1.0"]}],
            }
            sbom.write_text(json.dumps(data))
            relative = sbom.relative_to(dist.parent).as_posix()
            record = dist / "RECORD"
            with record.open("w", newline="") as output:
                csv.writer(output).writerows([[relative, "sha256=old", "0"], ["other.py", "sha256=unchanged", "12"]])
            changes = intel.normalize_build_sboms(runtime, build, root / "home")
            mapped = json.loads(sbom.read_text())
            component = mapped["components"][0]
            self.assertEqual(component["bom-ref"], mapped["dependencies"][0]["ref"])
            self.assertEqual(component["hashes"], data["components"][0]["hashes"])
            self.assertEqual(component["version"], "51.0.1")
            self.assertEqual(component["bom-ref"], "path+file:///freefall-build/src/rust#crypto@51.0.1")
            self.assertNotIn(str(root), sbom.read_text())
            self.assertEqual(len(changes), 1)
            with record.open(newline="") as stream:
                rows = list(csv.reader(stream))
            expected = base64.urlsafe_b64encode(hashlib.sha256(sbom.read_bytes()).digest()).decode().rstrip("=")
            self.assertEqual(rows[0], [relative, "sha256=" + expected, str(sbom.stat().st_size)])
            self.assertEqual(rows[1], ["other.py", "sha256=unchanged", "12"])
            self.assertEqual(intel.normalize_build_sboms(runtime, build, root / "home"), [])

    def test_only_nonexistent_vendor_rpaths_are_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime"
            runtime.mkdir()
            binary = runtime / "libjpeg.dylib"
            binary.write_bytes(bytes.fromhex("cffaedfe"))
            vendor_path = root / "vendor-build"
            output = (
                "Load command 0\n cmd LC_VERSION_MIN_MACOSX\n version 10.13\n"
                f"Load command 1\n cmd LC_RPATH\n path {vendor_path} (offset 12)\n"
            )
            with patch.object(intel.subprocess, "run", return_value=type("Result", (), {"stdout": output})()) as run:
                changes = intel.remove_unused_build_rpaths(runtime)
                self.assertEqual(len(changes), 1)
                self.assertEqual(changes[0]["file"], "libjpeg.dylib")
                self.assertNotIn(str(vendor_path), json.dumps(changes))
                self.assertIn("-delete_rpath", run.call_args_list[1].args[0])
                self.assertIn("codesign", run.call_args_list[2].args[0][0])
            vendor_path.mkdir()
            with patch.object(intel.subprocess, "run", return_value=type("Result", (), {"stdout": output})()) as run:
                with self.assertRaisesRegex(SystemExit, "cannot discard"):
                    intel.remove_unused_build_rpaths(runtime)
                self.assertEqual(run.call_count, 1)

    def test_a_download_with_the_wrong_digest_is_deleted(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "source.tar.gz"

            def download(*args, **kwargs):
                destination.write_bytes(b"substituted archive")

            with patch.object(intel.subprocess, "run", side_effect=download):
                with self.assertRaisesRegex(SystemExit, "SHA-256 mismatch"):
                    intel.fetch("https://example.invalid/archive", "0" * 64, destination, {})
            self.assertFalse(destination.exists())

    def test_a_new_crypto_version_cannot_reuse_the_old_source(self):
        with self.assertRaisesRegex(SystemExit, "source pin"):
            intel.prepare(Path("python"), Path("work"), {"cryptography": "99.0.0"}, Path("lock"), {})

    def test_target_wheels_and_static_crypto_are_locked_before_install(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            pins = {"cryptography": intel.CRYPTO_VERSION, "cffi": "2.1.1", "pycparser": "3.12", "setuptools": "84.2.1"}
            lock = work / "reviewed-lock.txt"
            lock.write_text(
                "".join(
                    f"{n}=={v} \\\n    --hash=sha256:{intel.CRYPTO_SHA if n == 'cryptography' else 'a' * 64}\n"
                    for n, v in pins.items()
                )
            )
            calls = []

            def run(command, **kwargs):
                calls.append((list(command), kwargs))
                if "download" in command:
                    destination = Path(command[command.index("--dest") + 1])
                    (destination / "cffi-2.1.1-cp313-cp313-macosx_10_15_x86_64.whl").write_bytes(b"cffi")
                    (destination / "maturin-1.14.1-py3-none-macosx_10_12_x86_64.whl").write_bytes(b"build-only")
                if "wheel" in command:
                    destination = Path(command[command.index("--wheel-dir") + 1])
                    (destination / "cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl").write_bytes(b"built crypto")

            def archive(url, digest, destination, env):
                if destination.name.startswith("openssl"):
                    with tarfile.open(destination, "w:gz") as output:
                        content = b"synthetic source"
                        entry = tarfile.TarInfo(f"openssl-{intel.OPENSSL_VERSION}/Configure")
                        entry.size = len(content)
                        output.addfile(entry, io.BytesIO(content))
                else:
                    destination.write_bytes(b"synthetic crypto source")

            with (
                patch.object(intel.subprocess, "run", side_effect=run),
                patch.object(intel, "fetch", side_effect=archive),
            ):
                wheelhouse, built_lock = intel.prepare(Path("python"), work, pins, lock, {"PATH": "/usr/bin"})

            downloads = [command for command, _ in calls if "download" in command]
            self.assertEqual(len(downloads), 2)
            for command in downloads:
                self.assertEqual(command[command.index("--platform") + 1], "macosx_13_0_x86_64")
                self.assertIn("--require-hashes", command)
                self.assertIn("--no-deps", command)
            build_command, options = next((command, options) for command, options in calls if "wheel" in command)
            self.assertIn("--no-build-isolation", build_command)
            self.assertEqual(options["env"]["OPENSSL_STATIC"], "1")
            self.assertEqual(options["env"]["MACOSX_DEPLOYMENT_TARGET"], "13.3")
            openssl_options = next(options for command, options in calls if "Configure" in command)
            self.assertNotIn("prefix-map", openssl_options["env"]["CFLAGS"])
            self.assertFalse(list(wheelhouse.glob("maturin-*.whl")))
            crypto = next(wheelhouse.glob("cryptography-*.whl"))
            self.assertIn(intel.sha256(crypto), built_lock.read_text())
            provenance = json.loads((work / "intel-build-provenance.json").read_text())
            self.assertEqual(provenance["cryptography"]["source_sha256"], intel.CRYPTO_SHA)
            self.assertEqual(provenance["cryptography"]["wheel_sha256"], intel.sha256(crypto))


if __name__ == "__main__":
    unittest.main()
