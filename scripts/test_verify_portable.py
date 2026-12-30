"""Test the portability gate with a synthetic native executable."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from release_notices import ROOT, notices

SCOPE = Path(__file__).resolve().parents[1] / "docs/examples/scope.json"


class PortableGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        root = Path(directory.name)
        source = root / "fixture.rs"
        source.write_text(
            r'''
fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--help") => println!("Usage: hostforge [OPTIONS]"),
        Some("version") => println!("hostforge 0.1.0"),
        Some("assess") => {
            let output = std::path::PathBuf::from(std::env::args().last().unwrap());
            std::fs::create_dir_all(output.join("evidence")).unwrap();
            std::fs::write(output.join("evidence/observations.json"),
                r#"[{"check_id":"platform.runtime","observation":{"kind":"runtime",
                "platform":{"architecture":"synthetic","os":"target"}}}]"#).unwrap();
        }
        Some("validate") => {
            let output = std::path::PathBuf::from(std::env::args().last().unwrap());
            assert!(output.join("evidence/observations.json").is_file());
        }
        _ => std::process::exit(2),
    }
    if cfg!(leaves_file) {
        std::fs::write("unexpected.txt", b"fixture").unwrap();
    }
}
''',
            encoding="utf-8",
        )
        extension = ".exe" if os.name == "nt" else ""
        cls.clean = root / f"clean{extension}"
        cls.leaky = root / f"leaky{extension}"
        subprocess.run(["rustc", str(source), "-o", str(cls.clean)], check=True, timeout=60)
        subprocess.run(
            ["rustc", "--cfg", "leaves_file", str(source), "-o", str(cls.leaky)],
            check=True,
            timeout=60,
        )
        cls.target = "synthetic-native-target"
        program = f"hostforge{extension}"
        cls.metadata = {
            "schema_version": 1, "project": "HostForge", "version": "0.1.0", "binary": program,
            "target": cls.target, "sha256": hashlib.sha256(cls.clean.read_bytes()).hexdigest(),
            "commit": "1" * 40, "channel": "portable",
        }
        cls.sbom = {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"name": "hostforge", "version": "0.1.0", "licenses": [{"expression": "MIT"}]}},
            "components": [{"name": "synthetic-crate", "version": "1.0.0", "licenses": [{"expression": "MIT"}]}],
        }
        cls.inventory = "hostforge 0.1.0\tMIT\nsynthetic-crate 1.0.0\tMIT\n"

    def run_package(self, *, changes=None, corrupt=False, target=None, inspection=None):
        files = {
            "archive-metadata.json": json.dumps(self.metadata),
            "sbom.cdx.json": json.dumps(self.sbom),
            "DEPENDENCY-LICENSES.txt": self.inventory,
            "scope.json": SCOPE.read_bytes(),
            "LICENSE": "synthetic license",
            "README.txt": "synthetic instructions",
        }
        files.update(changes or {})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hostforge.zip"
            with ZipFile(path, "x") as archive:
                archive.write(self.clean, json.loads(files["archive-metadata.json"])["binary"])
                for name, data in files.items():
                    archive.writestr(name, data)
            checksum = hashlib.sha256(path.read_bytes()).hexdigest()
            path.with_suffix(".zip.sha256").write_text(f"{checksum}  {path.name}\n", encoding="ascii")
            if corrupt:
                with path.open("ab") as output:
                    output.write(b"synthetic change")
            if inspection is not None:
                verifier = runpy.run_path(str(Path(__file__).with_name("verify-release.py")))
                with (patch("subprocess.check_output", return_value=json.dumps(inspection)) as inspect,
                      patch("subprocess.run") as launch):
                    verifier["verify"](path, target, static_only=self.clean)
                    inspect.assert_called_once()
                    command = inspect.call_args.args[0]
                    self.assertEqual(command[:2], [self.clean, "inspect"])
                    self.assertEqual(command[2].name, "hostforge.exe")
                    launch.assert_not_called()
                return
            return subprocess.run(
                [sys.executable, str(Path(__file__).with_name("verify-release.py")), str(path), target or self.target],
                capture_output=True, text=True, timeout=45,
            )

    def run_gate(self, fixture, version):
        return subprocess.run(
            [sys.executable, str(Path(__file__).with_name("verify-portable.py")), str(fixture), version],
            capture_output=True,
            text=True,
            timeout=35,
        )

    def test_accepts_native_binary_after_relocation(self):
        result = self.run_gate(self.clean, "0.1.0")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_version_mismatch(self):
        result = self.run_gate(self.clean, "0.1")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("hostforge 0.1.0", result.stderr)

    def test_rejects_residual_file(self):
        result = self.run_gate(self.leaky, "0.1.0")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("unexpected.txt", result.stderr)

    def test_verifies_a_packaged_native_fixture(self):
        result = self.run_package()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("runtime assessment", result.stdout)

    def test_static_release_uses_only_the_trusted_inspector(self):
        target = "aarch64-pc-windows-msvc"
        metadata = self.metadata | {"target": target, "binary": "hostforge.exe"}
        changes = {"archive-metadata.json": json.dumps(metadata)}
        image = dict(architecture="aarch64", bits=64, little_endian=True, kind="executable", entry=4096)
        report = dict(schema_version=1, format="pe", sha256=metadata["sha256"], images=[image])
        self.run_package(target=target, changes=changes, inspection=report)
        for invalid in [
            {"format": "elf"}, {"sha256": "0" * 64}, {"schema_version": 2},
            {"images": []}, {"images": [image, image]},
            *({"images": [image | delta]} for delta in [
                {"architecture": "x86_64"}, {"bits": 32}, {"little_endian": False},
                {"kind": "dynamic"}, {"entry": None},
            ]),
        ]:
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "Inspected"):
                self.run_package(target=target, changes=changes, inspection=report | invalid)

    def test_rejects_a_modified_archive(self):
        result = self.run_package(corrupt=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Archive SHA-256 does not match", result.stderr)

    def test_rejects_expanded_scope_before_execution(self):
        scope = json.loads(SCOPE.read_bytes())
        scope["checks"].append("linux.kernel.aslr")
        scope["permissions"].append("kernel_policy")
        result = self.run_package(changes={"scope.json": json.dumps(scope)})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("scope", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_rejects_unexpected_archive_members(self):
        for name in ["unlisted.txt", "licenses/../extra", "licenses/crate/../../extra", "Scope.json"]:
            with self.subTest(name=name):
                result = self.run_package(changes={name: "extra"})
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("archive", result.stderr.lower())
                self.assertEqual(result.stdout, "")

    def test_rejects_mislabeled_binary_after_runtime_check(self):
        target = "other-native-target"
        metadata = json.dumps(self.metadata | {"target": target})
        result = self.run_package(changes={"archive-metadata.json": metadata}, target=target)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Runtime platform", result.stderr)

    def test_rejects_inconsistent_license_inventory(self):
        for inventory in [
            self.inventory.replace("MIT", "0BSD"),
            self.inventory + "extra 2.0.0\tMIT\n",
            self.inventory * 2,
            self.inventory.splitlines()[1],
        ]:
            with self.subTest(inventory=inventory):
                result = self.run_package(changes={"DEPENDENCY-LICENSES.txt": inventory})
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("inventory", result.stderr)

    def test_rejects_inconsistent_metadata_with_valid_archive_digest(self):
        for fields, message in [
            ({"schema_version": True}, "schema"),
            ({"commit": "unknown"}, "commit"),
            ({"sha256": "0" * 64}, "executable SHA-256"),
        ]:
            with self.subTest(fields=fields):
                metadata = json.dumps(self.metadata | fields)
                result = self.run_package(changes={"archive-metadata.json": metadata})
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)


class BuildEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.binary = root / "hostforge"
        self.binary.write_bytes(b"synthetic executable bytes")
        self.metadata = {
            "commit": "1" * 40, "target": "synthetic-target", "binary": "hostforge",
            "sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
        }
        self.log = root / "build.jsonl"
        self.package = root / "test.zip"
        self.packages = [
            dict(id="app", name="hostforge", version="0.1.0", license="MIT", source=None),
            dict(id="lib", name="test-lib", version="1.0.0", license="MIT", source="registry",
                 manifest_path=str(root / "Cargo.toml"), license_file=None),
        ]
        self.sbom = {
            "metadata": {"component": dict(name="hostforge", version="0.1.0", licenses=[{"expression": "MIT"}])},
            "components": [dict(name="test-lib", version="1.0.0", purl="pkg:cargo/test-lib@1.0.0",
                                licenses=[{"expression": "MIT"}])],
        }
        self.messages = [
            dict(reason="compiler-artifact", package_id="lib", executable=None),
            dict(reason="compiler-artifact", package_id="app", executable=str(self.binary),
                 target={"name": "hostforge", "kind": ["bin"]}),
            dict(reason="build-finished", success=True),
        ]
        (root / "LICENSE").write_text("synthetic dependency notice")
        self.contents = {"LICENSE": (ROOT / "LICENSE").read_bytes(),
                         "licenses/test-lib-1.0.0/LICENSE": b"synthetic dependency notice"}

    def verify(self):
        verifier = runpy.run_path(str(Path(__file__).with_name("verify-release.py")))
        self.log.write_text("".join(json.dumps(row) + "\n" for row in self.messages))
        with ZipFile(self.package, "w") as package:
            for name, content in self.contents.items():
                package.writestr(name, content)
        responses = [self.metadata["commit"], json.dumps({"packages": self.packages})]
        with ZipFile(self.package) as package, patch("subprocess.check_output", side_effect=responses):
            verifier["verify_build"](package, self.metadata, self.sbom, self.log)

    def test_checks_actual_build_inputs(self):
        self.verify()
        self.messages.pop()
        with self.assertRaisesRegex(ValueError, "completed"):
            self.verify()

    def test_rejects_binary_mismatch(self):
        self.binary.write_bytes(b"other synthetic bytes")
        with self.assertRaisesRegex(ValueError, "executable"):
            self.verify()

    def test_rejects_component_missing_from_the_sbom(self):
        self.sbom["components"].clear()
        with self.assertRaisesRegex(ValueError, "compiler artifacts"):
            self.verify()

    def test_rejects_mislabeled_package_source(self):
        self.sbom["components"][0]["purl"] = "pkg:cargo/different@1.0.0"
        with self.assertRaisesRegex(ValueError, "Package URL"):
            self.verify()

    def test_rejects_changed_declaration(self):
        self.sbom["components"][0]["licenses"] = [{"expression": "0BSD"}]
        with self.assertRaisesRegex(ValueError, "declaration"):
            self.verify()

    def test_rejects_missing_and_changed_notices(self):
        self.contents.pop("licenses/test-lib-1.0.0/LICENSE")
        with self.assertRaisesRegex(ValueError, "notice files"):
            self.verify()
        self.contents["licenses/test-lib-1.0.0/LICENSE"] = b"changed"
        with self.assertRaisesRegex(ValueError, "notice content"):
            self.verify()

    def test_includes_lowercase_notice_filenames(self):
        (self.package.parent / "license-mit").write_text("synthetic supplemental text")
        self.assertIn("licenses/test-lib-1.0.0/license-mit", notices(self.packages))

    def test_missing_notice_requires_a_reviewed_version(self):
        root = self.package.parent / "without-notices"
        root.mkdir()
        crate = self.packages[1] | {"manifest_path": str(root / "Cargo.toml"),
                                    "name": "debversion", "version": "0.5.6"}
        self.assertIn("licenses/debversion-0.5.6/Apache-2.0.txt", notices([crate]))
        with self.assertRaisesRegex(ValueError, "Missing dependency notice"):
            notices([crate | {"version": "99.9.9"}])


if __name__ == "__main__":
    unittest.main()
