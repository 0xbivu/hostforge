"""Verify a trusted HostForge package produced by the local build workflow."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

from release_notices import ROOT, notices

SCOPE = ROOT / "docs/examples/scope.json"


def verify_inventory(package, version):
    sbom = json.loads(package.read("sbom.cdx.json"))
    application = sbom["metadata"]["component"]
    if (sbom["bomFormat"], sbom["specVersion"], application["name"], application["version"]) != (
        "CycloneDX", "1.6", "hostforge", version
    ):
        raise ValueError("SBOM and release identities differ")
    inventory = {}
    for row in package.read("DEPENDENCY-LICENSES.txt").decode("utf-8").splitlines():
        key, _, license_text = row.partition("\t")
        if key in inventory or not license_text.strip():
            raise ValueError("Duplicate or incomplete dependency inventory entry")
        inventory[key] = license_text.replace("/", " OR ")
    for component in [application, *sbom["components"]]:
        key = f"{component['name']} {component['version']}"
        expression = inventory.pop(key, None)
        expected = None if expression == "See license files" else [{"expression": expression}]
        if not expression or component.get("licenses") != expected:
            raise ValueError(f"License inventory disagrees with SBOM for {key}")
    if inventory:
        raise ValueError("Dependency inventory contains entries absent from SBOM")
    return sbom


def verify_build(package, metadata, sbom, log):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if commit != metadata["commit"]:
        raise ValueError("Archive source commit differs from the build checkout")
    cargo = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", metadata["target"],
    ], cwd=ROOT))
    available = {item["id"]: item for item in cargo["packages"]}
    compiled = {}
    executables = []
    last = None
    with log.open(encoding="utf-8") as messages:
        for line in messages:
            last = json.loads(line)
            if last["reason"] != "compiler-artifact":
                continue
            item = available[last["package_id"]]
            identity = (item["name"], item["version"])
            if identity in compiled and compiled[identity]["id"] != item["id"]:
                raise ValueError("Multiple build sources share a component identity")
            compiled[identity] = item
            if (last.get("executable") and last["target"]["name"] == "hostforge"
                    and last["target"]["kind"] == ["bin"]):
                executables.append(Path(last["executable"]))
    if not last or last["reason"] != "build-finished" or last.get("success") is not True:
        raise ValueError("Expected a completed, successful Cargo build log")
    if len(executables) != 1 or executables[0].name != metadata["binary"]:
        raise ValueError("Expected one HostForge executable in the build log")
    with executables[0].open("rb") as binary:
        if hashlib.file_digest(binary, "sha256").hexdigest() != metadata["sha256"]:
            raise ValueError("Cargo executable differs from the archived binary")

    components = [sbom["metadata"]["component"], *sbom["components"]]
    if set(compiled) != {(c["name"], c["version"]) for c in components}:
        raise ValueError("SBOM components differ from Cargo compiler artifacts")
    for component in components:
        item = compiled[component["name"], component["version"]]
        expected_url = f'pkg:cargo/{item["name"]}@{item["version"]}' if item["source"] else None
        if component.get("purl") != expected_url:
            raise ValueError(f"Package URL differs from Cargo for {item['name']}")
        license_id = item["license"]
        expected = [{"expression": license_id.replace("/", " OR ")}] if license_id else None
        if component.get("licenses") != expected:
            raise ValueError(f"License declaration differs from Cargo for {item['name']}")
    legal = notices(compiled.values())
    members = {n for n in package.namelist() if n == "LICENSE" or n.startswith("licenses/")}
    if set(legal) != members:
        raise ValueError("Archive notice files differ from the built dependencies")
    for member, source in legal.items():
        if package.read(member) != source.read_bytes():
            raise ValueError(f"Archive notice content differs for {member}")


def verify_runtime(binary, target):
    for args in (["assess", "--scope", "scope.json", "--output", "results"], ["validate", "results"]):
        subprocess.run([binary, *args], cwd=binary.parent, check=True, timeout=15,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    observations = json.loads((binary.parent / "results/evidence/observations.json").read_bytes())
    if [(row["check_id"], row["observation"]["kind"]) for row in observations] != [("platform.runtime", "runtime")]:
        raise ValueError("Expected exactly one runtime observation")
    platform = observations[0]["observation"]["platform"]
    system = "darwin" if platform["os"] == "macos" else platform["os"]
    if platform["architecture"] != target.split("-")[0] or system not in target.split("-")[1:]:
        raise ValueError("Runtime platform does not match the requested target")


def verify_static(inspector, binary, metadata):
    arch, _, platform = metadata["target"].partition("-")
    formats = {
        "unknown-linux-gnu": "elf", "unknown-linux-musl": "elf",
        "pc-windows-gnu": "pe", "pc-windows-msvc": "pe", "apple-darwin": "mach_o",
    }
    if arch not in ("x86_64", "aarch64") or platform not in formats:
        raise ValueError("Unsupported static release target")
    report = json.loads(subprocess.check_output(
        [inspector, "inspect", binary, "--json"], stdin=subprocess.DEVNULL, timeout=15,
    ))
    if (report["schema_version"] != 1 or report["sha256"] != metadata["sha256"]
            or report["format"] != formats[platform] or len(report["images"]) != 1):
        raise ValueError("Inspected identity or format differs from the release")
    image = report["images"][0]
    if (image["architecture"] != arch or image["bits"] != 64 or image["little_endian"] is not True
            or image["kind"] != "executable" or not image["entry"]):
        raise ValueError("Inspected executable does not match the release architecture or type")


def verify(archive, target, build_log=None, static_only=None):
    checksum = archive.with_suffix(".zip.sha256").read_text(encoding="ascii").split(maxsplit=1)
    if len(checksum) != 2 or checksum[1].strip() != archive.name:
        raise ValueError("Checksum file does not name the archive")

    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != checksum[0]:
            raise ValueError("Archive SHA-256 does not match")
        source.seek(0)
        with ZipFile(source) as package, tempfile.TemporaryDirectory(prefix="hostforge release ") as directory:
            names = package.namelist()
            if len(names) != len({name.casefold() for name in names}):
                raise ValueError("Archive has duplicate entries")
            metadata = json.loads(package.read("archive-metadata.json"))
            schema = metadata.get("schema_version", 1)
            if type(schema) is not int or schema != 1:
                raise ValueError("Unsupported release metadata schema version")
            if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", metadata["commit"]):
                raise ValueError("Invalid source commit in release metadata")
            windows = "-windows-" in target if static_only else os.name == "nt"
            executable = "hostforge.exe" if windows else "hostforge"
            if (metadata["project"], metadata["target"], metadata["binary"]) != ("HostForge", target, executable):
                raise ValueError("Archive metadata does not match the requested target")

            required = {executable, "LICENSE", "README.txt", "scope.json", "archive-metadata.json",
                        "sbom.cdx.json", "DEPENDENCY-LICENSES.txt"}
            for entry in package.infolist():
                if entry.filename not in required and not re.fullmatch(
                    r"licenses/[\w-][\w.+-]*/[\w-][\w.+-]*", entry.filename
                ):
                    raise ValueError("Unexpected release archive path")
                if stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG):
                    raise ValueError("Release archive must contain regular files only")
            if not required <= set(names) or package.testzip() is not None:
                raise ValueError("Missing or corrupt release archive member")
            sbom = verify_inventory(package, metadata["version"])
            if build_log:
                verify_build(package, metadata, sbom, build_log)
            scope = package.read("scope.json")
            if scope.replace(b"\r\n", b"\n") != SCOPE.read_bytes().replace(b"\r\n", b"\n"):
                raise ValueError("Packaged scope differs from the approved runtime example")
            approved = json.loads(scope)
            if approved["checks"] != ["platform.runtime"] or approved["permissions"] != ["runtime_metadata"]:
                raise ValueError("Package verification permits only the runtime metadata scope")
            binary_entry = package.getinfo(executable)
            if not windows and not (binary_entry.external_attr >> 16) & 0o100:
                raise ValueError("Archive did not preserve the owner's executable permission")

            binary = Path(directory) / executable
            with package.open(binary_entry) as entry, binary.open("xb") as output:
                shutil.copyfileobj(entry, output)
            with binary.open("rb") as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != metadata["sha256"]:
                    raise ValueError("Packaged executable SHA-256 does not match its metadata")
            if static_only:
                verify_static(static_only, binary, metadata)
                return
            (Path(directory) / "scope.json").write_bytes(scope)
            binary.chmod(0o700)
            verifier = Path(__file__).with_name("verify-portable.py")
            subprocess.run([sys.executable, str(verifier), str(binary), metadata["version"]], check=True, timeout=35)
            verify_runtime(binary, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("target", help="expected Rust target triple")
    parser.add_argument("--build-log", type=Path, help="trusted Cargo JSON build log from this checkout")
    parser.add_argument("--static-only", type=Path, metavar="HOSTFORGE",
                        help="inspect with a trusted local HostForge CLI and skip running the package")
    args = parser.parse_args()
    try:
        verify(args.archive, args.target, args.build_log, args.static_only)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, BadZipFile, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    if args.build_log:
        print("Verified Cargo build, binary identity and dependency notices")
    if args.static_only:
        print("Verified archive, static executable identity, SBOM and dependency inventory. Runtime untested.")
    else:
        print("Verified archive, executable, SBOM, dependency inventory and runtime assessment")
