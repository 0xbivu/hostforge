"""Package a portable HostForge executable and its Cargo dependency inventory."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

from release_notices import notices

ROOT = Path(__file__).resolve().parents[1]


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def crate_inventory(target):
    tree = command("cargo", "tree", "--locked", "--offline", "--target", target,
                   "--edges", "normal,build", "--prefix", "none", "--format", "{p}")
    keys = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
    metadata = json.loads(command("cargo", "metadata", "--locked", "--offline",
                                  "--format-version", "1", "--filter-platform", target))
    packages = sorted(
        (item for item in metadata["packages"]
         if (item["name"], f'v{item["version"]}') in keys),
        key=lambda item: (item["name"], item["version"]),
    )
    if len(packages) != len(keys):
        raise ValueError("Cargo dependency tree and package metadata disagree")
    return packages


def component(crate, kind):
    result = {"type": kind, "name": crate["name"], "version": crate["version"]}
    if crate["source"]:
        result["purl"] = f'pkg:cargo/{crate["name"]}@{crate["version"]}'
    if crate["license"]:
        result["licenses"] = [{"expression": crate["license"].replace("/", " OR ")}]
    return result


def add(archive, name, data, executable=False):
    member = zipfile.ZipInfo(name)
    member.create_system = 3
    member.external_attr = (0o100755 if executable else 0o100644) << 16
    archive.writestr(member, data, compress_type=zipfile.ZIP_DEFLATED)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    packages = crate_inventory(args.target)
    product = next(item for item in packages if item["name"] == "hostforge")
    version = product["version"]
    commit = command("git", "rev-parse", "HEAD").strip()
    binary = args.binary.read_bytes()
    executable = args.binary.name
    sbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": component(product, "application"),
            "lifecycles": [{"phase": "build"}],
        },
        "components": [component(item, "library") for item in packages if item != product],
    }
    release = {
        "schema_version": 1,
        "project": "HostForge",
        "version": version,
        "commit": commit,
        "target": args.target,
        "channel": "portable",
        "binary": executable,
        "sha256": hashlib.sha256(binary).hexdigest(),
    }
    table = "".join(
        f'{item["name"]} {item["version"]}\t{item["license"] or "See license files"}\n'
        for item in packages
    )
    usage = (
        f"HostForge {version} for {args.target}\n\n"
        "Extract into a private directory and run the bundled executable from there.\n"
        "The example scope records only the runtime OS and architecture.\n"
        f"  ./{executable} doctor\n"
        f"  ./{executable} capabilities\n"
        f"  ./{executable} assess --scope scope.json --output hostforge-results\n"
        f"  ./{executable} validate hostforge-results\n\n"
        "The SBOM and license inventory cover Cargo build and normal dependencies.\n"
    )
    legal = notices(packages)
    args.output.mkdir(parents=True, exist_ok=True)
    path = args.output / f"hostforge-{version}-{args.target}.zip"
    with zipfile.ZipFile(path, mode="x") as archive:
        add(archive, executable, binary, executable=True)
        add(archive, "README.txt", usage.encode())
        add(archive, "scope.json", (ROOT / "docs/examples/scope.json").read_bytes())
        add(archive, "archive-metadata.json", json_bytes(release))
        add(archive, "sbom.cdx.json", json_bytes(sbom))
        add(archive, "DEPENDENCY-LICENSES.txt", table.encode())
        for member, source in legal.items():
            add(archive, member, source.read_bytes())
    checksum = hashlib.sha256(path.read_bytes()).hexdigest()
    with path.with_suffix(".zip.sha256").open("x", encoding="ascii") as file:
        file.write(f"{checksum}  {path.name}\n")
    print(path)


if __name__ == "__main__":
    main()
