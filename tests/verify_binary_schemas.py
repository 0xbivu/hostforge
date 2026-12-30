"""Validate actual binary CLI output against the versioned schemas."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs/schemas/v1"
FIXTURES = ROOT / "crates/hostforge-binary/src/lab/fixtures"


def verify(executable, name, *args):
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    raw = subprocess.check_output([executable, *args, "--json"], timeout=20, env={})
    report = json.loads(raw)
    validator.validate(report)
    if name == "binary-report":
        field = "verified_ed25519_key_sha256"
        if "--trusted-ed25519-key" in args:
            key = args[args.index("--trusted-ed25519-key") + 1]
            assert report[field] == hashlib.sha256(key.read_bytes()).hexdigest()
        else:
            assert field not in report
        for invalid in [None, "", "z" * 64, "a" * 63]:
            assert not validator.is_valid({**report, field: invalid})
    assert not validator.is_valid({**report, "schema_version": 2})
    report.pop("schema_version")
    assert not validator.is_valid(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostforge", type=Path)
    executable = parser.parse_args().hostforge.resolve()

    for fixture in sorted(FIXTURES.glob("fixture*")):
        verify(executable, "binary-report", "inspect", fixture, "--instructions", "2")
    signing = ROOT / "crates/hostforge-binary/tests"
    for sample in ("signed.pe", "signed32.pe"):
        verify(executable, "binary-report", "inspect", signing / "fixtures" / sample)
    verify(
        executable, "binary-report", "inspect", FIXTURES / "fixture.elf",
        "--signature", signing / "elf-test.sig", "--trusted-ed25519-key", signing / "elf-test.pub",
    )
    verify(
        executable, "binary-comparison", "inspect", FIXTURES / "fixture.elf",
        "--against", FIXTURES / "fixture.pe",
    )
    verify(executable, "lab-report", "lab", "test", "--cases", "64")
    print("Verified binary inspection, comparison, and laboratory JSON schemas.")


if __name__ == "__main__":
    main()
