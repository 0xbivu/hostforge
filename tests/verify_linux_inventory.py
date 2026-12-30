"""Exercise a static Linux release against synthetic inventories and policy sources."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from verify_exports import read_json, validate


MODULES = "linux.inventory.kernel_modules"
BUILTINS = "linux.inventory.builtin_kernel_modules"
SERVICES = "linux.inventory.systemd_service_files"
STATES = "linux.inventory.systemd_service_states"
AGING = "linux.accounts.shadow_aging_defaults"
JOURNAL = "linux.logging.journald_policy"
MODULE_NAME = "qa_private_kernel_module"
SERVICE_NAME = "qa-private-worker.service"


def assess(binary, root, name, expected_exit):
    # Map the fixture owner to UID 0 only in this new user namespace. Drop all capabilities.
    result = subprocess.run(
        [
            "bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
            "--uid", "0", "--gid", "0", "--new-session", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "QA_PRIVATE", "qa-discard-environment",
            "--dev-bind", "/dev/null", "/dev/null", "--dir", "/run/systemd/system",
            "--ro-bind", str(binary), "/hostforge",
            "--ro-bind", str(root / "scope.json"), "/scope.json",
            "--ro-bind", str(root / "modules"), "/proc/modules",
            "--ro-bind", str(root / "release"), "/proc/sys/kernel/osrelease",
            "--ro-bind", str(root / "builtin"), "/usr/lib/modules/qa-private/modules.builtin",
            "--ro-bind", str(root / "login.defs"), "/etc/login.defs",
            "--ro-bind", str(root / "bin"), "/usr/bin",
            "--ro-bind", str(root / "services"), "/usr/lib/systemd/system",
            "--bind", str(root / "reports"), "/reports",
            "--remount-ro", "/", "--chdir", "/",
            "--", "/hostforge", "assess", "--scope", "/scope.json", "--output", f"/reports/{name}",
        ],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == expected_exit, result.stdout + result.stderr
    assert "qa-discard" not in result.stdout + result.stderr
    bundle = root / "reports" / name
    subprocess.run([binary, "validate", bundle], check=True, stdout=subprocess.DEVNULL, timeout=20)
    for path in bundle.rglob("*"):
        if path.is_file():
            assert b"qa-discard" not in path.read_bytes(), path.name
    coverage = read_json(bundle / "coverage.json")
    evidence = read_json(bundle / "evidence" / "observations.json")
    validate("coverage", coverage)
    validate("observations", evidence)
    return bundle, {row["check_id"]: row["status"] for row in coverage}, evidence


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="hostforge-inventory-qa-") as directory:
        root = Path(directory)
        units = root / "services"
        units.mkdir()
        (root / "reports").mkdir()
        tools = root / "bin"
        tools.mkdir(mode=0o755)
        fixture = Path(__file__).with_name("fixtures") / "systemd_query.rs"
        subprocess.run(["rustc", "--edition=2024", "-Ctarget-feature=+crt-static", fixture,
                        "-o", tools / "systemctl"], check=True, timeout=60)
        (tools / "systemctl").chmod(0o755)
        (tools / "systemd-analyze").hardlink_to(tools / "systemctl")
        (root / "release").write_text("qa-private\n", encoding="utf-8")
        (root / "builtin").write_text("kernel/drivers/qa-private.ko\n", encoding="utf-8")
        (root / "login.defs").write_text(
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nOTHER qa-discard-config\n",
            encoding="utf-8",
        )
        (root / "modules").write_text(f"{MODULE_NAME} 4096 0 - Live 0x12345678\n", encoding="utf-8")
        (units / SERVICE_NAME).write_text("# qa-private-service-content\n", encoding="utf-8")
        (units / "qa-alias.service").symlink_to("qa-private-symlink-target")
        (units / "qa-private-ignored.socket").touch()
        scope = {
            "schema_version": 1,
            "asset_id": "synthetic-inventory-release-qa",
            "profile": "standard",
            "checks": [MODULES, BUILTINS, SERVICES, STATES, AGING, JOURNAL],
            "permissions": ["kernel_module_inventory", "service_inventory", "account_policy", "logging_policy"],
            "budget": {"max_checks": 6, "max_input_bytes": 12 * 1024 * 1024, "max_duration_ms": 5000},
        }
        scope_path = root / "scope.json"
        scope_path.write_text(json.dumps(scope), encoding="utf-8")

        bundle, coverage, evidence = assess(binary, root, "allowed", 0)
        assert all(coverage[check] == "passed" for check in scope["checks"]), coverage
        assert len(evidence) == 7, evidence
        assert {row["source"]: row["observation"] for row in evidence} == {
            "/proc/modules": {
                "kind": "kernel_modules",
                "modules": [{"name": MODULE_NAME, "size_bytes": 4096}],
            },
            "/usr/lib/modules/{kernel_release}/modules.builtin": {
                "kind": "builtin_kernel_modules", "kernel_release": "qa-private",
                "build_paths": ["kernel/drivers/qa-private.ko"],
            },
            "/etc/login.defs": {
                "kind": "shadow_password_aging",
                "defaults": {"maximum_days": 90, "minimum_days": 1, "warning_days": 7},
            },
            "/usr/bin/systemctl": {
                "kind": "systemd_service_states",
                "services": [{"name": SERVICE_NAME, "load_state": "loaded",
                              "active_state": "active", "sub_state": "running"}],
            },
            "/usr/bin/systemd-analyze": {
                "kind": "journald_policy", "configured_storage": "persistent",
                "configured_forward_to_syslog": False,
            },
            "/run/systemd/system": {"kind": "systemd_service_files", "services": []},
            "/usr/lib/systemd/system": {
                "kind": "systemd_service_files",
                "services": [
                    {"name": "qa-alias.service", "entry_type": "symlink"},
                    {"name": SERVICE_NAME, "entry_type": "regular"},
                ],
            },
        }
        ai_context = read_json(bundle / "ai-context.json")
        validate("ai-context", ai_context)
        assert "qa-private" not in json.dumps(ai_context) and MODULE_NAME not in json.dumps(ai_context)

        for marker in ("services.called", "journal.called"):
            (root / "reports" / marker).unlink()
        restricted = dict(scope, permissions=["kernel_module_inventory"])
        scope_path.write_text(json.dumps(restricted), encoding="utf-8")
        _, coverage, evidence = assess(binary, root, "blocked", 4)
        assert coverage[MODULES] == coverage[BUILTINS] == "passed"
        assert all(coverage[check] == "blocked" for check in (SERVICES, STATES, AGING, JOURNAL))
        assert sorted(row["check_id"] for row in evidence) == [BUILTINS, MODULES]
        assert not list((root / "reports").glob("*.called"))

        scope_path.write_text(json.dumps(scope), encoding="utf-8")

        def rejected_helpers(case):
            _, coverage, evidence = assess(binary, root, case, 4)
            assert coverage[STATES] == coverage[JOURNAL] == "inconclusive"
            assert all(row["check_id"] not in (STATES, JOURNAL) for row in evidence)
            assert not list((root / "reports").glob("*.called"))

        tools.chmod(0o775)
        rejected_helpers("writable-parent")
        tools.chmod(0o755)

        (tools / "systemctl").chmod(0o775)
        (root / "login.defs").write_text("PASS_MIN_DAYS 1\nPASS_MIN_DAYS 2\n", encoding="utf-8")
        (root / "builtin").write_text("invalid/../module.ko\n", encoding="utf-8")
        _, coverage, evidence = assess(binary, root, "ambiguous", 4)
        assert all(coverage[check] == "inconclusive" for check in (BUILTINS, STATES, AGING, JOURNAL))
        assert sorted(row["check_id"] for row in evidence) == [MODULES, SERVICES, SERVICES]
        assert not list((root / "reports").glob("*.called"))
        (tools / "systemctl").chmod(0o755)
        (tools / "systemctl").rename(tools / "stand-in")
        (tools / "systemd-analyze").unlink()
        for name in ("systemctl", "systemd-analyze"):
            (tools / name).symlink_to("stand-in")
        rejected_helpers("linked-utilities")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="trusted static Linux HostForge executable")
    verify(parser.parse_args().binary.resolve(strict=True))
    print("Verified synthetic Linux inventories, policy queries, scope denials and redaction")
