"""Verify the native Linux parser lab inside an external Bubblewrap sandbox."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


SCOPE = Path(__file__).resolve().parents[1] / "docs" / "examples" / "scope.json"


def sandbox(binary, args, *, mount_scope=False):
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as info:
        descriptor = info.fileno()
        options = [
            "bwrap", "--unshare-all", "--unshare-user", "--disable-userns",
            "--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL",
            "--ro-bind", str(binary), "/hostforge", "--dir", "/work",
        ]
        if mount_scope:
            options.extend(["--ro-bind", str(SCOPE), "/qa-scope.json"])
        options.extend(["--remount-ro", "/", "--chdir", "/work", "--info-fd", str(descriptor)])
        result = subprocess.run(
            [*options, "--", "/hostforge", *args],
            pass_fds=(descriptor,), stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", timeout=20,
        )
        info.seek(0)
        status = info.read()
        if not status:
            raise ValueError(f"Bubblewrap did not report the sandbox namespaces\n{result.stderr.strip()}")
        namespaces = json.loads(status)
        for name in ("mnt", "net", "pid"):
            host_inode = os.stat(f"/proc/self/ns/{name}").st_ino
            sandbox_inode = namespaces.get(f"{name}-namespace")
            if type(sandbox_inode) is not int or sandbox_inode <= 0 or sandbox_inode == host_inode:
                raise ValueError(f"Bubblewrap did not establish a separate {name} namespace")
        return result


def require_denial(result, reason):
    if result.returncode != 1 or not result.stderr.startswith("hostforge:") or reason not in result.stderr:
        raise ValueError(f"Expected HostForge to report {reason!r}\n{result.stdout}{result.stderr}")


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="hostforge-isolation-") as directory:
        canary = Path(directory) / "host-only-canary"
        canary.write_text("synthetic host file\n", encoding="utf-8")
        require_denial(sandbox(binary, ["inspect", str(canary)]), "No such file or directory")

    require_denial(
        sandbox(binary, ["assess", "--scope", "/qa-scope.json", "--output", "/work/results"], mount_scope=True),
        "Read-only file system",
    )

    cases = 256
    result = sandbox(binary, ["lab", "test", "--cases", str(cases), "--json"])
    if result.returncode != 0:
        raise ValueError(f"Sandboxed lab failed with exit status {result.returncode}\n{result.stderr.strip()}")
    report = json.loads(result.stdout)
    mutations = report["accepted_mutations"] + report["rejected_mutations"]
    if report["status"] != "completed" or report["passed_baselines"] < 1 or mutations != cases:
        raise ValueError(f"Incomplete sandboxed lab report\n{result.stdout}")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="trusted static Linux HostForge executable")
    parser.add_argument("--json", action="store_true", help="emit only the verified laboratory report")
    args = parser.parse_args()
    try:
        report = verify(args.binary.resolve(strict=True))
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, indent=2))
    if not args.json:
        print("Verified private mount, network and PID namespaces, host-file denial, and read-only workspace")
