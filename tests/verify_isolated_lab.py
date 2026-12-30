"""Check that the built-in Linux lab launcher fails closed and cancels cleanly."""

import argparse
import json
from pathlib import Path
import signal
import subprocess
import time

from verify_exports import validate


def verify(binary):
    unavailable = subprocess.run(
        [
            "bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
            "--new-session", "--clearenv", "--cap-drop", "ALL",
            "--ro-bind", str(binary), "/hostforge", "--remount-ro", "/", "--chdir", "/",
            "--", "/hostforge", "lab", "test", "--isolated", "--cases", "8", "--json",
        ],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
    )
    assert unavailable.returncode == 1 and not unavailable.stdout, unavailable
    assert "isolated laboratory requires Bubblewrap" in unavailable.stderr, unavailable.stderr

    with subprocess.Popen(
        [binary, "lab", "test", "--isolated", "--cases", "4096", "--json"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as process:
        try:
            children = Path(f"/proc/{process.pid}/task/{process.pid}/children")
            deadline = time.monotonic() + 3
            while process.poll() is None and time.monotonic() < deadline:
                if children.exists() and children.read_text().split():
                    break
                time.sleep(0.001)
            else:
                raise AssertionError("The Bubblewrap child did not become visible before cancellation")
            process.send_signal(signal.SIGINT)
            stdout, stderr = process.communicate(timeout=10)
            assert process.returncode == 3, (process.returncode, stdout, stderr)
            report = json.loads(stdout)
            validate("lab-report", report)
            assert report["status"] == "cancelled", report
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="trusted static Linux HostForge executable")
    verify(parser.parse_args().binary.resolve(strict=True))
    print("Verified fail-closed startup and cancellation after the sandbox launched")
