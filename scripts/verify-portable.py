"""Run startup checks against a native HostForge release binary after relocation."""

import argparse
import filecmp
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def verify(binary: Path, version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="hostforge portable ") as directory:
        root = Path(directory)
        install = root / "removable storage"
        working = root / "working directory"
        profile = root / "user profile"
        for folder in (install, working, profile):
            folder.mkdir()
        executable = install / ("hostforge.exe" if os.name == "nt" else "hostforge")
        shutil.copy2(binary, executable)

        env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR") if key in os.environ}
        env.update(dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"), str(profile)))
        env.update(dict.fromkeys(("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"), str(profile)))
        env.update(dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(working)))

        for argument, expected in (("--help", "hostforge"), ("version", version)):
            result = subprocess.run(
                [str(executable), argument],
                cwd=working,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            if result.returncode or expected not in result.stdout.split():
                raise ValueError(
                    f"{argument} exited with {result.returncode}. Expected {expected!r} "
                    f"in stdout, got {result.stdout!r}. stderr: {result.stderr!r}"
                )
            unexpected = set(root.rglob("*")) - {install, working, profile, executable}
            if unexpected:
                paths = ", ".join(sorted(str(path.relative_to(root)) for path in unexpected))
                raise ValueError(f"{argument} left files or directories: {paths}")
        if not executable.is_file() or not filecmp.cmp(binary, executable, shallow=False):
            raise ValueError("Startup changed the relocated executable")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to the native release binary")
    parser.add_argument("version", help="expected version, for example 0.1.0")
    args = parser.parse_args()
    try:
        verify(args.binary, args.version)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print(f"Portable startup verified for HostForge {args.version}")


if __name__ == "__main__":
    main()
