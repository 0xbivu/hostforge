"""Select release notices from cached crates or reviewed, version-specific copies."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUPPLEMENTS = {
    "cms-0.2.3": "Apache-2.0.txt",
    "debversion-0.5.6": "Apache-2.0.txt",
    "iced-x86-1.22.0": "iced-x86-MIT.txt",
    "lazy-regex-proc_macros-3.6.2": "lazy-regex-MIT.txt",
    "yaxpeax-arm-0.5.0": "yaxpeax-arm-0BSD.txt",
    "block2-0.6.2": "objc2-LICENSE.md",
    "dispatch2-0.3.1": "objc2-LICENSE.md",
    "objc2-0.6.5": "objc2-LICENSE.md",
    "objc2-encode-4.1.0": "objc2-LICENSE.md",
}


def notices(packages):
    files = {"LICENSE": ROOT / "LICENSE"}
    for crate in packages:
        if not crate["source"]:
            continue
        name = f'{crate["name"]}-{crate["version"]}'
        root = Path(crate["manifest_path"]).parent
        legal = {p for p in root.iterdir()
                 if p.is_file() and p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))}
        if crate["license_file"]:
            legal.add(root / crate["license_file"])
        if not legal and name in SUPPLEMENTS:
            legal.add(ROOT / "docs/licenses" / SUPPLEMENTS[name])
        if not legal:
            raise ValueError(f"Missing dependency notice for {name}")
        for path in sorted(legal):
            member = f"licenses/{name}/{path.name}"
            if member in files or not path.is_file() or not path.stat().st_size:
                raise ValueError(f"Duplicate, absent or empty dependency notice for {name}")
            files[member] = path
    return files
