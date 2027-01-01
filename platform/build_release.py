"""Build the NileTech security platform release package that Terraform deploys.

    python platform/build_release.py

Reads the version from backend/niletech/__init__.py, vendors the runtime dependencies from
backend/requirements.txt into backend/vendor (the servers have no access to PyPI), and writes
release/niletech-security-platform-<version>.zip with one top folder of the same name.
Needs Python 3.11+ and pip. Works on Windows, macOS and Linux.
"""
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SKIP_DIRS = {"__pycache__", ".pytest_cache", "vendor"}
SKIP_FILES = {"build_release.py"}


def version() -> str:
    text = (HERE / "backend" / "niletech" / "__init__.py").read_text(encoding="utf-8")
    found = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    if not found:
        sys.exit("No __version__ in backend/niletech/__init__.py")
    return found.group(1)


def copy_source(dest: Path) -> None:
    for path in HERE.rglob("*"):
        rel = path.relative_to(HERE)
        if any(part in SKIP_DIRS for part in rel.parts) or rel.name in SKIP_FILES or path.suffix == ".pyc":
            continue
        target = dest / rel
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)


def main() -> None:
    ver = version()
    name = f"niletech-security-platform-{ver}"
    out = ROOT / "release" / f"{name}.zip"
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / name
        copy_source(stage)
        print(f"Vendoring runtime dependencies for {name} ...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-compile",
             "--target", str(stage / "backend" / "vendor"), "-r", str(HERE / "backend" / "requirements.txt")],
            check=True,
        )
        for cache in (stage / "backend" / "vendor").rglob("__pycache__"):
            shutil.rmtree(cache, ignore_errors=True)
        out.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(stage.rglob("*")):
                if path.is_file():
                    # Forward slashes in every entry, so the Linux servers unpack it correctly.
                    zf.write(path, path.relative_to(stage.parent).as_posix())
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"Wrote {out.relative_to(ROOT)}  ({out.stat().st_size // 1024} KB)\nSHA-256 {digest}")


if __name__ == "__main__":
    main()
