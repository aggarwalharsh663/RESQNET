"""Build a clean release archive for RESQNET PoC with SHA-256 checksum.

Excludes .git/, __pycache__/, *.pyc, *.db, .env*, logs, dist/ and OS junk.
Run:  py build_release.py   (or python3 build_release.py)
"""
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).parent.resolve()
DIST = ROOT / "dist"
ARCHIVE = DIST / "resqnet-release.zip"
CHECKSUM = DIST / "resqnet-release.zip.sha256"

INCLUDE_FILES = [
    "server.py",
    "rotate_password.py",
    "rotate_keys.py",
    "sanitize_db.py",
    "preflight.py",
    "requirements.txt",
    "simulate.py",
    "start.bat",
    "README.md",
    "LICENSE",
    ".gitignore",
    ".gitattributes",
    "build_release.py",
]
INCLUDE_DIRS = ["resqnet", "static", "tests"]
EXCLUDED_PARTS = {".git", "__pycache__", "dist", "venv", ".venv", ".pytest_cache", ".vscode", ".idea"}
EXCLUDED_EXTS = {".pyc", ".pyo", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".log"}
EXCLUDED_NAMES = {".env", "Thumbs.db", "Desktop.ini", ".DS_Store"}


def should_include(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    if any(part in EXCLUDED_PARTS for part in rel.parts):
        return False
    if path.name in EXCLUDED_NAMES or path.name.startswith(".env."):
        return False
    if path.suffix.lower() in EXCLUDED_EXTS:
        return False
    return path.is_file()


def main():
    DIST.mkdir(parents=True, exist_ok=True)
    files = []
    for name in INCLUDE_FILES:
        p = ROOT / name
        if p.is_file() and should_include(p):
            files.append(p)
    for dname in INCLUDE_DIRS:
        d = ROOT / dname
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if should_include(p):
                    files.append(p)

    with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in files:
            arcname = f"resqnet-poc/{p.relative_to(ROOT).as_posix()}"
            zf.write(p, arcname)

    digest = hashlib.sha256(ARCHIVE.read_bytes()).hexdigest()
    CHECKSUM.write_text(f"{digest}  {ARCHIVE.name}\n", encoding="utf-8")

    print(f"Built {ARCHIVE} ({ARCHIVE.stat().st_size} bytes, {len(files)} files)")
    print(f"SHA-256: {digest}")
    with zipfile.ZipFile(ARCHIVE, "r") as zf:
        for name in zf.namelist():
            if any(bad in name for bad in ("/.git/", "__pycache__", ".pyc", ".env")):
                raise SystemExit(f"ERROR: forbidden entry in archive: {name}")
    print("Archive hygiene check: PASSED")


if __name__ == "__main__":
    main()
