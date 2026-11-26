"""Build and verify a source-only portable release with a per-file manifest."""
import hashlib
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = {".venv", "node_modules", "dist", "runtime", "__pycache__", ".pytest_cache",
        ".git", "artifacts", "llm-results", "user", ".ipynb_checkpoints"}


def sources():
    files = []
    for directory, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(names):
            file = Path(directory) / name
            if file.is_symlink():
                raise ValueError(f"Symlinks are not allowed in a release: {file}")
            if name in {".env", "MANIFEST.json"} or file.suffix in {".pyc", ".db", ".log"}:
                continue
            files.append(file)
    return sorted(files)


def main():
    files = sources()
    if not (ROOT / "docs" / "TEST_REPORT.md").exists():
        raise FileNotFoundError("Complete the test report before building the release")
    manifest = {
        "product": "AegisCloud AI", "version": "1.0.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "All ZIP payload files except this self-describing manifest",
        "files": [{"path": str(f.relative_to(ROOT)).replace("\\", "/"), "bytes": f.stat().st_size,
                   "sha256": hashlib.sha256(f.read_bytes()).hexdigest()} for f in files],
    }
    manifest_file = ROOT / "MANIFEST.json"
    manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    archive = ROOT.parent / "aegiscloud-ai.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as output:
        for file in [*files, manifest_file]:
            output.write(file, arcname=f"{ROOT.name}/{str(file.relative_to(ROOT)).replace(chr(92), '/')}")
    with zipfile.ZipFile(archive) as check:
        assert check.testzip() is None
        assert len(check.namelist()) == len(files) + 1
        for item in manifest["files"]:
            content = check.read(f"{ROOT.name}/{item['path']}")
            assert len(content) == item["bytes"]
            assert hashlib.sha256(content).hexdigest() == item["sha256"]
        forbidden = {".venv", "node_modules", "runtime", ".env", "__pycache__"}
        assert not any(set(name.split("/")) & forbidden for name in check.namelist())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = archive.with_suffix(".zip.sha256")
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    print(json.dumps({"archive": str(archive), "bytes": archive.stat().st_size, "entries": len(files) + 1,
                      "sha256": digest, "checksum_file": str(checksum), "integrity": "PASS"}, indent=2))


if __name__ == "__main__":
    main()
