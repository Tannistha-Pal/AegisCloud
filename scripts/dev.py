import argparse
import hashlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd=ROOT, capture=False):
    return subprocess.run(command, cwd=cwd, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def load_env():
    file = ROOT / ".env"
    if file.exists():
        for line in file.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                key, separator, value = line.partition("=")
                if not separator or not key.strip().startswith("AEGIS_"):
                    raise ValueError("Only KEY=VALUE AEGIS_ entries are supported in .env")
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def check_port(port):
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise RuntimeError(f"Port {port} is already in use. Stop that specific service or use a different local workspace.") from exc


def ready(url, child):
    for _ in range(120):
        if child.poll() is not None:
            raise RuntimeError(f"Service exited with code {child.returncode}: {url}")
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError):
            time.sleep(.5)
    raise RuntimeError(f"Timed out waiting for {url}; inspect logs above")


def main():
    parser = argparse.ArgumentParser(description="Start the complete local AegisCloud workspace")
    parser.add_argument("--skip-install", action="store_true", help="Use already-installed locked dependencies")
    args = parser.parse_args()
    if not (3, 12) <= sys.version_info[:2] < (3, 14):
        raise RuntimeError("Install Python 3.12 or 3.13 (3.12 tested), then retry.")
    node, npm = shutil.which("node"), shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if not node or not npm:
        raise RuntimeError("Install Node.js 22.12+ LTS (includes npm), then reopen the terminal.")
    version = run([node, "--version"], capture=True).strip().lstrip("v").split(".")
    if tuple(map(int, version[:2])) < (22, 12):
        raise RuntimeError("Node.js 22.12+ is required.")
    load_env()
    for port in (8000, 5173):
        check_port(port)
    environment = ROOT / ".venv"
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    lock = ROOT / "backend" / "requirements.lock"
    lock_hash = hashlib.sha256(lock.read_bytes()).hexdigest()
    stamp = environment / ".aegis-lock"
    frontend = ROOT / "frontend"
    frontend_hash = hashlib.sha256((frontend / "package-lock.json").read_bytes()).hexdigest()
    frontend_stamp = frontend / "node_modules" / ".aegis-lock"
    if not args.skip_install:
        if not python.exists():
            print("Creating isolated Python environment...", flush=True)
            venv.create(environment, with_pip=True)
        if not stamp.exists() or stamp.read_text() != lock_hash:
            run([str(python), "-m", "pip", "install", "--disable-pip-version-check", "-r", str(lock)])
            stamp.write_text(lock_hash)
        if not frontend_stamp.exists() or frontend_stamp.read_text() != frontend_hash:
            run([npm, "ci", "--no-audit", "--no-fund"], cwd=frontend)
            frontend_stamp.write_text(frontend_hash)
    if not python.exists() or not (frontend / "node_modules" / "vite" / "bin" / "vite.js").exists():
        raise RuntimeError("Dependencies are missing. Run without --skip-install first.")
    children = []
    old_handlers = {}

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    for sig in (signal.SIGINT, signal.SIGTERM):
        old_handlers[sig] = signal.signal(sig, interrupt)
    try:
        children.append(subprocess.Popen([str(python), "-m", "uvicorn", "app.main:app", "--app-dir", str(ROOT / "backend"),
                                           "--host", "127.0.0.1", "--port", "8000"], cwd=ROOT))
        ready("http://127.0.0.1:8000/api/health", children[0])
        children.append(subprocess.Popen([node, str(frontend / "node_modules" / "vite" / "bin" / "vite.js"),
                                          "--host", "127.0.0.1", "--port", "5173", "--strictPort"], cwd=frontend))
        ready("http://127.0.0.1:5173/api/health", children[1])
        print("\nAegisCloud ready: http://127.0.0.1:5173\nAPI docs: http://127.0.0.1:8000/docs\nPress Ctrl+C once to stop both services.\n", flush=True)
        while all(child.poll() is None for child in children):
            time.sleep(.5)
        raise RuntimeError("A service exited unexpectedly; inspect logs above.")
    except KeyboardInterrupt:
        print("\nStopping AegisCloud...", flush=True)
    finally:
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
        for child in reversed(children):
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill(); child.wait()


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"\nStartup failed: {exc}", file=sys.stderr)
        sys.exit(1)
