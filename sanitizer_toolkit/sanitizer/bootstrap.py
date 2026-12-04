"""Start-up checks. main.py runs these before the window opens.

    - Python version, Windows, tkinter (window toolkit), PowerShell, diskpart
    - any third-party packages listed in requirements.txt are checked and pip-installed
      automatically if missing (the tool currently needs none - standard library only)
Returns human-readable lines that are also shown in the window's log.
"""
import importlib.metadata as md
import os
import re
import shutil
import subprocess
import sys

from .config import BASE_DIR

MIN_PYTHON = (3, 9)
REQ_FILE = os.path.join(BASE_DIR, "requirements.txt")


def parse_requirements(path=REQ_FILE):
    """Return the requirement strings in a requirements file (comments/blank lines ignored)."""
    try:
        with open(path, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    except FileNotFoundError:
        return []


def missing_requirements(reqs):
    missing = []
    for r in reqs:
        name = re.split(r"[<>=!~\[;\s]", r, maxsplit=1)[0]
        try:
            md.version(name)
        except md.PackageNotFoundError:
            missing.append(r)
    return missing


def pip_install(reqs):
    """Install packages with pip. Returns (ok, output)."""
    p = subprocess.run([sys.executable, "-m", "pip", "install", *reqs], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout or "") + (p.stderr or "")


def run_checks(auto_install=True, require_windows=True, req_file=REQ_FILE):
    """Return (all_ok, [report lines])."""
    lines, ok = [], True

    def good(msg):
        lines.append("[OK]   " + msg)

    def bad(msg):
        nonlocal ok
        ok = False
        lines.append("[FAIL] " + msg)

    v = sys.version_info
    if v >= MIN_PYTHON:
        good(f"Python {v.major}.{v.minor}.{v.micro}")
    else:
        bad(f"Python {v.major}.{v.minor} is too old - install Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ "
            f"from https://www.python.org/downloads/")

    if require_windows:
        if os.name == "nt":
            good("Windows detected")
        else:
            bad("This tool only runs on Windows (it uses PowerShell and diskpart)")

    try:
        import tkinter  # noqa: F401
        good("tkinter (window toolkit) available")
    except ModuleNotFoundError:
        bad("tkinter is missing - re-run the Python installer, choose Modify, tick 'tcl/tk and IDLE'")

    if require_windows:
        for exe in ("powershell.exe", "diskpart.exe"):
            if shutil.which(exe):
                good(f"{exe} found")
            else:
                bad(f"{exe} not found on PATH")

    reqs = parse_requirements(req_file)
    if not reqs:
        good("No third-party packages required (standard library only)")
    else:
        missing = missing_requirements(reqs)
        if not missing:
            good("Python packages already installed: " + ", ".join(reqs))
        elif auto_install:
            lines.append("[....] Installing missing packages: " + ", ".join(missing))
            done, out = pip_install(missing)
            if done:
                good("Installed: " + ", ".join(missing))
            else:
                bad("pip could not install " + ", ".join(missing) + " - " + out.strip()[-200:])
        else:
            bad("Missing packages: " + ", ".join(missing))
    return ok, lines
