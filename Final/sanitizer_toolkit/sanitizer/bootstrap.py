"""Start-up checks. main.py runs these before anything else.

Windows : Python version, tkinter, PowerShell, diskpart.
Linux   : Python version, tkinter (window), and the command-line tools - lsblk, umount, hdparm,
          nvme-cli, parted, mkfs.vfat. Missing ones are installed with apt-get when running as root.
Both    : third-party packages listed in requirements.txt are pip-installed if missing
          (the tool currently needs none - standard library only).
Returns human-readable lines that are also shown in the window's log.
"""
import importlib.metadata as md
import os
import re
import shutil
import subprocess
import sys

from . import config as C

MIN_PYTHON = (3, 9)
REQ_FILE = os.path.join(C.BASE_DIR, "requirements.txt")

# Linux tool -> (apt package, required?)   "required" tools stop the program when missing.
LINUX_TOOLS = {
    "lsblk": ("util-linux", True), "umount": ("mount", True), "blockdev": ("util-linux", False),
    "hdparm": ("hdparm", False), "nvme": ("nvme-cli", False), "parted": ("parted", False),
    "partprobe": ("parted", False), "mkfs.vfat": ("dosfstools", False), "blkid": ("util-linux", False),
}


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
    p = subprocess.run([sys.executable, "-m", "pip", "install", *reqs], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout or "") + (p.stderr or "")


def apt_install(packages):
    """Install apt packages (needs root). Returns (ok, output)."""
    if not shutil.which("apt-get"):
        return False, "apt-get not available - install manually: " + " ".join(packages)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False, "not root - run: sudo apt-get install -y " + " ".join(packages)
    subprocess.run(["apt-get", "update"], capture_output=True, text=True)
    p = subprocess.run(["apt-get", "install", "-y", *packages], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout or "")[-300:] + (p.stderr or "")[-300:]


def run_checks(auto_install=True, platform=None, need_gui=True, req_file=REQ_FILE, which=shutil.which):
    """Return (all_ok, [report lines]). `platform` is 'windows', 'linux' or None (= detect)."""
    platform = platform or ("windows" if C.IS_WINDOWS else "linux" if C.IS_LINUX else "other")
    lines, ok = [], True

    def good(msg):
        lines.append("[OK]   " + msg)

    def warn(msg):
        lines.append("[WARN] " + msg)

    def bad(msg):
        nonlocal ok
        ok = False
        lines.append("[FAIL] " + msg)

    v = sys.version_info
    if v >= MIN_PYTHON:
        good(f"Python {v.major}.{v.minor}.{v.micro}")
    else:
        bad(f"Python {v.major}.{v.minor} is too old - install Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+")

    if platform not in ("windows", "linux"):
        bad("Unsupported operating system - use Windows or Linux")
        return False, lines
    good("Windows detected" if platform == "windows" else "Linux detected")

    if need_gui:
        try:
            import tkinter  # noqa: F401
            good("tkinter (window toolkit) available")
        except ModuleNotFoundError:
            fixed = False
            if platform == "linux" and auto_install:
                lines.append("[....] Installing python3-tk ...")
                done, out = apt_install(["python3-tk"])
                try:
                    import importlib
                    importlib.invalidate_caches()
                    import tkinter  # noqa: F401
                    fixed = True
                    good("Installed python3-tk")
                except ModuleNotFoundError:
                    lines.append("       " + out.strip()[-160:])
            if not fixed:
                hint = ("sudo apt install python3-tk (or use --cli)" if platform == "linux"
                        else "re-run the Python installer, choose Modify, tick 'tcl/tk and IDLE'")
                bad("tkinter is missing - " + hint)

    if platform == "windows":
        for exe in ("powershell.exe", "diskpart.exe"):
            good(f"{exe} found") if which(exe) else bad(f"{exe} not found on PATH")
    else:
        need = {t: pk for t, (pk, req) in LINUX_TOOLS.items() if not which(t)}
        if need and auto_install:
            pkgs = sorted(set(need.values()))
            lines.append("[....] Installing missing tools: " + ", ".join(pkgs))
            done, out = apt_install(pkgs)
            need = {t: pk for t, pk in need.items() if not which(t)}
            if need:
                lines.append("       " + out.strip()[-200:])
        for t, (pk, req) in LINUX_TOOLS.items():
            if which(t):
                good(f"{t} found")
            elif req:
                bad(f"{t} is required (package {pk})")
            else:
                warn(f"{t} missing (package {pk}) - methods that need it will show as BLOCKED")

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
            good("Installed: " + ", ".join(missing)) if done else bad(
                "pip could not install " + ", ".join(missing) + " - " + out.strip()[-200:])
        else:
            bad("Missing packages: " + ", ".join(missing))
    return ok, lines
