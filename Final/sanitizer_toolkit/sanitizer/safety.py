"""STEP 5 - Safety validation. Protects the computer's own system and files.

WINDOWS - a disk may be targeted only if ALL pass:
  not System/Boot  |  does not hold the Windows drive letter  |  does not hold the drive the tool
  runs from  |  not read-only  |  bus is USB or a file-backed virtual disk (internal drives blocked).

LINUX - a disk may be targeted only if ALL pass:
  nothing on it is mounted at / /boot /boot/efi /home /usr /var /etc /opt or swap  |  it is not the live
  boot medium  |  it does not hold the folder this tool runs from  |  not read-only  |  and it is
  removable/USB/loop  -OR-  an INTERNAL drive AND the tool was started with --allow-internal
  (internal drives then also need a stronger typed confirmation, see required_phrase()).

Extra defence in depth: raw writes are only ever sent to a physical-drive path.
"""
import os
import re

from . import config as C

WIN_PATH_RE = re.compile(r"^\\\\\.\\PhysicalDrive\d+$")
LINUX_PATH_RE = re.compile(r"^/dev/(sd[a-z]+|vd[a-z]+|hd[a-z]+|xvd[a-z]+|nvme\d+n\d+|loop\d+|mmcblk\d+)$")


# ------------------------------------------------------------------ Windows
def system_drive_letter():
    return os.environ.get("SystemDrive", "C:")[0].upper()


def tool_drive_letter():
    drive = os.path.splitdrive(C.BASE_DIR)[0]
    return drive[:1].upper() or None


def _check_windows(d):
    if d["is_system"] or d["is_boot"]:
        return False, "System/boot disk"
    if system_drive_letter() in d["letters"]:
        return False, "Contains Windows drive"
    if tool_drive_letter() and tool_drive_letter() in d["letters"]:
        return False, "Contains the drive this tool runs from"
    if d["readonly"]:
        return False, "Read-only disk"
    if d["bus"].lower() in C.ALLOWED_BUS_TYPES:
        return True, "OK - removable/virtual test target"
    return False, f"Internal bus '{d['bus']}' blocked by policy (use the Linux edition for internal drives)"


# ------------------------------------------------------------------ Linux
def _check_linux(d):
    mounts = set(d["mounts"])
    if mounts & C.LINUX_SYSTEM_MOUNTS:
        return False, "Holds the running system (/, /boot, /home, swap ...)"
    if any(m.startswith(h) for m in mounts for h in C.LINUX_LIVE_MOUNT_HINTS):
        return False, "Is the live boot medium"
    base = C.BASE_DIR.rstrip("/") + "/"
    if any(m != "/" and base.startswith(m.rstrip("/") + "/") for m in mounts):
        return False, "Contains the folder this tool runs from"
    if d["readonly"]:
        return False, "Read-only disk"
    if d["size"] <= 0:
        return False, "Zero-size device"
    if d["removable"]:
        return True, "OK - removable/virtual target"
    if C.POLICY["allow_internal"]:
        return True, "OK - INTERNAL drive (enabled by --allow-internal)"
    return False, "Internal drive - blocked (start with --allow-internal to enable)"


# ------------------------------------------------------------------ shared
def safety_check(d):
    """Return (allowed: bool, reason: str)."""
    return _check_linux(d) if d.get("platform") == "linux" else _check_windows(d)


def same_identity(a, b):
    """True if two records describe the same physical disk (names/numbers can shift on replug)."""
    return all(a[k] == b[k] for k in ("serial", "size", "model"))


def validate_device_path(path):
    """Only a physical-drive path is acceptable as a write target."""
    path = path or ""
    return bool(LINUX_PATH_RE.match(path) if path.startswith("/dev/") else WIN_PATH_RE.match(path))


def required_phrase(d):
    """What the user must type to confirm. Internal drives need the device name as well."""
    if d.get("platform") == "linux" and not d["removable"]:
        return "ERASE " + os.path.basename(d["path"])
    return "ERASE"
